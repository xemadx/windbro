//! Elevated helper: owns the sing-box process and the kill switch.
//!
//! The helper runs as administrator (UAC) only while a tunnel is wanted. It
//! re-validates hostnames and credentials from IPC, verifies engine file
//! hashes before every launch, keeps the credential-bearing config in a
//! random-named file inside a protected directory only until the engine has
//! started, and restarts the engine if it dies.
//!
//! Stability contract (beta.7): the first host whose launch + probe
//! succeeds is pinned for the whole session — hostname *and* resolved
//! IP. The watchdog (see `watchdog`) probes through that same pinned
//! host, updates the displayed public IP if the server rotates it, and
//! reconnects only to that same host with bounded backoff when the
//! connection is truly lost. Nothing ever rotates hosts mid-session,
//! and a manual disconnect (generation bump) always wins over any
//! in-flight launch, probe, or backoff sleep.

use crate::config::{ConfigOptions, ResolvedHost, build_config};
use crate::error::{Error, Result};
use crate::ipc::{
    HelperRequest, HelperResponse, HelperStatus, LIBCRONET_SHA256, SING_BOX_EXE_SHA256,
    WINTUN_DLL_SHA256,
};
use crate::models::ProxyCreds;
use crate::redact::redact_line;
use crate::state::{ConnectionEvent, ConnectionState};
use crate::validation::validate_proxy_hostname;
use crate::watchdog::{ProbeOutcome, Watchdog};
use sha2::{Digest as _, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Directory containing the bundled engine, next to the executable.
#[must_use]
pub fn engine_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("engine")
}

/// SHA-256 of a file, hex encoded.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| Error::io(format!("open {}", path.display()), e))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| Error::io(format!("read {}", path.display()), e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn verify_file(path: &Path, expected_sha256: &str, label: &str) -> Result<()> {
    let actual = sha256_file(path)?;
    if actual != expected_sha256 {
        return Err(Error::Fatal(format!(
            "{label} integrity check failed (expected {expected_sha256}, got {actual}); reinstall WindBro"
        )));
    }
    Ok(())
}

/// Verifies every bundled engine file against its pinned hash.
pub fn verify_engine(dir: &Path) -> Result<PathBuf> {
    let exe = dir.join("sing-box.exe");
    verify_file(&exe, SING_BOX_EXE_SHA256, "sing-box.exe")?;
    verify_file(
        &dir.join("libcronet.dll"),
        LIBCRONET_SHA256,
        "libcronet.dll",
    )?;
    verify_file(&dir.join("wintun.dll"), WINTUN_DLL_SHA256, "wintun.dll")?;
    Ok(exe)
}

/// Resolves one hostname to an IPv4 address before the tunnel is up.
pub fn resolve_host(hostname: &str) -> Result<ResolvedHost> {
    let hostname = validate_proxy_hostname(hostname)?;
    let addresses = (hostname.as_str(), 443)
        .to_socket_addrs()
        .map_err(|e| Error::Network(format!("could not resolve {hostname}: {e}")))?;
    let ipv4 = addresses
        .map(|addr| addr.ip())
        .find(IpAddr::is_ipv4)
        .ok_or_else(|| Error::Network(format!("{hostname} has no IPv4 address")))?;
    Ok(ResolvedHost {
        hostname,
        address: ipv4,
    })
}

/// Probe endpoints tried in order. Two independent services so one
/// endpoint's outage cannot make a healthy tunnel look dead (the
/// watchdog requires repeated failures, and each probe only fails
/// when *both* endpoints are unreachable through the proxy).
const PROBE_ENDPOINTS: [&str; 2] = ["api.ipify.org", "checkip.amazonaws.com"];

/// Probes the real proxy path through the session's one pinned host
/// and returns the public IP seen through it. This is what turns
/// `Connecting` into `Connected`, and what the watchdog repeats.
///
/// The TCP connection goes to the pinned IP (never a fresh DNS lookup,
/// which could land on a different server with a different exit IP);
/// TLS still verifies against the hostname. The probe is a single new
/// CONNECT, exactly like one app flow: it does not touch the TUN,
/// existing connections, or the pinned host choice.
pub async fn probe_public_ip(host: &ResolvedHost, creds: &ProxyCreds) -> Result<Option<String>> {
    let hostname = validate_proxy_hostname(&host.hostname)?;
    let pinned = ResolvedHost {
        hostname,
        address: host.address,
    };
    let mut last_error: Option<Error> = None;
    for endpoint in PROBE_ENDPOINTS {
        match tokio::time::timeout(
            crate::watchdog::PROBE_TIMEOUT,
            probe_endpoint(&pinned, creds, endpoint),
        )
        .await
        {
            Ok(Ok(ip)) => return Ok(ip),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(Error::Engine(format!(
                    "proxy probe to {endpoint} timed out"
                )));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| Error::Engine("proxy probe failed".into())))
}

async fn probe_endpoint(
    host: &ResolvedHost,
    creds: &ProxyCreds,
    endpoint: &str,
) -> Result<Option<String>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let connector = crate::ping::tls_connector()
        .ok_or_else(|| Error::Engine("could not build probe TLS connector".into()))?;
    let proxy_name = rustls::pki_types::ServerName::try_from(host.hostname.clone())
        .map_err(|_| Error::Validation("invalid proxy hostname".into()))?;
    let stream = tokio::net::TcpStream::connect((host.address, 443))
        .await
        .map_err(|e| Error::Engine(format!("proxy probe connect failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    let mut tls = connector
        .connect(proxy_name, stream)
        .await
        .map_err(|e| Error::Engine(format!("proxy probe TLS failed: {e}")))?;

    let request = crate::watchdog::connect_request(endpoint, &creds.username, &creds.password);
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Engine(format!("proxy probe CONNECT write failed: {e}")))?;
    tls.flush()
        .await
        .map_err(|e| Error::Engine(format!("proxy probe CONNECT flush failed: {e}")))?;
    let head = read_http_head(&mut tls).await?;
    let status = crate::watchdog::parse_http_status(&head)
        .ok_or_else(|| Error::Engine("proxy probe CONNECT response was not HTTP".into()))?;
    if status != 200 {
        return Err(Error::Engine(format!(
            "proxy probe CONNECT returned HTTP {status}"
        )));
    }

    // Inside the CONNECT tunnel: verified TLS to the endpoint itself,
    // so the reported IP is the real exit IP, not a proxy claim.
    let endpoint_name = rustls::pki_types::ServerName::try_from(endpoint.to_owned())
        .map_err(|_| Error::Validation("invalid probe endpoint".into()))?;
    let mut inner = connector
        .connect(endpoint_name, tls)
        .await
        .map_err(|e| Error::Engine(format!("probe endpoint TLS failed: {e}")))?;
    let path = if endpoint == "api.ipify.org" {
        "/?format=json"
    } else {
        "/"
    };
    let get = format!("GET {path} HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n\r\n");
    inner
        .write_all(get.as_bytes())
        .await
        .map_err(|e| Error::Engine(format!("probe request write failed: {e}")))?;
    inner
        .flush()
        .await
        .map_err(|e| Error::Engine(format!("probe request flush failed: {e}")))?;
    let mut response = Vec::new();
    inner
        .take(8192)
        .read_to_end(&mut response)
        .await
        .map_err(|e| Error::Engine(format!("probe response read failed: {e}")))?;
    let status = crate::watchdog::parse_http_status(&response)
        .ok_or_else(|| Error::Engine("probe endpoint response was not HTTP".into()))?;
    if status != 200 {
        return Err(Error::Engine(format!(
            "probe endpoint returned HTTP {status}"
        )));
    }
    let body_start = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(response.len(), |pos| pos + 4);
    let body = String::from_utf8_lossy(&response[body_start..]);
    // A 200 without a parseable IP still proves the proxy path works;
    // the caller keeps the previously displayed IP in that case.
    Ok(crate::watchdog::parse_ip_body(&body))
}

/// Reads one HTTP response head (up to the blank line), capped.
/// Any bytes past the head are an error: after a CONNECT 200 the next
/// bytes must be the endpoint's TLS ServerHello, which we have not
/// asked for yet, so a proxy sending more is not speaking the protocol
/// we verified.
async fn read_http_head<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            if buffer.len() > pos + 4 {
                return Err(Error::Engine(
                    "proxy probe CONNECT sent unexpected extra bytes".into(),
                ));
            }
            return Ok(buffer);
        }
        if buffer.len() > 8192 {
            return Err(Error::Engine("proxy probe response head too large".into()));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Engine(format!("proxy probe read failed: {e}")))?;
        if read == 0 {
            return Err(Error::Engine(
                "proxy probe connection closed before answering".into(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

struct Target {
    /// Establishment-time candidates, best first. Once one host's
    /// launch + probe succeeds this collapses to that single hostname
    /// and `pinned` is set; from then on nothing rotates hosts.
    hostnames: Vec<String>,
    /// The session's one fixed host (hostname + resolved IP), set on
    /// the first successful probe and reused for every watchdog probe
    /// and reconnect — never re-resolved, so a reconnect lands on the
    /// exact same server and the exit IP stays as stable as the
    /// server allows.
    pinned: Option<ResolvedHost>,
    creds: ProxyCreds,
    allow_lan: bool,
    kill_switch: bool,
    label: String,
}

struct Inner {
    state: ConnectionState,
    label: Option<String>,
    child: Option<Child>,
    /// Generation that launched `child`; a stale supervisor/connect
    /// must never kill a newer session's engine.
    child_generation: u64,
    job: Option<crate::platform::JobGuard>,
    kill_switch: Option<crate::platform::KillSwitchGuard>,
    /// Generation the kill-switch guard belongs to (same reason).
    kill_switch_generation: u64,
    target: Option<Target>,
    stopping: bool,
    generation: u64,
    restarts: u32,
}

/// Shared helper state.
#[derive(Clone)]
pub struct Helper {
    inner: Arc<Mutex<Inner>>,
    runtime: tokio::runtime::Handle,
}

impl Helper {
    /// Creates a helper bound to a Tokio runtime for probes.
    #[must_use]
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                state: ConnectionState::Disconnected,
                label: None,
                child: None,
                child_generation: 0,
                job: None,
                kill_switch: None,
                kill_switch_generation: 0,
                target: None,
                stopping: false,
                generation: 0,
                restarts: 0,
            })),
            runtime,
        }
    }

    fn status_locked(inner: &Inner) -> HelperStatus {
        HelperStatus {
            state: inner.state.clone(),
            label: inner.label.clone(),
            kill_switch_active: inner.kill_switch.is_some(),
            restarts: inner.restarts,
        }
    }

    /// Current status snapshot.
    #[must_use]
    pub fn status(&self) -> HelperStatus {
        match self.inner.lock() {
            Ok(inner) => Self::status_locked(&inner),
            Err(poisoned) => Self::status_locked(&poisoned.into_inner()),
        }
    }

    /// Handles one IPC request.
    pub fn handle(&self, request: HelperRequest) -> HelperResponse {
        let result = match request {
            HelperRequest::Connect {
                hostnames,
                creds,
                allow_lan,
                kill_switch,
                label,
            } => self.connect(Target {
                hostnames,
                pinned: None,
                creds,
                allow_lan,
                kill_switch,
                label,
            }),
            HelperRequest::Disconnect => Ok(self.disconnect()),
            HelperRequest::Status => Ok(self.status()),
            HelperRequest::Shutdown => {
                let status = Ok(self.disconnect());
                crate::platform::request_helper_exit();
                status
            }
        };
        match result {
            Ok(status) => HelperResponse::Ok { status },
            Err(error) => HelperResponse::Error {
                message: redact_line(&error.to_string(), &[]),
            },
        }
    }

    fn connect(&self, target: Target) -> Result<HelperStatus> {
        // Validate before touching any existing tunnel.
        if target.hostnames.is_empty() || target.hostnames.len() > 4 {
            return Err(Error::Validation("invalid host count".into()));
        }
        for hostname in &target.hostnames {
            validate_proxy_hostname(hostname)?;
        }
        if target.creds.username.is_empty() || target.creds.password.is_empty() {
            return Err(Error::Validation("proxy credentials are empty".into()));
        }

        let label = target.label.clone();
        let (generation, previous_generation) = {
            let mut inner = self.lock();
            let previous_generation = inner.generation;
            inner.stopping = false;
            inner.generation += 1;
            inner.state = ConnectionState::Connecting;
            inner.label = Some(label);
            inner.restarts = 0;
            inner.target = Some(target);
            (inner.generation, previous_generation)
        };
        self.stop_child_up_to(previous_generation);
        // Establishment-time fallback ONLY: hosts arrive ordered by a
        // real pre-connect ping (fastest first). The first host whose
        // launch + real proxy probe succeeds becomes the session's one
        // fixed host — the engine config contains no urltest, so the
        // exit IP cannot change and live connections are never killed
        // by a host switch mid-session.
        let attempts = self
            .lock()
            .target
            .as_ref()
            .map_or(0, |target| target.hostnames.len());
        let mut last_error: Option<Error> = None;
        for attempt in 0..attempts {
            match self.launch_and_probe(generation) {
                Ok(()) => {
                    self.spawn_supervisor(generation);
                    return Ok(self.status());
                }
                Err(error) => {
                    if !self.is_current(generation) {
                        // Manual disconnect / newer connect won while we
                        // were launching: do not rotate, do not mark
                        // Failed, do not touch the newer session.
                        return Err(error);
                    }
                    last_error = Some(error);
                    self.stop_child_exact(generation);
                    if attempt + 1 < attempts {
                        // Rotate so the next launch tries the next host;
                        // a success leaves it first, fixed for restarts.
                        let mut inner = self.lock();
                        if inner.generation == generation && !inner.stopping {
                            if let Some(target) = inner.target.as_mut() {
                                target.hostnames.rotate_left(1);
                            }
                        }
                    }
                }
            }
        }
        let error =
            last_error.unwrap_or_else(|| Error::Validation("no proxy host to connect to".into()));
        if self.is_current(generation) {
            let mut inner = self.lock();
            inner.state = ConnectionState::Failed {
                message: redact_line(&error.to_string(), &[]),
            };
        }
        Err(error)
    }

    fn disconnect(&self) -> HelperStatus {
        // Manual disconnect always wins: the generation bump makes
        // every in-flight launch/probe/backoff of the old session
        // abort, and the watchdog supervisor for it exits. Nothing
        // reconnects after this.
        let previous_generation = {
            let mut inner = self.lock();
            let previous_generation = inner.generation;
            inner.stopping = true;
            inner.generation += 1;
            inner.target = None;
            inner.state = ConnectionState::Disconnected;
            inner.label = None;
            previous_generation
        };
        self.stop_child_up_to(previous_generation);
        let mut inner = self.lock();
        if inner.kill_switch_generation <= previous_generation {
            if let Some(guard) = inner.kill_switch.take() {
                drop(guard); // kill-switch guard implements Drop on Windows
            }
        }
        drop(inner);
        crate::platform::flush_dns();
        self.status()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Whether `generation` is still the live session (not manually
    /// disconnected, not superseded by a newer connect).
    fn is_current(&self, generation: u64) -> bool {
        let inner = self.lock();
        inner.generation == generation && !inner.stopping && inner.target.is_some()
    }

    /// Stops the engine only if it belongs to exactly `generation`.
    /// A stale supervisor/connect cleaning up after itself must never
    /// kill a newer session's engine.
    fn stop_child_exact(&self, generation: u64) {
        let (child, job) = {
            let mut inner = self.lock();
            if inner.child_generation == generation {
                (inner.child.take(), inner.job.take())
            } else {
                (None, None)
            }
        };
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(job);
    }

    /// Stops the engine if it belongs to `generation` or any older
    /// session (manual disconnect / a newer connect taking over),
    /// never a newer session's engine.
    fn stop_child_up_to(&self, generation: u64) {
        let (child, job) = {
            let mut inner = self.lock();
            if inner.child_generation <= generation {
                (inner.child.take(), inner.job.take())
            } else {
                (None, None)
            }
        };
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(job);
    }

    /// Sleeps in small steps so a manual disconnect / newer connect
    /// interrupts a reconnect backoff promptly. Returns false when
    /// the session is no longer current.
    fn sleep_while_current(&self, generation: u64, delay: Duration) -> bool {
        let deadline = Instant::now() + delay;
        loop {
            if !self.is_current(generation) {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }

    /// Launches the engine against the session's pinned host (or, only
    /// while first connecting, the current establishment candidate)
    /// and proves the proxy path with a real probe. Aborts without
    /// side effects when the session was manually disconnected or
    /// superseded while launching.
    fn launch_and_probe(&self, generation: u64) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Helper("connection superseded".into()));
        }
        let (pinned, hostname, creds, allow_lan, want_kill_switch) = {
            let inner = self.lock();
            let target = inner
                .target
                .as_ref()
                .ok_or_else(|| Error::Helper("no connect target".into()))?;
            let hostname = target
                .hostnames
                .first()
                .ok_or_else(|| Error::Validation("no proxy host".into()))?
                .clone();
            (
                target.pinned.clone(),
                hostname,
                target.creds.clone(),
                target.allow_lan,
                target.kill_switch,
            )
        };

        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;

        if !self.is_current(generation) {
            return Err(Error::Helper("connection superseded".into()));
        }
        // Kill switch first: if the engine then fails, traffic stays blocked
        // rather than leaking, until the user disconnects.
        if want_kill_switch {
            let already = self.lock().kill_switch.is_some();
            if already {
                // Reused across a reconnect: it belongs to this session now.
                self.lock().kill_switch_generation = generation;
            } else {
                let guard =
                    crate::platform::KillSwitchGuard::apply(&engine_exe, &app_exe, allow_lan)?;
                let mut inner = self.lock();
                if inner.generation != generation || inner.stopping {
                    drop(inner);
                    drop(guard);
                    return Err(Error::Helper("connection superseded".into()));
                }
                inner.kill_switch = guard;
                inner.kill_switch_generation = generation;
            }
        } else {
            let guard = {
                let mut inner = self.lock();
                if inner.kill_switch_generation <= generation {
                    inner.kill_switch.take()
                } else {
                    None
                }
            };
            drop(guard); // kill-switch guard implements Drop on Windows
        }

        // Pinned host: reuse the exact resolved IP for every reconnect.
        // Re-resolving could land on a different server behind the same
        // hostname and change the exit IP — exactly what must not
        // happen mid-session. Only establishment resolves, once.
        let resolved = match pinned {
            Some(pinned) => pinned,
            None => resolve_host(&hostname)?,
        };
        let config = build_config(
            &resolved,
            &creds,
            &ConfigOptions {
                app_path: app_exe,
                engine_path: engine_exe.clone(),
                allow_lan,
                log_path: data_dir.join("engine.log"),
                cache_path: data_dir.join("cache.db"),
            },
        )?;
        let config_text =
            serde_json::to_string(&config).map_err(|e| Error::json("serialize config", e))?;

        let run_dir = data_dir.join("run");
        std::fs::create_dir_all(&run_dir).map_err(|e| Error::io("create run directory", e))?;
        let config_path = run_dir.join(format!(
            "config-{}-{}.json",
            std::process::id(),
            unique_suffix()
        ));
        crate::platform::write_protected_file(&config_path, config_text.as_bytes())?;
        let config_guard = ConfigFileGuard(config_path.clone());

        let check = Command::new(&engine_exe)
            .arg("check")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::io("run sing-box check", e))?;
        if !check.status.success() {
            let detail = String::from_utf8_lossy(&check.stderr);
            return Err(Error::Fatal(format!(
                "sing-box config check failed: {}",
                redact_line(detail.trim(), &[creds.password.as_str(), &creds.username])
            )));
        }

        let mut command = Command::new(&engine_exe);
        command
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::platform::hide_console(&mut command);
        let mut child = command
            .spawn()
            .map_err(|e| Error::io("start sing-box", e))?;
        let job = crate::platform::JobGuard::assign(&child);

        let stdout = child.stdout.take();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<bool>();
        if let Some(stdout) = stdout {
            let password = creds.password.to_string();
            let username = creds.username.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                let mut sent = false;
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    let line = redact_line(&line, &[&password, &username]);
                    if !sent && line.contains("sing-box started") {
                        let _ = started_tx.send(true);
                        sent = true;
                    }
                }
                if !sent {
                    let _ = started_tx.send(false);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for _line in reader.lines() {}
            });
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match started_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(true) => break,
                Ok(false) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::Engine("sing-box exited during startup".into()));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        return Err(Error::Engine(format!(
                            "sing-box exited during startup ({status})"
                        )));
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(Error::Engine("sing-box did not start in time".into()));
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Engine(
                        "sing-box output closed during startup".into(),
                    ));
                }
            }
        }
        // The engine has read its config; the credential-bearing file goes.
        drop(config_guard);

        if !self.is_current(generation) {
            // Disconnected/superseded while the engine was starting:
            // this engine must not become a zombie tunnel.
            let _ = child.kill();
            let _ = child.wait();
            drop(job);
            return Err(Error::Helper("connection superseded".into()));
        }
        {
            let mut inner = self.lock();
            inner.child = Some(child);
            inner.child_generation = generation;
            inner.job = job;
        }

        // Probe through the same pinned host (same IP) the engine
        // uses, so the reported public IP is the session's real exit
        // IP and a dead pinned server is actually detected.
        let public_ip = match self.runtime.block_on(probe_public_ip(&resolved, &creds)) {
            Ok(public_ip) => public_ip,
            Err(error) => {
                self.stop_child_exact(generation);
                return Err(error);
            }
        };
        let mut inner = self.lock();
        if inner.generation != generation || inner.stopping || inner.target.is_none() {
            drop(inner);
            self.stop_child_exact(generation);
            return Err(Error::Helper("connection superseded".into()));
        }
        // First success pins the host for the whole session and drops
        // every establishment fallback: reconnects and watchdog probes
        // use this exact hostname + IP, never another host.
        if let Some(target) = inner.target.as_mut() {
            target.pinned = Some(resolved);
            target.hostnames = vec![hostname];
        }
        inner.state = ConnectionState::Connected { public_ip };
        Ok(())
    }

    /// Supervisor + watchdog for one session generation.
    ///
    /// Two independent death signals, because each alone misses a
    /// real failure mode:
    /// - the sing-box process exits (checked every 250ms);
    /// - the process lives but the proxy path is dead — server
    ///   dropped the session, network changed, host stopped
    ///   answering. Only the periodic probe through the pinned host
    ///   sees this; without it the UI showed a fake "Connected"
    ///   forever (the beta.6 bug).
    ///
    /// A successful probe with a new public IP only updates the
    /// displayed IP. A declared loss reconnects to the same pinned
    /// host with bounded backoff. Manual disconnect bumps the
    /// generation and this thread exits without reconnecting.
    fn spawn_supervisor(&self, generation: u64) {
        let helper = self.clone();
        std::thread::spawn(move || {
            let initial_ip = match &helper.lock().state {
                ConnectionState::Connected { public_ip } => public_ip.clone(),
                _ => None,
            };
            let mut watchdog = Watchdog::new(initial_ip);
            let mut next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let (state, child_alive) = {
                    let mut inner = helper.lock();
                    if inner.generation != generation || inner.stopping || inner.target.is_none() {
                        watchdog.disarm();
                        return;
                    }
                    let alive = inner.child_generation == generation
                        && inner
                            .child
                            .as_mut()
                            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
                    (inner.state.clone(), alive)
                };
                if matches!(
                    state,
                    ConnectionState::Disconnected | ConnectionState::Failed { .. }
                ) {
                    return;
                }
                if !child_alive {
                    // Engine died. The kill switch (when enabled)
                    // keeps traffic blocked while we reconnect to the
                    // same pinned host; without it this window can
                    // leak, which the UI and README state plainly.
                    if !helper.reconnect(generation, &mut watchdog, "the tunnel engine stopped") {
                        return;
                    }
                    next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                    continue;
                }
                if !state.is_connected() || Instant::now() < next_probe {
                    continue;
                }
                // Watchdog probe through the pinned host. One small
                // new CONNECT; the tunnel and open flows are untouched.
                let probe_target = {
                    let inner = helper.lock();
                    inner.target.as_ref().and_then(|target| {
                        target
                            .pinned
                            .clone()
                            .map(|pinned| (pinned, target.creds.clone()))
                    })
                };
                let Some((pinned, creds)) = probe_target else {
                    next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                    continue;
                };
                let result = helper.runtime.block_on(probe_public_ip(&pinned, &creds));
                if !helper.is_current(generation) {
                    watchdog.disarm();
                    return;
                }
                match result {
                    Ok(public_ip) => {
                        if watchdog.on_probe_success(public_ip.as_deref())
                            == (ProbeOutcome::Healthy { ip_changed: true })
                        {
                            // Server-side IP rotation: refresh the
                            // displayed IP only — no restart, no host
                            // change, open connections untouched.
                            let mut inner = helper.lock();
                            if inner.generation == generation && !inner.stopping {
                                let state = inner.state.clone();
                                inner.state =
                                    state.transition(ConnectionEvent::ProbeSucceeded { public_ip });
                            }
                        }
                        next_probe = Instant::now() + watchdog.next_probe_delay();
                    }
                    Err(_) => match watchdog.on_probe_failure() {
                        ProbeOutcome::Dead => {
                            if !helper.reconnect(
                                generation,
                                &mut watchdog,
                                "the proxy stopped answering",
                            ) {
                                return;
                            }
                            next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                        }
                        _ => {
                            next_probe = Instant::now() + watchdog.next_probe_delay();
                        }
                    },
                }
            }
        });
    }

    /// Reconnects to the same pinned host with bounded backoff.
    /// Returns true when reconnected (supervisor keeps watching),
    /// false when superseded/manually disconnected or the bounded
    /// attempt budget ran out (state is then an honest `Failed`,
    /// never a fake `Connected`).
    fn reconnect(&self, generation: u64, watchdog: &mut Watchdog, reason: &str) -> bool {
        {
            let mut inner = self.lock();
            if inner.generation != generation || inner.stopping || inner.target.is_none() {
                watchdog.disarm();
                return false;
            }
            let state = inner.state.clone();
            inner.state = match state {
                ConnectionState::Connected { .. } => {
                    state.transition(ConnectionEvent::ConnectionLost)
                }
                _ => ConnectionState::Reconnecting,
            };
            inner.restarts = inner.restarts.saturating_add(1);
        }
        self.stop_child_exact(generation);
        loop {
            let Some(backoff) = watchdog.register_reconnect_attempt() else {
                if self.is_current(generation) {
                    let mut inner = self.lock();
                    inner.state = ConnectionState::Failed {
                        message: format!(
                            "connection lost ({reason}); reconnecting to the same server failed after {} attempts — press connect to try again",
                            crate::watchdog::MAX_RECONNECT_ATTEMPTS
                        ),
                    };
                }
                self.stop_child_exact(generation);
                return false;
            };
            if !self.sleep_while_current(generation, backoff) {
                watchdog.disarm();
                return false;
            }
            match self.launch_and_probe(generation) {
                Ok(()) => {
                    let public_ip = match &self.lock().state {
                        ConnectionState::Connected { public_ip } => public_ip.clone(),
                        _ => None,
                    };
                    watchdog.on_reconnected(public_ip);
                    return true;
                }
                Err(error) => {
                    if !self.is_current(generation) {
                        watchdog.disarm();
                        return false;
                    }
                    self.stop_child_exact(generation);
                    if error.is_fatal() {
                        let mut inner = self.lock();
                        inner.state = ConnectionState::Failed {
                            message: redact_line(&error.to_string(), &[]),
                        };
                        return false;
                    }
                    // State stays Reconnecting while attempts remain:
                    // the UI shows the spinner, not a fake Connected.
                }
            }
        }
    }
}

struct ConfigFileGuard(PathBuf);

impl Drop for ConfigFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_suffix() -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now().hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    hasher.finish()
}

/// Serves helper IPC until shutdown. Platform code owns the pipe.
pub fn run_helper(pipe_name: &str) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::io("build helper runtime", e))?;
    let helper = Helper::new(runtime.handle().clone());
    crate::platform::serve_helper_pipe(pipe_name, &helper)
}

/// Writes one IPC request and reads one response over an open stream.
pub fn exchange<S: Read + Write>(
    stream: &mut S,
    request: &HelperRequest,
) -> Result<HelperResponse> {
    let mut line =
        serde_json::to_string(request).map_err(|e| Error::json("serialize request", e))?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| Error::io("write helper request", e))?;
    stream
        .flush()
        .map_err(|e| Error::io("flush helper request", e))?;
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    let read = reader
        .read_line(&mut response_line)
        .map_err(|e| Error::io("read helper response", e))?;
    if read == 0 || response_line.len() > 64 * 1024 {
        return Err(Error::Helper("helper closed the pipe".into()));
    }
    serde_json::from_str(&response_line).map_err(|e| Error::json("parse helper response", e))
}
