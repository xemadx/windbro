//! Elevated helper: owns the sing-box process and the kill switch.
//!
//! Lifecycle guarantees (beta.8):
//! - IPC `Connect` starts a background connection worker and answers
//!   immediately with `Connecting`, so the pipe loop never blocks behind a
//!   multi-second tunnel setup. `Disconnect` and `Status` are handled on
//!   their own pipe threads and always win via a generation bump.
//! - Engine readiness is detected by the real TUN interface coming up while
//!   the process stays alive (not stdout parsing, since sing-box writes logs
//!   to its configured log file and `warn` level suppresses banners).
//! - Kill-switch WFP rules are installed only once the TUN adapter exists,
//!   allow TUN-bound traffic, and are removed on disconnect, failure and
//!   helper exit. A failed connect never leaves the PC without internet.
//! - A manual disconnect or newer connect aborts any in-flight attempt.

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

/// Maximum time to wait for one sing-box instance's TUN adapter.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Overall establishment budget across candidate hosts.
const CONNECT_BUDGET: Duration = Duration::from_secs(75);
/// Idle time in Disconnected/Failed with no requests before helper exits.
const IDLE_EXIT_AFTER: Duration = Duration::from_secs(90);

/// Appends a redacted line to `helper.log` (capped size) for diagnostics.
pub fn helper_log(line: &str) {
    let Ok(dir) = crate::platform::protected_data_dir() else {
        return;
    };
    let path = dir.join("helper.log");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 512 * 1024 {
            let _ = std::fs::remove_file(&path);
        }
    }
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{}", redact_line(line, &[]));
    }
}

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
    let actual = sha256_file(path).map_err(|e| Error::Fatal(e.to_string()))?;
    if actual != expected_sha256 {
        return Err(Error::Fatal(format!(
            "{label} integrity check failed; reinstall Badban"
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

/// Probe endpoints tried in order.
const PROBE_ENDPOINTS: [&str; 2] = ["api.ipify.org", "checkip.amazonaws.com"];

/// Probes the real proxy path through the session's one pinned host and
/// returns the public IP seen through it.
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
        .map_err(|e| Error::Engine(format!("proxy connect failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    let mut tls = connector
        .connect(proxy_name, stream)
        .await
        .map_err(|e| Error::Engine(format!("proxy TLS handshake failed: {e}")))?;

    let request = crate::watchdog::connect_request(endpoint, &creds.username, &creds.password);
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Engine(format!("proxy CONNECT write failed: {e}")))?;
    tls.flush()
        .await
        .map_err(|e| Error::Engine(format!("proxy CONNECT flush failed: {e}")))?;
    let head = read_http_head(&mut tls).await?;
    let status = crate::watchdog::parse_http_status(&head)
        .ok_or_else(|| Error::Engine("proxy CONNECT response was not HTTP".into()))?;
    if status != 200 {
        return Err(Error::Engine(format!(
            "proxy CONNECT returned HTTP {status}"
        )));
    }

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
    Ok(crate::watchdog::parse_ip_body(&body))
}

/// Reads one HTTP response head (up to the blank line), capped.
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
                    "proxy CONNECT sent unexpected extra bytes".into(),
                ));
            }
            return Ok(buffer);
        }
        if buffer.len() > 8192 {
            return Err(Error::Engine("proxy response head too large".into()));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Engine(format!("proxy read failed: {e}")))?;
        if read == 0 {
            return Err(Error::Engine(
                "proxy connection closed before answering".into(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

struct Target {
    hostnames: Vec<String>,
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
    child_generation: u64,
    job: Option<crate::platform::JobGuard>,
    kill_switch: Option<crate::platform::KillSwitchGuard>,
    kill_switch_generation: u64,
    target: Option<Target>,
    stopping: bool,
    generation: u64,
    restarts: u32,
    last_activity: Instant,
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
                last_activity: Instant::now(),
            })),
            runtime,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn touch(&self) {
        self.lock().last_activity = Instant::now();
    }

    /// Whether an unused, disconnected helper may exit on its own.
    /// Does not touch `last_activity` (unlike `status`) so the watchdog's own
    /// checks never keep it alive.
    #[must_use]
    pub fn should_idle_exit(&self) -> bool {
        let inner = self.lock();
        matches!(
            inner.state,
            ConnectionState::Disconnected | ConnectionState::Failed { .. }
        ) && inner.child.is_none()
            && inner.kill_switch.is_none()
            && inner.last_activity.elapsed() > IDLE_EXIT_AFTER
    }

    fn status_locked(inner: &Inner) -> HelperStatus {
        HelperStatus {
            state: inner.state.clone(),
            label: inner.label.clone(),
            kill_switch_active: inner.kill_switch.is_some(),
            restarts: inner.restarts,
        }
    }

    /// Current status snapshot (non-blocking beyond a short mutex hold).
    #[must_use]
    pub fn status(&self) -> HelperStatus {
        Self::status_locked(&self.lock())
    }

    /// Handles one IPC request. `Connect` is non-blocking: it starts a
    /// background worker and immediately returns `Connecting`.
    pub fn handle(&self, request: HelperRequest) -> HelperResponse {
        self.touch();
        let result = match request {
            HelperRequest::Connect {
                hostnames,
                creds,
                allow_lan,
                kill_switch,
                label,
            } => self.start_connect(Target {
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

    fn start_connect(&self, target: Target) -> Result<HelperStatus> {
        if target.hostnames.is_empty() || target.hostnames.len() > 4 {
            return Err(Error::Validation("invalid host count".into()));
        }
        for hostname in &target.hostnames {
            validate_proxy_hostname(hostname)?;
        }
        if target.creds.username.is_empty() || target.creds.password.is_empty() {
            return Err(Error::Validation("proxy credentials are empty".into()));
        }

        let (generation, previous_generation, old_kill_switch) = {
            let mut inner = self.lock();
            let previous_generation = inner.generation;
            inner.stopping = false;
            inner.generation += 1;
            inner.state = ConnectionState::Connecting;
            inner.label = Some(target.label.clone());
            inner.restarts = 0;
            let old_ks = inner.kill_switch.take();
            inner.kill_switch_generation = inner.generation;
            inner.target = Some(target);
            (inner.generation, previous_generation, old_ks)
        };
        // Remove any previous session's kill switch before starting.
        drop(old_kill_switch);

        let helper = self.clone();
        std::thread::spawn(move || helper.run_connect(generation, previous_generation));
        Ok(self.status())
    }

    fn run_connect(&self, generation: u64, previous_generation: u64) {
        self.stop_child_up_to(previous_generation);
        let candidates: Vec<String> = self
            .lock()
            .target
            .as_ref()
            .map_or_else(Vec::new, |t| t.hostnames.clone());

        let deadline = Instant::now() + CONNECT_BUDGET;
        let mut last_error: Option<Error> = None;

        for hostname in candidates {
            if !self.is_current(generation) {
                self.stop_child_exact(generation);
                return;
            }
            if Instant::now() >= deadline {
                last_error = Some(Error::Engine(
                    "connection timed out while trying proxy servers".into(),
                ));
                break;
            }
            let resolved = resolve_host(&hostname);
            let resolved = match resolved {
                Ok(resolved) => resolved,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            if !self.is_current(generation) {
                self.stop_child_exact(generation);
                return;
            }
            match self.launch_and_probe(generation, resolved) {
                Ok(()) => {
                    self.spawn_supervisor(generation);
                    return;
                }
                Err(error) => {
                    if !self.is_current(generation) {
                        self.stop_child_exact(generation);
                        return;
                    }
                    let fatal = error.is_fatal();
                    last_error = Some(error);
                    self.stop_child_exact(generation);
                    if fatal {
                        break;
                    }
                }
            }
        }

        // Failed establishment must NEVER leave the user offline: stop the
        // engine, remove kill-switch filters and clear target state.
        if self.is_current(generation) {
            self.stop_child_exact(generation);
            self.clear_kill_switch(None);
            let message = last_error.map_or_else(
                || "no proxy host could be reached".into(),
                |e| e.to_string(),
            );
            let mut inner = self.lock();
            if inner.generation == generation && !inner.stopping {
                inner.state = ConnectionState::Failed {
                    message: redact_line(&message, &[]),
                };
                inner.target = None;
            }
            drop(inner);
            crate::platform::flush_dns();
        }
    }

    /// Manual disconnect. Always wins over any in-flight connect/probe and
    /// removes every engine and kill-switch filter owned by this helper.
    pub fn disconnect(&self) -> HelperStatus {
        helper_log("disconnect requested");
        let (child, job, kill_switch) = {
            let mut inner = self.lock();
            inner.stopping = true;
            inner.generation += 1;
            inner.target = None;
            inner.state = ConnectionState::Disconnected;
            inner.label = None;
            inner.restarts = 0;
            (
                inner.child.take(),
                inner.job.take(),
                inner.kill_switch.take(),
            )
        };
        drop(kill_switch);
        if let Some(mut child) = child {
            let _ = child.kill();
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        drop(job);
        crate::platform::flush_dns();
        self.status()
    }

    fn clear_kill_switch(&self, exact_generation: Option<u64>) {
        let guard = {
            let mut inner = self.lock();
            let matches = exact_generation.is_none_or(|g| inner.kill_switch_generation == g);
            if matches {
                inner.kill_switch.take()
            } else {
                None
            }
        };
        drop(guard);
    }

    fn is_current(&self, generation: u64) -> bool {
        let inner = self.lock();
        inner.generation == generation && !inner.stopping && inner.target.is_some()
    }

    fn kill_and_reap(mut child: Child) {
        let _ = child.kill();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }

    fn stop_child_exact(&self, generation: u64) {
        let (child, job) = {
            let mut inner = self.lock();
            if inner.child_generation == generation {
                (inner.child.take(), inner.job.take())
            } else {
                (None, None)
            }
        };
        if let Some(child) = child {
            Self::kill_and_reap(child);
        }
        drop(job);
    }

    fn stop_child_up_to(&self, generation: u64) {
        let (child, job) = {
            let mut inner = self.lock();
            if inner.child_generation <= generation {
                (inner.child.take(), inner.job.take())
            } else {
                (None, None)
            }
        };
        if let Some(child) = child {
            Self::kill_and_reap(child);
        }
        drop(job);
    }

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

    fn launch_and_probe(&self, generation: u64, resolved: ResolvedHost) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let (creds, allow_lan, want_kill_switch) = {
            let inner = self.lock();
            let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
            (target.creds.clone(), target.allow_lan, target.kill_switch)
        };

        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;
        let log_path = data_dir.join("engine.log");
        let cache_path = data_dir.join("cache.db");

        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }

        let config = build_config(
            &resolved,
            &creds,
            &ConfigOptions {
                app_path: app_exe.clone(),
                engine_path: engine_exe.clone(),
                allow_lan,
                log_path: log_path.clone(),
                cache_path,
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

        run_engine_check(&engine_exe, &config_path)?;

        // Start each attempt with a clean log so failure reports only show
        // this attempt's real errors (never stale lines from a prior run).
        let _ = std::fs::remove_file(&log_path);

        helper_log(&format!(
            "attempt gen={generation} host={} ip={}",
            resolved.hostname, resolved.address
        ));
        let mut command = Command::new(&engine_exe);
        command
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        crate::platform::hide_console(&mut command);
        let mut child = command
            .spawn()
            .map_err(|e| Error::io("start sing-box", e))?;
        let stderr_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        if let Some(pipe) = child.stderr.take() {
            let sink = Arc::clone(&stderr_lines);
            let password = creds.password.to_string();
            let username = creds.username.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(pipe);
                for line in reader.lines() {
                    let Ok(raw) = line else { break };
                    let clean = strip_ansi(&raw);
                    let clean = redact_line(&clean, &[&password, &username]);
                    let mut guard = match sink.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    guard.push(clean.chars().take(220).collect());
                    if guard.len() > 20 {
                        let extra = guard.len() - 20;
                        guard.drain(..extra);
                    }
                }
            });
        }
        let job = crate::platform::JobGuard::assign(&child);

        let (old_child, old_job) = {
            let mut inner = self.lock();
            if inner.generation != generation || inner.stopping || inner.target.is_none() {
                drop(inner);
                Self::kill_and_reap(child);
                drop(job);
                return Err(Error::Cancelled);
            }
            inner.child_generation = generation;
            let old_job = inner.job.take();
            inner.job = job;
            (inner.child.replace(child), old_job)
        };
        if let Some(oc) = old_child {
            Self::kill_and_reap(oc);
        }
        drop(old_job);

        let detail_now = |creds: &ProxyCreds| -> String {
            let from_log = log_tail(&log_path, 4, creds);
            let from_err = {
                let guard = match stderr_lines.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                if guard.is_empty() {
                    String::new()
                } else {
                    format!("stderr: {}", guard.join(" | "))
                }
            };
            let combined = if from_log.is_empty() {
                from_err
            } else if from_err.is_empty() {
                from_log.trim_start_matches(" — ").to_owned()
            } else {
                format!("{} | {}", from_log.trim_start_matches(" — "), from_err)
            };
            if combined.is_empty() {
                String::new()
            } else {
                format!(" — {combined}")
            }
        };

        // Readiness: process alive + real TUN interface present.
        let started = Instant::now();
        let tun_index = loop {
            if !self.is_current(generation) {
                self.stop_child_exact(generation);
                return Err(Error::Cancelled);
            }
            let exited: Option<String> = {
                let mut inner = self.lock();
                inner
                    .child
                    .as_mut()
                    .and_then(|c| c.try_wait().ok().flatten())
                    .map(|status| status.to_string())
            };
            if let Some(status) = exited {
                self.stop_child_exact(generation);
                let tail = detail_now(&creds);
                helper_log(&format!("sing-box exited ({status}){tail}"));
                return Err(Error::Engine(format!(
                    "sing-box exited during startup ({status}){tail}"
                )));
            }
            if started.elapsed() >= Duration::from_millis(800) {
                if let Some(index) = crate::platform::tun_interface_index() {
                    break index;
                }
            }
            if started.elapsed() >= STARTUP_TIMEOUT {
                self.stop_child_exact(generation);
                let tail = detail_now(&creds);
                helper_log(&format!("tun not ready{tail}"));
                return Err(Error::Engine(format!(
                    "tunnel adapter did not become ready in time{tail}"
                )));
            }
            std::thread::sleep(Duration::from_millis(150));
        };

        // Engine has read its config and built the TUN adapter: remove the
        // credential-bearing file immediately.
        drop(config_guard);

        // Install a fresh kill switch scoped to THIS TUN interface index.
        // The old session must be closed BEFORE adding the new sublayer so
        // `FwpmSubLayerAdd0` never collides with an existing SUBLAYER_KEY.
        // TUN routes are already live here, so dropping the old block filter
        // cannot leak traffic outside the tunnel.
        self.clear_kill_switch(None);
        if !self.is_current(generation) {
            self.stop_child_exact(generation);
            return Err(Error::Cancelled);
        }
        let new_guard = if want_kill_switch {
            match crate::platform::KillSwitchGuard::apply(
                &engine_exe,
                &app_exe,
                tun_index,
                allow_lan,
            ) {
                Ok(g) => g,
                Err(error) => {
                    self.stop_child_exact(generation);
                    return Err(error);
                }
            }
        } else {
            None
        };
        let keep_new = {
            let mut inner = self.lock();
            if inner.generation == generation && !inner.stopping && inner.target.is_some() {
                inner.kill_switch = new_guard;
                inner.kill_switch_generation = generation;
                true
            } else {
                false
            }
        };
        if !keep_new {
            self.stop_child_exact(generation);
            self.clear_kill_switch(Some(generation));
            return Err(Error::Cancelled);
        }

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
            return Err(Error::Cancelled);
        }
        if let Some(target) = inner.target.as_mut() {
            let hostname = resolved.hostname.clone();
            target.pinned = Some(resolved);
            target.hostnames = vec![hostname];
        }
        helper_log("connected: proxy probe succeeded");
        inner.state = ConnectionState::Connected { public_ip };
        Ok(())
    }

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
                    if !helper.reconnect(generation, &mut watchdog, "the tunnel engine stopped") {
                        return;
                    }
                    next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                    continue;
                }
                if !state.is_connected() || Instant::now() < next_probe {
                    continue;
                }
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
                self.fail_session(generation, &format!(
                    "connection lost ({reason}); automatic reconnect failed after {} attempts — press connect to try again",
                    crate::watchdog::MAX_RECONNECT_ATTEMPTS
                ));
                watchdog.disarm();
                return false;
            };
            if !self.sleep_while_current(generation, backoff) {
                watchdog.disarm();
                return false;
            }
            let resolved = {
                let inner = self.lock();
                inner.target.as_ref().and_then(|t| t.pinned.clone())
            };
            let Some(resolved) = resolved else {
                watchdog.disarm();
                return false;
            };
            match self.launch_and_probe(generation, resolved) {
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
                        let message = redact_line(&error.to_string(), &[]);
                        self.fail_session(generation, &message);
                        watchdog.disarm();
                        return false;
                    }
                }
            }
        }
    }

    fn fail_session(&self, generation: u64, message: &str) {
        self.stop_child_exact(generation);
        self.clear_kill_switch(Some(generation));
        {
            let mut inner = self.lock();
            if inner.generation == generation && !inner.stopping {
                inner.state = ConnectionState::Failed {
                    message: redact_line(message, &[]),
                };
                inner.target = None;
            }
        }
        crate::platform::flush_dns();
    }
}

fn run_engine_check(engine_exe: &Path, config_path: &Path) -> Result<()> {
    let mut command = Command::new(engine_exe);
    command
        .arg("check")
        .arg("-c")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::hide_console(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| Error::io("run sing-box check", e))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr = String::new();
                let mut stdout = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_string(&mut stdout);
                }
                if status.success() {
                    return Ok(());
                }
                let detail = format!("{stderr} {stdout}");
                let detail = redact_line(detail.trim(), &[]);
                return Err(Error::Fatal(format!(
                    "sing-box config check failed: {detail}"
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_now(&mut child);
                    return Err(Error::Fatal("sing-box config check timed out".into()));
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(error) => {
                kill_child_now(&mut child);
                return Err(Error::io("wait for sing-box check", error));
            }
        }
    }
}

fn kill_child_now(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn log_tail(log_path: &Path, max_lines: usize, creds: &ProxyCreds) -> String {
    let Ok(text) = std::fs::read_to_string(log_path) else {
        return String::new();
    };
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(max_lines)
        .map(|l| {
            let clean = redact_line(l, &[creds.password.as_str(), &creds.username]);
            clean.chars().take(220).collect::<String>()
        })
        .collect();
    lines.reverse();
    if lines.is_empty() {
        String::new()
    } else {
        format!(" — {}", lines.join(" | "))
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

/// Serves helper IPC until shutdown or parent-process exit.
pub fn run_helper(pipe_name: &str, parent_pid: u32) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::io("build helper runtime", e))?;
    let helper = Helper::new(runtime.handle().clone());
    crate::platform::serve_helper_pipe(pipe_name, &helper, parent_pid)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_codes_are_stripped() {
        assert_eq!(
            strip_ansi("\u{1b}[31mFATAL\u{1b}[0m start service failed"),
            "FATAL start service failed"
        );
    }

    #[test]
    fn log_tail_redacts_and_limits() {
        let dir = std::env::temp_dir().join(format!("windbro-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("engine.log");
        std::fs::write(
            &path,
            "line one password=supersecret\n\nERROR failure with supersecret and proxyuser\n",
        )
        .ok();
        let creds = ProxyCreds {
            username: "proxyuser".into(),
            password: zeroize::Zeroizing::new("supersecret".into()),
        };
        let tail = log_tail(&path, 1, &creds);
        assert!(tail.contains("ERROR failure"), "{tail}");
        assert!(!tail.contains("supersecret"), "{tail}");
        assert!(!tail.contains("proxyuser"), "{tail}");
        assert!(!tail.contains("line one"), "{tail}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelled_connect_does_not_touch_engine() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let helper = Helper::new(runtime.handle().clone());
        assert_eq!(helper.status().state, ConnectionState::Disconnected);
        let bad = HelperRequest::Connect {
            hostnames: Vec::new(),
            creds: ProxyCreds {
                username: "u".into(),
                password: zeroize::Zeroizing::new("p".into()),
            },
            allow_lan: true,
            kill_switch: true,
            label: "test".into(),
        };
        assert!(matches!(helper.handle(bad), HelperResponse::Error { .. }));
        assert_eq!(helper.status().state, ConnectionState::Disconnected);
    }
}
