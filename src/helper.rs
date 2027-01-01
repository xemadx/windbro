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

use crate::aether::{
    AETHER_EXE_SHA256, AetherProtocol, Attempt, build_combined_args, build_protocol_args,
    combined_deadline, parse_gateway_line, smart_attempt_deadline, wg_strong_attempt_deadline,
};
use crate::bridge::{
    ConnectBridge, doh_resolve_ipv4, socks_warp_probe, socks_windscribe_probe,
    socks_windscribe_probe_pinned,
};
use crate::config::{
    ConfigOptions, ResolvedHost, build_aether_config, build_config, build_reverse_config,
};
use crate::error::{Error, Result};
use crate::ipc::{
    ConnectPlan, HelperRequest, HelperResponse, HelperStatus, LIBCRONET_SHA256,
    SING_BOX_EXE_SHA256, WINTUN_DLL_SHA256,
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
/// Overall establishment budget across candidate Windscribe hosts.
const CONNECT_BUDGET: Duration = Duration::from_secs(75);
/// Overall Aether ladder budget (beta.14): connecting is bounded and
/// ends with a named error + next steps, never an endless spinner.
/// Auto-scan (50s max, service layer) runs before this.
const AETHER_CONNECT_BUDGET: Duration = Duration::from_secs(120);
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
        let _ = writeln!(f, "[{}] {}", log_timestamp(), redact_line(line, &[]));
    }
}

/// UTC clock for log lines (HH:MM:SS), so diagnostics show exactly
/// when a drop / IP change / reconnect happened.
fn log_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "{:02}:{:02}:{:02}",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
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

/// Verifies the bundled unmodified Aether binary against its pinned
/// hash. Aether is a separate AGPL-3.0 process, never linked in.
pub fn verify_aether(dir: &Path) -> Result<PathBuf> {
    let exe = dir.join("aether.exe");
    verify_file(&exe, AETHER_EXE_SHA256, "aether.exe")?;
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

enum TargetKind {
    Aether {
        protocol: AetherProtocol,
        attempts: Vec<Attempt>,
        strong_wireguard: bool,
    },
    Windscribe {
        hostnames: Vec<String>,
        creds: ProxyCreds,
    },
    Combined {
        hostnames: Vec<String>,
        creds: ProxyCreds,
    },
    Reverse {
        protocol: AetherProtocol,
        attempts: Vec<Attempt>,
        strong_wireguard: bool,
        hostnames: Vec<String>,
        session_hash: String,
        /// Fetched through Aether after leg 1 is up (beta.12);
        /// kept for the watchdog probe.
        creds: Option<ProxyCreds>,
    },
}

struct Target {
    kind: TargetKind,
    pinned: Option<ResolvedHost>,
    winner: Option<Attempt>,
    socks_port: Option<u16>,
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
    aether_child: Option<Child>,
    aether_job: Option<crate::platform::JobGuard>,
    bridge: Option<ConnectBridge>,
    kill_switch: Option<crate::platform::KillSwitchGuard>,
    kill_switch_generation: u64,
    target: Option<Target>,
    stopping: bool,
    generation: u64,
    restarts: u32,
    last_activity: Instant,
    log: Vec<String>,
    winner: Option<Attempt>,
    winner_protocol: Option<AetherProtocol>,
    exit_kind: Option<String>,
    /// Aether gateway captured from the core log at connect time.
    /// Pinned for the whole session: reconnects force this exact
    /// gateway, and a mid-session change is logged by name.
    session_gateway: Option<String>,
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
                aether_child: None,
                aether_job: None,
                bridge: None,
                kill_switch: None,
                kill_switch_generation: 0,
                target: None,
                stopping: false,
                generation: 0,
                restarts: 0,
                last_activity: Instant::now(),
                log: Vec::new(),
                winner: None,
                winner_protocol: None,
                exit_kind: None,
                session_gateway: None,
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
            log: inner.log.clone(),
            winner: inner.winner.clone(),
            winner_protocol: inner.winner_protocol,
            exit_kind: inner.exit_kind.clone(),
        }
    }

    /// Appends a redacted progress line for the UI log (and the
    /// diagnostics helper log). Bounded so status stays small.
    fn push_log(&self, line: &str) {
        let clean: String = redact_line(line, &[]).chars().take(360).collect();
        helper_log(&clean);
        let mut inner = self.lock();
        inner.log.push(clean);
        if inner.log.len() > 80 {
            let extra = inner.log.len() - 80;
            inner.log.drain(..extra);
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
                plan,
                allow_lan,
                kill_switch,
                label,
            } => self.start_connect(Target {
                kind: match plan {
                    ConnectPlan::Aether {
                        protocol,
                        attempts,
                        strong_wireguard,
                    } => TargetKind::Aether {
                        protocol,
                        attempts,
                        strong_wireguard,
                    },
                    ConnectPlan::Windscribe { hostnames, creds } => {
                        TargetKind::Windscribe { hostnames, creds }
                    }
                    ConnectPlan::Combined { hostnames, creds } => {
                        TargetKind::Combined { hostnames, creds }
                    }
                    ConnectPlan::Reverse {
                        protocol,
                        attempts,
                        strong_wireguard,
                        hostnames,
                        session_hash,
                    } => TargetKind::Reverse {
                        protocol,
                        attempts,
                        strong_wireguard,
                        hostnames,
                        session_hash,
                        creds: None,
                    },
                },
                pinned: None,
                winner: None,
                socks_port: None,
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
        // The helper treats IPC input as untrusted: re-validate the
        // whole plan before touching any engine.
        match &target.kind {
            TargetKind::Aether { attempts, .. } => {
                if attempts.is_empty() || attempts.len() > 12 {
                    return Err(Error::Validation("invalid attempt count".into()));
                }
                if attempts.iter().any(|attempt| !attempt.is_valid()) {
                    return Err(Error::Validation("invalid Aether attempt".into()));
                }
            }
            TargetKind::Reverse {
                attempts,
                hostnames,
                session_hash,
                ..
            } => {
                if attempts.is_empty() || attempts.len() > 12 {
                    return Err(Error::Validation("invalid attempt count".into()));
                }
                if attempts.iter().any(|attempt| !attempt.is_valid()) {
                    return Err(Error::Validation("invalid Aether attempt".into()));
                }
                if hostnames.is_empty() || hostnames.len() > 4 {
                    return Err(Error::Validation("invalid host count".into()));
                }
                for hostname in hostnames {
                    validate_proxy_hostname(hostname)?;
                }
                if session_hash.is_empty() || session_hash.len() > 4096 {
                    return Err(Error::Validation("invalid session hash".into()));
                }
            }
            TargetKind::Windscribe { hostnames, creds }
            | TargetKind::Combined { hostnames, creds } => {
                if hostnames.is_empty() || hostnames.len() > 4 {
                    return Err(Error::Validation("invalid host count".into()));
                }
                for hostname in hostnames {
                    validate_proxy_hostname(hostname)?;
                }
                if creds.username.is_empty() || creds.password.is_empty() {
                    return Err(Error::Validation("proxy credentials are empty".into()));
                }
            }
        }
        if target.label.chars().count() > 200 {
            return Err(Error::Validation("label too long".into()));
        }

        let (generation, previous_generation, old_kill_switch) = {
            let mut inner = self.lock();
            let previous_generation = inner.generation;
            inner.stopping = false;
            inner.generation += 1;
            inner.state = ConnectionState::Connecting;
            inner.label = Some(target.label.clone());
            inner.restarts = 0;
            inner.log.clear();
            inner.winner = None;
            inner.winner_protocol = None;
            inner.exit_kind = None;
            inner.session_gateway = None;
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
        let outcome = self.establish(generation);
        match outcome {
            Ok(()) => self.spawn_supervisor(generation),
            Err(error) => {
                if !self.is_current(generation) {
                    self.stop_child_exact(generation);
                    return;
                }
                // Failed establishment must NEVER leave the user
                // offline: stop engines, remove kill-switch filters
                // and clear target state.
                self.stop_child_exact(generation);
                self.clear_kill_switch(None);
                let message = error.to_string();
                {
                    let mut inner = self.lock();
                    if inner.generation == generation && !inner.stopping {
                        inner.state = ConnectionState::Failed {
                            message: redact_line(&message, &[]),
                        };
                        inner.target = None;
                    }
                }
                self.push_log(&format!("connect failed: {message}"));
                crate::platform::flush_dns();
            }
        }
    }

    /// Establishment dispatch. Each path only reports Connected after
    /// a real probe (proxy CONNECT or SOCKS5 WARP trace).
    fn establish(&self, generation: u64) -> Result<()> {
        enum Plan {
            Aether(AetherProtocol, Vec<Attempt>, bool),
            Windscribe(Vec<String>),
            Combined(Vec<String>),
            Reverse(AetherProtocol, Vec<Attempt>, bool, Vec<String>),
        }
        let plan = {
            let inner = self.lock();
            let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
            match &target.kind {
                TargetKind::Aether {
                    protocol,
                    attempts,
                    strong_wireguard,
                } => Plan::Aether(*protocol, attempts.clone(), *strong_wireguard),
                TargetKind::Windscribe { hostnames, .. } => Plan::Windscribe(hostnames.clone()),
                TargetKind::Combined { hostnames, .. } => Plan::Combined(hostnames.clone()),
                TargetKind::Reverse {
                    protocol,
                    attempts,
                    strong_wireguard,
                    hostnames,
                    ..
                } => Plan::Reverse(
                    *protocol,
                    attempts.clone(),
                    *strong_wireguard,
                    hostnames.clone(),
                ),
            }
        };
        match plan {
            Plan::Aether(protocol, attempts, strong) => {
                let total = attempts.len();
                let budget_deadline = Instant::now() + AETHER_CONNECT_BUDGET;
                let mut last_error: Option<Error> = None;
                for (index, attempt) in attempts.into_iter().enumerate() {
                    if !self.is_current(generation) {
                        return Err(Error::Cancelled);
                    }
                    if Instant::now() >= budget_deadline {
                        self.push_log(&format!(
                            "Aether {} connect budget ({}s) exhausted after {} attempt(s); stopping with an error instead of waiting forever",
                            protocol.label(),
                            AETHER_CONNECT_BUDGET.as_secs(),
                            index
                        ));
                        break;
                    }
                    self.push_log(&format!(
                        "Aether {} attempt {}/{}: endpoint={} combo={}",
                        protocol.label(),
                        index + 1,
                        total,
                        attempt.endpoint.as_deref().unwrap_or("auto-scan"),
                        attempt.combo_label()
                    ));
                    match self.launch_aether_attempt(generation, protocol, &attempt, strong) {
                        Ok(()) => return Ok(()),
                        Err(error) => {
                            if !self.is_current(generation) || error.is_fatal() {
                                return Err(error);
                            }
                            self.push_log(&format!(
                                "attempt {} failed: {}",
                                index + 1,
                                redact_line(&error.to_string(), &[])
                            ));
                            last_error = Some(error);
                            self.stop_child_exact(generation);
                        }
                    }
                }
                Err(last_error.unwrap_or_else(|| {
                    Error::Engine(format!(
                        "Aether {} could not connect with any combination",
                        protocol.label()
                    ))
                }))
            }
            Plan::Windscribe(hostnames) => self.establish_windscribe(generation, &hostnames),
            Plan::Reverse(protocol, attempts, strong, hostnames) => {
                let total = attempts.len();
                let budget_deadline =
                    Instant::now() + AETHER_CONNECT_BUDGET + Duration::from_secs(60);
                let mut last_error: Option<Error> = None;
                for (index, attempt) in attempts.into_iter().enumerate() {
                    if !self.is_current(generation) {
                        return Err(Error::Cancelled);
                    }
                    if Instant::now() >= budget_deadline {
                        self.push_log(
                            "reverse chain connect budget exhausted; stopping with an error instead of waiting forever",
                        );
                        break;
                    }
                    self.push_log(&format!(
                        "reverse chain: Aether {} attempt {}/{} first, then Windscribe",
                        protocol.label(),
                        index + 1,
                        total
                    ));
                    match self.launch_reverse(generation, protocol, &attempt, strong, &hostnames) {
                        Ok(()) => return Ok(()),
                        Err(error) => {
                            // beta.12: once Aether proved WARP, a
                            // Windscribe-leg failure must NOT restart
                            // the whole Aether ladder (beta.11 did,
                            // so it looked like Aether never connects).
                            if !self.is_current(generation)
                                || error.is_fatal()
                                || error.to_string().contains("reverse Windscribe leg")
                            {
                                return Err(error);
                            }
                            self.push_log(&format!(
                                "reverse attempt {} failed: {}",
                                index + 1,
                                redact_line(&error.to_string(), &[])
                            ));
                            last_error = Some(error);
                            self.stop_child_exact(generation);
                        }
                    }
                }
                Err(last_error
                    .unwrap_or_else(|| Error::Engine("reverse chain could not connect".into())))
            }
            Plan::Combined(hostnames) => {
                let deadline = Instant::now() + AETHER_CONNECT_BUDGET + Duration::from_secs(30);
                let mut last_error: Option<Error> = None;
                for hostname in &hostnames {
                    if !self.is_current(generation) {
                        return Err(Error::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    let resolved = match resolve_host(hostname) {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            last_error = Some(error);
                            continue;
                        }
                    };
                    match self.launch_combined(generation, resolved) {
                        Ok(()) => return Ok(()),
                        Err(error) => {
                            if !self.is_current(generation) || error.is_fatal() {
                                return Err(error);
                            }
                            self.push_log(&format!(
                                "combined Aether via {hostname} failed: {}",
                                redact_line(&error.to_string(), &[])
                            ));
                            last_error = Some(error);
                            self.stop_child_exact(generation);
                        }
                    }
                }
                // Automatic fallback to TCP-only Windscribe, exactly
                // like Android: worst case is the old behaviour plus
                // one bounded delay, and the UI log/label say so.
                if !self.is_current(generation) {
                    return Err(Error::Cancelled);
                }
                self.push_log(
                    "combined Aether failed; falling back to TCP-only Windscribe (UDP off)",
                );
                let _ = last_error;
                self.establish_windscribe(generation, &hostnames).map(|()| {
                    let mut inner = self.lock();
                    if inner.generation == generation {
                        inner.exit_kind = Some("windscribe_tcp_fallback".into());
                        if let Some(label) = inner.label.clone() {
                            inner.label = Some(format!("{label} · TCP"));
                        }
                    }
                })
            }
        }
    }

    fn establish_windscribe(&self, generation: u64, hostnames: &[String]) -> Result<()> {
        let deadline = Instant::now() + CONNECT_BUDGET;
        let mut last_error: Option<Error> = None;
        for hostname in hostnames {
            if !self.is_current(generation) {
                return Err(Error::Cancelled);
            }
            if Instant::now() >= deadline {
                last_error = Some(Error::Engine(
                    "connection timed out while trying proxy servers".into(),
                ));
                break;
            }
            let resolved = match resolve_host(hostname) {
                Ok(resolved) => resolved,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            match self.launch_windscribe(generation, resolved) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if !self.is_current(generation) || error.is_fatal() {
                        return Err(error);
                    }
                    last_error = Some(error);
                    self.stop_child_exact(generation);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Engine("no proxy host could be reached".into())))
    }

    /// Manual disconnect. Always wins over any in-flight connect/probe and
    /// removes every engine and kill-switch filter owned by this helper.
    pub fn disconnect(&self) -> HelperStatus {
        helper_log("disconnect requested");
        let (child, job, aether_child, aether_job, bridge, kill_switch) = {
            let mut inner = self.lock();
            inner.stopping = true;
            inner.generation += 1;
            inner.target = None;
            inner.state = ConnectionState::Disconnected;
            inner.label = None;
            inner.restarts = 0;
            inner.exit_kind = None;
            (
                inner.child.take(),
                inner.job.take(),
                inner.aether_child.take(),
                inner.aether_job.take(),
                inner.bridge.take(),
                inner.kill_switch.take(),
            )
        };
        drop(kill_switch);
        drop(bridge);
        if let Some(child) = child {
            Self::kill_and_reap(child);
        }
        if let Some(child) = aether_child {
            Self::kill_and_reap(child);
        }
        drop(job);
        drop(aether_job);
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

    /// Stops sing-box, Aether and the bridge owned by `generation`.
    fn stop_child_exact(&self, generation: u64) {
        let (child, job, aether_child, aether_job, bridge) = {
            let mut inner = self.lock();
            if inner.child_generation == generation {
                (
                    inner.child.take(),
                    inner.job.take(),
                    inner.aether_child.take(),
                    inner.aether_job.take(),
                    inner.bridge.take(),
                )
            } else {
                (None, None, None, None, None)
            }
        };
        drop(bridge);
        if let Some(child) = child {
            Self::kill_and_reap(child);
        }
        if let Some(child) = aether_child {
            Self::kill_and_reap(child);
        }
        drop(job);
        drop(aether_job);
    }

    fn stop_child_up_to(&self, generation: u64) {
        let (child, job, aether_child, aether_job, bridge) = {
            let mut inner = self.lock();
            if inner.child_generation <= generation {
                (
                    inner.child.take(),
                    inner.job.take(),
                    inner.aether_child.take(),
                    inner.aether_job.take(),
                    inner.bridge.take(),
                )
            } else {
                (None, None, None, None, None)
            }
        };
        drop(bridge);
        if let Some(child) = child {
            Self::kill_and_reap(child);
        }
        if let Some(child) = aether_child {
            Self::kill_and_reap(child);
        }
        drop(job);
        drop(aether_job);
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

    fn target_creds(&self) -> Result<ProxyCreds> {
        let inner = self.lock();
        let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
        match &target.kind {
            TargetKind::Windscribe { creds, .. } | TargetKind::Combined { creds, .. } => {
                Ok(creds.clone())
            }
            TargetKind::Reverse { creds, .. } => creds.clone().ok_or(Error::Cancelled),
            TargetKind::Aether { .. } => Err(Error::Cancelled),
        }
    }

    fn target_flags(&self) -> Result<(bool, bool)> {
        let inner = self.lock();
        let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
        Ok((target.allow_lan, target.kill_switch))
    }

    /// Windscribe-only establishment (exact beta.9 path): sing-box
    /// with the pinned HTTPS proxy, then a real CONNECT probe.
    fn launch_windscribe(&self, generation: u64, resolved: ResolvedHost) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let creds = self.target_creds()?;
        let (allow_lan, want_kill_switch) = self.target_flags()?;
        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;
        let config = build_config(
            &resolved,
            &creds,
            &ConfigOptions {
                app_path: app_exe,
                engine_path: engine_exe,
                aether_path: None,
                allow_lan,
                log_path: data_dir.join("engine.log"),
                cache_path: data_dir.join("cache.db"),
            },
        )?;
        helper_log(&format!(
            "attempt gen={generation} host={} ip={}",
            resolved.hostname, resolved.address
        ));
        self.start_singbox(
            generation,
            &config,
            want_kill_switch,
            None,
            &[&creds.username, creds.password.as_str()],
        )?;

        let public_ip = match self.runtime.block_on(probe_public_ip(&resolved, &creds)) {
            Ok(public_ip) => public_ip,
            Err(error) => {
                self.stop_child_exact(generation);
                return Err(error);
            }
        };
        self.finish_connected(
            generation,
            public_ip,
            Some(resolved),
            None,
            None,
            "windscribe",
        )
    }

    /// Combined establishment: bridge -> Aether MASQUE h2 -> WARP,
    /// verified through the SOCKS5 before sing-box/TUN come up, so a
    /// failed attempt never touches routing or the kill switch.
    fn launch_combined(&self, generation: u64, resolved: ResolvedHost) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let creds = self.target_creds()?;
        let bridge = ConnectBridge::start(&self.runtime, &resolved, creds)?;
        let bridge_port = bridge.port();
        {
            let mut inner = self.lock();
            if inner.generation != generation || inner.stopping || inner.target.is_none() {
                drop(inner);
                drop(bridge);
                return Err(Error::Cancelled);
            }
            inner.child_generation = generation;
            inner.bridge = Some(bridge);
        }
        let work_dir = Self::aether_work_dir()?;
        let has_identity = crate::scanner::has_identity(&work_dir);
        let socks_port = crate::scanner::free_port()?;
        let pinned_gateway = self.lock().session_gateway.clone();
        let args = build_combined_args(
            bridge_port,
            socks_port,
            &crate::scanner::config_path(&work_dir).to_string_lossy(),
            pinned_gateway.as_deref(),
        );
        self.push_log(&format!(
            "combined Aether via {} (bridge 127.0.0.1:{bridge_port})",
            resolved.hostname
        ));
        let trace = self.start_aether(
            generation,
            &args,
            &work_dir,
            socks_port,
            combined_deadline(has_identity),
            false,
        )?;
        self.start_aether_singbox(generation, socks_port)?;
        self.finish_connected(
            generation,
            Some(trace.ip),
            Some(resolved),
            None,
            None,
            "warp",
        )
    }

    /// Reverse chain (beta.12): Aether FIRST (selected protocol),
    /// verified WARP; only then is anything Windscribe-shaped
    /// touched, and all of it goes THROUGH the Aether SOCKS5:
    /// credentials are fetched through it (direct only as a
    /// fallback now that Aether is up), every host is probed in
    /// parallel through it by hostname (remote DNS inside WARP),
    /// and the winning hostname is resolved by DoH through it and
    /// pinned by IPv4 in the sing-box config. beta.11 fetched
    /// credentials + pinged hosts on the raw network before Aether
    /// started, probed hosts one by one for up to 25s each, let
    /// sing-box resolve the proxy hostname with the local resolver
    /// despite the detour, and restarted the whole Aether ladder
    /// when the Windscribe leg failed — so on a filtered network
    /// Aether alone connected but the combination never did.
    /// Final exit is Windscribe; a Windscribe-leg failure names
    /// that leg and never restarts Aether.
    fn launch_reverse(
        &self,
        generation: u64,
        protocol: AetherProtocol,
        attempt: &Attempt,
        strong_wireguard: bool,
        hostnames: &[String],
    ) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let session_hash = {
            let inner = self.lock();
            let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
            match &target.kind {
                TargetKind::Reverse { session_hash, .. } => session_hash.clone(),
                _ => return Err(Error::Cancelled),
            }
        };
        let work_dir = Self::aether_work_dir()?;
        let has_identity = crate::scanner::has_identity(&work_dir);
        let socks_port = crate::scanner::free_port()?;
        let args = build_protocol_args(
            socks_port,
            &crate::scanner::config_path(&work_dir).to_string_lossy(),
            protocol,
            attempt,
        );
        let deadline = if strong_wireguard && protocol == AetherProtocol::Wireguard {
            wg_strong_attempt_deadline(has_identity)
        } else {
            smart_attempt_deadline(protocol, has_identity)
        };
        // Leg 1: Aether, exactly like the Aether-only connect.
        let trace = self.start_aether(
            generation,
            &args,
            &work_dir,
            socks_port,
            deadline,
            strong_wireguard && protocol == AetherProtocol::Wireguard,
        )?;
        self.push_log(&format!(
            "reverse chain: Aether up (WARP {}), now Windscribe on top",
            trace.ip
        ));
        // Leg 2: Windscribe, entirely through the Aether SOCKS5.
        let leg2 = |message: String| Error::Engine(format!("reverse Windscribe leg: {message}"));
        let api = crate::api::WindscribeApi::new()
            .map_err(|e| leg2(format!("could not build API client: {e}")))?;
        let creds = match self
            .runtime
            .block_on(api.get_credentials_via_socks(&session_hash, socks_port))
        {
            Ok(creds) => {
                self.push_log("reverse chain: credentials fetched through Aether");
                creds
            }
            Err(error) => {
                self.push_log(&format!(
                    "reverse chain: credentials through Aether failed ({}); trying direct now that Aether is up",
                    redact_line(&error.to_string(), &[])
                ));
                if !self.is_current(generation) {
                    return Err(Error::Cancelled);
                }
                self.runtime
                    .block_on(api.get_credentials(&session_hash))
                    .map_err(|e| {
                        leg2(format!(
                            "Aether connected but Windscribe credentials could not be fetched through it or directly: {e}"
                        ))
                    })?
            }
        };
        {
            let mut inner = self.lock();
            if let Some(target) = inner.target.as_mut() {
                if let TargetKind::Reverse { creds: slot, .. } = &mut target.kind {
                    *slot = Some(creds.clone());
                }
            }
        }
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        // beta.14 reconnect: reuse the session's pinned host + IP
        // exactly. No parallel re-probe, no DNS re-resolution — both
        // could land on a different Windscribe server and change the
        // exit IP mid-session.
        let session_pinned = {
            let inner = self.lock();
            inner
                .target
                .as_ref()
                .and_then(|target| target.pinned.clone())
                .filter(|pinned| hostnames.contains(&pinned.hostname))
        };
        if let Some(pinned) = session_pinned {
            self.push_log(&format!(
                "reverse chain reconnect: same pinned Windscribe {} ({}) on top of Aether",
                pinned.hostname, pinned.address
            ));
            let public_ip = self
                .runtime
                .block_on(socks_windscribe_probe_pinned(
                    socks_port,
                    &pinned.hostname,
                    pinned.address,
                    &creds,
                    Duration::from_secs(20),
                ))
                .map_err(|e| leg2(e.to_string()))?;
            self.start_reverse_singbox(generation, &pinned, &creds, socks_port)
                .map_err(|e| leg2(e.to_string()))?;
            return self.finish_connected(
                generation,
                public_ip,
                Some(pinned),
                Some(attempt.clone()),
                Some(protocol),
                "windscribe_reverse",
            );
        }
        // Probe every host in parallel through Aether; fastest wins.
        let started = Instant::now();
        let mut handles = Vec::new();
        for hostname in hostnames {
            let hostname = validate_proxy_hostname(hostname)?;
            let runtime = self.runtime.clone();
            let creds = creds.clone();
            handles.push(std::thread::spawn(move || {
                let began = Instant::now();
                let result = runtime.block_on(socks_windscribe_probe(
                    socks_port,
                    &hostname,
                    &creds,
                    Duration::from_secs(20),
                ));
                (hostname, began.elapsed(), result)
            }));
        }
        let mut best: Option<(String, Duration, Option<String>)> = None;
        let mut errors: Vec<String> = Vec::new();
        for handle in handles {
            let Ok((hostname, elapsed, result)) = handle.join() else {
                continue;
            };
            match result {
                Ok(public_ip) => {
                    self.push_log(&format!(
                        "reverse chain: Windscribe {hostname} answered through Aether in {}ms",
                        elapsed.as_millis()
                    ));
                    if best
                        .as_ref()
                        .is_none_or(|(_, best_elapsed, _)| elapsed < *best_elapsed)
                    {
                        best = Some((hostname, elapsed, public_ip));
                    }
                }
                Err(error) => {
                    let line = format!("{hostname}: {}", redact_line(&error.to_string(), &[]));
                    self.push_log(&format!("reverse chain: {line}"));
                    errors.push(line);
                }
            }
        }
        self.push_log(&format!(
            "reverse chain: probed {} host(s) in parallel in {}ms",
            hostnames.len(),
            started.elapsed().as_millis()
        ));
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let Some((hostname, _, public_ip)) = best else {
            return Err(leg2(format!(
                "Aether connected but no Windscribe host answered through it ({})",
                errors.first().cloned().unwrap_or_else(|| "no hosts".into())
            )));
        };
        // Pin the winning host by IPv4 resolved through Aether
        // (DoH inside WARP); local resolver only as fallback.
        let address = match self
            .runtime
            .block_on(doh_resolve_ipv4(socks_port, &hostname))
        {
            Ok(ip) => IpAddr::V4(ip),
            Err(error) => {
                self.push_log(&format!(
                    "reverse chain: DoH resolve of {hostname} through Aether failed ({}); trying local resolver",
                    redact_line(&error.to_string(), &[])
                ));
                resolve_host(&hostname)
                    .map(|resolved| resolved.address)
                    .map_err(|e| {
                        leg2(format!(
                            "Aether connected and Windscribe answered, but {hostname} could not be resolved: {e}"
                        ))
                    })?
            }
        };
        let pinned = ResolvedHost {
            hostname: hostname.clone(),
            address,
        };
        self.push_log(&format!(
            "reverse chain: Windscribe {hostname} ({address}) on top of Aether"
        ));
        self.start_reverse_singbox(generation, &pinned, &creds, socks_port)
            .map_err(|e| leg2(e.to_string()))?;
        self.finish_connected(
            generation,
            public_ip,
            Some(pinned),
            Some(attempt.clone()),
            Some(protocol),
            "windscribe_reverse",
        )
    }

    fn start_reverse_singbox(
        &self,
        generation: u64,
        host: &ResolvedHost,
        creds: &ProxyCreds,
        socks_port: u16,
    ) -> Result<()> {
        let (allow_lan, want_kill_switch) = self.target_flags()?;
        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let aether_exe = verify_aether(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;
        let config = build_reverse_config(
            host,
            creds,
            socks_port,
            &ConfigOptions {
                app_path: app_exe,
                engine_path: engine_exe,
                aether_path: Some(aether_exe.clone()),
                allow_lan,
                log_path: data_dir.join("engine.log"),
                cache_path: data_dir.join("cache.db"),
            },
        )?;
        self.start_singbox(
            generation,
            &config,
            want_kill_switch,
            Some(&aether_exe),
            &[&creds.username, creds.password.as_str()],
        )
    }

    /// One direct Aether attempt from the smart/strong ladder.
    fn launch_aether_attempt(
        &self,
        generation: u64,
        protocol: AetherProtocol,
        attempt: &Attempt,
        strong_wireguard: bool,
    ) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let work_dir = Self::aether_work_dir()?;
        let has_identity = crate::scanner::has_identity(&work_dir);
        let socks_port = crate::scanner::free_port()?;
        let args = build_protocol_args(
            socks_port,
            &crate::scanner::config_path(&work_dir).to_string_lossy(),
            protocol,
            attempt,
        );
        let deadline = if strong_wireguard && protocol == AetherProtocol::Wireguard {
            wg_strong_attempt_deadline(has_identity)
        } else {
            smart_attempt_deadline(protocol, has_identity)
        };
        let trace = self.start_aether(
            generation,
            &args,
            &work_dir,
            socks_port,
            deadline,
            strong_wireguard && protocol == AetherProtocol::Wireguard,
        )?;
        self.start_aether_singbox(generation, socks_port)?;
        self.finish_connected(
            generation,
            Some(trace.ip),
            None,
            Some(attempt.clone()),
            Some(protocol),
            "warp",
        )
    }

    fn aether_work_dir() -> Result<PathBuf> {
        let data_dir = crate::platform::protected_data_dir()?;
        let work_dir = data_dir.join("aether");
        std::fs::create_dir_all(&work_dir)
            .map_err(|e| Error::io("create Aether data directory", e))?;
        Ok(work_dir)
    }

    /// Spawns the unmodified Aether binary and waits until its SOCKS5
    /// proves a real WARP exit (TCP + TLS + trace), the process dies,
    /// the deadline passes, or the user cancels.
    fn start_aether(
        &self,
        generation: u64,
        args: &[String],
        work_dir: &Path,
        socks_port: u16,
        deadline: Duration,
        strong_wireguard: bool,
    ) -> Result<crate::aether::WarpTrace> {
        let dir = engine_dir();
        let aether_exe = verify_aether(&dir)?;
        // sing-box must also be intact before we invest in Aether.
        let _ = verify_engine(&dir)?;
        let mut command = crate::scanner::aether_command(&aether_exe, args, work_dir);
        if strong_wireguard {
            // beta.14 stability: do NOT shorten the core's stale
            // detection (beta.13 set 8s, which could declare a live
            // tunnel stale and reselect mid-session). Only keep a
            // failed endpoint parked briefly during establishment.
            command.env("AETHER_WG_ENDPOINT_COOLDOWN_SECS", "30");
        }
        let mut child = command.spawn().map_err(|e| Error::io("start Aether", e))?;
        let last_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut pipes: Vec<Box<dyn Read + Send>> = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            pipes.push(Box::new(stdout));
        }
        if let Some(stderr) = child.stderr.take() {
            pipes.push(Box::new(stderr));
        }
        for pipe in pipes {
            let sink = Arc::clone(&last_lines);
            let helper = self.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(pipe);
                for line in reader.lines() {
                    let Ok(raw) = line else { break };
                    let clean = redact_line(&strip_ansi(&raw), &[]);
                    {
                        let mut guard = match sink.lock() {
                            Ok(guard) => guard,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        guard.push(clean.chars().take(220).collect());
                        if guard.len() > 24 {
                            let extra = guard.len() - 24;
                            guard.drain(..extra);
                        }
                    }
                    if let Some(gateway) = parse_gateway_line(&clean) {
                        let mut inner = helper.lock();
                        match &inner.session_gateway {
                            None => {
                                inner.session_gateway = Some(gateway.clone());
                                drop(inner);
                                helper.push_log(&format!(
                                    "session gateway pinned: {gateway} (reconnects force this exact gateway; exit IP stays put)"
                                ));
                            }
                            Some(pinned) if *pinned != gateway => {
                                let pinned = pinned.clone();
                                drop(inner);
                                // No teardown here: stability first.
                                // The change is named in the log; the
                                // next Badban reconnect forces the
                                // pinned gateway again.
                                helper.push_log(&format!(
                                    "WARNING gateway changed mid-session by the core: {pinned} -> {gateway}; exit IP may have changed (provider/core rotation, not a Badban reselection)"
                                ));
                            }
                            _ => {}
                        }
                    }
                    if clean.contains("WARN")
                        || clean.contains("ERROR")
                        || clean.contains("candidate ok")
                        || clean.contains("best gateway")
                        || clean.contains("selected")
                        || clean.contains("using cloudflare edge")
                        || clean.contains("tunnel closed")
                        || clean.contains("tunnel ended")
                        || clean.contains("keepalive")
                    {
                        helper.push_log(&format!("aether: {clean}"));
                    } else {
                        helper_log(&format!("aether: {clean}"));
                    }
                }
            });
        }
        let job = crate::platform::JobGuard::assign(&child);
        {
            let mut inner = self.lock();
            if inner.generation != generation || inner.stopping || inner.target.is_none() {
                drop(inner);
                Self::kill_and_reap(child);
                drop(job);
                return Err(Error::Cancelled);
            }
            inner.child_generation = generation;
            let old_job = inner.aether_job.take();
            inner.aether_job = job;
            if let Some(old) = inner.aether_child.replace(child) {
                Self::kill_and_reap(old);
            }
            drop(old_job);
            if let Some(target) = inner.target.as_mut() {
                target.socks_port = Some(socks_port);
            }
        }

        let mut deadline_at = Instant::now() + deadline;
        // beta.13: Aether may drop (keepalive broken pipe) and
        // reconnect itself on the same SOCKS port; Emad's beta.12
        // log showed exactly that while the 30s attempt deadline
        // killed a recovering tunnel. Extend (bounded, +60s total)
        // whenever the log shows warp-on / socks listening again.
        let hard_deadline = deadline_at + Duration::from_secs(60);
        let mut seen_log_len = 0_usize;
        let mut last_error = "no attempt".to_owned();
        loop {
            if !self.is_current(generation) {
                self.stop_child_exact(generation);
                return Err(Error::Cancelled);
            }
            let exited: Option<String> = {
                let mut inner = self.lock();
                inner
                    .aether_child
                    .as_mut()
                    .and_then(|child| child.try_wait().ok().flatten())
                    .map(|status| status.to_string())
            };
            if let Some(status) = exited {
                let tail = last_log_summary(&last_lines);
                self.stop_child_exact(generation);
                return Err(Error::Engine(format!("Aether exited ({status}){tail}")));
            }
            {
                let lines = match last_lines.lock() {
                    Ok(guard) => guard.clone(),
                    Err(poisoned) => poisoned.into_inner().clone(),
                };
                if lines.len() != seen_log_len {
                    seen_log_len = lines.len();
                    if lines.iter().any(|line| {
                        line.contains("warp on")
                            || line.contains("socks5 server listening")
                            || line.contains("tunnel validated")
                    }) && deadline_at < hard_deadline
                    {
                        deadline_at = (Instant::now() + Duration::from_secs(30))
                            .min(hard_deadline)
                            .max(deadline_at);
                    }
                }
            }
            if Instant::now() >= deadline_at {
                let tail = last_log_summary(&last_lines);
                self.stop_child_exact(generation);
                return Err(Error::Engine(format!(
                    "Aether not ready within {}s (last: {last_error}){tail}",
                    deadline.as_secs()
                )));
            }
            let remaining = deadline_at.saturating_duration_since(Instant::now());
            match self.runtime.block_on(socks_warp_probe(
                socks_port,
                Duration::from_secs(6).min(remaining.max(Duration::from_secs(1))),
            )) {
                Ok(trace) if trace.warp_on => {
                    self.push_log(&format!(
                        "Aether ready: WARP exit {} loc={}",
                        trace.ip,
                        trace.loc.as_deref().unwrap_or("?")
                    ));
                    return Ok(trace);
                }
                Ok(trace) => {
                    let ip = trace.ip;
                    self.stop_child_exact(generation);
                    return Err(Error::Engine(format!(
                        "Aether SOCKS5 exit is not WARP (warp=off ip={ip})"
                    )));
                }
                Err(error) => {
                    last_error = redact_line(&error.to_string(), &[]);
                }
            }
            if !self.sleep_while_current(generation, Duration::from_millis(1500)) {
                self.stop_child_exact(generation);
                return Err(Error::Cancelled);
            }
        }
    }

    /// sing-box in Aether/combined mode: TUN -> SOCKS5 -> Aether.
    fn start_aether_singbox(&self, generation: u64, socks_port: u16) -> Result<()> {
        let (allow_lan, want_kill_switch) = self.target_flags()?;
        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let aether_exe = verify_aether(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;
        let config = build_aether_config(
            socks_port,
            &ConfigOptions {
                app_path: app_exe,
                engine_path: engine_exe,
                aether_path: Some(aether_exe.clone()),
                allow_lan,
                log_path: data_dir.join("engine.log"),
                cache_path: data_dir.join("cache.db"),
            },
        )?;
        self.start_singbox(
            generation,
            &config,
            want_kill_switch,
            Some(&aether_exe),
            &[],
        )
    }

    fn finish_connected(
        &self,
        generation: u64,
        public_ip: Option<String>,
        pinned: Option<ResolvedHost>,
        winner: Option<Attempt>,
        winner_protocol: Option<AetherProtocol>,
        exit_kind: &str,
    ) -> Result<()> {
        let mut inner = self.lock();
        if inner.generation != generation || inner.stopping || inner.target.is_none() {
            drop(inner);
            self.stop_child_exact(generation);
            return Err(Error::Cancelled);
        }
        let session_gateway = inner.session_gateway.clone();
        if let Some(target) = inner.target.as_mut() {
            if let Some(resolved) = pinned {
                let hostname = resolved.hostname.clone();
                target.pinned = Some(resolved);
                match &mut target.kind {
                    TargetKind::Windscribe { hostnames, .. }
                    | TargetKind::Combined { hostnames, .. }
                    | TargetKind::Reverse { hostnames, .. } => {
                        *hostnames = vec![hostname];
                    }
                    TargetKind::Aether { .. } => {}
                }
            }
            if let Some(attempt) = &winner {
                let mut pinned_attempt = attempt.clone();
                if pinned_attempt.endpoint.is_none() {
                    if let Some(gateway) = &session_gateway {
                        pinned_attempt.endpoint = Some(gateway.clone());
                    }
                }
                target.winner = Some(pinned_attempt);
            }
        }
        if winner.is_some() {
            let mut winner = winner;
            if let Some(attempt) = &mut winner {
                if attempt.endpoint.is_none() {
                    if let Some(gateway) = &inner.session_gateway {
                        attempt.endpoint = Some(gateway.clone());
                    }
                }
            }
            inner.winner = winner;
            inner.winner_protocol = winner_protocol;
        }
        inner.exit_kind = Some(exit_kind.to_owned());
        helper_log("connected: real probe succeeded");
        inner.state = ConnectionState::Connected { public_ip };
        Ok(())
    }

    /// Spawns sing-box with `config`, waits for the real TUN adapter,
    /// installs the kill switch scoped to it. State stays Connecting;
    /// the caller probes and calls `finish_connected`.
    fn start_singbox(
        &self,
        generation: u64,
        config: &serde_json::Value,
        want_kill_switch: bool,
        aether_exe: Option<&Path>,
        redact_secrets: &[&str],
    ) -> Result<()> {
        if !self.is_current(generation) {
            return Err(Error::Cancelled);
        }
        let allow_lan = self.target_flags()?.0;
        let dir = engine_dir();
        let engine_exe = verify_engine(&dir)?;
        let app_exe =
            std::env::current_exe().map_err(|e| Error::io("resolve own executable path", e))?;
        let data_dir = crate::platform::protected_data_dir()?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| Error::io("create protected data directory", e))?;
        let log_path = data_dir.join("engine.log");
        let config_text =
            serde_json::to_string(config).map_err(|e| Error::json("serialize config", e))?;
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
        let _ = std::fs::remove_file(&log_path);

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
            let secrets: Vec<String> = redact_secrets.iter().map(|s| (*s).to_owned()).collect();
            std::thread::spawn(move || {
                let reader = BufReader::new(pipe);
                for line in reader.lines() {
                    let Ok(raw) = line else { break };
                    let clean = strip_ansi(&raw);
                    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let clean = redact_line(&clean, &secret_refs);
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
        {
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
            if let Some(old) = inner.child.replace(child) {
                Self::kill_and_reap(old);
            }
            drop(old_job);
        }

        let detail_now = || -> String {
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
            let from_log = log_tail_secrets(&log_path, 4, redact_secrets);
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
                let tail = detail_now();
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
                let tail = detail_now();
                helper_log(&format!("tun not ready{tail}"));
                return Err(Error::Engine(format!(
                    "tunnel adapter did not become ready in time{tail}"
                )));
            }
            std::thread::sleep(Duration::from_millis(150));
        };
        drop(config_guard);

        self.clear_kill_switch(None);
        if !self.is_current(generation) {
            self.stop_child_exact(generation);
            return Err(Error::Cancelled);
        }
        let extra_paths: Vec<PathBuf> =
            aether_exe.map_or_else(Vec::new, |path| vec![path.to_path_buf()]);
        let new_guard = if want_kill_switch {
            match crate::platform::KillSwitchGuard::apply(
                &engine_exe,
                &app_exe,
                &extra_paths,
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
        Ok(())
    }

    #[allow(unused_assignments)] // TUN miss counter is Windows-only
    fn spawn_supervisor(&self, generation: u64) {
        enum Probe {
            Proxy(ResolvedHost, ProxyCreds),
            Socks(u16),
            Reverse(u16, String, ProxyCreds),
        }
        let helper = self.clone();
        std::thread::spawn(move || {
            let initial_ip = match &helper.lock().state {
                ConnectionState::Connected { public_ip } => public_ip.clone(),
                _ => None,
            };
            let mut watchdog = Watchdog::new(initial_ip);
            let mut next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
            let mut tun_missing_checks: u32 = 0;
            #[cfg(not(windows))]
            let _ = tun_missing_checks;
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let (state, child_alive) = {
                    let mut inner = helper.lock();
                    if inner.generation != generation || inner.stopping || inner.target.is_none() {
                        watchdog.disarm();
                        return;
                    }
                    let singbox_alive = inner.child_generation == generation
                        && inner
                            .child
                            .as_mut()
                            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
                    let needs_aether = inner.target.as_ref().is_some_and(|target| {
                        !matches!(target.kind, TargetKind::Windscribe { .. })
                            && inner.exit_kind.as_deref() != Some("windscribe_tcp_fallback")
                    });
                    let aether_alive = !needs_aether
                        || inner
                            .aether_child
                            .as_mut()
                            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
                    let bridge_alive = inner.bridge.as_ref().is_none_or(ConnectBridge::is_alive);
                    (
                        inner.state.clone(),
                        singbox_alive && aether_alive && bridge_alive,
                    )
                };
                if matches!(
                    state,
                    ConnectionState::Disconnected | ConnectionState::Failed { .. }
                ) {
                    return;
                }
                if !child_alive {
                    helper.push_log(
                        "hard death detected: tunnel engine process stopped; reconnecting to the same pinned host/chain",
                    );
                    if !helper.reconnect(generation, &mut watchdog, "the tunnel engine stopped") {
                        return;
                    }
                    tun_missing_checks = 0;
                    next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                    continue;
                }
                // Hard death: TUN adapter vanished while engines live.
                // Three consecutive misses (~750ms) so a transient
                // adapter enumeration hiccup never reconnects a
                // working tunnel (stability first).
                #[cfg(windows)]
                if state.is_connected() {
                    if crate::platform::tun_interface_index().is_none() {
                        tun_missing_checks += 1;
                        if tun_missing_checks >= 3 {
                            helper.push_log(
                                "hard death detected: TUN adapter disappeared; reconnecting to the same pinned host/chain",
                            );
                            if !helper.reconnect(
                                generation,
                                &mut watchdog,
                                "the TUN adapter disappeared",
                            ) {
                                return;
                            }
                            tun_missing_checks = 0;
                            next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                            continue;
                        }
                    } else {
                        tun_missing_checks = 0;
                    }
                }
                if !state.is_connected() || Instant::now() < next_probe {
                    continue;
                }
                let probe = {
                    let inner = helper.lock();
                    inner.target.as_ref().and_then(|target| {
                        let socks = target.socks_port;
                        match &target.kind {
                            TargetKind::Aether { .. } => socks.map(Probe::Socks),
                            TargetKind::Combined { creds, .. }
                                if inner.exit_kind.as_deref()
                                    != Some("windscribe_tcp_fallback") =>
                            {
                                socks.map(Probe::Socks).or_else(|| {
                                    target
                                        .pinned
                                        .clone()
                                        .map(|pinned| Probe::Proxy(pinned, creds.clone()))
                                })
                            }
                            TargetKind::Reverse { creds, .. } => {
                                match (socks, &target.pinned, creds) {
                                    (Some(port), Some(pinned), Some(creds)) => {
                                        Some(Probe::Reverse(
                                            port,
                                            pinned.hostname.clone(),
                                            creds.clone(),
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                            TargetKind::Windscribe { creds, .. }
                            | TargetKind::Combined { creds, .. } => target
                                .pinned
                                .clone()
                                .map(|pinned| Probe::Proxy(pinned, creds.clone())),
                        }
                    })
                };
                let Some(probe) = probe else {
                    next_probe = Instant::now() + crate::watchdog::PROBE_INTERVAL;
                    continue;
                };
                let result = match probe {
                    Probe::Proxy(pinned, creds) => {
                        helper.runtime.block_on(probe_public_ip(&pinned, &creds))
                    }
                    Probe::Reverse(port, hostname, creds) => {
                        helper.runtime.block_on(socks_windscribe_probe(
                            port,
                            &hostname,
                            &creds,
                            crate::watchdog::PROBE_TIMEOUT,
                        ))
                    }
                    Probe::Socks(port) => helper
                        .runtime
                        .block_on(socks_warp_probe(port, crate::watchdog::PROBE_TIMEOUT))
                        .and_then(|trace| {
                            if trace.warp_on {
                                Ok(Some(trace.ip))
                            } else {
                                Err(Error::Engine("WARP exit lost".into()))
                            }
                        }),
                };
                if !helper.is_current(generation) {
                    watchdog.disarm();
                    return;
                }
                match result {
                    Ok(public_ip) => {
                        let previous_ip = watchdog.public_ip().map(str::to_owned);
                        if watchdog.on_probe_success(public_ip.as_deref())
                            == (ProbeOutcome::Healthy { ip_changed: true })
                        {
                            helper.push_log(&format!(
                                "exit IP changed by the provider/core (not a Badban reselection): {} -> {}; connection kept, no reconnect",
                                previous_ip.as_deref().unwrap_or("?"),
                                public_ip.as_deref().unwrap_or("?")
                            ));
                            let mut inner = helper.lock();
                            if inner.generation == generation && !inner.stopping {
                                let state = inner.state.clone();
                                inner.state =
                                    state.transition(ConnectionEvent::ProbeSucceeded { public_ip });
                            }
                        }
                        next_probe = Instant::now() + watchdog.next_probe_delay();
                    }
                    Err(error) => {
                        // beta.14 stability rule: a failed periodic
                        // probe NEVER reconnects/reselects. It is
                        // logged with its reason; only hard engine /
                        // TUN death reconnects (above).
                        let outcome = watchdog.on_probe_failure();
                        let failures = watchdog.consecutive_failures();
                        helper.push_log(&format!(
                            "watchdog probe failed ({failures} in a row, outcome {outcome:?}): {}; tunnel kept as-is, no reconnect",
                            redact_line(&error.to_string(), &[])
                        ));
                        next_probe = Instant::now() + watchdog.next_probe_delay();
                    }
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
            self.push_log(&format!(
                "reconnect attempt to the same pinned host/chain (reason: {reason})"
            ));
            match self.relaunch_current(generation) {
                Ok(()) => {
                    self.push_log("reconnect succeeded on the same pinned host/chain");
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

    /// Reconnects exactly what was connected: the winning Aether
    /// combo, the pinned combined host (with TCP fallback), or the
    /// pinned Windscribe host. The exit never silently changes.
    fn relaunch_current(&self, generation: u64) -> Result<()> {
        enum Relaunch {
            Aether(AetherProtocol, Attempt, bool),
            Windscribe(ResolvedHost),
            Combined(ResolvedHost),
            Reverse(AetherProtocol, Attempt, bool, Vec<String>),
        }
        let relaunch = {
            let inner = self.lock();
            let target = inner.target.as_ref().ok_or(Error::Cancelled)?;
            match &target.kind {
                TargetKind::Aether {
                    protocol,
                    attempts,
                    strong_wireguard,
                } => {
                    let attempt = target
                        .winner
                        .clone()
                        .or_else(|| attempts.first().cloned())
                        .ok_or(Error::Cancelled)?;
                    Relaunch::Aether(*protocol, attempt, *strong_wireguard)
                }
                TargetKind::Windscribe { .. } => {
                    Relaunch::Windscribe(target.pinned.clone().ok_or(Error::Cancelled)?)
                }
                TargetKind::Reverse {
                    protocol,
                    attempts,
                    strong_wireguard,
                    hostnames,
                    ..
                } => {
                    let attempt = target
                        .winner
                        .clone()
                        .or_else(|| attempts.first().cloned())
                        .ok_or(Error::Cancelled)?;
                    Relaunch::Reverse(*protocol, attempt, *strong_wireguard, hostnames.clone())
                }
                TargetKind::Combined { .. } => {
                    let pinned = target.pinned.clone().ok_or(Error::Cancelled)?;
                    if inner.exit_kind.as_deref() == Some("windscribe_tcp_fallback") {
                        Relaunch::Windscribe(pinned)
                    } else {
                        Relaunch::Combined(pinned)
                    }
                }
            }
        };
        match relaunch {
            Relaunch::Aether(protocol, attempt, strong) => {
                self.launch_aether_attempt(generation, protocol, &attempt, strong)
            }
            Relaunch::Windscribe(resolved) => self.launch_windscribe(generation, resolved),
            Relaunch::Reverse(protocol, attempt, strong, hostnames) => {
                self.launch_reverse(generation, protocol, &attempt, strong, &hostnames)
            }
            Relaunch::Combined(resolved) => {
                // beta.14: NO fallback to TCP-only Windscribe on a
                // mid-session reconnect — that silently changed the
                // exit from WARP to Windscribe (different IP). The
                // same combined chain is retried; TCP fallback only
                // exists during initial establishment, before
                // Connected is ever shown, and is labelled there.
                self.launch_combined(generation, resolved)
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

pub(crate) fn strip_ansi(input: &str) -> String {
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

fn last_log_summary(lines: &Arc<Mutex<Vec<String>>>) -> String {
    let guard = match lines.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let summary = guard
        .iter()
        .rev()
        .find(|line| line.contains("WARN") || line.contains("ERROR"))
        .or_else(|| guard.last())
        .cloned()
        .unwrap_or_default();
    if summary.is_empty() {
        String::new()
    } else {
        format!(" — {}", summary.chars().take(240).collect::<String>())
    }
}

fn log_tail_secrets(log_path: &Path, max_lines: usize, secrets: &[&str]) -> String {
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
            let clean = redact_line(l, secrets);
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
        let tail = log_tail_secrets(&path, 1, &[&creds.username, creds.password.as_str()]);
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
            plan: ConnectPlan::Windscribe {
                hostnames: Vec::new(),
                creds: ProxyCreds {
                    username: "u".into(),
                    password: zeroize::Zeroizing::new("p".into()),
                },
            },
            allow_lan: true,
            kill_switch: true,
            label: "test".into(),
        };
        assert!(matches!(helper.handle(bad), HelperResponse::Error { .. }));
        assert_eq!(helper.status().state, ConnectionState::Disconnected);
    }
}
