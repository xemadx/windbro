//! Elevated helper: owns the sing-box process and the kill switch.
//!
//! The helper runs as administrator (UAC) only while a tunnel is wanted. It
//! re-validates hostnames and credentials from IPC, verifies engine file
//! hashes before every launch, keeps the credential-bearing config in a
//! random-named file inside a protected directory only until the engine has
//! started, and restarts the engine if it dies.

use crate::config::{ConfigOptions, ResolvedHost, build_config};
use crate::error::{Error, Result};
use crate::ipc::{
    HelperRequest, HelperResponse, HelperStatus, LIBCRONET_SHA256, SING_BOX_EXE_SHA256,
    WINTUN_DLL_SHA256,
};
use crate::models::ProxyCreds;
use crate::redact::redact_line;
use crate::state::ConnectionState;
use crate::validation::validate_proxy_hostname;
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
        return Err(Error::Engine(format!(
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

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Probes the real proxy path and returns the public IP seen through it.
/// This is what turns `Connecting` into `Connected`.
pub async fn probe_public_ip(hostname: &str, creds: &ProxyCreds) -> Result<Option<String>> {
    let hostname = validate_proxy_hostname(hostname)?;
    let proxy_url = format!(
        "https://{}:{}@{}:443",
        percent_encode(&creds.username),
        percent_encode(&creds.password),
        hostname
    );
    let proxy = reqwest::Proxy::https(&proxy_url)
        .map_err(|e| Error::Engine(format!("could not build probe proxy: {e}")))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| Error::Engine(format!("could not build probe client: {e}")))?;
    let response = client
        .get("https://api.ipify.org?format=json")
        .send()
        .await
        .map_err(|e| Error::Engine(format!("proxy probe failed: {e}")))?;
    if !response.status().is_success() {
        return Err(Error::Engine(format!(
            "proxy probe returned HTTP {}",
            response.status()
        )));
    }
    let text = response
        .text()
        .await
        .map_err(|e| Error::Engine(format!("proxy probe read failed: {e}")))?;
    if text.len() > 1024 {
        return Err(Error::Engine("proxy probe response too large".into()));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| Error::json("parse probe response", e))?;
    let ip = parsed
        .get("ip")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string());
    Ok(ip)
}

struct Target {
    hostnames: Vec<String>,
    creds: ProxyCreds,
    allow_lan: bool,
    kill_switch: bool,
    label: String,
}

struct Inner {
    state: ConnectionState,
    label: Option<String>,
    child: Option<Child>,
    job: Option<crate::platform::JobGuard>,
    kill_switch: Option<crate::platform::KillSwitchGuard>,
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
                job: None,
                kill_switch: None,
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
        {
            let mut inner = self.lock();
            inner.stopping = false;
            inner.generation += 1;
            inner.state = ConnectionState::Connecting;
            inner.label = Some(label);
            inner.restarts = 0;
            inner.target = Some(target);
        }
        self.stop_child();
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
            match self.launch_and_probe() {
                Ok(()) => {
                    self.spawn_supervisor();
                    return Ok(self.status());
                }
                Err(error) => {
                    last_error = Some(error);
                    self.stop_child();
                    if attempt + 1 < attempts {
                        // Rotate so the next launch tries the next host;
                        // a success leaves it first, fixed for restarts.
                        let mut inner = self.lock();
                        if let Some(target) = inner.target.as_mut() {
                            target.hostnames.rotate_left(1);
                        }
                    }
                }
            }
        }
        let error =
            last_error.unwrap_or_else(|| Error::Validation("no proxy host to connect to".into()));
        let mut inner = self.lock();
        inner.state = ConnectionState::Failed {
            message: redact_line(&error.to_string(), &[]),
        };
        Err(error)
    }

    fn disconnect(&self) -> HelperStatus {
        {
            let mut inner = self.lock();
            inner.stopping = true;
            inner.generation += 1;
            inner.target = None;
            inner.state = ConnectionState::Disconnected;
            inner.label = None;
        }
        self.stop_child();
        let mut inner = self.lock();
        if let Some(guard) = inner.kill_switch.take() {
            drop(guard); // kill-switch guard implements Drop on Windows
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

    fn stop_child(&self) {
        let (child, job) = {
            let mut inner = self.lock();
            (inner.child.take(), inner.job.take())
        };
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(job);
    }

    fn launch_and_probe(&self) -> Result<()> {
        let (hostname, creds, allow_lan, want_kill_switch) = {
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

        // Kill switch first: if the engine then fails, traffic stays blocked
        // rather than leaking, until the user disconnects.
        if want_kill_switch {
            let already = self.lock().kill_switch.is_some();
            if !already {
                let guard =
                    crate::platform::KillSwitchGuard::apply(&engine_exe, &app_exe, allow_lan)?;
                self.lock().kill_switch = guard;
            }
        } else {
            let guard = self.lock().kill_switch.take();
            drop(guard); // kill-switch guard implements Drop on Windows
        }

        let resolved = resolve_host(&hostname)?;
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
            return Err(Error::Engine(format!(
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

        {
            let mut inner = self.lock();
            inner.child = Some(child);
            inner.job = job;
        }

        // Probe through the same fixed host the engine uses, so the
        // reported public IP is the session's real exit IP.
        let public_ip = self.runtime.block_on(probe_public_ip(&hostname, &creds))?;
        let mut inner = self.lock();
        inner.state = ConnectionState::Connected { public_ip };
        Ok(())
    }

    fn spawn_supervisor(&self) {
        let helper = self.clone();
        let generation = self.lock().generation;
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let (stopping, current_generation, child_alive) = {
                    let mut inner = helper.lock();
                    if inner.generation != generation || inner.stopping {
                        return;
                    }
                    let alive = inner
                        .child
                        .as_mut()
                        .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
                    (inner.stopping, inner.generation, alive)
                };
                if stopping || current_generation != generation {
                    return;
                }
                if child_alive {
                    continue;
                }
                // Engine died. The kill switch (when enabled) keeps traffic
                // blocked while we restart; without it this window can leak,
                // which the UI and README state plainly.
                {
                    let mut inner = helper.lock();
                    if inner.target.is_none() {
                        return;
                    }
                    inner.state = ConnectionState::Reconnecting;
                    inner.restarts += 1;
                    if inner.restarts > 5 {
                        inner.state = ConnectionState::Failed {
                            message: "tunnel engine keeps stopping".into(),
                        };
                        return;
                    }
                }
                helper.stop_child();
                std::thread::sleep(Duration::from_millis(250));
                if helper.launch_and_probe().is_err() {
                    helper.stop_child();
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        });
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
