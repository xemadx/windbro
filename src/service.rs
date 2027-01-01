//! Application service layer between the UI and the API/helper.

use crate::aether::{
    AetherProtocol, AetherScanMode, Attempt, ScanResult, build_smart_attempts_multi,
    build_wg_strong_attempts, order_attempts_with_winner, should_auto_scan,
};
use crate::api::WindscribeApi;
use crate::error::{Error, Result};
use crate::ipc::{ConnectPlan, HelperRequest, HelperResponse, HelperStatus};
use crate::models::{AuthToken, DataCenter, SessionInfo};
use crate::platform::HelperClient;
use crate::redact::redact_line;
use crate::state::ConnectionState;
use crate::storage::{AppPaths, Settings};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct ServiceCore {
    helper: Mutex<Option<Arc<HelperClient>>>,
    launch_lock: Mutex<()>,
    /// Bumped on manual disconnect/exit: any `connect` started before the
    /// bump aborts before touching the helper (even if UAC was open).
    connect_epoch: AtomicU64,
    /// Serializes the final Connect/Disconnect pipe requests so a manual
    /// Disconnect can never be followed by an older in-flight Connect.
    action_lock: tokio::sync::Mutex<()>,
    /// Progress lines from auto-scan / manual scan for the UI log.
    progress: Mutex<Vec<String>>,
    /// Cancels a running endpoint scan (manual or auto-scan).
    scan_cancel: Arc<AtomicBool>,
}

impl Drop for ServiceCore {
    fn drop(&mut self) {
        let client = match self.helper.get_mut() {
            Ok(guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(client) = client {
            cleanup_helper_client(&client);
        }
    }
}

/// Gracefully asks a helper to shut down, then guarantees it is gone (and
/// therefore sing-box via its Job Object and WFP rules via the dynamic
/// session are gone) even if the helper stopped answering IPC.
fn cleanup_helper_client(client: &HelperClient) {
    let _ = client.request_with_timeout(&HelperRequest::Shutdown, Duration::from_millis(1500));
    if client.is_running() {
        client.terminate_process();
    }
}

/// Shared application service. Cheap to clone; safe to call from UI futures.
#[derive(Clone)]
pub struct Service {
    api: WindscribeApi,
    paths: AppPaths,
    settings: Arc<Mutex<Settings>>,
    core: Arc<ServiceCore>,
}

const fn disconnected_status() -> HelperStatus {
    HelperStatus {
        state: ConnectionState::Disconnected,
        label: None,
        kill_switch_active: false,
        restarts: 0,
        log: Vec::new(),
        winner: None,
        winner_protocol: None,
        exit_kind: None,
    }
}

impl Service {
    /// Creates the service and loads settings.
    pub fn new() -> Result<Self> {
        let paths = AppPaths::discover()?;
        let settings = paths.load_settings();
        Ok(Self {
            api: WindscribeApi::new()?,
            paths,
            settings: Arc::new(Mutex::new(settings)),
            core: Arc::new(ServiceCore {
                helper: Mutex::new(None),
                launch_lock: Mutex::new(()),
                connect_epoch: AtomicU64::new(0),
                action_lock: tokio::sync::Mutex::new(()),
                progress: Mutex::new(Vec::new()),
                scan_cancel: Arc::new(AtomicBool::new(false)),
            }),
        })
    }

    /// Current settings snapshot.
    #[must_use]
    pub fn settings(&self) -> Settings {
        match self.settings.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Updates and persists settings.
    pub fn update_settings(&self, update: impl FnOnce(&mut Settings)) -> Result<Settings> {
        let snapshot = {
            let mut guard = match self.settings.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            update(&mut guard);
            guard.clone()
        };
        self.paths.save_settings(&snapshot)?;
        Ok(snapshot)
    }

    /// Pushes one progress line for the UI log.
    pub fn push_progress(&self, line: &str) {
        let mut guard = match self.core.progress.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.push(crate::redact::redact_line(line, &[]));
        if guard.len() > 200 {
            let extra = guard.len() - 200;
            guard.drain(..extra);
        }
    }

    /// Drains pending progress lines (auto-scan / scanner log).
    #[must_use]
    pub fn take_progress(&self) -> Vec<String> {
        let mut guard = match self.core.progress.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        std::mem::take(&mut *guard)
    }

    fn progress_callback(&self) -> Arc<dyn Fn(String) + Send + Sync> {
        let service = self.clone();
        Arc::new(move |line: String| service.push_progress(&line))
    }

    /// Cancels a running endpoint scan.
    pub fn cancel_scan(&self) {
        self.core.scan_cancel.store(true, Ordering::SeqCst);
    }

    /// Runs the Aether endpoint scanner (real handshakes) in the UI
    /// process — no UAC prompt just to scan. Results are saved as
    /// the rotation list, never as a manual endpoint.
    pub async fn scan_endpoints(
        &self,
        protocol: AetherProtocol,
        mode: AetherScanMode,
    ) -> Result<Vec<ScanResult>> {
        self.run_scan(protocol, mode, mode.timeout()).await
    }

    async fn run_scan(
        &self,
        protocol: AetherProtocol,
        mode: AetherScanMode,
        timeout: Duration,
    ) -> Result<Vec<ScanResult>> {
        let binary = crate::helper::verify_aether(&crate::helper::engine_dir())?;
        let work_dir = self.paths.data_dir.join("aether");
        self.core.scan_cancel.store(false, Ordering::SeqCst);
        let cancel = Arc::clone(&self.core.scan_cancel);
        let callback = self.progress_callback();
        let results = tokio::task::spawn_blocking(move || {
            crate::scanner::scan(
                &binary, &work_dir, protocol, mode, timeout, &cancel, &callback,
            )
        })
        .await
        .map_err(|e| Error::Helper(format!("scanner task failed: {e}")))??;
        if !results.is_empty() {
            let endpoints: Vec<String> = results
                .iter()
                .map(|result| result.endpoint.clone())
                .collect();
            let _ = self.update_settings(|settings| {
                settings.scan_endpoints = endpoints;
                settings.scan_endpoints_protocol = Some(protocol.key().into());
            });
        }
        Ok(results)
    }

    /// Saves a manually chosen endpoint; it takes priority and
    /// disables auto-scan until cleared.
    pub fn save_manual_endpoint(
        &self,
        protocol: AetherProtocol,
        endpoint: &str,
        rtt_ms: f64,
    ) -> Result<Settings> {
        if !crate::aether::is_valid_endpoint(endpoint) {
            return Err(Error::Validation("invalid endpoint".into()));
        }
        self.update_settings(|settings| {
            settings.manual_endpoint = Some(endpoint.trim().to_owned());
            settings.manual_endpoint_protocol = Some(protocol.key().into());
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                settings.manual_endpoint_rtt_ms = Some(rtt_ms.max(0.0) as u64);
            }
        })
    }

    /// Clears the manual endpoint; auto-scan on connect resumes.
    pub fn clear_manual_endpoint(&self) -> Result<Settings> {
        self.update_settings(|settings| {
            settings.manual_endpoint = None;
            settings.manual_endpoint_protocol = None;
            settings.manual_endpoint_rtt_ms = None;
            settings.scan_endpoints = Vec::new();
            settings.scan_endpoints_protocol = None;
        })
    }

    /// Full internet-quality analysis (beta.14): DNS, TCP ping /
    /// jitter / loss, UDP DNS loss, common ports, and a real
    /// handshake scan of every Aether transport, ending in one
    /// actionable recommendation. Never touches a live tunnel —
    /// the caller must block it while connected (the UI does, with
    /// a clear warning), because measurements inside the tunnel
    /// would describe the tunnel, not the user's internet.
    pub async fn analyze_quality(&self) -> Result<crate::quality::QualityReport> {
        use crate::quality as q;
        self.push_progress("quality: measuring DNS…");
        let dns = q::dns_samples(3).await;
        let dns_ok: Vec<f64> = dns.iter().filter_map(|sample| *sample).collect();
        self.push_progress("quality: measuring TCP ping/jitter/loss (1.1.1.1:443)…");
        let tcp = q::tcp_samples("1.1.1.1", 443, 8).await;
        let tcp_ok: Vec<f64> = tcp.iter().filter_map(|sample| *sample).collect();
        self.push_progress("quality: measuring UDP (DNS to 1.1.1.1:53)…");
        let udp = q::udp_dns_samples(8).await;
        let udp_ok: Vec<f64> = udp.iter().filter_map(|sample| *sample).collect();
        self.push_progress("quality: checking common TCP ports…");
        let open_ports = q::open_tcp_ports(&[443, 80, 8443, 2053, 2083, 2096]).await;
        let mut protocols = Vec::new();
        for protocol in AetherProtocol::ALL {
            self.push_progress(&format!(
                "quality: scanning {} endpoints (real handshakes)…",
                protocol.label()
            ));
            let outcome = self
                .run_scan(protocol, AetherScanMode::Turbo, Duration::from_secs(40))
                .await;
            let item = match outcome {
                Ok(results) => {
                    let best = results.first();
                    q::ProtocolQuality {
                        protocol: protocol.key().into(),
                        label: protocol.label().into(),
                        answered: results.len(),
                        best_endpoint: best.map(|result| result.endpoint.clone()),
                        best_rtt_ms: best.map(|result| result.rtt_ms),
                        best_sni: best.and_then(|result| result.sni.clone()),
                        error: if results.is_empty() {
                            Some("no endpoint answered".into())
                        } else {
                            None
                        },
                    }
                }
                Err(error) => q::ProtocolQuality {
                    protocol: protocol.key().into(),
                    label: protocol.label().into(),
                    answered: 0,
                    best_endpoint: None,
                    best_rtt_ms: None,
                    best_sni: None,
                    error: Some(error.to_string()),
                },
            };
            self.push_progress(&format!(
                "quality: {} answered={} best_rtt={}",
                protocol.label(),
                item.answered,
                item.best_rtt_ms
                    .map_or_else(|| "-".into(), |rtt| format!("{rtt:.0}ms"))
            ));
            protocols.push(item);
        }
        let tcp_loss = q::loss_pct(tcp.len(), tcp_ok.len());
        let udp_loss = q::loss_pct(udp.len(), udp_ok.len());
        let (recommended_protocol, recommended_endpoint, recommended_rtt_ms, reason) =
            match q::recommend(&protocols, udp_loss) {
                Some((protocol, reason)) => {
                    let item = protocols
                        .iter()
                        .find(|item| item.protocol == protocol.key());
                    (
                        Some(protocol.key().to_owned()),
                        item.and_then(|item| item.best_endpoint.clone()),
                        item.and_then(|item| item.best_rtt_ms),
                        reason.to_owned(),
                    )
                }
                None => (None, None, None, "none".to_owned()),
            };
        Ok(q::QualityReport {
            dns_ms: q::median(&dns_ok),
            tcp_ping_ms: q::median(&tcp_ok),
            jitter_ms: q::jitter(&tcp_ok),
            tcp_loss_pct: tcp_loss,
            udp_ping_ms: q::median(&udp_ok),
            udp_loss_pct: udp_loss,
            open_ports,
            grade: q::grade(q::median(&tcp_ok), tcp_loss, q::jitter(&tcp_ok)).to_owned(),
            protocols,
            recommended_protocol,
            recommended_endpoint,
            recommended_rtt_ms,
            reason,
        })
    }

    /// Stored session hash, if any.
    #[must_use]
    pub fn stored_session(&self) -> Option<String> {
        self.paths.load_session().map(|s| s.to_string())
    }

    /// First login step.
    pub async fn request_auth_token(&self, username: &str, password: &str) -> Result<AuthToken> {
        self.api.request_auth_token(username, password).await
    }

    /// Second login step; stores only the session hash (DPAPI on Windows).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session(
        &self,
        username: &str,
        password: &str,
        secure_token: Option<&str>,
        captcha_solution: Option<i64>,
        trail_x: Option<&[i64]>,
        trail_y: Option<&[i64]>,
        two_factor: Option<&str>,
    ) -> Result<SessionInfo> {
        let session = self
            .api
            .create_session(
                username,
                password,
                secure_token,
                captcha_solution,
                trail_x,
                trail_y,
                two_factor,
            )
            .await?;
        self.paths.save_session(&session.auth_hash)?;
        Ok(session)
    }

    /// Refreshes the stored session and loads the server list.
    pub async fn load_servers(&self) -> Result<(SessionInfo, Vec<DataCenter>)> {
        let hash = self
            .stored_session()
            .ok_or_else(|| Error::Validation("not signed in".into()))?;
        let session = self.api.get_session(&hash).await?;
        let servers = self.api.get_server_list(&session).await?;
        Ok((session, servers))
    }

    /// Pings the first two hosts of every data center; returns best ms by id.
    pub async fn ping_all(&self, servers: &[DataCenter]) -> HashMap<i64, Option<u32>> {
        let mut hostnames: Vec<String> = Vec::new();
        let mut owners: Vec<i64> = Vec::new();
        for server in servers {
            for host in server.hosts.iter().take(2) {
                hostnames.push(host.hostname.clone());
                owners.push(server.id);
            }
        }
        let results = crate::ping::ping_many(hostnames).await;
        let mut best: HashMap<i64, Option<u32>> = HashMap::new();
        for (owner, result) in owners.into_iter().zip(results) {
            let entry = best.entry(owner).or_insert(None);
            *entry = match (*entry, result) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, other) => other,
            };
        }
        best
    }

    fn helper_snapshot(&self) -> Option<Arc<HelperClient>> {
        match self.core.helper.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn clear_helper_if_same(&self, client: &Arc<HelperClient>) {
        let mut guard = match self.core.helper.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, client)) {
            *guard = None;
        }
    }

    fn ensure_helper_blocking(&self) -> Result<Arc<HelperClient>> {
        let _launch_guard = match self.core.launch_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = self.helper_snapshot() {
            if existing.is_running() {
                return Ok(existing);
            }
            self.clear_helper_if_same(&existing);
        }
        let client = Arc::new(crate::platform::launch_helper()?);
        {
            let mut guard = match self.core.helper.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(Arc::clone(&client));
        }
        Ok(client)
    }

    fn send_helper_request(
        client: &HelperClient,
        request: &HelperRequest,
        timeout: Duration,
    ) -> Result<HelperStatus> {
        match client.request_with_timeout(request, timeout)? {
            HelperResponse::Ok { status } => Ok(status),
            HelperResponse::Error { message } => Err(Error::Helper(message)),
        }
    }

    /// Starts connecting to a data center. Returns as soon as the helper
    /// accepts the job (in `Connecting` state) so the UI is never blocked;
    /// `status()` polling reports `Connected` or `Failed`.
    pub async fn connect(&self, server: DataCenter) -> Result<HelperStatus> {
        let epoch = self.core.connect_epoch.load(Ordering::SeqCst);
        let hash = self
            .stored_session()
            .ok_or_else(|| Error::Validation("not signed in".into()))?;
        let settings = self.settings();
        let label = format!("{} — {}", server.country_name, server.display_name());

        let hostnames = server.hostnames();
        let ping_fut = {
            let hostnames = hostnames.clone();
            async move {
                tokio::time::timeout(
                    Duration::from_millis(3500),
                    crate::ping::ping_many(hostnames.clone()),
                )
                .await
                .unwrap_or_else(|_| vec![None; hostnames.len()])
            }
        };
        let (creds, pings) = tokio::join!(self.api.get_credentials(&hash), ping_fut);
        let creds = creds?;

        if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
            return Ok(disconnected_status());
        }

        let hostnames = crate::ping::order_hosts_by_ping(hostnames, &pings);
        // Combined mode (default): Aether through the pinned
        // Windscribe proxy for UDP, automatic TCP-only fallback in
        // the helper. Off: exact beta.9 Windscribe-only behaviour.
        let plan = if settings.windscribe_combined {
            ConnectPlan::Combined { hostnames, creds }
        } else {
            ConnectPlan::Windscribe { hostnames, creds }
        };
        let status = self.send_plan(plan, label, epoch).await?;

        let _ = self.update_settings(|settings| {
            settings.last_server_id = Some(server.id);
            settings.recent.retain(|id| *id != server.id);
            settings.recent.insert(0, server.id);
            settings.recent.truncate(10);
        });
        Ok(status)
    }

    /// Direct Aether connect (default tab, no account): auto-scan
    /// when no manual endpoint is saved, manual priority otherwise,
    /// then the smart/strong attempt ladder in the helper.
    pub async fn connect_aether(&self, server: Option<DataCenter>) -> Result<HelperStatus> {
        let epoch = self.core.connect_epoch.load(Ordering::SeqCst);
        let settings = self.settings();
        let protocol = AetherProtocol::from_key(&settings.aether_protocol);
        let manual = settings.manual_endpoint_for(protocol);

        let mut scanned: Vec<String> = Vec::new();
        let mut scanned_with_sni: Vec<(String, Option<String>)> = Vec::new();
        if should_auto_scan(manual.as_deref()) {
            self.push_progress(&format!(
                "auto-scan: finding the best {} endpoint…",
                protocol.label()
            ));
            match self
                .run_scan(
                    protocol,
                    AetherScanMode::Turbo,
                    crate::aether::AUTO_SCAN_TIMEOUT,
                )
                .await
            {
                Ok(results) => {
                    scanned = results
                        .iter()
                        .map(|result| result.endpoint.clone())
                        .collect();
                    scanned_with_sni = results
                        .iter()
                        .map(|result| (result.endpoint.clone(), result.sni.clone()))
                        .collect();
                    if let Some(best) = results.first() {
                        self.push_progress(&format!(
                            "auto-scan: best endpoint {} ({:.0} ms)",
                            best.endpoint, best.rtt_ms
                        ));
                    } else {
                        self.push_progress(
                            "auto-scan found no endpoint; the core will pick by itself",
                        );
                    }
                }
                Err(error) if error.is_cancelled() => {
                    return Ok(disconnected_status());
                }
                Err(error) => {
                    self.push_progress(&format!(
                        "auto-scan failed ({error}); the core will pick by itself"
                    ));
                }
            }
            if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
                return Ok(disconnected_status());
            }
        } else if let Some(endpoint) = &manual {
            self.push_progress(&format!(
                "manual endpoint {endpoint} has priority; no auto-scan"
            ));
        }

        let settings = self.settings();
        let current_endpoint = manual.clone().or_else(|| scanned.first().cloned());
        let strong = protocol == AetherProtocol::Wireguard && settings.wg_strong;
        let ladder: Vec<Attempt> = if strong {
            let mut endpoints = settings.endpoints_for(protocol);
            for endpoint in &scanned {
                if !endpoints.contains(endpoint) {
                    endpoints.push(endpoint.clone());
                }
            }
            endpoints.truncate(8);
            build_wg_strong_attempts(&endpoints)
        } else if let Some(endpoint) = &manual {
            // Manual endpoint is a pin: combos rotate, endpoint never.
            build_smart_attempts_multi(protocol, &[(endpoint.clone(), None)])
        } else {
            // beta.14: rotate the scanned endpoints (with their
            // proven SNI) so one dead best gateway cannot sink the
            // whole ladder (MASQUE HTTP/2 never-connecting bug).
            build_smart_attempts_multi(protocol, &scanned_with_sni)
        };
        let winner_key = format!("win|{}", protocol.key());
        let winner = settings.smart_winner(&winner_key);
        let attempts = order_attempts_with_winner(
            ladder,
            winner.as_ref(),
            current_endpoint.as_deref(),
            manual.as_deref(),
            protocol,
        );
        // Reverse chain (Aether tab button, signed-in only): Aether
        // first, then the selected Windscribe server on top.
        if settings.aether_windscribe_combined {
            let server = server.ok_or_else(|| {
                Error::Validation(
                    "reverse chain needs a signed-in Windscribe account and a selected server"
                        .into(),
                )
            })?;
            let hash = self
                .stored_session()
                .ok_or_else(|| Error::Validation("not signed in".into()))?;
            // beta.12: NOTHING Windscribe-shaped touches the raw
            // network before Aether is up. beta.11 fetched proxy
            // credentials and pinged every host directly first, so
            // a filtered API/DNS meant Aether itself never started
            // and the reverse chain looked dead while Aether alone
            // connected fine. The helper fetches credentials and
            // probes hosts THROUGH Aether after leg 1 proves WARP.
            let hostnames = server.hostnames();
            if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
                return Ok(disconnected_status());
            }
            let label = format!(
                "Aether {} → Windscribe {} — {}",
                protocol.label(),
                server.country_name,
                server.display_name()
            );
            let status = self
                .send_plan(
                    ConnectPlan::Reverse {
                        protocol,
                        attempts,
                        strong_wireguard: strong,
                        hostnames,
                        session_hash: hash,
                    },
                    label,
                    epoch,
                )
                .await?;
            let _ = self.update_settings(|settings| {
                settings.last_server_id = Some(server.id);
                settings.recent.retain(|id| *id != server.id);
                settings.recent.insert(0, server.id);
                settings.recent.truncate(10);
            });
            return Ok(status);
        }
        let label = format!("Aether · {}", protocol.label());
        self.send_plan(
            ConnectPlan::Aether {
                protocol,
                attempts,
                strong_wireguard: strong,
            },
            label,
            epoch,
        )
        .await
    }

    /// Launches the elevated helper (UAC) and sends one connect plan,
    /// honouring cancellation at every step.
    async fn send_plan(
        &self,
        plan: ConnectPlan,
        label: String,
        epoch: u64,
    ) -> Result<HelperStatus> {
        let settings = self.settings();
        let service = self.clone();
        let client = tokio::task::spawn_blocking(move || service.ensure_helper_blocking())
            .await
            .map_err(|e| Error::Helper(format!("helper launch task failed: {e}")))??;

        // Cancelled while the UAC prompt / helper startup was showing?
        if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
            let _ = tokio::task::spawn_blocking(move || {
                let _ =
                    client.request_with_timeout(&HelperRequest::Disconnect, Duration::from_secs(3));
            })
            .await;
            return Ok(disconnected_status());
        }

        let request = HelperRequest::Connect {
            plan,
            allow_lan: settings.allow_lan,
            kill_switch: settings.kill_switch,
            label,
        };
        let _action_guard = self.core.action_lock.lock().await;
        if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
            return Ok(disconnected_status());
        }
        tokio::task::spawn_blocking(move || {
            Self::send_helper_request(client.as_ref(), &request, Duration::from_secs(5))
        })
        .await
        .map_err(|e| Error::Helper(format!("helper task failed: {e}")))?
    }

    /// Disconnects the tunnel and removes kill-switch rules. Guaranteed:
    /// if the helper fails to answer within 4s, the helper process is
    /// terminated, which closes its Job Object (killing sing-box) and its
    /// dynamic WFP session (removing kill-switch filters).
    pub async fn disconnect(&self) -> Result<HelperStatus> {
        self.core.connect_epoch.fetch_add(1, Ordering::SeqCst);
        self.cancel_scan();
        let Some(client) = self.helper_snapshot() else {
            return Ok(disconnected_status());
        };
        let result = {
            let _action_guard = self.core.action_lock.lock().await;
            let service = self.clone();
            let client_for_stop = Arc::clone(&client);
            tokio::task::spawn_blocking(move || {
                let res = Self::send_helper_request(
                    client_for_stop.as_ref(),
                    &HelperRequest::Disconnect,
                    Duration::from_secs(4),
                );
                if res.is_err() {
                    if client_for_stop.is_running() {
                        client_for_stop.terminate_process();
                    }
                    service.clear_helper_if_same(&client_for_stop);
                }
                res
            })
            .await
        };

        match result {
            Ok(Ok(status)) => Ok(status),
            _ => Ok(disconnected_status()),
        }
    }

    /// Current helper status without launching the helper. Never overlaps
    /// unboundedly: each probe has a 2.5s hard timeout and runs off-thread.
    pub async fn status(&self) -> Option<HelperStatus> {
        let client = self.helper_snapshot()?;
        let service = self.clone();
        tokio::task::spawn_blocking(move || {
            if !client.is_running() {
                service.clear_helper_if_same(&client);
                return Some(HelperStatus {
                    state: ConnectionState::Failed {
                        message: "tunnel background service stopped".into(),
                    },
                    label: None,
                    kill_switch_active: false,
                    restarts: 0,
                    log: Vec::new(),
                    winner: None,
                    winner_protocol: None,
                    exit_kind: None,
                });
            }
            Self::send_helper_request(
                client.as_ref(),
                &HelperRequest::Status,
                Duration::from_millis(2500),
            )
            .ok()
        })
        .await
        .ok()
        .flatten()
        .inspect(|status| {
            // Persist the smart-engine winning combo for the next
            // connect on this network/protocol.
            if let (Some(winner), Some(protocol)) = (&status.winner, status.winner_protocol) {
                let key = format!("win|{}", protocol.key());
                let current = self.settings();
                if current.smart_winner(&key).as_ref() != Some(winner) {
                    let winner = winner.clone();
                    let _ = self.update_settings(|settings| {
                        settings.save_smart_winner(&key, &winner);
                    });
                }
            }
        })
    }

    /// Stops the tunnel and shuts down the elevated helper. Safe to await
    /// before closing the UI window.
    pub async fn shutdown(&self) {
        self.core.connect_epoch.fetch_add(1, Ordering::SeqCst);
        let _ = self.disconnect().await;
        let client = {
            let mut guard = match self.core.helper.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.take()
        };
        if let Some(client) = client {
            let _ = tokio::task::spawn_blocking(move || cleanup_helper_client(&client)).await;
        }
    }

    /// Signs out locally and server-side; local state is cleared even if the
    /// server call fails, and that failure is ignored for sign-out success.
    pub async fn sign_out(&self) -> Result<()> {
        let _ = self.disconnect().await;
        let hash = self.stored_session();
        self.paths.clear_session()?;
        if let Some(hash) = hash {
            let _ = self.api.delete_session(&hash).await;
        }
        Ok(())
    }

    /// Writes a redacted diagnostics file and returns its path.
    pub fn export_diagnostics(&self, ui_log: &[String]) -> Result<String> {
        let mut lines: Vec<String> = vec![
            format!("Badban {}", crate::VERSION),
            format!("sing-box {}", crate::ipc::SING_BOX_VERSION),
            format!(
                "aether {} (separate AGPL-3.0 process)",
                crate::aether::AETHER_VERSION
            ),
            String::new(),
            "== UI log ==".into(),
        ];
        lines.extend(ui_log.iter().map(|line| redact_line(line, &[])));
        let data_dir = crate::platform::protected_data_dir()?;
        let helper_log_path = data_dir.join("helper.log");
        if let Ok(text) = std::fs::read_to_string(&helper_log_path) {
            lines.push(String::new());
            lines.push("== helper log (tail) ==".into());
            let tail: Vec<&str> = text.lines().rev().take(80).collect();
            for line in tail.iter().rev() {
                lines.push(redact_line(line, &[]));
            }
        }
        let engine_log = data_dir.join("engine.log");
        if let Ok(text) = std::fs::read_to_string(&engine_log) {
            lines.push(String::new());
            lines.push("== engine log (tail) ==".into());
            let tail: Vec<&str> = text.lines().rev().take(200).collect();
            for line in tail.iter().rev() {
                lines.push(redact_line(line, &[]));
            }
        }
        let path = self.paths.data_dir.join("windbro-diagnostics.txt");
        std::fs::write(&path, lines.join("\n")).map_err(|e| Error::io("write diagnostics", e))?;
        Ok(path.to_string_lossy().into_owned())
    }
}
