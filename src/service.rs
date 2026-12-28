//! Application service layer between the UI and the API/helper.

use crate::api::WindscribeApi;
use crate::error::{Error, Result};
use crate::ipc::{HelperRequest, HelperResponse, HelperStatus};
use crate::models::{AuthToken, DataCenter, SessionInfo};
use crate::platform::HelperClient;
use crate::redact::redact_line;
use crate::state::ConnectionState;
use crate::storage::{AppPaths, Settings};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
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

        // Cancelled while fetching credentials or pinging?
        if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
            return Ok(disconnected_status());
        }

        let hostnames = crate::ping::order_hosts_by_ping(hostnames, &pings);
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
            hostnames,
            creds,
            allow_lan: settings.allow_lan,
            kill_switch: settings.kill_switch,
            label,
        };
        let status = {
            let _action_guard = self.core.action_lock.lock().await;
            if self.core.connect_epoch.load(Ordering::SeqCst) != epoch {
                return Ok(disconnected_status());
            }
            tokio::task::spawn_blocking(move || {
                Self::send_helper_request(client.as_ref(), &request, Duration::from_secs(5))
            })
            .await
            .map_err(|e| Error::Helper(format!("helper task failed: {e}")))??
        };

        let _ = self.update_settings(|settings| {
            settings.last_server_id = Some(server.id);
            settings.recent.retain(|id| *id != server.id);
            settings.recent.insert(0, server.id);
            settings.recent.truncate(10);
        });
        Ok(status)
    }

    /// Disconnects the tunnel and removes kill-switch rules. Guaranteed:
    /// if the helper fails to answer within 4s, the helper process is
    /// terminated, which closes its Job Object (killing sing-box) and its
    /// dynamic WFP session (removing kill-switch filters).
    pub async fn disconnect(&self) -> Result<HelperStatus> {
        self.core.connect_epoch.fetch_add(1, Ordering::SeqCst);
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
