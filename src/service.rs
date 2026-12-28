//! Application service layer between the UI and the API/helper.

use crate::api::WindscribeApi;
use crate::error::{Error, Result};
use crate::ipc::{HelperRequest, HelperResponse, HelperStatus};
use crate::models::{AuthToken, DataCenter, SessionInfo};
use crate::platform::HelperClient;
use crate::redact::redact_line;
use crate::storage::{AppPaths, Settings};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Shared application service.
#[derive(Clone)]
pub struct Service {
    api: WindscribeApi,
    paths: AppPaths,
    settings: Arc<Mutex<Settings>>,
    helper: Arc<Mutex<Option<HelperClient>>>,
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
            helper: Arc::new(Mutex::new(None)),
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

    fn helper_request(&self, request: &HelperRequest) -> Result<HelperStatus> {
        let mut guard = match self.helper.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.is_none() {
            *guard = Some(crate::platform::launch_helper()?);
        }
        let client = guard
            .as_ref()
            .ok_or_else(|| Error::Helper("helper client missing".into()))?;
        match client.request(request)? {
            HelperResponse::Ok { status } => Ok(status),
            HelperResponse::Error { message } => Err(Error::Helper(message)),
        }
    }

    /// Connects to a data center through the elevated helper.
    pub async fn connect(&self, server: DataCenter) -> Result<HelperStatus> {
        let hash = self
            .stored_session()
            .ok_or_else(|| Error::Validation("not signed in".into()))?;
        let settings = self.settings();
        let label = format!("{} — {}", server.country_name, server.display_name());
        // Pick the session's single fixed host by a real TLS-handshake
        // ping BEFORE connecting. There is no urltest in the engine
        // config, so this host (and the exit IP) stays fixed for the
        // whole session; the remaining hosts are only fallbacks while
        // the connection is being established. The app's own traffic
        // bypasses the tunnel (process_path rule), so these pings are
        // direct even when switching servers while connected. Pings run
        // concurrently with the credentials fetch so host selection adds
        // no serial delay to the click.
        let hostnames = server.hostnames();
        let (creds, pings) = tokio::join!(
            self.api.get_credentials(&hash),
            crate::ping::ping_many(hostnames.clone())
        );
        let creds = creds?;
        let hostnames = crate::ping::order_hosts_by_ping(hostnames, &pings);
        let request = HelperRequest::Connect {
            hostnames,
            creds,
            allow_lan: settings.allow_lan,
            kill_switch: settings.kill_switch,
            label,
        };
        let service = self.clone();
        let status = tokio::task::spawn_blocking(move || service.helper_request(&request))
            .await
            .map_err(|e| Error::Helper(format!("helper task failed: {e}")))??;
        let _ = self.update_settings(|settings| {
            settings.last_server_id = Some(server.id);
            settings.recent.retain(|id| *id != server.id);
            settings.recent.insert(0, server.id);
            settings.recent.truncate(10);
        });
        Ok(status)
    }

    /// Disconnects the tunnel.
    pub async fn disconnect(&self) -> Result<HelperStatus> {
        // Never launch (and UAC-prompt for) a helper just to disconnect.
        let has_helper = match self.helper.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        };
        if !has_helper {
            return Ok(HelperStatus {
                state: crate::state::ConnectionState::Disconnected,
                label: None,
                kill_switch_active: false,
                restarts: 0,
            });
        }
        let service = self.clone();
        tokio::task::spawn_blocking(move || service.helper_request(&HelperRequest::Disconnect))
            .await
            .map_err(|e| Error::Helper(format!("helper task failed: {e}")))?
    }

    /// Current helper status, without launching the helper.
    pub async fn status(&self) -> Option<HelperStatus> {
        let has_helper = match self.helper.lock() {
            Ok(guard) => guard.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        };
        if !has_helper {
            return None;
        }
        let service = self.clone();
        tokio::task::spawn_blocking(move || service.helper_request(&HelperRequest::Status))
            .await
            .ok()
            .and_then(std::result::Result::ok)
    }

    /// Signs out locally and server-side; local state is cleared even if the
    /// server call fails, and that failure is reported.
    pub async fn sign_out(&self) -> Result<()> {
        let _ = self.disconnect().await;
        let hash = self.stored_session();
        self.paths.clear_session()?;
        if let Some(hash) = hash {
            self.api.delete_session(&hash).await?;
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
        let engine_log = crate::platform::protected_data_dir()?.join("engine.log");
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
