//! Local persistence: DPAPI-protected session on Windows, plain settings.
//!
//! Only the session hash is stored, encrypted with Windows DPAPI for the
//! current user. The account password, 2FA code and proxy credentials are
//! never written to disk.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// User settings (no secrets). New fields carry `serde(default)` so a
/// beta.9 settings file upgrades in place without losing the session,
/// favorites or server choice.
#[allow(clippy::struct_excessive_bools)] // plain persisted user toggles
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// UI language: `fa` or `en`.
    pub language: String,
    /// Whether private/LAN destinations bypass the tunnel.
    pub allow_lan: bool,
    /// Whether the kill switch is requested.
    pub kill_switch: bool,
    /// Favorite data-center ids.
    pub favorites: Vec<i64>,
    /// Recently used data-center ids, most recent first.
    pub recent: Vec<i64>,
    /// Last selected data-center id.
    pub last_server_id: Option<i64>,
    /// Active tab: `aether` (default) or `windscribe`.
    pub active_tab: String,
    /// Selected Aether protocol key (see `aether::AetherProtocol`).
    pub aether_protocol: String,
    /// Selected endpoint scan mode key.
    pub aether_scan_mode: String,
    /// Manually saved endpoint (`ip:port`); takes priority and
    /// disables auto-scan until cleared.
    pub manual_endpoint: Option<String>,
    /// Protocol the manual endpoint was scanned for.
    pub manual_endpoint_protocol: Option<String>,
    /// Manual endpoint handshake RTT in milliseconds.
    pub manual_endpoint_rtt_ms: Option<u64>,
    /// Last scan result list (fastest first), tagged by protocol.
    /// Kept separate from the manual endpoint so an auto-scan list
    /// never turns into a manual endpoint.
    pub scan_endpoints: Vec<String>,
    /// Protocol the scan list belongs to.
    pub scan_endpoints_protocol: Option<String>,
    /// Strong WireGuard attempt chain. Default on.
    pub wg_strong: bool,
    /// Combined Windscribe+Aether mode for UDP. Default on, with
    /// automatic fallback to TCP-only Windscribe.
    pub windscribe_combined: bool,
    /// Reverse chain in the Aether tab: Aether first, then the
    /// Windscribe proxy on top (final exit Windscribe). Only shown
    /// after a Windscribe account is signed in. Default off.
    pub aether_windscribe_combined: bool,
    /// Smart-engine winning combos, `network|protocol=encoded` lines.
    pub smart_winners: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: "fa".into(),
            allow_lan: true,
            kill_switch: true,
            favorites: Vec::new(),
            recent: Vec::new(),
            last_server_id: None,
            active_tab: "aether".into(),
            aether_protocol: "masque_h2".into(),
            aether_scan_mode: "turbo".into(),
            manual_endpoint: None,
            manual_endpoint_protocol: None,
            manual_endpoint_rtt_ms: None,
            scan_endpoints: Vec::new(),
            scan_endpoints_protocol: None,
            wg_strong: true,
            windscribe_combined: true,
            aether_windscribe_combined: false,
            smart_winners: Vec::new(),
        }
    }
}

impl Settings {
    /// Manual endpoint for `protocol`, when one is saved for it.
    #[must_use]
    pub fn manual_endpoint_for(&self, protocol: crate::aether::AetherProtocol) -> Option<String> {
        if self.manual_endpoint_protocol.as_deref() == Some(protocol.key()) {
            self.manual_endpoint
                .clone()
                .filter(|endpoint| crate::aether::is_valid_endpoint(endpoint))
        } else {
            None
        }
    }

    /// Saved endpoints for rotation: manual first, then the scan
    /// list for the same protocol, deduplicated, capped at 8.
    #[must_use]
    pub fn endpoints_for(&self, protocol: crate::aether::AetherProtocol) -> Vec<String> {
        let mut merged: Vec<String> = Vec::new();
        if let Some(manual) = self.manual_endpoint_for(protocol) {
            merged.push(manual);
        }
        if self.scan_endpoints_protocol.as_deref() == Some(protocol.key()) {
            for endpoint in &self.scan_endpoints {
                let endpoint = endpoint.trim().to_owned();
                if crate::aether::is_valid_endpoint(&endpoint) && !merged.contains(&endpoint) {
                    merged.push(endpoint);
                }
            }
        }
        merged.truncate(8);
        merged
    }

    /// Smart-engine winner for a network+protocol key.
    #[must_use]
    pub fn smart_winner(&self, key: &str) -> Option<crate::aether::Attempt> {
        self.smart_winners.iter().find_map(|line| {
            let (line_key, encoded) = line.split_once('=')?;
            (line_key == key)
                .then(|| crate::aether::decode_winner(encoded))
                .flatten()
        })
    }

    /// Saves the smart-engine winner, keeping the map bounded.
    pub fn save_smart_winner(&mut self, key: &str, attempt: &crate::aether::Attempt) {
        let prefix = format!("{key}=");
        self.smart_winners.retain(|line| !line.starts_with(&prefix));
        self.smart_winners
            .push(format!("{key}={}", crate::aether::encode_winner(attempt)));
        if self.smart_winners.len() > 24 {
            let extra = self.smart_winners.len() - 24;
            self.smart_winners.drain(..extra);
        }
    }
}

/// Application data locations.
#[derive(Clone, Debug)]
pub struct AppPaths {
    /// Per-user config directory.
    pub config_dir: PathBuf,
    /// Per-user data directory.
    pub data_dir: PathBuf,
}

impl AppPaths {
    /// Resolves platform directories, creating them if needed.
    pub fn discover() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("app", "WindBro", "WindBro")
            .ok_or_else(|| Error::Storage("could not resolve user directories".into()))?;
        let paths = Self {
            config_dir: dirs.config_dir().to_path_buf(),
            data_dir: dirs.data_dir().to_path_buf(),
        };
        std::fs::create_dir_all(&paths.config_dir)
            .map_err(|e| Error::io("create config directory", e))?;
        std::fs::create_dir_all(&paths.data_dir)
            .map_err(|e| Error::io("create data directory", e))?;
        Ok(paths)
    }

    fn session_file(&self) -> PathBuf {
        self.data_dir.join("session.bin")
    }

    fn settings_file(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    /// Loads settings, falling back to defaults on any problem.
    #[must_use]
    pub fn load_settings(&self) -> Settings {
        let Ok(text) = std::fs::read_to_string(self.settings_file()) else {
            return Settings::default();
        };
        if text.len() > 64 * 1024 {
            return Settings::default();
        }
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// Saves settings atomically (write-then-rename).
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        let text = serde_json::to_string_pretty(settings)
            .map_err(|e| Error::json("serialize settings", e))?;
        let tmp = self.config_dir.join("settings.json.tmp");
        std::fs::write(&tmp, text).map_err(|e| Error::io("write settings", e))?;
        std::fs::rename(&tmp, self.settings_file())
            .map_err(|e| Error::io("replace settings", e))?;
        Ok(())
    }

    /// Stores the session hash, DPAPI-encrypted on Windows.
    pub fn save_session(&self, auth_hash: &str) -> Result<()> {
        let protected = crate::platform::protect_secret(auth_hash.as_bytes())?;
        std::fs::write(self.session_file(), protected)
            .map_err(|e| Error::io("write session", e))?;
        Ok(())
    }

    /// Loads the session hash, if one is stored and decryptable.
    #[must_use]
    pub fn load_session(&self) -> Option<Zeroizing<String>> {
        let protected = std::fs::read(self.session_file()).ok()?;
        if protected.len() > 8192 {
            return None;
        }
        let plain = crate::platform::unprotect_secret(&protected).ok()?;
        let text = String::from_utf8(plain).ok()?;
        if text.is_empty() || text.len() > 4096 || !text.bytes().all(|b| (33..=126).contains(&b)) {
            return None;
        }
        Some(Zeroizing::new(text))
    }

    /// Deletes the stored session.
    pub fn clear_session(&self) -> Result<()> {
        match std::fs::remove_file(self.session_file()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io("delete session", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip() {
        let dir = std::env::temp_dir().join(format!("windbro-test-{}", std::process::id()));
        let paths = AppPaths {
            config_dir: dir.clone(),
            data_dir: dir.clone(),
        };
        std::fs::create_dir_all(&dir).expect("mkdir");
        let settings = Settings {
            language: "en".into(),
            favorites: vec![3, 7],
            ..Settings::default()
        };
        paths.save_settings(&settings).expect("save");
        assert_eq!(paths.load_settings(), settings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn beta9_settings_upgrade_with_aether_defaults() {
        let old = r#"{"language":"fa","allow_lan":true,"kill_switch":true,
            "favorites":[3],"recent":[3],"last_server_id":3}"#;
        let settings: Settings = serde_json::from_str(old).expect("old settings parse");
        assert_eq!(settings.active_tab, "aether");
        assert_eq!(settings.aether_protocol, "masque_h2");
        assert!(settings.wg_strong);
        assert!(settings.windscribe_combined);
        assert_eq!(settings.last_server_id, Some(3));
        assert_eq!(settings.favorites, vec![3]);
    }

    #[test]
    fn manual_endpoint_priority_and_clear_returns_to_auto() {
        let mut settings = Settings::default();
        assert!(crate::aether::should_auto_scan(
            settings
                .manual_endpoint_for(crate::aether::AetherProtocol::MasqueH2)
                .as_deref()
        ));
        settings.manual_endpoint = Some("162.159.192.1:443".into());
        settings.manual_endpoint_protocol = Some("masque_h2".into());
        settings.scan_endpoints = vec!["188.114.96.1:443".into()];
        settings.scan_endpoints_protocol = Some("masque_h2".into());
        assert!(!crate::aether::should_auto_scan(
            settings
                .manual_endpoint_for(crate::aether::AetherProtocol::MasqueH2)
                .as_deref()
        ));
        // A MASQUE endpoint is never pinned for WireGuard.
        assert_eq!(
            settings.manual_endpoint_for(crate::aether::AetherProtocol::Wireguard),
            None
        );
        assert_eq!(
            settings.endpoints_for(crate::aether::AetherProtocol::MasqueH2),
            vec!["162.159.192.1:443", "188.114.96.1:443"]
        );
        settings.manual_endpoint = None;
        settings.manual_endpoint_protocol = None;
        assert!(crate::aether::should_auto_scan(
            settings
                .manual_endpoint_for(crate::aether::AetherProtocol::MasqueH2)
                .as_deref()
        ));
    }
}
