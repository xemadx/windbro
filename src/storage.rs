//! Local persistence: DPAPI-protected session on Windows, plain settings.
//!
//! Only the session hash is stored, encrypted with Windows DPAPI for the
//! current user. The account password, 2FA code and proxy credentials are
//! never written to disk.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// User settings (no secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}
