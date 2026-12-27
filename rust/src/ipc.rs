//! UI ↔ elevated-helper protocol over a named pipe.
//!
//! The helper re-validates everything it receives; the UI is not trusted
//! just because it connected.

use crate::models::ProxyCreds;
use crate::state::ConnectionState;
use serde::{Deserialize, Serialize};

/// sing-box version bundled with this build.
pub const SING_BOX_VERSION: &str = "1.14.11";
/// SHA-256 of the official `sing-box-1.14.11-windows-amd64.zip` asset.
pub const SING_BOX_ZIP_SHA256: &str =
    "8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405";
/// SHA-256 of the bundled `sing-box.exe`.
pub const SING_BOX_EXE_SHA256: &str =
    "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6";
/// SHA-256 of the bundled `libcronet.dll`.
pub const LIBCRONET_SHA256: &str =
    "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2";
/// Wintun version bundled with this build.
pub const WINTUN_VERSION: &str = "0.14.1";
/// SHA-256 of the official `wintun-0.14.1.zip`.
pub const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
/// SHA-256 of the bundled amd64 `wintun.dll`.
pub const WINTUN_DLL_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

/// Requests the UI may send to the helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperRequest {
    /// Start (or switch) the tunnel.
    Connect {
        /// Allowlisted proxy hostnames, best first.
        hostnames: Vec<String>,
        /// Proxy credentials fetched by the UI from the API.
        creds: ProxyCreds,
        /// Whether LAN/private destinations bypass the tunnel.
        allow_lan: bool,
        /// Whether the kill switch is requested.
        kill_switch: bool,
        /// Human label for logs/status.
        label: String,
    },
    /// Stop the tunnel and remove kill-switch rules.
    Disconnect,
    /// Report current status.
    Status,
    /// Stop the tunnel and exit the helper.
    Shutdown,
}

/// Helper status snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelperStatus {
    /// Connection state.
    pub state: ConnectionState,
    /// Label of the current target, when connected/connecting.
    pub label: Option<String>,
    /// Whether kill-switch rules are currently applied.
    pub kill_switch_active: bool,
    /// Engine restart count since connect.
    pub restarts: u32,
}

/// Responses from the helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperResponse {
    /// Request accepted; carries the new status.
    Ok {
        /// Current status.
        status: HelperStatus,
    },
    /// Request rejected or failed; message is already redacted.
    Error {
        /// User-facing message.
        message: String,
    },
}
