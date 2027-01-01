//! UI ↔ elevated-helper protocol over a named pipe.
//!
//! The helper re-validates everything it receives; the UI is not trusted
//! just because it connected.

use crate::aether::{AetherProtocol, Attempt};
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

/// How the helper should establish the tunnel (beta.10).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ConnectPlan {
    /// Direct Aether (default tab): the attempt ladder is tried in
    /// order; exactly the selected protocol connects.
    Aether {
        /// Selected protocol.
        protocol: AetherProtocol,
        /// Smart/strong attempt ladder, winner first.
        attempts: Vec<Attempt>,
        /// Strong WireGuard chain (shorter per-attempt deadlines).
        strong_wireguard: bool,
    },
    /// Windscribe HTTPS proxy only (TCP, exact beta.9 behaviour).
    Windscribe {
        /// Allowlisted proxy hostnames, best first.
        hostnames: Vec<String>,
        /// Proxy credentials fetched by the UI from the API.
        creds: ProxyCreds,
    },
    /// Combined: Aether MASQUE HTTP/2 through the local CONNECT
    /// bridge to the pinned Windscribe proxy, then WARP (UDP). On
    /// Aether failure the helper falls back to TCP-only Windscribe
    /// on the same pinned host and says so in the log/label.
    Combined {
        /// Allowlisted proxy hostnames, best first.
        hostnames: Vec<String>,
        /// Proxy credentials fetched by the UI from the API.
        creds: ProxyCreds,
    },
    /// Reverse chain (Aether tab, signed-in account only): Aether
    /// connects first with the selected protocol, then the pinned
    /// Windscribe HTTPS proxy rides on top of it through the Aether
    /// SOCKS5. Final exit is Windscribe; UDP is rejected because
    /// the last leg is the TCP-only HTTPS proxy.
    Reverse {
        /// Selected Aether protocol.
        protocol: AetherProtocol,
        /// Smart/strong attempt ladder, winner first.
        attempts: Vec<Attempt>,
        /// Strong WireGuard chain.
        strong_wireguard: bool,
        /// Allowlisted proxy hostnames of the selected server.
        hostnames: Vec<String>,
        /// Session hash only (beta.12): the helper fetches proxy
        /// credentials through Aether AFTER leg 1 is up, never on
        /// the raw network before Aether starts.
        session_hash: String,
    },
}

/// Requests the UI may send to the helper.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperRequest {
    /// Start (or switch) the tunnel.
    Connect {
        /// Establishment plan.
        plan: ConnectPlan,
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
    /// Recent redacted progress lines (scan/attempts), oldest first.
    #[serde(default)]
    pub log: Vec<String>,
    /// Winning smart-engine combo, once an Aether attempt succeeded.
    #[serde(default)]
    pub winner: Option<Attempt>,
    /// Protocol of the winning attempt.
    #[serde(default)]
    pub winner_protocol: Option<AetherProtocol>,
    /// Exit kind: `warp`, `windscribe` or `windscribe_tcp_fallback`.
    #[serde(default)]
    pub exit_kind: Option<String>,
}

/// Responses from the helper.
#[allow(clippy::large_enum_variant)] // IPC value, sent once per request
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
