//! Aether policy: protocols, endpoint scanner parsing, strong
//! WireGuard and the smart obfuscation engine (beta.10, ported from
//! Badban Android beta.16 behaviour).
//!
//! Aether itself is the UNMODIFIED official binary (CluvexStudio/Aether
//! v2.5.0, AGPL-3.0), shipped next to Badban as `engine/aether.exe` and
//! always run as a separate process; no Aether code is linked into
//! Badban. `--tls-verify` is mandatory on every invocation (Aether's
//! TLS verification is OFF by default) and ECH is never enabled (the
//! audit found it can bypass gateway pinning). Tor and Psiphon are
//! deliberately not offered and their helper binaries are not shipped.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Aether version bundled with this build.
pub const AETHER_VERSION: &str = "2.5.0";
/// SHA-256 of the official `aether-windows-x86_64.zip` release asset.
pub const AETHER_ZIP_SHA256: &str =
    "5e1200abf0c4ad0ed26677d4af8622b08aa4adb8005abd9bd28ed1e03102ed0e";
/// SHA-256 of the bundled unmodified `aether.exe`.
pub const AETHER_EXE_SHA256: &str =
    "c6d9c4d02a753360213726d200104216079729b46751f512c52559c131cd8cd0";
/// Aether source (shown in Settings and README; AGPL-3.0).
pub const AETHER_SOURCE_URL: &str = "https://github.com/CluvexStudio/Aether";

/// Selectable Aether protocols.
///
/// Every protocol except Tor/Psiphon is
/// offered; the selected protocol is the one that connects — there is
/// no silent switch to another protocol. MASQUE HTTP/2 is the default.
/// gool (WireGuard inside MASQUE) and mim (MASQUE inside MASQUE) ride
/// the HTTP/2 carrier so they stay TCP-based on filtered networks;
/// WireGuard and MASQUE HTTP/3 are UDP-based and need UDP to pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AetherProtocol {
    /// MASQUE CONNECT-IP over HTTP/2 (TCP 443). Default.
    #[default]
    MasqueH2,
    /// MASQUE CONNECT-IP over HTTP/3 (QUIC/UDP).
    MasqueH3,
    /// Classic WireGuard to WARP (UDP).
    Wireguard,
    /// WireGuard inside MASQUE (HTTP/2 carrier).
    Gool,
    /// MASQUE inside MASQUE (HTTP/2 carrier).
    Mim,
}

impl AetherProtocol {
    /// All protocols in UI order.
    pub const ALL: [Self; 5] = [
        Self::MasqueH2,
        Self::MasqueH3,
        Self::Wireguard,
        Self::Gool,
        Self::Mim,
    ];

    /// Stable settings key.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::MasqueH2 => "masque_h2",
            Self::MasqueH3 => "masque_h3",
            Self::Wireguard => "wireguard",
            Self::Gool => "gool",
            Self::Mim => "mim",
        }
    }

    /// Parses a settings key; unknown values fall back to the default.
    #[must_use]
    pub fn from_key(key: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.key() == key)
            .unwrap_or(Self::MasqueH2)
    }

    /// Display name (same in both languages, like Android).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MasqueH2 => "MASQUE HTTP/2",
            Self::MasqueH3 => "MASQUE HTTP/3",
            Self::Wireguard => "WireGuard",
            Self::Gool => "gool",
            Self::Mim => "mim",
        }
    }

    /// Core flags selecting this protocol.
    #[must_use]
    pub const fn flags(self) -> &'static [&'static str] {
        match self {
            Self::MasqueH2 => &["--masque", "--h2"],
            Self::MasqueH3 => &["--masque", "--h3"],
            Self::Wireguard => &["--wg"],
            Self::Gool => &["--gool", "--h2"],
            Self::Mim => &["--mim", "--h2"],
        }
    }

    /// Flag that pins a scanned endpoint: MASQUE/gool name the MASQUE
    /// gateway with `--peer`, WireGuard its endpoint with `--wg-peer`,
    /// mim its outer hop with `--mim-outer`.
    #[must_use]
    pub const fn peer_flag(self) -> &'static str {
        match self {
            Self::Wireguard => "--wg-peer",
            Self::Mim => "--mim-outer",
            _ => "--peer",
        }
    }

    /// Whether the carrier is HTTP/2 (TLS fragmentation applies).
    #[must_use]
    pub const fn is_h2_carrier(self) -> bool {
        matches!(self, Self::MasqueH2 | Self::Gool | Self::Mim)
    }
}

/// Endpoint scan modes of the core (`--scan <mode>`), fastest to most certain.
///
/// Every mode verifies candidates with a real handshake +
/// data-plane probe; ironclad additionally opens a full tunnel and
/// makes a genuine request through each finalist.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AetherScanMode {
    /// Fastest sweep.
    #[default]
    Turbo,
    /// Balanced sweep.
    Balanced,
    /// Thorough sweep.
    Thorough,
    /// Verified sweep.
    Verified,
    /// Slowest, most certain (full tunnel per finalist).
    Ironclad,
}

impl AetherScanMode {
    /// All modes in UI order.
    pub const ALL: [Self; 5] = [
        Self::Turbo,
        Self::Balanced,
        Self::Thorough,
        Self::Verified,
        Self::Ironclad,
    ];

    /// Stable settings key / core flag value.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Turbo => "turbo",
            Self::Balanced => "balanced",
            Self::Thorough => "thorough",
            Self::Verified => "verified",
            Self::Ironclad => "ironclad",
        }
    }

    /// Parses a settings key; unknown values fall back to turbo.
    #[must_use]
    pub fn from_key(key: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|mode| mode.key() == key)
            .unwrap_or(Self::Turbo)
    }

    /// Outer scanner budget (the core has its own inner deadlines).
    #[must_use]
    pub const fn timeout(self) -> Duration {
        match self {
            Self::Turbo => Duration::from_secs(120),
            Self::Balanced => Duration::from_secs(240),
            Self::Thorough | Self::Verified => Duration::from_secs(360),
            Self::Ironclad => Duration::from_secs(600),
        }
    }
}

/// One scanned endpoint with its real handshake round-trip.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanResult {
    /// `ip:port` endpoint.
    pub endpoint: String,
    /// Handshake round-trip in milliseconds (0 when unknown).
    pub rtt_ms: f64,
    /// The core marked this as its best pick.
    pub best: bool,
}

/// One smart-obfuscation attempt.
///
/// A pinned endpoint (`None` = let the
/// core scan/pick), an obfuscation profile (`None` = core default),
/// optional TLS `ClientHello` fragmentation (HTTP/2 carriers) and an
/// optional HTTP/3 opener packet type.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    /// Pinned endpoint, when known.
    pub endpoint: Option<String>,
    /// `--noize` profile, when not the core default.
    pub noize: Option<String>,
    /// Pass `--fragment`.
    pub fragment: bool,
    /// `--opener` kind (HTTP/3 only).
    pub opener: Option<String>,
    /// `--fragment-size` range.
    pub fragment_size: Option<String>,
    /// `--fragment-delay` range (ms).
    pub fragment_delay: Option<String>,
}

impl Attempt {
    fn new(endpoint: Option<String>, noize: Option<&str>) -> Self {
        Self {
            endpoint,
            noize: noize.map(str::to_owned),
            ..Self::default()
        }
    }

    /// Short human combo name for logs/UI, e.g. `gfw+fragment(4-8,5-15ms)`.
    #[must_use]
    pub fn combo_label(&self) -> String {
        let mut parts: Vec<String> = vec![self.noize.clone().unwrap_or_else(|| "default".into())];
        if self.fragment {
            let mut label = "fragment".to_owned();
            if self.fragment_size.is_some() || self.fragment_delay.is_some() {
                use std::fmt::Write as _;
                let _ = write!(
                    label,
                    "({},{})",
                    self.fragment_size.as_deref().unwrap_or("8-16"),
                    self.fragment_delay
                        .as_deref()
                        .map_or_else(|| "2-10ms".to_owned(), |delay| format!("{delay}ms")),
                );
            }
            parts.push(label);
        }
        if let Some(opener) = &self.opener {
            parts.push(format!("opener={opener}"));
        }
        parts.join("+")
    }

    /// Whether every field is a known-safe value for the core.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.endpoint.as_deref().is_none_or(is_valid_endpoint)
            && self
                .noize
                .as_deref()
                .is_none_or(|noize| NOIZE_PROFILES.contains(&noize))
            && self
                .opener
                .as_deref()
                .is_none_or(|opener| OPENER_KINDS.contains(&opener))
            && self
                .fragment_size
                .as_deref()
                .is_none_or(is_valid_fragment_range)
            && self
                .fragment_delay
                .as_deref()
                .is_none_or(is_valid_fragment_range)
    }
}

/// Every obfuscation profile the core accepts.
pub const NOIZE_PROFILES: [&str; 6] = ["off", "light", "firewall", "balanced", "gfw", "aggressive"];
/// HTTP/3 opener packet kinds the core accepts.
pub const OPENER_KINDS: [&str; 4] = ["auto", "stun", "quic-v2", "off"];
/// Obfuscation profiles strong WireGuard is allowed to pass first.
pub const WG_STRONG_NOIZE_PROFILES: [&str; 2] = ["gfw", "aggressive"];
/// Common alternative WireGuard/WARP UDP ports tried on the saved
/// endpoint IPs when the scanned port is throttled.
pub const WG_ALT_PORTS: [u16; 6] = [4500, 2408, 500, 1701, 4443, 8443];
/// Hard cap on the strong-WireGuard chain length.
pub const WG_STRONG_MAX_ATTEMPTS: usize = 10;
/// Auto-scan budget on connect (turbo, bounded).
pub const AUTO_SCAN_TIMEOUT: Duration = Duration::from_secs(75);

/// Per-attempt deadline inside a smart-escalation chain.
#[must_use]
pub const fn smart_attempt_deadline(protocol: AetherProtocol, has_identity: bool) -> Duration {
    match protocol {
        AetherProtocol::Gool | AetherProtocol::Mim => {
            if has_identity {
                Duration::from_secs(45)
            } else {
                Duration::from_secs(60)
            }
        }
        _ => {
            if has_identity {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(45)
            }
        }
    }
}

/// Per-attempt deadline for strong WireGuard: much shorter than the
/// plain deadline so endpoint/port rotation actually happens.
#[must_use]
pub const fn wg_strong_attempt_deadline(has_identity: bool) -> Duration {
    if has_identity {
        Duration::from_secs(20)
    } else {
        Duration::from_secs(30)
    }
}

/// Connect deadline for combined (Windscribe-carried) mode. First run
/// also provisions a free WARP identity through the proxy.
#[must_use]
pub const fn combined_deadline(has_identity: bool) -> Duration {
    if has_identity {
        Duration::from_secs(40)
    } else {
        Duration::from_secs(70)
    }
}

/// Auto-scan rule: scan automatically on connect exactly when the user
/// has NOT saved a manual endpoint for this protocol. A manual
/// endpoint always wins; clearing it returns to automatic.
#[must_use]
pub fn should_auto_scan(manual_endpoint: Option<&str>) -> bool {
    manual_endpoint.is_none_or(|endpoint| endpoint.trim().is_empty())
}

/// `ip:port` (or `[ipv6]:port`) with a real port. The port is
/// required: which port passes is exactly what differs between
/// networks, so Badban never invents one.
#[must_use]
pub fn is_valid_endpoint(endpoint: &str) -> bool {
    let Some((host, _port)) = parse_authority(endpoint.trim()) else {
        return false;
    };
    host.parse::<std::net::Ipv4Addr>().is_ok() || host.contains(':')
}

/// Parses a CONNECT-style authority `host:port` (host may be `[ipv6]`).
#[must_use]
pub fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    let (host, port_text) = if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        let after = rest.get(close + 1..)?;
        let port_text = after.strip_prefix(':')?;
        (rest.get(..close)?.to_owned(), port_text)
    } else {
        let idx = trimmed.rfind(':')?;
        if idx == 0 {
            return None;
        }
        (trimmed.get(..idx)?.to_owned(), trimmed.get(idx + 1..)?)
    };
    let port: u16 = port_text.parse().ok()?;
    if host.is_empty() || host.chars().any(char::is_whitespace) || port == 0 {
        return None;
    }
    Some((host, port))
}

/// `n` or `a-b` with sane bounds, for fragment size/delay.
#[must_use]
pub fn is_valid_fragment_range(value: &str) -> bool {
    let parts: Vec<&str> = value.trim().split('-').collect();
    if parts.is_empty() || parts.len() > 2 {
        return false;
    }
    let mut numbers: Vec<u32> = Vec::new();
    for part in parts {
        let Ok(number) = part.parse::<u32>() else {
            return false;
        };
        if !(1..=200).contains(&number) {
            return false;
        }
        numbers.push(number);
    }
    numbers.len() == 1 || numbers[0] <= numbers[1]
}

/// Builds the core arguments for one direct attempt. `--tls-verify`
/// is always present; ECH is never passed. Only validated values are
/// handed to the core.
#[must_use]
pub fn build_protocol_args(
    socks_port: u16,
    config_path: &str,
    protocol: AetherProtocol,
    attempt: &Attempt,
) -> Vec<String> {
    let mut args: Vec<String> = protocol
        .flags()
        .iter()
        .map(|flag| (*flag).to_owned())
        .collect();
    args.extend(
        ["--scan", "turbo", "-4", "--tls-verify"]
            .iter()
            .map(|flag| (*flag).to_owned()),
    );
    if let Some(endpoint) = attempt
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|endpoint| is_valid_endpoint(endpoint))
    {
        args.push(protocol.peer_flag().to_owned());
        args.push(endpoint.to_owned());
    }
    if let Some(noize) = attempt
        .noize
        .as_deref()
        .filter(|noize| NOIZE_PROFILES.contains(noize))
    {
        args.push("--noize".into());
        args.push(noize.to_owned());
    }
    if attempt.fragment && protocol.is_h2_carrier() {
        args.push("--fragment".into());
        if let Some(size) = attempt
            .fragment_size
            .as_deref()
            .filter(|size| is_valid_fragment_range(size))
        {
            args.push("--fragment-size".into());
            args.push(size.to_owned());
        }
        if let Some(delay) = attempt
            .fragment_delay
            .as_deref()
            .filter(|delay| is_valid_fragment_range(delay))
        {
            args.push("--fragment-delay".into());
            args.push(delay.to_owned());
        }
    }
    if let Some(opener) = attempt
        .opener
        .as_deref()
        .filter(|opener| OPENER_KINDS.contains(opener))
    {
        args.push("--opener".into());
        args.push(opener.to_owned());
    }
    args.extend([
        "--bind".into(),
        format!("127.0.0.1:{socks_port}"),
        "--config".into(),
        config_path.to_owned(),
        "--quick-reconnect".into(),
        "--startup-secs".into(),
        "45".into(),
        "--log-level".into(),
        "info".into(),
    ]);
    args
}

/// Builds the core arguments for combined mode.
///
/// MASQUE HTTP/2 through
/// the local CONNECT bridge to the pinned Windscribe proxy, then
/// WARP. `--noize off` is deliberate: the outer leg already looks like
/// HTTPS to Windscribe and noize fragmentation broke the TLS
/// handshake through a CONNECT relay in the prototype.
#[must_use]
pub fn build_combined_args(bridge_port: u16, socks_port: u16, config_path: &str) -> Vec<String> {
    vec![
        "--masque".into(),
        "--h2".into(),
        "--turbo".into(),
        "-4".into(),
        "--tls-verify".into(),
        "--upstream".into(),
        format!("http://127.0.0.1:{bridge_port}"),
        "--bind".into(),
        format!("127.0.0.1:{socks_port}"),
        "--config".into(),
        config_path.to_owned(),
        "--noize".into(),
        "off".into(),
        "--quick-reconnect".into(),
        "--startup-secs".into(),
        "45".into(),
        "--log-level".into(),
        "info".into(),
    ]
}

/// Builds the core arguments for a scanner run.
///
/// Same protocol, the
/// chosen `--scan` mode, fresh scan, never a pinned endpoint — the
/// whole point is a real handshake sweep. The core goes on to connect
/// after scanning; Badban stops it once the best endpoint is known.
#[must_use]
pub fn build_scan_args(
    socks_port: u16,
    config_path: &str,
    protocol: AetherProtocol,
    mode: AetherScanMode,
) -> Vec<String> {
    let mut args: Vec<String> = protocol
        .flags()
        .iter()
        .map(|flag| (*flag).to_owned())
        .collect();
    args.extend([
        "--scan".into(),
        mode.key().into(),
        "-4".into(),
        "--tls-verify".into(),
        "--bind".into(),
        format!("127.0.0.1:{socks_port}"),
        "--config".into(),
        config_path.to_owned(),
        "--no-quick-reconnect".into(),
        "--startup-secs".into(),
        "45".into(),
        "--log-level".into(),
        "info".into(),
    ]);
    args
}

/// Builds the ordered strong-WireGuard attempt chain.
///
/// From the saved
/// scanned endpoints (fastest first, may be empty). Order: best
/// endpoint with gfw, then aggressive; next saved endpoints with gfw;
/// lighter profiles on the best endpoint; then alternative ports
/// (4500 first) on the saved IPs alternating profiles. Duplicates
/// removed, invalid endpoints dropped, capped. With no saved endpoint
/// the core scans by itself, so the chain is gfw then aggressive on
/// its own pick.
#[must_use]
pub fn build_wg_strong_attempts(saved_endpoints: &[String]) -> Vec<Attempt> {
    let mut endpoints: Vec<String> = Vec::new();
    for endpoint in saved_endpoints {
        let endpoint = endpoint.trim().to_owned();
        if is_valid_endpoint(&endpoint) && !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    if endpoints.is_empty() {
        return WG_STRONG_NOIZE_PROFILES
            .iter()
            .map(|noize| Attempt::new(None, Some(noize)))
            .collect();
    }
    let mut attempts: Vec<Attempt> = Vec::new();
    let mut add = |endpoint: &str, noize: &str| -> usize {
        let attempt = Attempt::new(Some(endpoint.to_owned()), Some(noize));
        if !attempts.contains(&attempt) && attempts.len() < WG_STRONG_MAX_ATTEMPTS {
            attempts.push(attempt);
        }
        attempts.len()
    };
    add(&endpoints[0], "gfw");
    add(&endpoints[0], "aggressive");
    for endpoint in endpoints.iter().skip(1).take(3) {
        add(endpoint, "gfw");
    }
    add(&endpoints[0], "light");
    add(&endpoints[0], "off");
    let mut profile_index = 0_usize;
    for port in WG_ALT_PORTS {
        for endpoint in endpoints.iter().take(2) {
            let Some((host, _)) = parse_authority(endpoint) else {
                continue;
            };
            let alt = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            if alt == *endpoint {
                continue;
            }
            let count = add(&alt, WG_STRONG_NOIZE_PROFILES[profile_index % 2]);
            profile_index += 1;
            if count >= WG_STRONG_MAX_ATTEMPTS {
                break;
            }
        }
    }
    attempts
}

/// Smart obfuscation ladder for the non-WireGuard protocols.
///
/// Start
/// with the profile proven on a normal network (core default) and
/// only escalate on failure — gfw + TLS fragmentation on HTTP/2
/// carriers, gfw + a different opener packet on HTTP/3.
#[must_use]
pub fn build_smart_attempts(protocol: AetherProtocol, endpoint: Option<&str>) -> Vec<Attempt> {
    let ep = || endpoint.map(str::to_owned);
    match protocol {
        AetherProtocol::MasqueH3 => vec![
            Attempt::new(ep(), None),
            Attempt {
                opener: Some("stun".into()),
                ..Attempt::new(ep(), Some("gfw"))
            },
            Attempt {
                opener: Some("quic-v2".into()),
                ..Attempt::new(ep(), Some("gfw"))
            },
            Attempt {
                opener: Some("stun".into()),
                ..Attempt::new(ep(), Some("aggressive"))
            },
            Attempt {
                opener: Some("auto".into()),
                ..Attempt::new(ep(), Some("light"))
            },
            Attempt {
                opener: Some("off".into()),
                ..Attempt::new(ep(), Some("gfw"))
            },
        ],
        AetherProtocol::Wireguard => vec![Attempt::new(ep(), None)],
        _ => vec![
            Attempt::new(ep(), None),
            Attempt::new(ep(), Some("gfw")),
            Attempt {
                fragment: true,
                ..Attempt::new(ep(), Some("gfw"))
            },
            Attempt {
                fragment: true,
                fragment_size: Some("4-8".into()),
                fragment_delay: Some("5-15".into()),
                ..Attempt::new(ep(), Some("gfw"))
            },
            Attempt {
                fragment: true,
                fragment_size: Some("2-4".into()),
                fragment_delay: Some("10-20".into()),
                ..Attempt::new(ep(), Some("aggressive"))
            },
            Attempt {
                fragment: true,
                ..Attempt::new(ep(), Some("light"))
            },
        ],
    }
}

/// Winner-first ordering.
///
/// The combo that worked last time on this
/// network/protocol is tried first; if it fails now, the rest of the
/// ladder is the re-search. The current manual/auto endpoint replaces
/// the winner's endpoint when one is known, except for WireGuard
/// where the winning endpoint/port itself is part of the win.
#[must_use]
pub fn order_attempts_with_winner(
    ladder: Vec<Attempt>,
    winner: Option<&Attempt>,
    current_endpoint: Option<&str>,
    manual_endpoint: Option<&str>,
    protocol: AetherProtocol,
) -> Vec<Attempt> {
    let Some(winner) = winner.filter(|attempt| attempt.is_valid()) else {
        return ladder;
    };
    let mut winner_attempt = winner.clone();
    if let Some(manual) = manual_endpoint {
        winner_attempt.endpoint = Some(manual.to_owned());
    } else if protocol == AetherProtocol::Wireguard && winner.endpoint.is_some() {
        // Keep the winning endpoint/port exactly.
    } else if let Some(current) = current_endpoint {
        winner_attempt.endpoint = Some(current.to_owned());
    }
    let mut ordered = vec![winner_attempt];
    for attempt in ladder {
        if !ordered.contains(&attempt) {
            ordered.push(attempt);
        }
    }
    ordered
}

/// Persisted winning combo, pipe-encoded; validated on load so a
/// corrupt value can never reach the core.
#[must_use]
pub fn encode_winner(attempt: &Attempt) -> String {
    [
        attempt.endpoint.clone().unwrap_or_default(),
        attempt.noize.clone().unwrap_or_default(),
        if attempt.fragment {
            "1".into()
        } else {
            "0".into()
        },
        attempt.opener.clone().unwrap_or_default(),
        attempt.fragment_size.clone().unwrap_or_default(),
        attempt.fragment_delay.clone().unwrap_or_default(),
    ]
    .join("|")
}

/// Decodes a persisted winning combo; `None` on any invalid field.
#[must_use]
pub fn decode_winner(raw: &str) -> Option<Attempt> {
    if raw.trim().is_empty() {
        return None;
    }
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() != 6 {
        return None;
    }
    let field = |index: usize| -> Option<String> {
        let value = parts[index].trim();
        (!value.is_empty()).then(|| value.to_owned())
    };
    let attempt = Attempt {
        endpoint: field(0),
        noize: field(1),
        fragment: parts[2] == "1",
        opener: field(3),
        fragment_size: field(4),
        fragment_delay: field(5),
    };
    attempt.is_valid().then_some(attempt)
}

/// Parses one core scanner log line.
///
/// Formats verified against the
/// Aether v2.5.0 source: `candidate ok <IP:port> rtt=...`,
/// `best gateway ...`, `wg candidate ok ...`, `wg endpoint ...`, and
/// `selected WireGuard endpoint <IP:port>`. RTT is a Rust `Duration`
/// debug value (ns/µs/us/ms/s).
#[must_use]
pub fn parse_scan_line(line: &str) -> Option<ScanResult> {
    for kind in [
        "candidate ok",
        "best gateway",
        "wg candidate ok",
        "wg endpoint",
    ] {
        let Some(pos) = line.find(kind) else {
            continue;
        };
        let rest = line.get(pos + kind.len()..)?.trim_start();
        let mut fields = rest.split_whitespace();
        let endpoint = fields.next()?;
        if !is_valid_endpoint(endpoint) {
            return None;
        }
        let rtt_field = fields.next()?.strip_prefix("rtt=")?;
        let (value_text, unit) = split_rtt(rtt_field)?;
        let value: f64 = value_text.parse().ok()?;
        let rtt_ms = match unit {
            "ns" => value / 1_000_000.0,
            "µs" | "us" => value / 1_000.0,
            "ms" => value,
            "s" => value * 1_000.0,
            _ => return None,
        };
        return Some(ScanResult {
            endpoint: endpoint.to_owned(),
            rtt_ms,
            best: kind == "best gateway" || kind == "wg endpoint",
        });
    }
    let marker = "selected WireGuard endpoint";
    if let Some(pos) = line.find(marker) {
        let rest = line.get(pos + marker.len()..)?.trim_start();
        let endpoint = rest.split_whitespace().next()?;
        if is_valid_endpoint(endpoint) {
            return Some(ScanResult {
                endpoint: endpoint.to_owned(),
                rtt_ms: 0.0,
                best: true,
            });
        }
    }
    None
}

fn split_rtt(field: &str) -> Option<(&str, &str)> {
    for unit in ["µs", "ns", "us", "ms", "s"] {
        if let Some(value) = field.strip_suffix(unit) {
            if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return Some((value, unit));
            }
        }
    }
    None
}

/// Dedup by endpoint (keep the fastest sighting), fastest first; a
/// `best` sighting marks the endpoint as the core's pick.
#[must_use]
pub fn merge_scan_results(results: &[ScanResult]) -> Vec<ScanResult> {
    let mut merged: Vec<ScanResult> = Vec::new();
    for result in results {
        if let Some(current) = merged
            .iter_mut()
            .find(|item| item.endpoint == result.endpoint)
        {
            if result.rtt_ms > 0.0 && (current.rtt_ms == 0.0 || result.rtt_ms < current.rtt_ms) {
                let best = result.best || current.best;
                *current = result.clone();
                current.best = best;
            } else {
                current.best = current.best || result.best;
            }
        } else {
            merged.push(result.clone());
        }
    }
    merged.sort_by(|a, b| {
        let key = |item: &ScanResult| {
            if item.rtt_ms > 0.0 {
                item.rtt_ms
            } else {
                f64::MAX
            }
        };
        key(a).total_cmp(&key(b))
    });
    merged
}

/// Parsed Cloudflare trace (exit IP + warp status).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarpTrace {
    /// Exit IP seen by Cloudflare.
    pub ip: String,
    /// Whether the exit really is WARP.
    pub warp_on: bool,
    /// Exit location code, when reported.
    pub loc: Option<String>,
}

/// Parses a `/cdn-cgi/trace` body.
#[must_use]
pub fn parse_warp_trace(body: &str) -> Option<WarpTrace> {
    let mut ip: Option<String> = None;
    let mut warp: Option<String> = None;
    let mut loc: Option<String> = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ip" => ip = Some(value.trim().to_owned()),
            "warp" => warp = Some(value.trim().to_owned()),
            "loc" => loc = Some(value.trim().to_owned()),
            _ => {}
        }
    }
    let ip = ip?;
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let warp = warp?;
    Some(WarpTrace {
        ip,
        warp_on: warp == "on" || warp == "plus",
        loc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_flags_and_peer_flags() {
        assert_eq!(AetherProtocol::MasqueH2.flags(), ["--masque", "--h2"]);
        assert_eq!(AetherProtocol::Wireguard.peer_flag(), "--wg-peer");
        assert_eq!(AetherProtocol::Mim.peer_flag(), "--mim-outer");
        assert_eq!(AetherProtocol::Gool.peer_flag(), "--peer");
        assert_eq!(AetherProtocol::from_key("bogus"), AetherProtocol::MasqueH2);
        assert_eq!(
            AetherScanMode::from_key("ironclad"),
            AetherScanMode::Ironclad
        );
    }

    #[test]
    fn args_always_verify_tls_and_never_ech_or_tor() {
        for protocol in AetherProtocol::ALL {
            let attempt = Attempt {
                fragment: true,
                opener: Some("stun".into()),
                ..Attempt::new(Some("162.159.192.1:443".into()), Some("gfw"))
            };
            let args = build_protocol_args(1819, "aether.toml", protocol, &attempt);
            assert!(args.iter().any(|arg| arg == "--tls-verify"), "{args:?}");
            assert!(!args.iter().any(|arg| arg.contains("ech")), "{args:?}");
            assert!(!args.iter().any(|arg| arg.contains("tor")), "{args:?}");
            assert!(!args.iter().any(|arg| arg.contains("psiphon")), "{args:?}");
            assert!(
                args.windows(2)
                    .any(|pair| pair[0] == protocol.peer_flag() && pair[1] == "162.159.192.1:443")
            );
        }
        let combined = build_combined_args(18080, 1819, "aether.toml");
        assert!(combined.iter().any(|arg| arg == "--tls-verify"));
        assert!(
            combined
                .windows(2)
                .any(|pair| pair[0] == "--upstream" && pair[1] == "http://127.0.0.1:18080")
        );
        assert!(
            combined
                .windows(2)
                .any(|pair| pair[0] == "--noize" && pair[1] == "off")
        );
        let scan = build_scan_args(
            1819,
            "aether.toml",
            AetherProtocol::Wireguard,
            AetherScanMode::Turbo,
        );
        assert!(scan.iter().any(|arg| arg == "--tls-verify"));
        assert!(!scan.iter().any(|arg| arg == "--wg-peer"));
    }

    #[test]
    fn hostile_attempt_values_never_reach_core() {
        let attempt = Attempt {
            endpoint: Some("evil.example.com:443".into()),
            noize: Some("--ech".into()),
            fragment: true,
            opener: Some("bogus".into()),
            fragment_size: Some("0-9999".into()),
            fragment_delay: Some("x".into()),
        };
        assert!(!attempt.is_valid());
        let args = build_protocol_args(1819, "aether.toml", AetherProtocol::MasqueH2, &attempt);
        assert!(!args.iter().any(|arg| arg.contains("evil")), "{args:?}");
        assert!(!args.iter().any(|arg| arg == "--noize"), "{args:?}");
        assert!(!args.iter().any(|arg| arg == "--opener"), "{args:?}");
        assert!(!args.iter().any(|arg| arg == "--fragment-size"), "{args:?}");
    }

    #[test]
    fn strong_wireguard_chain_order_and_cap() {
        let saved = vec![
            "162.159.192.1:2408".to_owned(),
            "188.114.96.1:2408".to_owned(),
            "162.159.193.1:2408".to_owned(),
            "bad".to_owned(),
            "162.159.192.1:2408".to_owned(),
        ];
        let attempts = build_wg_strong_attempts(&saved);
        assert_eq!(attempts.len(), WG_STRONG_MAX_ATTEMPTS);
        assert_eq!(attempts[0].endpoint.as_deref(), Some("162.159.192.1:2408"));
        assert_eq!(attempts[0].noize.as_deref(), Some("gfw"));
        assert_eq!(attempts[1].noize.as_deref(), Some("aggressive"));
        assert_eq!(attempts[2].endpoint.as_deref(), Some("188.114.96.1:2408"));
        assert!(
            attempts
                .iter()
                .any(|attempt| attempt.endpoint.as_deref() == Some("162.159.192.1:4500"))
        );
        let empty = build_wg_strong_attempts(&[]);
        assert_eq!(empty.len(), 2);
        assert!(empty.iter().all(|attempt| attempt.endpoint.is_none()));
    }

    #[test]
    fn smart_ladders_and_winner_first() {
        let h2 = build_smart_attempts(AetherProtocol::MasqueH2, Some("1.2.3.4:443"));
        assert_eq!(h2.len(), 6);
        assert_eq!(h2[0].combo_label(), "default");
        assert!(h2.iter().any(|attempt| attempt.fragment));
        let h3 = build_smart_attempts(AetherProtocol::MasqueH3, None);
        assert!(
            h3.iter()
                .any(|attempt| attempt.opener.as_deref() == Some("stun"))
        );
        assert!(h3.iter().all(|attempt| !attempt.fragment));

        let winner = Attempt {
            fragment: true,
            fragment_size: Some("4-8".into()),
            fragment_delay: Some("5-15".into()),
            ..Attempt::new(Some("9.9.9.9:443".into()), Some("gfw"))
        };
        let ordered = order_attempts_with_winner(
            h2,
            Some(&winner),
            Some("1.2.3.4:443"),
            None,
            AetherProtocol::MasqueH2,
        );
        assert_eq!(ordered[0].endpoint.as_deref(), Some("1.2.3.4:443"));
        assert_eq!(ordered[0].combo_label(), "gfw+fragment(4-8,5-15ms)");
        // Manual endpoint beats the winner's endpoint.
        let ordered = order_attempts_with_winner(
            build_smart_attempts(AetherProtocol::MasqueH2, None),
            Some(&winner),
            None,
            Some("5.5.5.5:443"),
            AetherProtocol::MasqueH2,
        );
        assert_eq!(ordered[0].endpoint.as_deref(), Some("5.5.5.5:443"));
        // WireGuard keeps its winning endpoint/port.
        let wg_winner = Attempt::new(Some("162.159.192.1:4500".into()), Some("gfw"));
        let ordered = order_attempts_with_winner(
            build_wg_strong_attempts(&["162.159.192.1:2408".into()]),
            Some(&wg_winner),
            Some("162.159.192.1:2408"),
            None,
            AetherProtocol::Wireguard,
        );
        assert_eq!(ordered[0].endpoint.as_deref(), Some("162.159.192.1:4500"));
    }

    #[test]
    fn winner_codec_round_trip_and_validation() {
        let attempt = Attempt {
            fragment: true,
            opener: None,
            fragment_size: Some("4-8".into()),
            fragment_delay: Some("5-15".into()),
            ..Attempt::new(Some("162.159.192.1:443".into()), Some("gfw"))
        };
        assert_eq!(decode_winner(&encode_winner(&attempt)), Some(attempt));
        assert_eq!(decode_winner(""), None);
        assert_eq!(decode_winner("evil:443|gfw|0|||"), None);
        assert_eq!(decode_winner("1.2.3.4:443|--ech|0|||"), None);
        assert_eq!(decode_winner("1.2.3.4:443|gfw|0"), None);
    }

    #[test]
    fn scan_lines_parse_and_merge() {
        let line = "[+] candidate ok 162.159.192.1:443 rtt=42.5ms";
        let parsed = parse_scan_line(line).expect("candidate");
        assert_eq!(parsed.endpoint, "162.159.192.1:443");
        assert!((parsed.rtt_ms - 42.5).abs() < f64::EPSILON);
        assert!(!parsed.best);
        let best = parse_scan_line("best gateway 188.114.96.1:443 rtt=1.2s").expect("best");
        assert!(best.best);
        assert!((best.rtt_ms - 1200.0).abs() < f64::EPSILON);
        let wg = parse_scan_line("wg candidate ok 162.159.192.1:2408 rtt=900µs").expect("wg");
        assert!((wg.rtt_ms - 0.9).abs() < f64::EPSILON);
        let selected =
            parse_scan_line("selected WireGuard endpoint 162.159.193.1:2408").expect("selected");
        assert!(selected.best);
        assert_eq!(
            parse_scan_line("candidate ok evil.example.com:443 rtt=1ms"),
            None
        );
        assert_eq!(parse_scan_line("nothing here"), None);

        let merged = merge_scan_results(&[
            ScanResult {
                endpoint: "1.1.1.1:443".into(),
                rtt_ms: 90.0,
                best: false,
            },
            ScanResult {
                endpoint: "2.2.2.2:443".into(),
                rtt_ms: 30.0,
                best: false,
            },
            ScanResult {
                endpoint: "1.1.1.1:443".into(),
                rtt_ms: 50.0,
                best: true,
            },
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].endpoint, "2.2.2.2:443");
        assert_eq!(merged[1].rtt_ms, 50.0);
        assert!(merged[1].best);
    }

    #[test]
    fn endpoint_validation_and_auto_scan_rule() {
        assert!(is_valid_endpoint("162.159.192.1:443"));
        assert!(is_valid_endpoint("[2606:4700::1]:443"));
        assert!(!is_valid_endpoint("162.159.192.1"));
        assert!(!is_valid_endpoint("162.159.192.1:0"));
        assert!(!is_valid_endpoint("example.com:443"));
        assert!(should_auto_scan(None));
        assert!(should_auto_scan(Some("  ")));
        assert!(!should_auto_scan(Some("162.159.192.1:443")));
    }

    #[test]
    fn warp_trace_parse() {
        let trace = parse_warp_trace("ip=104.28.1.2\nloc=DE\nwarp=on\n").expect("trace");
        assert_eq!(trace.ip, "104.28.1.2");
        assert!(trace.warp_on);
        assert_eq!(trace.loc.as_deref(), Some("DE"));
        let off = parse_warp_trace("ip=1.2.3.4\nwarp=off\n").expect("off");
        assert!(!off.warp_on);
        assert_eq!(parse_warp_trace("warp=on\n"), None);
        assert_eq!(parse_warp_trace("ip=not-an-ip\nwarp=on\n"), None);
    }
}
