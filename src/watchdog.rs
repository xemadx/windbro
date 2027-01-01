//! Connection-health watchdog: pure decision logic, no I/O.
//!
//! Why this exists: until beta.6 the supervisor only checked that the
//! sing-box *process* was alive. If the Windscribe proxy dropped the
//! session, the network changed underneath, or the server silently
//! stopped answering, the engine stayed up and the UI kept showing
//! "Connected" while nothing actually flowed — a false-connected state.
//! The exit IP could also change server-side (Windscribe may rotate the
//! egress address behind one proxy host) and the UI never noticed.
//!
//! The fix, with stability as the first priority:
//! - exactly one proxy host is pinned for the whole session (hostname
//!   *and* its resolved IP — see `helper`); nothing here ever rotates
//!   hosts, so the exit IP stays as stable as the server allows;
//! - a light probe through that same pinned host runs periodically. It
//!   opens one small new CONNECT (like any app flow would) and never
//!   touches the tunnel or existing connections;
//! - a probe that succeeds with a different public IP only updates the
//!   displayed IP and logs the provider-side rotation by name — no
//!   restart, no host change;
//! - beta.14 (Emad: stability first, no mid-session reconnect): probe
//!   failures NEVER tear the connection down. A probe endpoint can be
//!   rate-limited or blocked while the tunnel itself is fine, and
//!   beta.13 killed working tunnels after 3 failed probes — the user
//!   then had to toggle off/on. Probes are observation and logging
//!   only. Reconnect happens only on hard death (sing-box / Aether /
//!   bridge process gone, TUN adapter gone), always to the *same
//!   pinned host/chain* with bounded exponential backoff, and the UI
//!   shows "Reconnecting…" instead of a fake "Connected";
//! - a manual disconnect disarms the watchdog: it must never fight the
//!   user by reconnecting on its own.
//!
//! Honest limit: if Windscribe itself assigns a different egress IP per
//! connection or rotates it server-side, no client can pin that. What
//! the client *can* do — one fixed host, no urltest, no re-resolution,
//! TCP keepalive, reconnect to the same host — is all done here and in
//! `config`/`helper`.

use base64::Engine as _;
use std::net::IpAddr;
use std::time::Duration;

/// How often a healthy connection is probed. One tiny HTTPS request
/// through the proxy; negligible traffic, no effect on open flows.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Delay before re-probing after a failure, so a real drop is confirmed
/// quickly without declaring death on a single transient loss.
pub const PROBE_RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// Hard timeout for one probe endpoint attempt.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Consecutive probe failures after which the log line escalates to
/// a named warning. beta.14: this never triggers a reconnect by
/// itself — only hard engine death does (see module docs).
pub const FAILURES_BEFORE_RECONNECT: u32 = 3;
/// Maximum automatic reconnect attempts (to the same pinned host)
/// before giving up with an honest `Failed` state.
pub const MAX_RECONNECT_ATTEMPTS: u32 = 10;
/// Upper bound for the reconnect backoff delay.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Backoff delay before reconnect attempt `attempt` (1-based):
/// 1s, 2s, 4s, 8s, 15s, then capped at [`MAX_BACKOFF`].
#[must_use]
pub const fn reconnect_backoff(attempt: u32) -> Duration {
    let secs = match attempt {
        0 | 1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        5 => 15,
        _ => 30,
    };
    Duration::from_secs(secs)
}

/// What one probe result means for the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probe succeeded; the connection is healthy. `ip_changed` is true
    /// when the public IP seen through the proxy differs from the one
    /// currently displayed (server-side rotation) — update the display,
    /// do not restart anything.
    Healthy {
        /// Whether the displayed public IP must be updated.
        ip_changed: bool,
    },
    /// Probe failed but not enough times in a row to declare the
    /// connection lost yet; re-probe soon, keep showing Connected.
    Suspect {
        /// Consecutive failures so far.
        failures: u32,
    },
    /// Kept for API compatibility; beta.14 probe failures never
    /// produce this — a periodic probe must not reconnect a working
    /// tunnel. Hard death is detected from the processes/TUN.
    Dead,
    /// The watchdog is disarmed (manual disconnect / superseded
    /// session): ignore the result, never reconnect.
    Ignored,
}

/// Watchdog decision state for one session.
#[derive(Clone, Debug)]
pub struct Watchdog {
    armed: bool,
    consecutive_failures: u32,
    reconnect_attempts: u32,
    public_ip: Option<String>,
}

impl Watchdog {
    /// Creates an armed watchdog for a freshly connected session.
    #[must_use]
    pub const fn new(public_ip: Option<String>) -> Self {
        Self {
            armed: true,
            consecutive_failures: 0,
            reconnect_attempts: 0,
            public_ip,
        }
    }

    /// Disarms the watchdog. Called when the user disconnects manually
    /// (or the session is superseded): no probe result and no failure
    /// may ever trigger an automatic reconnect after this.
    pub const fn disarm(&mut self) {
        self.armed = false;
    }

    /// Whether the watchdog may still act on failures.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Public IP currently believed/displayed, if known.
    #[must_use]
    pub fn public_ip(&self) -> Option<&str> {
        self.public_ip.as_deref()
    }

    /// Records a successful probe. Resets the failure and reconnect
    /// counters; a new public IP updates the stored one in place.
    pub fn on_probe_success(&mut self, public_ip: Option<&str>) -> ProbeOutcome {
        if !self.armed {
            return ProbeOutcome::Ignored;
        }
        self.consecutive_failures = 0;
        self.reconnect_attempts = 0;
        let ip_changed = match public_ip {
            Some(ip) if self.public_ip.as_deref() != Some(ip) => {
                self.public_ip = Some(ip.to_owned());
                true
            }
            _ => false,
        };
        ProbeOutcome::Healthy { ip_changed }
    }

    /// Records a failed probe. beta.14: always `Suspect`, never
    /// `Dead` — no periodic mechanism may reconnect/reselect a live
    /// session. The helper logs each failure with its reason and
    /// keeps the tunnel exactly as it is.
    pub const fn on_probe_failure(&mut self) -> ProbeOutcome {
        if !self.armed {
            return ProbeOutcome::Ignored;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        ProbeOutcome::Suspect {
            failures: self.consecutive_failures,
        }
    }

    /// Consecutive probe failures so far (for log lines).
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Delay until the next probe: the normal interval when healthy,
    /// the short retry interval while a failure is being confirmed.
    #[must_use]
    pub const fn next_probe_delay(&self) -> Duration {
        if self.consecutive_failures == 0 {
            PROBE_INTERVAL
        } else {
            PROBE_RETRY_INTERVAL
        }
    }

    /// Registers one automatic reconnect attempt and returns the
    /// backoff to wait before it, or `None` when the bounded attempt
    /// budget is exhausted (or the watchdog is disarmed) and the
    /// caller must give up honestly instead of looping forever.
    pub const fn register_reconnect_attempt(&mut self) -> Option<Duration> {
        if !self.armed || self.reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
            return None;
        }
        self.reconnect_attempts += 1;
        Some(reconnect_backoff(self.reconnect_attempts))
    }

    /// Records a successful reconnect to the same pinned host: the
    /// failure/attempt budgets reset and the (possibly new) public IP
    /// becomes the displayed one.
    pub fn on_reconnected(&mut self, public_ip: Option<String>) {
        self.consecutive_failures = 0;
        self.reconnect_attempts = 0;
        if public_ip.is_some() {
            self.public_ip = public_ip;
        }
    }
}

/// Builds the HTTP CONNECT request sent inside the TLS connection to
/// the pinned proxy host. Contains credentials — callers must never
/// log the returned string.
#[must_use]
pub fn connect_request(target_host: &str, username: &str, password: &str) -> String {
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    format!(
        "CONNECT {target_host}:443 HTTP/1.1\r\n\
         Host: {target_host}:443\r\n\
         Proxy-Authorization: Basic {auth}\r\n\
         Proxy-Connection: close\r\n\
         \r\n"
    )
}

/// Parses the status code from an HTTP response head
/// (`HTTP/1.1 200 Connection Established\r\n...`).
#[must_use]
pub fn parse_http_status(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let mut parts = text.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// Extracts a public IP from a probe endpoint body: either JSON
/// (`{"ip":"203.0.113.7"}`) or a plain-text address.
#[must_use]
pub fn parse_ip_body(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    parsed
        .get("ip")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watchdog() -> Watchdog {
        Watchdog::new(Some("203.0.113.7".into()))
    }

    #[test]
    fn ip_rotation_updates_display_without_declaring_death() {
        let mut wd = watchdog();
        // Same IP: healthy, nothing to update.
        assert_eq!(
            wd.on_probe_success(Some("203.0.113.7")),
            ProbeOutcome::Healthy { ip_changed: false }
        );
        // Server-side rotation: healthy, display must update, and the
        // stored IP follows so the next probe compares against it.
        assert_eq!(
            wd.on_probe_success(Some("203.0.113.9")),
            ProbeOutcome::Healthy { ip_changed: true }
        );
        assert_eq!(wd.public_ip(), Some("203.0.113.9"));
        assert_eq!(
            wd.on_probe_success(Some("203.0.113.9")),
            ProbeOutcome::Healthy { ip_changed: false }
        );
        // A probe that cannot report an IP keeps the known one.
        assert_eq!(
            wd.on_probe_success(None),
            ProbeOutcome::Healthy { ip_changed: false }
        );
        assert_eq!(wd.public_ip(), Some("203.0.113.9"));
        assert_eq!(wd.next_probe_delay(), PROBE_INTERVAL);
    }

    #[test]
    fn probe_failures_never_reconnect_a_live_session() {
        // beta.14 stability rule: however many periodic probes fail,
        // the outcome is only ever Suspect — reconnect is reserved
        // for hard engine/TUN death, never for a probe endpoint.
        let mut wd = watchdog();
        for failures in 1..=20 {
            assert_eq!(wd.on_probe_failure(), ProbeOutcome::Suspect { failures });
        }
        assert_eq!(wd.consecutive_failures(), 20);
        // One success resets the streak.
        assert!(matches!(
            wd.on_probe_success(None),
            ProbeOutcome::Healthy { .. }
        ));
        assert_eq!(wd.consecutive_failures(), 0);
        assert_eq!(wd.on_probe_failure(), ProbeOutcome::Suspect { failures: 1 });
    }

    #[test]
    fn reconnect_backoff_is_bounded_and_attempts_are_capped() {
        let delays: Vec<u64> = (1..=12).map(|a| reconnect_backoff(a).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 15, 30, 30, 30, 30, 30, 30, 30]);
        assert!(delays.iter().all(|&d| d <= MAX_BACKOFF.as_secs()));

        let mut wd = watchdog();
        for attempt in 1..=MAX_RECONNECT_ATTEMPTS {
            assert_eq!(
                wd.register_reconnect_attempt(),
                Some(reconnect_backoff(attempt))
            );
        }
        // Budget exhausted: give up honestly, never loop forever.
        assert_eq!(wd.register_reconnect_attempt(), None);
        // A successful reconnect restores the full budget.
        wd.on_reconnected(Some("198.51.100.4".into()));
        assert_eq!(wd.public_ip(), Some("198.51.100.4"));
        assert_eq!(
            wd.register_reconnect_attempt(),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn manual_disconnect_disarms_the_watchdog() {
        let mut wd = watchdog();
        wd.disarm();
        assert!(!wd.is_armed());
        // Failures after a manual disconnect never reconnect.
        for _ in 0..FAILURES_BEFORE_RECONNECT {
            assert_eq!(wd.on_probe_failure(), ProbeOutcome::Ignored);
        }
        assert_eq!(wd.register_reconnect_attempt(), None);
        assert_eq!(
            wd.on_probe_success(Some("203.0.113.99")),
            ProbeOutcome::Ignored
        );
        assert_eq!(wd.public_ip(), Some("203.0.113.7"));
    }

    #[test]
    fn connect_request_carries_basic_auth_to_the_target() {
        let request = connect_request("api.ipify.org", "user", "secret");
        assert!(request.starts_with("CONNECT api.ipify.org:443 HTTP/1.1\r\n"));
        // base64("user:secret")
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
    }

    #[test]
    fn http_status_parsing() {
        assert_eq!(
            parse_http_status(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            parse_http_status(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
            Some(407)
        );
        assert_eq!(parse_http_status(b"garbage"), None);
        assert_eq!(parse_http_status(b""), None);
        assert_eq!(parse_http_status(b"HTTP/1.1 nope\r\n"), None);
    }

    #[test]
    fn ip_body_parsing_json_and_plain() {
        assert_eq!(
            parse_ip_body(r#"{"ip":"203.0.113.7"}"#).as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            parse_ip_body("203.0.113.8\n").as_deref(),
            Some("203.0.113.8")
        );
        assert_eq!(parse_ip_body("not an ip"), None);
        assert_eq!(parse_ip_body(r#"{"ip":"999.1.1.1"}"#), None);
        assert_eq!(parse_ip_body(""), None);
    }
}
