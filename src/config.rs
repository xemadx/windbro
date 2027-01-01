//! sing-box configuration generation.
//!
//! Security invariants enforced here and covered by golden tests:
//! - no local proxy inbound of any kind;
//! - no `process_name` rules (the Python build let every `python.exe`
//!   bypass the tunnel) — only the exact `process_path` of WindBro itself
//!   and of the sing-box engine go direct, for API and proxy traffic;
//! - public UDP is rejected, DNS is hijacked into fake-IP + DoH-over-proxy;
//! - the final outbound is the proxy; there is no direct fallback.
//!
//! Throughput notes (the outbound is a TCP stream — HTTP CONNECT over
//! TLS — so this is TCP-in-TCP, unlike a UDP-based VPN):
//! - TUN MTU is 1400, not the 9000 the Python original used. A 9000 MTU
//!   negotiates a ~8960-byte inner MSS; every outer-path loss then stalls
//!   or retransmits a huge chunk of the inner stream, which is exactly
//!   where upload collapses. 1400 keeps one inner segment roughly aligned
//!   with one outer segment (1500 Ethernet minus IP/TCP/TLS overhead)
//!   without paying 1280's extra per-packet cost.
//! - No `sniff` rule: no route rule needs a sniffed domain/protocol
//!   (fake-IP already maps IPs back to domains, DNS is hijacked by port),
//!   so connections are not held while sing-box peeks at first bytes.
//! - Exactly ONE proxy host per session, chosen before connecting by a
//!   real TLS-handshake ping (see `ping::order_hosts_by_ping`); fallback
//!   to the next host happens only while the connection is being
//!   established (helper), never mid-session. The Python original (and
//!   beta.5) used urltest with `interval: 1m` +
//!   `interrupt_exist_connections: true`: every minute it could switch
//!   hosts, changing the exit IP and killing every live connection —
//!   Telegram uploads crawl and the app drops to "Connecting..." on each
//!   switch. No urltest outbound exists anymore, so the exit IP is fixed
//!   for the whole session.
//! - TCP keepalive on the proxy outbound is 30s/15s instead of
//!   sing-box's 5m/75s default: idle CONNECT streams (a quiet Telegram
//!   or SSH session) keep their NAT mapping and outer TCP connection
//!   alive instead of being silently dropped by the server or a middle
//!   box, and a dead peer is detected in well under a minute. This is
//!   the client-side half of keeping one session — and its exit IP —
//!   stable; a server that rotates egress IPs per connection cannot be
//!   pinned from the client (the watchdog then just keeps the
//!   displayed IP honest).
//! - Engine log level is `warn`: `info` wrote a line per connection to
//!   disk (and through antivirus scanning) on the data path's host.
//! - `stack: mixed` (system TCP, gVisor UDP) and
//!   `auto_detect_interface: true` are already the fast Windows settings
//!   and stay. Multiplex does not exist for HTTP proxy outbounds.

use crate::error::{Error, Result};
use crate::models::ProxyCreds;
use crate::validation::validate_proxy_hostname;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::PathBuf;

/// A proxy host resolved to an IP before the tunnel comes up. The TLS
/// certificate is still verified against `hostname`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedHost {
    /// Allowlisted hostname (TLS server name).
    pub hostname: String,
    /// Resolved IPv4 address used for the TCP connection.
    pub address: IpAddr,
}

/// Options that shape the generated configuration.
#[derive(Clone, Debug)]
pub struct ConfigOptions {
    /// Exact path of the WindBro executable (API traffic goes direct).
    pub app_path: PathBuf,
    /// Exact path of the sing-box executable.
    pub engine_path: PathBuf,
    /// Exact path of the Aether executable in Aether/combined mode;
    /// its traffic must go direct or it would loop into its own TUN.
    pub aether_path: Option<PathBuf>,
    /// Whether private/LAN destinations bypass the tunnel.
    pub allow_lan: bool,
    /// Engine log file (inside the protected data directory).
    pub log_path: PathBuf,
    /// Fake-IP cache file (inside the protected data directory).
    pub cache_path: PathBuf,
}

fn parent_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() > 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        host.to_owned()
    }
}

/// Builds the complete sing-box configuration as JSON for ONE fixed
/// proxy host (see the module docs for why there is no urltest).
///
/// The hostname is re-validated here even though the API client already
/// filtered the list: the helper treats its IPC input as untrusted.
pub fn build_config(
    host: &ResolvedHost,
    creds: &ProxyCreds,
    options: &ConfigOptions,
) -> Result<Value> {
    if creds.username.is_empty() || creds.password.is_empty() {
        return Err(Error::Validation("proxy credentials are empty".into()));
    }
    let hostname = validate_proxy_hostname(&host.hostname)?;
    if !host.address.is_ipv4() {
        return Err(Error::Validation(format!(
            "proxy host {hostname} did not resolve to IPv4"
        )));
    }
    let outbounds = vec![
        json!({
            "type": "http",
            "tag": "proxy",
            "server": host.address.to_string(),
            "server_port": 443,
            "username": creds.username,
            "password": creds.password.as_str(),
            "tls": { "enabled": true, "server_name": hostname },
            "connect_timeout": "8s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "15s"
        }),
        json!({ "type": "direct", "tag": "direct" }),
    ];

    let mut real_dns: Vec<String> = vec![parent_domain(&hostname)];
    // Windows connectivity checks need real DNS answers.
    real_dns.push("msftncsi.com".into());
    real_dns.push("msftconnecttest.com".into());
    real_dns.sort();
    real_dns.dedup();

    Ok(build_common(&outbounds, &real_dns, false, options))
}

/// Builds the sing-box configuration for Aether modes.
///
/// Direct or
/// combined: the single outbound is SOCKS5 to the local Aether
/// process (UDP rides SOCKS5 UDP ASSOCIATE into MASQUE/WireGuard, so
/// there is no UDP reject rule) and the final outbound is still
/// exactly one fixed "proxy" — no direct fallback inside sing-box.
pub fn build_aether_config(socks_port: u16, options: &ConfigOptions) -> Result<Value> {
    if socks_port == 0 {
        return Err(Error::Validation("invalid Aether SOCKS5 port".into()));
    }
    if options.aether_path.is_none() {
        return Err(Error::Validation(
            "Aether config requires the Aether executable path".into(),
        ));
    }
    let outbounds = vec![
        json!({
            "type": "socks",
            "tag": "proxy",
            "server": "127.0.0.1",
            "server_port": socks_port,
            "version": "5",
            "connect_timeout": "8s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "15s"
        }),
        json!({ "type": "direct", "tag": "direct" }),
    ];
    let real_dns: Vec<String> = vec!["msftconnecttest.com".into(), "msftncsi.com".into()];
    Ok(build_common(&outbounds, &real_dns, true, options))
}

/// Builds the sing-box configuration for the reverse chain.
///
/// TUN -> Windscribe HTTPS proxy (detour) -> local Aether SOCKS5 ->
/// WARP -> Windscribe proxy server -> internet. The proxy outbound
/// dials a pinned IPv4 (resolved through Aether by DoH, beta.12)
/// through the Aether SOCKS5; TLS still verifies the hostname, so
/// the local resolver can never hand the chain a poisoned address
/// (sing-box resolves outbound hostnames with the local
/// default_domain_resolver even when detoured). Final exit is
/// Windscribe. UDP is rejected (TCP-only final leg).
pub fn build_reverse_config(
    host: &ResolvedHost,
    creds: &ProxyCreds,
    socks_port: u16,
    options: &ConfigOptions,
) -> Result<Value> {
    if creds.username.is_empty() || creds.password.is_empty() {
        return Err(Error::Validation("proxy credentials are empty".into()));
    }
    if socks_port == 0 {
        return Err(Error::Validation("invalid Aether SOCKS5 port".into()));
    }
    if options.aether_path.is_none() {
        return Err(Error::Validation(
            "reverse config requires the Aether executable path".into(),
        ));
    }
    let hostname = validate_proxy_hostname(&host.hostname)?;
    if !host.address.is_ipv4() {
        return Err(Error::Validation(format!(
            "proxy host {hostname} did not resolve to IPv4"
        )));
    }
    let outbounds = vec![
        json!({
            "type": "http",
            "tag": "proxy",
            "server": host.address.to_string(),
            "server_port": 443,
            "username": creds.username,
            "password": creds.password.as_str(),
            "tls": { "enabled": true, "server_name": hostname },
            "detour": "aether",
            "connect_timeout": "12s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "15s"
        }),
        json!({
            "type": "socks",
            "tag": "aether",
            "server": "127.0.0.1",
            "server_port": socks_port,
            "version": "5",
            "connect_timeout": "8s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "15s"
        }),
        json!({ "type": "direct", "tag": "direct" }),
    ];
    let mut real_dns: Vec<String> = vec![parent_domain(&hostname)];
    real_dns.push("msftncsi.com".into());
    real_dns.push("msftconnecttest.com".into());
    real_dns.sort();
    real_dns.dedup();
    Ok(build_common(&outbounds, &real_dns, false, options))
}

fn build_common(
    outbounds: &[Value],
    real_dns: &[String],
    udp_allowed: bool,
    options: &ConfigOptions,
) -> Value {
    let mut direct_paths: Vec<String> = vec![
        options.app_path.to_string_lossy().into_owned(),
        options.engine_path.to_string_lossy().into_owned(),
    ];
    if let Some(aether_path) = &options.aether_path {
        direct_paths.push(aether_path.to_string_lossy().into_owned());
    }
    let mut rules: Vec<Value> = vec![
        json!({
            "process_path": direct_paths,
            "action": "route",
            "outbound": "direct"
        }),
        json!({ "network": "udp", "port": 53, "action": "hijack-dns" }),
        json!({ "network": "tcp", "port": 53, "action": "reject" }),
    ];
    if options.allow_lan {
        rules.push(json!({
            "ip_is_private": true,
            "action": "route",
            "outbound": "direct"
        }));
    }
    rules.push(json!({ "ip_version": 6, "action": "reject" }));
    if !udp_allowed {
        rules.push(json!({ "network": "udp", "action": "reject" }));
    }

    json!({
        "log": {
            "level": "warn",
            "timestamp": true,
            "output": options.log_path.to_string_lossy()
        },
        "dns": {
            "servers": [
                { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy" },
                { "type": "local", "tag": "dns-direct" },
                { "type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15" }
            ],
            "rules": [
                { "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR" },
                { "domain_suffix": real_dns, "action": "route", "server": "dns-direct" },
                { "query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60 }
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only"
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": crate::traffic::TUN_INTERFACE_NAME,
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1400,
            "auto_route": true,
            "strict_route": true,
            "stack": "mixed"
        }],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "proxy",
            "auto_detect_interface": true,
            "find_process": true,
            "default_domain_resolver": "dns-direct"
        },
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": options.cache_path.to_string_lossy(),
                "store_fakeip": true
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn creds() -> ProxyCreds {
        ProxyCreds {
            username: "user".into(),
            password: Zeroizing::new("secret".into()),
        }
    }

    fn options(allow_lan: bool) -> ConfigOptions {
        ConfigOptions {
            app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
            engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
            aether_path: None,
            allow_lan,
            log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
        }
    }

    fn host(name: &str) -> ResolvedHost {
        ResolvedHost {
            hostname: name.into(),
            address: "203.0.113.10".parse().expect("test ip"),
        }
    }

    #[test]
    fn golden_config_has_no_local_proxy_and_no_process_name() {
        let cfg = build_config(&host("ams-001.windscribe.com"), &creds(), &options(true))
            .expect("config");
        let text = serde_json::to_string_pretty(&cfg).expect("json");
        assert!(!text.contains("process_name"), "{text}");
        assert!(!text.contains("python"), "{text}");
        assert!(!text.contains("\"type\": \"mixed\""), "{text}");
        assert!(!text.contains("20808"), "{text}");
        assert!(text.contains("process_path"), "{text}");
        assert_eq!(cfg["route"]["final"], "proxy");
        // Throughput/stability invariants: small TUN MTU for
        // TCP-in-TCP, no sniff hold, no per-connection info logging,
        // and NO urltest — one fixed host, so the exit IP cannot change
        // and live connections (Telegram uploads) are never killed by a
        // host switch.
        assert_eq!(cfg["inbounds"][0]["mtu"], 1400);
        assert_eq!(cfg["inbounds"][0]["stack"], "mixed");
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
        assert_eq!(cfg["log"]["level"], "warn");
        assert!(!text.contains("\"sniff\""), "{text}");
        assert!(!text.contains("urltest"), "{text}");
        assert!(!text.contains("interrupt_exist_connections"), "{text}");
        assert_eq!(cfg["outbounds"].as_array().map(Vec::len), Some(2));
        assert_eq!(cfg["outbounds"][0]["tcp_keep_alive"], "30s");
        assert_eq!(cfg["outbounds"][0]["tcp_keep_alive_interval"], "15s");
        assert_eq!(cfg["outbounds"][0]["tag"], "proxy");
        assert_eq!(cfg["outbounds"][0]["type"], "http");
        assert_eq!(cfg["inbounds"].as_array().map(Vec::len), Some(1));
        assert_eq!(cfg["inbounds"][0]["type"], "tun");
    }

    #[test]
    fn lan_rule_only_when_enabled() {
        let on = build_config(&host("ams-001.windscribe.com"), &creds(), &options(true))
            .expect("config");
        let off = build_config(&host("ams-001.windscribe.com"), &creds(), &options(false))
            .expect("config");
        assert!(on.to_string().contains("ip_is_private"));
        assert!(!off.to_string().contains("ip_is_private"));
    }

    #[test]
    fn dns_hijacks_udp_only_and_ncsi_uses_direct_dns() {
        let cfg = build_config(&host("ams-001.windscribe.com"), &creds(), &options(true))
            .expect("config");
        let rules = cfg["route"]["rules"].as_array().expect("rules");
        let udp_hijack = rules.iter().any(|r| {
            r.get("action") == Some(&serde_json::json!("hijack-dns"))
                && r.get("network") == Some(&serde_json::json!("udp"))
        });
        assert!(udp_hijack, "UDP 53 must be hijacked");
        // Regression (beta.8): hijack/TCP-53-reject must come BEFORE
        // ip_is_private, or DNS to a private router resolver bypasses
        // fake-IP entirely under the default allow_lan=true.
        let hijack_pos = rules
            .iter()
            .position(|r| r.get("action") == Some(&json!("hijack-dns")))
            .expect("hijack rule present");
        let tcp53_pos = rules
            .iter()
            .position(|r| {
                r.get("action") == Some(&json!("reject"))
                    && r.get("network") == Some(&json!("tcp"))
                    && r.get("port") == Some(&json!(53))
            })
            .expect("tcp 53 rule present");
        let private_pos = rules
            .iter()
            .position(|r| r.get("ip_is_private") == Some(&json!(true)))
            .expect("private rule present");
        assert!(
            hijack_pos < private_pos,
            "hijack must precede private: {rules:?}"
        );
        assert!(
            tcp53_pos < private_pos,
            "TCP 53 reject must precede private: {rules:?}"
        );
        assert_eq!(cfg["dns"]["servers"][1]["tag"], "dns-direct");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "local");
        assert_eq!(cfg["dns"]["rules"][1]["server"], "dns-direct");
    }

    #[test]
    fn hostile_hostname_is_rejected_at_config_time() {
        let err = build_config(&host("evil.example.com"), &creds(), &options(true));
        assert!(err.is_err());
    }

    #[test]
    fn empty_creds_are_rejected() {
        let empty = ProxyCreds {
            username: String::new(),
            password: Zeroizing::new(String::new()),
        };
        assert!(build_config(&host("ams-001.windscribe.com"), &empty, &options(true)).is_err());
    }

    #[test]
    fn aether_config_is_socks_with_udp_and_direct_aether_process() {
        let mut opts = options(true);
        opts.aether_path = Some(PathBuf::from(r"C:\Program Files\WindBro\engine\aether.exe"));
        let cfg = build_aether_config(1819, &opts).expect("aether config");
        let text = cfg.to_string();
        assert_eq!(cfg["outbounds"][0]["type"], "socks");
        assert_eq!(cfg["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(cfg["outbounds"][0]["server_port"], 1819);
        assert_eq!(cfg["route"]["final"], "proxy");
        // UDP must NOT be rejected: calls/games ride SOCKS5 UDP.
        let rules = cfg["route"]["rules"].as_array().expect("rules");
        assert!(
            !rules.iter().any(|r| r.get("network") == Some(&json!("udp"))
                && r.get("action") == Some(&json!("reject"))
                && r.get("port").is_none()),
            "{rules:?}"
        );
        // DNS hijack still precedes the private/LAN rule.
        let hijack_pos = rules
            .iter()
            .position(|r| r.get("action") == Some(&json!("hijack-dns")))
            .expect("hijack");
        let private_pos = rules
            .iter()
            .position(|r| r.get("ip_is_private") == Some(&json!(true)))
            .expect("private");
        assert!(hijack_pos < private_pos);
        // Aether itself goes direct by exact path, never process_name.
        assert!(text.contains("aether.exe"), "{text}");
        assert!(!text.contains("process_name"), "{text}");
        assert!(!text.contains("urltest"), "{text}");
        // No aether path / bad port are rejected.
        assert!(build_aether_config(1819, &options(true)).is_err());
        assert!(build_aether_config(0, &opts).is_err());
    }
}
