//! sing-box configuration generation.
//!
//! Security invariants enforced here and covered by golden tests:
//! - no local proxy inbound of any kind;
//! - no `process_name` rules (the Python build let every `python.exe`
//!   bypass the tunnel) — only the exact `process_path` of WindBro itself
//!   and of the sing-box engine go direct, for API and proxy traffic;
//! - public UDP is rejected, DNS is hijacked into fake-IP + DoH-over-proxy;
//! - the final outbound is the proxy; there is no direct fallback.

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

/// Builds the complete sing-box configuration as JSON.
///
/// Every hostname is re-validated here even though the API client already
/// filtered the list: the helper treats its IPC input as untrusted.
pub fn build_config(
    hosts: &[ResolvedHost],
    creds: &ProxyCreds,
    options: &ConfigOptions,
) -> Result<Value> {
    if hosts.is_empty() {
        return Err(Error::Validation(
            "at least one proxy host is required".into(),
        ));
    }
    if hosts.len() > 4 {
        return Err(Error::Validation(
            "at most four proxy hosts are allowed".into(),
        ));
    }
    if creds.username.is_empty() || creds.password.is_empty() {
        return Err(Error::Validation("proxy credentials are empty".into()));
    }

    let mut outbounds: Vec<Value> = Vec::new();
    let mut members: Vec<String> = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        let hostname = validate_proxy_hostname(&host.hostname)?;
        if !host.address.is_ipv4() {
            return Err(Error::Validation(format!(
                "proxy host {hostname} did not resolve to IPv4"
            )));
        }
        let tag = if hosts.len() == 1 {
            "proxy".to_owned()
        } else {
            format!("ws-{}", i + 1)
        };
        members.push(tag.clone());
        outbounds.push(json!({
            "type": "http",
            "tag": tag,
            "server": host.address.to_string(),
            "server_port": 443,
            "username": creds.username,
            "password": creds.password.as_str(),
            "tls": { "enabled": true, "server_name": hostname },
            "connect_timeout": "8s"
        }));
    }
    if hosts.len() > 1 {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "proxy",
            "outbounds": members,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "1m",
            "tolerance": 150,
            "interrupt_exist_connections": true
        }));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut real_dns: Vec<String> = hosts.iter().map(|h| parent_domain(&h.hostname)).collect();
    // Windows connectivity checks need real DNS answers.
    real_dns.push("msftncsi.com".into());
    real_dns.push("msftconnecttest.com".into());
    real_dns.sort();
    real_dns.dedup();

    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "port": 53, "action": "hijack-dns" }),
        json!({
            "process_path": [
                options.app_path.to_string_lossy(),
                options.engine_path.to_string_lossy()
            ],
            "action": "route",
            "outbound": "direct"
        }),
    ];
    if options.allow_lan {
        rules.push(json!({
            "ip_is_private": true,
            "action": "route",
            "outbound": "direct"
        }));
    }
    rules.push(json!({ "network": "udp", "action": "reject" }));

    Ok(json!({
        "log": {
            "level": "info",
            "timestamp": true,
            "output": options.log_path.to_string_lossy()
        },
        "dns": {
            "servers": [
                { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy" },
                { "type": "fakeip", "tag": "dns-fake", "inet4_range": "198.18.0.0/15" }
            ],
            "rules": [
                { "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR" },
                { "domain_suffix": real_dns, "action": "route", "server": "dns-remote" },
                { "query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60 }
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only"
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "WindBro",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 9000,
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
            "default_domain_resolver": "dns-remote"
        },
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": options.cache_path.to_string_lossy(),
                "store_fakeip": true
            }
        }
    }))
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
        let cfg = build_config(
            &[
                host("ams-001.windscribe.com"),
                host("ams-002.windscribe.com"),
            ],
            &creds(),
            &options(true),
        )
        .expect("config");
        let text = serde_json::to_string_pretty(&cfg).expect("json");
        assert!(!text.contains("process_name"), "{text}");
        assert!(!text.contains("python"), "{text}");
        assert!(!text.contains("\"type\": \"mixed\""), "{text}");
        assert!(!text.contains("20808"), "{text}");
        assert!(text.contains("process_path"), "{text}");
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["inbounds"].as_array().map(Vec::len), Some(1));
        assert_eq!(cfg["inbounds"][0]["type"], "tun");
    }

    #[test]
    fn lan_rule_only_when_enabled() {
        let on = build_config(&[host("ams-001.windscribe.com")], &creds(), &options(true))
            .expect("config");
        let off = build_config(&[host("ams-001.windscribe.com")], &creds(), &options(false))
            .expect("config");
        assert!(on.to_string().contains("ip_is_private"));
        assert!(!off.to_string().contains("ip_is_private"));
    }

    #[test]
    fn hostile_hostname_is_rejected_at_config_time() {
        let err = build_config(&[host("evil.example.com")], &creds(), &options(true));
        assert!(err.is_err());
    }

    #[test]
    fn empty_hosts_and_empty_creds_are_rejected() {
        assert!(build_config(&[], &creds(), &options(true)).is_err());
        let empty = ProxyCreds {
            username: String::new(),
            password: Zeroizing::new(String::new()),
        };
        assert!(build_config(&[host("ams-001.windscribe.com")], &empty, &options(true)).is_err());
    }
}
