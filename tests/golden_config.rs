//! Golden test: the exact sing-box config shape is pinned. CI also runs
//! `sing-box check` with the real v1.14.11 binary on this fixture.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
use std::path::PathBuf;
use windbro::config::{ConfigOptions, ResolvedHost, build_config};
use windbro::models::ProxyCreds;
use zeroize::Zeroizing;

#[test]
fn config_matches_golden_fixture() {
    let creds = ProxyCreds {
        username: "user".into(),
        password: Zeroizing::new("secret".into()),
    };
    let options = ConfigOptions {
        app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
        engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
        aether_path: None,
        allow_lan: true,
        log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
        cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
    };
    let host = ResolvedHost {
        hostname: "ams-001.windscribe.com".into(),
        address: "203.0.113.10".parse().expect("ip"),
    };
    let actual = build_config(&host, &creds, &options).expect("config");
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("golden_singbox_config.json")).expect("golden json");
    assert_eq!(actual, golden);
}

#[test]
fn aether_config_matches_golden_fixture() {
    let options = ConfigOptions {
        app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
        engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
        aether_path: Some(PathBuf::from(r"C:\Program Files\WindBro\engine\aether.exe")),
        allow_lan: true,
        log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
        cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
    };
    let actual = windbro::config::build_aether_config(1819, &options).expect("aether config");
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("golden_aether_singbox_config.json"))
            .expect("golden json");
    assert_eq!(actual, golden);
}

#[test]
fn reverse_config_matches_golden_fixture() {
    let creds = ProxyCreds {
        username: "user".into(),
        password: Zeroizing::new("secret".into()),
    };
    let options = ConfigOptions {
        app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
        engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
        aether_path: Some(PathBuf::from(r"C:\Program Files\WindBro\engine\aether.exe")),
        allow_lan: true,
        log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
        cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
    };
    // beta.12: pinned IPv4 (resolved through Aether by DoH), TLS
    // still verifies the hostname; never a hostname sing-box would
    // resolve with the local resolver despite the detour.
    let host = ResolvedHost {
        hostname: "ams-001.windscribe.com".into(),
        address: "203.0.113.10".parse().expect("ip"),
    };
    let actual = windbro::config::build_reverse_config(&host, &creds, 1819, &options)
        .expect("reverse config");
    assert_eq!(actual["outbounds"][0]["server"], "203.0.113.10");
    assert_eq!(
        actual["outbounds"][0]["tls"]["server_name"],
        "ams-001.windscribe.com"
    );
    // Chain order is the feature: proxy detours through Aether.
    assert_eq!(actual["outbounds"][0]["detour"], "aether");
    assert_eq!(actual["outbounds"][1]["tag"], "aether");
    assert_eq!(actual["route"]["final"], "proxy");
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("golden_reverse_singbox_config.json"))
            .expect("golden json");
    assert_eq!(actual, golden);
}
