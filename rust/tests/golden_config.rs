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
        allow_lan: true,
        log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
        cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
    };
    let hosts = vec![
        ResolvedHost {
            hostname: "ams-001.windscribe.com".into(),
            address: "203.0.113.10".parse().expect("ip"),
        },
        ResolvedHost {
            hostname: "ams-002.windscribe.com".into(),
            address: "203.0.113.10".parse().expect("ip"),
        },
    ];
    let actual = build_config(&hosts, &creds, &options).expect("config");
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("golden_singbox_config.json")).expect("golden json");
    assert_eq!(actual, golden);
}
