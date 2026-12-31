//! Property/fuzz-style tests for parsers and validators.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
use proptest::prelude::*;
use std::path::PathBuf;
use windbro::config::{ConfigOptions, ResolvedHost, build_config};
use windbro::models::ProxyCreds;
use windbro::validation::{PROXY_HOST_SUFFIXES, captcha, validate_proxy_hostname};
use zeroize::Zeroizing;

proptest! {
    #[test]
    fn hostname_validation_never_panics(input in ".{0,300}") {
        let _ = validate_proxy_hostname(&input);
    }

    #[test]
    fn accepted_hostnames_always_end_with_allowlisted_suffix(
        label in "[a-z0-9]([a-z0-9-]{0,18}[a-z0-9])?",
        suffix in prop::sample::select(PROXY_HOST_SUFFIXES.to_vec()),
    ) {
        let host = format!("{label}.{suffix}");
        let normalized = validate_proxy_hostname(&host).expect("allowlisted host");
        prop_assert!(PROXY_HOST_SUFFIXES.iter().any(|s| normalized.ends_with(s)));
    }

    #[test]
    fn captcha_bounds_are_enforced(
        solution in -1000_i64..1000,
        trail in prop::collection::vec(-100_i64..500, 0..80),
    ) {
        let result = captcha::validate_solution(solution, &trail, &trail);
        let expected_ok = (0..=4096).contains(&solution)
            && trail.len() <= 50
            && trail.iter().all(|x| (0..=221).contains(x));
        prop_assert_eq!(result.is_ok(), expected_ok);
    }

    #[test]
    fn config_generation_never_panics_on_hostile_hosts(host in ".{0,200}") {
        let creds = ProxyCreds {
            username: "user".into(),
            password: Zeroizing::new("pass".into()),
        };
        let options = ConfigOptions {
            app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
            engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
            aether_path: None,
            allow_lan: true,
            log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
        };
        let resolved = ResolvedHost {
            hostname: host,
            address: "203.0.113.10".parse().expect("ip"),
        };
        if let Ok(config) = build_config(&resolved, &creds, &options) {
            let text = config.to_string();
            prop_assert!(!text.contains("process_name"));
            prop_assert!(!text.contains("\"type\":\"mixed\""));
        }
    }

    #[test]
    fn server_list_parser_never_panics(input in ".{0,2000}") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&input) {
            let _ = windbro::api::parse_server_list(&value);
            let _ = windbro::api::parse_session(&value, "fallback");
            let _ = windbro::api::parse_auth_token(&value);
            let _ = windbro::api::parse_credentials(&value);
        }
    }
}
