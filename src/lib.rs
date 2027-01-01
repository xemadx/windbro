//! WindBro: unofficial Windscribe HTTPS-proxy client for Windows.
//!
//! Application code is 100% Rust, including the Dioxus Desktop UI. The
//! tunnel engine is the pinned sing-box release, verified by hash.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod aether;
pub mod api;
pub mod bridge;
pub mod config;
pub mod error;
pub mod flags;
pub mod helper;
pub mod i18n;
pub mod ipc;
pub mod models;
pub mod ping;
pub mod platform;
pub mod quality;
pub mod redact;
pub mod scanner;
pub mod service;
pub mod state;
pub mod storage;
pub mod traffic;
pub mod validation;
pub mod watchdog;

#[cfg(feature = "gui")]
pub mod ui;

#[cfg(feature = "demo")]
pub mod probe_cli;

/// Application version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs offline self-tests (no GUI, no network, no credentials).
/// Returns a human-readable report; `Err` means a check failed.
pub fn self_test() -> error::Result<String> {
    use std::path::PathBuf;
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("Badban {VERSION}"));
    lines.push(format!("sing-box {}", ipc::SING_BOX_VERSION));
    lines.push(format!(
        "aether {} (separate AGPL-3.0 process)",
        aether::AETHER_VERSION
    ));

    // Flag assets.
    if flags::flag_svg("IR").is_none() || flags::flag_svg("UK").is_none() {
        return Err(error::Error::Validation("flag assets missing".into()));
    }
    lines.push("flags: ok".into());

    // Allowlist.
    if validation::validate_proxy_hostname("evil.example.com").is_ok() {
        return Err(error::Error::Validation("allowlist is broken".into()));
    }
    lines.push("hostname allowlist: ok".into());

    // Config generation invariants.
    let creds = models::ProxyCreds {
        username: "self-test".into(),
        password: zeroize::Zeroizing::new("self-test".into()),
    };
    let cfg = config::build_config(
        &config::ResolvedHost {
            hostname: "ams-001.windscribe.com".into(),
            address: "203.0.113.10"
                .parse()
                .map_err(|_| error::Error::Validation("test ip".into()))?,
        },
        &creds,
        &config::ConfigOptions {
            app_path: PathBuf::from(r"C:\Program Files\WindBro\WindBro.exe"),
            engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
            aether_path: None,
            allow_lan: true,
            log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
        },
    )?;
    let text = cfg.to_string();
    if text.contains("process_name")
        || text.contains("\"type\": \"mixed\"")
        || text.contains("urltest")
        || !text.contains("tcp_keep_alive")
    {
        return Err(error::Error::Validation(
            "config contains a forbidden inbound or rule".into(),
        ));
    }
    lines.push("sing-box config invariants: ok".into());

    // Aether invariants: TLS verification mandatory, ECH/Tor/Psiphon
    // never passed, SOCKS config allows UDP and routes Aether direct.
    for protocol in aether::AetherProtocol::ALL {
        let args =
            aether::build_protocol_args(1819, "aether.toml", protocol, &aether::Attempt::default());
        if !args.iter().any(|arg| arg == "--tls-verify")
            || args.iter().any(|arg| arg.contains("ech"))
            || args.iter().any(|arg| arg.contains("tor"))
            || args.iter().any(|arg| arg.contains("psiphon"))
        {
            return Err(error::Error::Validation(
                "Aether arguments violate TLS/ECH policy".into(),
            ));
        }
    }
    let aether_cfg = config::build_aether_config(
        1819,
        &config::ConfigOptions {
            app_path: PathBuf::from(r"C:\Program Files\WindBro\Badban.exe"),
            engine_path: PathBuf::from(r"C:\Program Files\WindBro\engine\sing-box.exe"),
            aether_path: Some(PathBuf::from(r"C:\Program Files\WindBro\engine\aether.exe")),
            allow_lan: true,
            log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
        },
    )?;
    let aether_text = aether_cfg.to_string();
    if !aether_text.contains("\"type\":\"socks\"")
        || aether_text.contains("process_name")
        || !aether_text.contains("aether.exe")
    {
        return Err(error::Error::Validation(
            "Aether sing-box config invariants are broken".into(),
        ));
    }
    lines.push("aether invariants: ok".into());

    // Watchdog invariants: bounded backoff, probe failures never
    // reconnect (beta.14 stability), manual disconnect disarms.
    if watchdog::reconnect_backoff(100) != watchdog::MAX_BACKOFF
        || watchdog::FAILURES_BEFORE_RECONNECT < 2
    {
        return Err(error::Error::Validation(
            "watchdog bounds are broken".into(),
        ));
    }
    let mut wd = watchdog::Watchdog::new(None);
    for _ in 0..20 {
        if wd.on_probe_failure() == watchdog::ProbeOutcome::Dead {
            return Err(error::Error::Validation(
                "periodic probe would reconnect a live session".into(),
            ));
        }
    }
    wd.disarm();
    if wd.register_reconnect_attempt().is_some() {
        return Err(error::Error::Validation(
            "disarmed watchdog would reconnect".into(),
        ));
    }
    lines.push("watchdog invariants: ok".into());

    // Engine files, when present next to the executable.
    let dir = helper::engine_dir();
    if dir.join("sing-box.exe").exists() {
        helper::verify_engine(&dir)?;
        if dir.join("aether.exe").exists() {
            helper::verify_aether(&dir)?;
        }
        lines.push("engine hashes: ok".into());
    } else {
        lines.push("engine hashes: skipped (engine not installed next to exe)".into());
    }

    lines.push("self-test: ok".into());
    Ok(lines.join("\n"))
}
