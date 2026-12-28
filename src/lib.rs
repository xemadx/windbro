//! WindBro: unofficial Windscribe HTTPS-proxy client for Windows.
//!
//! Application code is 100% Rust, including the Dioxus Desktop UI. The
//! tunnel engine is the pinned sing-box release, verified by hash.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod api;
pub mod config;
pub mod error;
pub mod flags;
pub mod helper;
pub mod i18n;
pub mod ipc;
pub mod models;
pub mod ping;
pub mod platform;
pub mod redact;
pub mod service;
pub mod state;
pub mod storage;
pub mod traffic;
pub mod validation;

#[cfg(feature = "gui")]
pub mod ui;

/// Application version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs offline self-tests (no GUI, no network, no credentials).
/// Returns a human-readable report; `Err` means a check failed.
pub fn self_test() -> error::Result<String> {
    use std::path::PathBuf;
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("Badban {VERSION}"));
    lines.push(format!("sing-box {}", ipc::SING_BOX_VERSION));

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
            allow_lan: true,
            log_path: PathBuf::from(r"C:\ProgramData\WindBro\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\WindBro\cache.db"),
        },
    )?;
    let text = cfg.to_string();
    if text.contains("process_name")
        || text.contains("\"type\": \"mixed\"")
        || text.contains("urltest")
    {
        return Err(error::Error::Validation(
            "config contains a forbidden inbound or rule".into(),
        ));
    }
    lines.push("sing-box config invariants: ok".into());

    // Engine files, when present next to the executable.
    let dir = helper::engine_dir();
    if dir.join("sing-box.exe").exists() {
        helper::verify_engine(&dir)?;
        lines.push("engine hashes: ok".into());
    } else {
        lines.push("engine hashes: skipped (engine not installed next to exe)".into());
    }

    lines.push("self-test: ok".into());
    Ok(lines.join("\n"))
}
