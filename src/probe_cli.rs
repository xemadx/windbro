//! CI-only Aether protocol probe (`--aether-probe`, demo feature).
//!
//! Never compiled into release builds. Runs the bundled unmodified
//! Aether binary with exactly the arguments the app builds, proves a
//! real WARP exit over TCP, real UDP DNS, and measures download
//! speed, then prints one `RESULT {json}` line for the CI table.

#![allow(clippy::print_stdout)]

use crate::aether::{
    AetherProtocol, AetherScanMode, Attempt, build_protocol_args, smart_attempt_deadline,
};
use crate::bridge::{socks_download_probe, socks_udp_dns_probe, socks_warp_probe};
use crate::error::{Error, Result};
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// Runs one protocol probe. Args after `--aether-probe`:
/// `<protocol-key> [endpoint|-] [noize|-] [scan]`.
pub fn run(args: &[String]) -> Result<String> {
    let protocol = AetherProtocol::from_key(args.first().map_or("masque_h2", String::as_str));
    let mut endpoint = args.get(1).filter(|value| value.as_str() != "-").cloned();
    let noize = args.get(2).filter(|value| value.as_str() != "-").cloned();
    let do_scan = args.iter().any(|value| value == "scan");

    let binary = crate::helper::verify_aether(&crate::helper::engine_dir())?;
    let work_dir = std::env::temp_dir().join("badban-aether-probe");
    std::fs::create_dir_all(&work_dir).map_err(|e| Error::io("create probe dir", e))?;

    let mut scan_best: Option<String> = None;
    let mut scan_count = 0_usize;
    let mut scan_ms = 0_u128;
    if do_scan {
        let started = Instant::now();
        let cancel = Arc::new(AtomicBool::new(false));
        let callback: Arc<dyn Fn(String) + Send + Sync> =
            Arc::new(|line: String| println!("scan: {line}"));
        let results = crate::scanner::scan(
            &binary,
            &work_dir,
            protocol,
            AetherScanMode::Turbo,
            crate::aether::AUTO_SCAN_TIMEOUT,
            &cancel,
            &callback,
        )?;
        scan_ms = started.elapsed().as_millis();
        scan_count = results.len();
        scan_best = results.first().map(|result| result.endpoint.clone());
        if endpoint.is_none() {
            endpoint.clone_from(&scan_best);
        }
    }

    let attempt = Attempt {
        endpoint: endpoint.clone(),
        noize,
        ..Attempt::default()
    };
    if !attempt.is_valid() {
        return Err(Error::Validation("invalid probe attempt".into()));
    }
    let socks_port = crate::scanner::free_port()?;
    let core_args = build_protocol_args(
        socks_port,
        &crate::scanner::config_path(&work_dir).to_string_lossy(),
        protocol,
        &attempt,
    );
    println!("aether args: {}", core_args.join(" "));
    let mut command = crate::scanner::aether_command(&binary, &core_args, &work_dir);
    if protocol == AetherProtocol::Wireguard {
        command
            .env("AETHER_WG_STALE_SECS", "8")
            .env("AETHER_WG_ENDPOINT_COOLDOWN_SECS", "30");
    }
    let mut child = command.spawn().map_err(|e| Error::io("start Aether", e))?;
    let mut pipes: Vec<Box<dyn std::io::Read + Send>> = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        pipes.push(Box::new(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        pipes.push(Box::new(stderr));
    }
    for pipe in pipes {
        std::thread::spawn(move || {
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(std::result::Result::ok) {
                println!("aether: {}", crate::redact::redact_line(&line, &[]));
            }
        });
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::io("build probe runtime", e))?;
    let has_identity = crate::scanner::has_identity(&work_dir);
    let deadline = smart_attempt_deadline(protocol, has_identity) + Duration::from_secs(30);
    let started = Instant::now();
    let outcome = runtime.block_on(async {
        let deadline_at = Instant::now() + deadline;
        let trace = loop {
            if Instant::now() >= deadline_at {
                return Err(Error::Engine(format!(
                    "Aether {} not ready within {}s",
                    protocol.label(),
                    deadline.as_secs()
                )));
            }
            match socks_warp_probe(socks_port, Duration::from_secs(10)).await {
                Ok(trace) if trace.warp_on => break trace,
                Ok(trace) => {
                    return Err(Error::Engine(format!("exit is not WARP (ip={})", trace.ip)));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(1500)).await,
            }
        };
        let connect_ms = started.elapsed().as_millis();
        let udp = socks_udp_dns_probe(socks_port, Duration::from_secs(15)).await;
        let download = socks_download_probe(socks_port, Duration::from_secs(30)).await;
        Ok::<_, Error>((trace, connect_ms, udp, download))
    });
    let _ = child.kill();
    let _ = child.wait();
    let (trace, connect_ms, udp, download) = outcome?;
    let udp_ok = udp.is_ok();
    let udp_ms = udp.as_ref().map(std::time::Duration::as_millis).ok();
    let result = serde_json::json!({
        "protocol": protocol.key(),
        "endpoint": endpoint,
        "combo": attempt.combo_label(),
        "scan_count": scan_count,
        "scan_best": scan_best,
        "scan_ms": scan_ms,
        "connect_ms": connect_ms,
        "warp_ip": trace.ip,
        "warp_loc": trace.loc,
        "warp_on": trace.warp_on,
        "udp_ok": udp.is_ok(),
        "udp_ms": udp_ms,
        "udp_error": udp.err().map(|e| e.to_string()),
        "download_mbps": download.as_ref().ok(),
        "download_error": download.err().map(|e| e.to_string()),
    });
    if !udp_ok {
        return Err(Error::Engine(format!("UDP probe failed; RESULT {result}")));
    }
    Ok(format!("RESULT {result}"))
}
