//! Endpoint scanner.
//!
//! Runs the unmodified Aether core with
//! `--scan <mode>` for the selected protocol and reads its log.
//! Candidates are verified by the core with a real handshake +
//! data-plane probe, so every result is an endpoint that actually
//! answered, with its real RTT.
//!
//! The core goes on to connect after scanning; Badban stops it as
//! soon as the best endpoint is known (plus a short grace to collect
//! late candidates). Scanning runs in the UI process (no UAC prompt
//! just to scan) and is blocked while a tunnel is live: a scan inside
//! a live tunnel would measure the tunnel, not the network.

use crate::aether::{
    AetherProtocol, AetherScanMode, ScanResult, build_scan_args, merge_scan_results,
    parse_scan_line,
};
use crate::error::{Error, Result};
use crate::redact::redact_line;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Collect late candidates after the best is known: stop once a
/// useful list exists, but never wait long for stragglers.
const BEST_GRACE: Duration = Duration::from_millis(2500);
const BEST_GRACE_MAX: Duration = Duration::from_secs(12);
const BEST_GRACE_RESULTS: usize = 5;

/// A free loopback TCP port for the core's SOCKS5 bind.
pub fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|error| Error::io("reserve loopback port", error))?;
    let port = listener
        .local_addr()
        .map_err(|error| Error::io("read loopback port", error))?
        .port();
    drop(listener);
    Ok(port)
}

/// Whether an Aether identity already exists in `work_dir` (first run
/// provisions a free WARP identity and gets a longer deadline).
#[must_use]
pub fn has_identity(work_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(work_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        name.starts_with("aether")
            && std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
            && !name.contains("lastconn")
    })
}

/// Config file path inside an Aether work directory.
#[must_use]
pub fn config_path(work_dir: &Path) -> PathBuf {
    work_dir.join("aether.toml")
}

/// Prepares an Aether child command with the mandatory environment:
/// TLS verification on, ECH explicitly absent.
pub fn aether_command(binary: &Path, args: &[String], work_dir: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .args(args)
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("HOME", work_dir)
        .env("TMPDIR", work_dir)
        .env("TEMP", work_dir)
        .env("TMP", work_dir)
        .env("AETHER_TLS_VERIFY", "1")
        // beta.14 stability/quality: h2 PING every 15s keeps NAT
        // mappings alive, but a 60s pong deadline means a brief
        // stall never tears the tunnel down into a reconnect.
        // Inner TCP keepalive 30s (core default 60s) detects a dead
        // peer sooner without touching live flows.
        .env("AETHER_MASQUE_H2_KEEPALIVE_SECS", "15")
        .env("AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS", "60")
        .env("AETHER_TCP_KEEPALIVE_SECS", "30")
        .env_remove("AETHER_ECH");
    crate::platform::hide_console(&mut command);
    command
}

/// Blocking scan. Returns merged results fastest-first (empty when
/// nothing answered). `on_event` receives redacted core log lines for
/// the live UI log; `cancel` stops the core promptly.
pub fn scan(
    binary: &Path,
    work_dir: &Path,
    protocol: AetherProtocol,
    mode: AetherScanMode,
    timeout: Duration,
    cancel: &Arc<AtomicBool>,
    on_event: &Arc<dyn Fn(String) + Send + Sync>,
) -> Result<Vec<ScanResult>> {
    std::fs::create_dir_all(work_dir)
        .map_err(|error| Error::io("create Aether directory", error))?;
    let socks_port = free_port()?;
    let args = build_scan_args(
        socks_port,
        &config_path(work_dir).to_string_lossy(),
        protocol,
        mode,
    );
    let mut child = aether_command(binary, &args, work_dir)
        .spawn()
        .map_err(|error| Error::io("start Aether scanner", error))?;
    on_event(format!(
        "scan start protocol={} mode={}",
        protocol.key(),
        mode.key()
    ));

    let found: Arc<Mutex<Vec<ScanResult>>> = Arc::new(Mutex::new(Vec::new()));
    let best_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let deadline = Instant::now() + timeout;

    // Drain stdout and stderr concurrently; the core logs to either.
    let mut readers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let mut pipes: Vec<Box<dyn std::io::Read + Send>> = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        pipes.push(Box::new(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        pipes.push(Box::new(stderr));
    }
    for pipe in pipes {
        let found = Arc::clone(&found);
        let best_at = Arc::clone(&best_at);
        let on_event = Arc::clone(on_event);
        readers.push(std::thread::spawn(move || {
            let reader = BufReader::new(pipe);
            for line in reader.lines() {
                let Ok(raw) = line else { break };
                let clean = redact_line(&crate::helper::strip_ansi(&raw), &[]);
                on_event(clean.clone());
                if let Some(result) = parse_scan_line(&clean) {
                    if result.best {
                        let mut guard = match best_at.lock() {
                            Ok(guard) => guard,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        if guard.is_none() {
                            *guard = Some(Instant::now());
                        }
                    }
                    let mut guard = match found.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard.push(result);
                }
            }
        }));
    }

    // Watchdog: cancel, outer timeout, or best-known grace.
    loop {
        if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
            kill_child(&mut child);
            break;
        }
        let best_elapsed = {
            let guard = match best_at.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.map(|at| at.elapsed())
        };
        if let Some(elapsed) = best_elapsed {
            let count = {
                let guard = match found.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.len()
            };
            if elapsed >= BEST_GRACE_MAX || (elapsed >= BEST_GRACE && count >= BEST_GRACE_RESULTS) {
                kill_child(&mut child);
                break;
            }
        }
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(150)),
            Err(_) => break,
        }
    }
    let _ = child.wait();
    for reader in readers {
        let _ = reader.join();
    }

    if cancel.load(Ordering::SeqCst) {
        return Err(Error::Cancelled);
    }
    let results = {
        let guard = match found.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        merge_scan_results(&guard)
    };
    on_event(format!(
        "scan done protocol={} mode={} results={} best={}",
        protocol.key(),
        mode.key(),
        results.len(),
        results
            .first()
            .map_or("none", |result| result.endpoint.as_str())
    ));
    Ok(results)
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_detection() {
        let dir = std::env::temp_dir().join(format!("badban-aether-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        assert!(!has_identity(&dir));
        std::fs::write(dir.join("aether-lastconn.toml"), "x").expect("write");
        assert!(!has_identity(&dir));
        std::fs::write(dir.join("aether.toml"), "x").expect("write");
        assert!(has_identity(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn free_port_is_usable() {
        let port = free_port().expect("port");
        assert!(port > 0);
    }
}
