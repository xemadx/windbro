//! Internet quality analysis (beta.14).
//!
//! DNS, TCP/UDP reachability, ping/jitter/packet-loss, common
//! ports, and a real endpoint scan of every Aether transport,
//! ending in one actionable recommendation (protocol + pinned
//! endpoint + proven SNI).
//!
//! It never touches a live tunnel: the UI blocks it while connected
//! (a scan inside the tunnel would measure the tunnel, not the
//! user's internet) and says so clearly.

use crate::aether::AetherProtocol;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// One transport's scan outcome.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProtocolQuality {
    /// Protocol key (`masque_h2`, ...).
    pub protocol: String,
    /// Display label.
    pub label: String,
    /// Endpoints that answered the real handshake scan.
    pub answered: usize,
    /// Fastest answering endpoint, when any.
    pub best_endpoint: Option<String>,
    /// Fastest handshake RTT in milliseconds.
    pub best_rtt_ms: Option<f64>,
    /// SNI the best endpoint's scan proved, when non-default.
    pub best_sni: Option<String>,
    /// Named failure when nothing answered.
    pub error: Option<String>,
}

/// Full quality report shown in Settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualityReport {
    /// System DNS resolution time (median of samples), ms.
    pub dns_ms: Option<f64>,
    /// TCP connect RTT to 1.1.1.1:443 (median), ms.
    pub tcp_ping_ms: Option<f64>,
    /// TCP jitter: mean absolute difference between samples, ms.
    pub jitter_ms: Option<f64>,
    /// TCP sample loss percentage (0-100).
    pub tcp_loss_pct: f64,
    /// UDP DNS RTT to 1.1.1.1:53 (median), ms.
    pub udp_ping_ms: Option<f64>,
    /// UDP sample loss percentage (0-100).
    pub udp_loss_pct: f64,
    /// TCP ports that answered on 1.1.1.1.
    pub open_ports: Vec<u16>,
    /// Per-transport scan outcomes, UI order.
    pub protocols: Vec<ProtocolQuality>,
    /// Overall grade key: `excellent|good|fair|poor`.
    pub grade: String,
    /// Recommended protocol key, when one answered.
    pub recommended_protocol: Option<String>,
    /// Recommended pinned endpoint for that protocol.
    pub recommended_endpoint: Option<String>,
    /// Recommended endpoint RTT, ms.
    pub recommended_rtt_ms: Option<f64>,
    /// Machine-readable reason key for the UI explanation:
    /// `udp_blocked|udp_lossy|fastest|only_working|none`.
    pub reason: String,
}

/// Median of samples; `None` when empty.
#[must_use]
pub fn median(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some(f64::midpoint(sorted[mid - 1], sorted[mid]))
    }
}

/// Jitter: mean absolute difference between consecutive samples.
#[must_use]
pub fn jitter(samples: &[f64]) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let total: f64 = samples
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).abs())
        .sum();
    #[allow(clippy::cast_precision_loss)]
    Some(total / (samples.len() - 1) as f64)
}

/// Loss percentage from attempted/succeeded counts.
#[must_use]
pub fn loss_pct(attempted: usize, succeeded: usize) -> f64 {
    if attempted == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let pct = (attempted.saturating_sub(succeeded)) as f64 * 100.0 / attempted as f64;
    pct.clamp(0.0, 100.0)
}

/// Whether a protocol rides UDP (needs UDP to pass cleanly).
#[must_use]
pub const fn is_udp_protocol(protocol: AetherProtocol) -> bool {
    matches!(
        protocol,
        AetherProtocol::MasqueH3 | AetherProtocol::Wireguard
    )
}

/// Picks the best transport for this internet.
///
/// Rules (stability first, then speed):
/// - UDP fully blocked/lossy (>=50% loss): only TCP carriers
///   (MASQUE HTTP/2, gool, mim) are eligible.
/// - UDP lossy (>=20%): TCP carriers get a strong preference; a UDP
///   protocol must be dramatically faster to win.
/// - Otherwise the fastest answering transport wins, with a small
///   stability bonus for MASQUE HTTP/2 (TCP, survives UDP cuts).
///
/// Returns `(protocol, reason_key)`.
#[must_use]
pub fn recommend(
    protocols: &[ProtocolQuality],
    udp_loss_pct: f64,
) -> Option<(AetherProtocol, &'static str)> {
    let answering: Vec<(AetherProtocol, f64)> = protocols
        .iter()
        .filter(|item| item.answered > 0)
        .filter_map(|item| {
            let protocol = AetherProtocol::ALL
                .into_iter()
                .find(|candidate| candidate.key() == item.protocol)?;
            Some((protocol, item.best_rtt_ms.unwrap_or(f64::MAX)))
        })
        .collect();
    if answering.is_empty() {
        return None;
    }
    if answering.len() == 1 {
        return Some((answering[0].0, "only_working"));
    }
    let score = |protocol: AetherProtocol, rtt: f64| -> f64 {
        let mut value = rtt;
        if is_udp_protocol(protocol) {
            if udp_loss_pct >= 50.0 {
                value += 100_000.0;
            } else if udp_loss_pct >= 20.0 {
                value += 400.0;
            } else if udp_loss_pct >= 5.0 {
                value += 80.0;
            }
        }
        if protocol == AetherProtocol::MasqueH2 {
            // Stability bonus: TCP carrier, no UDP dependence.
            value -= 15.0;
        }
        value
    };
    let best = answering
        .iter()
        .min_by(|a, b| score(a.0, a.1).total_cmp(&score(b.0, b.1)))?;
    let reason = if udp_loss_pct >= 50.0 && !is_udp_protocol(best.0) {
        "udp_blocked"
    } else if udp_loss_pct >= 20.0 && !is_udp_protocol(best.0) {
        "udp_lossy"
    } else {
        "fastest"
    };
    Some((best.0, reason))
}

/// Overall grade from ping/loss/jitter.
#[must_use]
pub fn grade(tcp_ping_ms: Option<f64>, loss_pct: f64, jitter_ms: Option<f64>) -> &'static str {
    let ping = tcp_ping_ms.unwrap_or(f64::MAX);
    let jitter = jitter_ms.unwrap_or(0.0);
    if ping <= 80.0 && loss_pct == 0.0 && jitter <= 10.0 {
        "excellent"
    } else if ping <= 160.0 && loss_pct <= 5.0 && jitter <= 25.0 {
        "good"
    } else if ping <= 320.0 && loss_pct <= 20.0 {
        "fair"
    } else {
        "poor"
    }
}

/// TCP connect samples to `address:port`.
pub async fn tcp_samples(address: &str, port: u16, count: usize) -> Vec<Option<f64>> {
    let mut samples = Vec::new();
    for _ in 0..count {
        let started = std::time::Instant::now();
        let attempt = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect((address, port)),
        )
        .await;
        match attempt {
            Ok(Ok(_stream)) => samples.push(Some(started.elapsed().as_secs_f64() * 1000.0)),
            _ => samples.push(None),
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    samples
}

/// UDP DNS samples to 1.1.1.1:53 (real query, real answer check).
pub async fn udp_dns_samples(count: usize) -> Vec<Option<f64>> {
    let mut samples = Vec::new();
    for index in 0..count {
        samples.push(udp_dns_once(index).await);
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    samples
}

async fn udp_dns_once(index: usize) -> Option<f64> {
    let socket = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await.ok()?;
    socket.connect(("1.1.1.1", 53)).await.ok()?;
    #[allow(clippy::cast_possible_truncation)]
    let id = 0x5100_u16.wrapping_add(index as u16);
    let mut query: Vec<u8> = vec![
        (id >> 8) as u8,
        (id & 0xff) as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in ["example", "com"] {
        query.push(u8::try_from(label.len()).ok()?);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let started = std::time::Instant::now();
    socket.send(&query).await.ok()?;
    let mut buffer = [0_u8; 2048];
    let received = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer))
        .await
        .ok()?
        .ok()?;
    if received < 12 || buffer[0] != query[0] || buffer[1] != query[1] || buffer[2] & 0x80 == 0 {
        return None;
    }
    Some(started.elapsed().as_secs_f64() * 1000.0)
}

/// System DNS resolution samples for a well-known name.
pub async fn dns_samples(count: usize) -> Vec<Option<f64>> {
    let mut samples = Vec::new();
    for _ in 0..count {
        let started = std::time::Instant::now();
        let lookup = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host(("www.cloudflare.com", 443)),
        )
        .await;
        let resolved = match lookup {
            Ok(Ok(addresses)) => addresses.count() > 0,
            _ => false,
        };
        if resolved {
            samples.push(Some(started.elapsed().as_secs_f64() * 1000.0));
        } else {
            samples.push(None);
        }
    }
    samples
}

/// Which of the common TCP ports answer on 1.1.1.1.
pub async fn open_tcp_ports(ports: &[u16]) -> Vec<u16> {
    let mut open = Vec::new();
    for port in ports {
        let attempt = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(("1.1.1.1", *port)),
        )
        .await;
        if matches!(attempt, Ok(Ok(_))) {
            open.push(*port);
        }
    }
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol(key: &str, rtt: Option<f64>) -> ProtocolQuality {
        ProtocolQuality {
            protocol: key.into(),
            label: key.into(),
            answered: usize::from(rtt.is_some()),
            best_endpoint: rtt.map(|_| "162.159.192.1:443".into()),
            best_rtt_ms: rtt,
            best_sni: None,
            error: None,
        }
    }

    #[test]
    fn stats_median_jitter_loss() {
        assert_eq!(median(&[10.0, 30.0, 20.0]), Some(20.0));
        assert_eq!(median(&[10.0, 20.0]), Some(15.0));
        assert_eq!(median(&[]), None);
        assert_eq!(jitter(&[100.0, 110.0, 90.0]), Some(15.0));
        assert_eq!(loss_pct(5, 5), 0.0);
        assert_eq!(loss_pct(5, 3), 40.0);
        assert_eq!(grade(Some(50.0), 0.0, Some(5.0)), "excellent");
        assert_eq!(grade(Some(500.0), 30.0, Some(50.0)), "poor");
    }

    #[test]
    fn recommendation_respects_udp_loss() {
        let all = vec![
            protocol("masque_h2", Some(120.0)),
            protocol("masque_h3", Some(60.0)),
            protocol("wireguard", Some(55.0)),
            protocol("gool", Some(180.0)),
            protocol("mim", Some(200.0)),
        ];
        // Clean UDP: fastest wins.
        let (best, reason) = recommend(&all, 0.0).expect("recommend");
        assert_eq!(best, AetherProtocol::Wireguard);
        assert_eq!(reason, "fastest");
        // UDP blocked: TCP carrier wins despite slower RTT.
        let (best, reason) = recommend(&all, 100.0).expect("recommend");
        assert_eq!(best, AetherProtocol::MasqueH2);
        assert_eq!(reason, "udp_blocked");
        // UDP lossy: stability beats raw speed.
        let (best, reason) = recommend(&all, 40.0).expect("recommend");
        assert_eq!(best, AetherProtocol::MasqueH2);
        assert_eq!(reason, "udp_lossy");
        // Nothing answered: no recommendation, honest.
        let none = vec![protocol("masque_h2", None)];
        assert!(recommend(&none, 0.0).is_none());
    }
}
