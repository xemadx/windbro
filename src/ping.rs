//! Server latency measurement via a verified TLS handshake to port 443.

use crate::validation::validate_proxy_hostname;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

const PING_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PARALLEL: usize = 24;

/// Shared verified-TLS connector (webpki roots), also used by the
/// helper's proxy probe so both verify certificates identically.
pub(crate) fn tls_connector() -> Option<TlsConnector> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(TlsConnector::from(Arc::new(config)))
}

/// Measures one verified TLS handshake. Returns milliseconds, or `None` when
/// the host is unreachable or its certificate does not verify.
pub async fn ping_host(hostname: &str) -> Option<u32> {
    let hostname = validate_proxy_hostname(hostname).ok()?;
    let connector = tls_connector()?;
    let server_name = ServerName::try_from(hostname.clone()).ok()?;
    let started = Instant::now();
    let stream = tokio::time::timeout(PING_TIMEOUT, TcpStream::connect((hostname.as_str(), 443)))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(PING_TIMEOUT, connector.connect(server_name, stream))
        .await
        .ok()?
        .ok()?;
    let elapsed = started.elapsed().as_millis();
    u32::try_from(elapsed).ok()
}

/// Pings many hosts with bounded parallelism, preserving input order.
///
/// At most [`MAX_PARALLEL`] tasks exist at once (no task-per-host flood),
/// and the whole batch is capped so a dead network never stalls the UI.
pub async fn ping_many(hostnames: Vec<String>) -> Vec<Option<u32>> {
    let total = hostnames.len();
    let mut results = vec![None; total];
    if total == 0 {
        return results;
    }
    let batch = async {
        let mut indexed: Vec<(usize, String)> = hostnames.into_iter().enumerate().collect();
        indexed.reverse();
        let mut set: JoinSet<(usize, Option<u32>)> = JoinSet::new();
        while !indexed.is_empty() || !set.is_empty() {
            while !indexed.is_empty() && set.len() < MAX_PARALLEL {
                if let Some((idx, hostname)) = indexed.pop() {
                    set.spawn(async move { (idx, ping_host(&hostname).await) });
                }
            }
            if let Some(Ok((idx, ms))) = set.join_next().await {
                if let Some(slot) = results.get_mut(idx) {
                    *slot = ms;
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(9), batch).await;
    results
}

/// Orders a data center's hosts for one connection.
///
/// Reachable hosts by ascending TLS-handshake time first, unreachable
/// ones last in their original order. The first entry becomes the
/// session's single fixed
/// host; the rest are only establishment-time fallbacks, so the exit IP
/// never changes mid-session.
#[must_use]
pub fn order_hosts_by_ping(hostnames: Vec<String>, pings: &[Option<u32>]) -> Vec<String> {
    let mut ranked: Vec<(usize, String, Option<u32>)> = hostnames
        .into_iter()
        .enumerate()
        .map(|(index, hostname)| {
            let ping = pings.get(index).copied().flatten();
            (index, hostname, ping)
        })
        .collect();
    ranked.sort_by(|a, b| match (a.2, b.2) {
        (Some(x), Some(y)) => x.cmp(&y).then_with(|| a.0.cmp(&b.0)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(&b.0),
    });
    ranked
        .into_iter()
        .map(|(_, hostname, _)| hostname)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::order_hosts_by_ping;

    fn hosts() -> Vec<String> {
        ["a", "b", "c", "d"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    #[test]
    fn fastest_reachable_host_first() {
        let ordered = order_hosts_by_ping(hosts(), &[Some(300), Some(90), None, Some(150)]);
        assert_eq!(ordered, ["b", "d", "a", "c"]);
    }

    #[test]
    fn all_unreachable_keeps_original_order() {
        let ordered = order_hosts_by_ping(hosts(), &[None, None, None, None]);
        assert_eq!(ordered, ["a", "b", "c", "d"]);
    }

    #[test]
    fn ties_keep_original_order() {
        let ordered = order_hosts_by_ping(hosts(), &[Some(100), Some(100), Some(50), None]);
        assert_eq!(ordered, ["c", "a", "b", "d"]);
    }
}
