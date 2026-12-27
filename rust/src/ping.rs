//! Server latency measurement via a verified TLS handshake to port 443.

use crate::validation::validate_proxy_hostname;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

const PING_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PARALLEL: usize = 24;

fn tls_connector() -> TlsConnector {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = match rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
        Err(_) => rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(config))
}

/// Measures one verified TLS handshake. Returns milliseconds, or `None` when
/// the host is unreachable or its certificate does not verify.
pub async fn ping_host(hostname: &str) -> Option<u32> {
    let hostname = validate_proxy_hostname(hostname).ok()?;
    let connector = tls_connector();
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
pub async fn ping_many(hostnames: Vec<String>) -> Vec<Option<u32>> {
    let semaphore = Arc::new(Semaphore::new(MAX_PARALLEL));
    let mut handles = Vec::with_capacity(hostnames.len());
    for hostname in hostnames {
        let semaphore = Arc::clone(&semaphore);
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok()?;
            ping_host(&hostname).await
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        results.push(handle.await.ok().flatten());
    }
    results
}
