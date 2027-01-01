//! Local CONNECT bridge for combined Windscribe+Aether mode, plus the
//! SOCKS5 WARP probe that proves an Aether chain really carries
//! traffic before Badban reports Connected.
//!
//! Bridge: plain HTTP CONNECT in (from Aether's
//! `--upstream http://127.0.0.1:<port>`), TLS + CONNECT +
//! `Proxy-Authorization` out to the session's one pinned Windscribe
//! proxy host. It runs inside the elevated helper process, whose exact
//! `process_path` sing-box routes direct, so bridge traffic can never
//! loop into the TUN. Credentials live only in memory and are never
//! logged.

use crate::aether::{WarpTrace, parse_authority, parse_warp_trace};
use crate::config::ResolvedHost;
use crate::error::{Error, Result};
use crate::models::ProxyCreds;
use crate::redact::redact_line;
use crate::validation::validate_proxy_hostname;
use base64::Engine as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const HEAD_CAP: usize = 16_384;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// A running bridge. Dropping it (or calling `stop`) closes the
/// listener and every relayed connection.
pub struct ConnectBridge {
    port: u16,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl ConnectBridge {
    /// Starts the bridge on an ephemeral loopback port.
    pub fn start(
        runtime: &tokio::runtime::Handle,
        host: &ResolvedHost,
        creds: ProxyCreds,
    ) -> Result<Self> {
        let hostname = validate_proxy_hostname(&host.hostname)?;
        let pinned = ResolvedHost {
            hostname,
            address: host.address,
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let (port_tx, port_rx) = std::sync::mpsc::channel::<Result<u16>>();
        let task = runtime.spawn(async move {
            let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
                Ok(listener) => listener,
                Err(error) => {
                    let _ = port_tx.send(Err(Error::io("bind CONNECT bridge", error)));
                    return;
                }
            };
            let port = listener.local_addr().map_or(0, |addr| addr.port());
            if port_tx.send(Ok(port)).is_err() {
                return;
            }
            serve(listener, pinned, creds, stop_rx).await;
        });
        let port = port_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Engine("CONNECT bridge did not start".into()))??;
        Ok(Self {
            port,
            stop_tx,
            task: Some(task),
        })
    }

    /// Loopback port Aether should use as its `--upstream`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Whether the bridge task is still running (hard-death check).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    /// Stops accepting and closes live relays.
    pub fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for ConnectBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn serve(
    listener: TcpListener,
    host: ResolvedHost,
    creds: ProxyCreds,
    mut stop_rx: watch::Receiver<bool>,
) {
    let host = Arc::new(host);
    let creds = Arc::new(creds);
    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                let Ok((client, _peer)) = accepted else {
                    return;
                };
                let host = Arc::clone(&host);
                let creds = Arc::clone(&creds);
                let mut conn_stop = stop_rx.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = handle(client, host, creds) => {}
                        changed = conn_stop.changed() => {
                            let _ = changed;
                        }
                    }
                });
            }
        }
    }
}

async fn handle(client: TcpStream, host: Arc<ResolvedHost>, creds: Arc<ProxyCreds>) {
    let _ = client.set_nodelay(true);
    let mut client = client;
    let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let head = read_http_head(&mut client).await?;
        let text = String::from_utf8_lossy(&head);
        let request_line = text.lines().next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let authority = parts.next().unwrap_or_default();
        if !method.eq_ignore_ascii_case("CONNECT") {
            let _ = client
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(Error::Engine(
                "bridge received a non-CONNECT request".into(),
            ));
        }
        if parse_authority(authority).is_none() {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(Error::Engine("bridge received a bad authority".into()));
        }
        let authority = authority.to_owned();
        let upstream = dial_proxy(&host, &creds, &authority).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|error| Error::io("bridge answer CONNECT", error))?;
        client
            .flush()
            .await
            .map_err(|error| Error::io("bridge flush CONNECT", error))?;
        Ok::<_, Error>(upstream)
    })
    .await;
    let mut upstream = match outcome {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(error)) => {
            crate::helper::helper_log(&format!(
                "bridge error: {}",
                redact_line(
                    &error.to_string(),
                    &[&creds.username, creds.password.as_str()]
                )
            ));
            return;
        }
        Err(_) => {
            crate::helper::helper_log("bridge handshake timed out");
            return;
        }
    };
    // Long-lived MASQUE HTTP/2 stream: relay until either side closes.
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// Dials the pinned Windscribe proxy (TLS 443, certificate verified
/// against the hostname) and issues CONNECT for `authority`.
async fn dial_proxy(
    host: &ResolvedHost,
    creds: &ProxyCreds,
    authority: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = crate::ping::tls_connector()
        .ok_or_else(|| Error::Engine("could not build bridge TLS connector".into()))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.hostname.clone())
        .map_err(|_| Error::Validation("invalid proxy hostname".into()))?;
    let stream = tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect(SocketAddr::new(host.address, 443)),
    )
    .await
    .map_err(|_| Error::Engine("bridge proxy connect timed out".into()))?
    .map_err(|error| Error::Engine(format!("bridge proxy connect failed: {error}")))?;
    let _ = stream.set_nodelay(true);
    let mut tls = tokio::time::timeout(
        Duration::from_secs(15),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| Error::Engine("bridge proxy TLS timed out".into()))?
    .map_err(|error| Error::Engine(format!("bridge proxy TLS failed: {error}")))?;
    let auth = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        creds.username,
        creds.password.as_str()
    ));
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\
         Proxy-Authorization: Basic {auth}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| Error::io("bridge CONNECT write", error))?;
    tls.flush()
        .await
        .map_err(|error| Error::io("bridge CONNECT flush", error))?;
    let head = read_http_head(&mut tls).await?;
    let status = crate::watchdog::parse_http_status(&head)
        .ok_or_else(|| Error::Engine("bridge proxy answer was not HTTP".into()))?;
    if status != 200 {
        return Err(Error::Engine(format!(
            "bridge proxy CONNECT returned HTTP {status}"
        )));
    }
    Ok(tls)
}

/// Reads one HTTP head (up to the blank line), capped, byte-precise so
/// no tunnel bytes are prefetched past the terminator.
async fn read_http_head<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buffer: Vec<u8> = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        if buffer.len() > HEAD_CAP {
            return Err(Error::Engine("HTTP head too large".into()));
        }
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| Error::io("read HTTP head", error))?;
        if read == 0 {
            return Err(Error::Engine("connection closed before HTTP head".into()));
        }
        buffer.push(byte[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            return Ok(buffer);
        }
    }
}

/// SOCKS5 probe through Aether (beta.13): IP-based first.
///
/// CONNECT 1.1.1.1:443 (no in-tunnel DNS; Emad's beta.12 log
/// showed Aether up with `warp on` while the domain probe hung),
/// TLS SNI `www.cloudflare.com`, `GET /cdn-cgi/trace`; domain
/// CONNECT as fallback. Each stage names itself in the error.
pub async fn socks_warp_probe(socks_port: u16, timeout: Duration) -> Result<WarpTrace> {
    let half = (timeout / 2).max(Duration::from_secs(2));
    match tokio::time::timeout(half, socks_warp_probe_inner(socks_port, true)).await {
        Ok(Ok(trace)) => Ok(trace),
        Ok(Err(ip_error)) => {
            match tokio::time::timeout(half, socks_warp_probe_inner(socks_port, false)).await {
                Ok(Ok(trace)) => Ok(trace),
                Ok(Err(domain_error)) => Err(Error::Engine(format!(
                    "Aether SOCKS5 probe failed (ip: {ip_error}; domain: {domain_error})"
                ))),
                Err(_) => Err(Error::Engine(format!(
                    "Aether SOCKS5 probe timed out at domain stage (ip: {ip_error})"
                ))),
            }
        }
        Err(_) => {
            match tokio::time::timeout(half, socks_warp_probe_inner(socks_port, false)).await {
                Ok(Ok(trace)) => Ok(trace),
                Ok(Err(domain_error)) => Err(Error::Engine(format!(
                    "Aether SOCKS5 probe failed (ip stage timed out; domain: {domain_error})"
                ))),
                Err(_) => Err(Error::Engine(
                    "Aether SOCKS5 probe timed out (ip and domain stages)".into(),
                )),
            }
        }
    }
}

/// SOCKS5 CONNECT request bytes: IPv4 1.1.1.1:443 or domain form.
fn socks_connect_request(ip_based: bool) -> Vec<u8> {
    if ip_based {
        return vec![0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb];
    }
    let host = b"www.cloudflare.com";
    let mut request = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(host.len()).unwrap_or(0),
    ];
    request.extend_from_slice(host);
    request.extend_from_slice(&443_u16.to_be_bytes());
    request
}

async fn socks_warp_probe_inner(socks_port: u16, ip_based: bool) -> Result<WarpTrace> {
    let stage = if ip_based { "ip" } else { "domain" };
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|error| Error::Engine(format!("{stage} stage SOCKS5 connect failed: {error}")))?;
    let _ = stream.set_nodelay(true);
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| Error::io("SOCKS5 greeting", error))?;
    let greeting = read_exact(&mut stream, 2).await?;
    if greeting != [0x05, 0x00] {
        return Err(Error::Engine("Aether SOCKS5 greeting refused".into()));
    }
    stream
        .write_all(&socks_connect_request(ip_based))
        .await
        .map_err(|error| Error::io("SOCKS5 CONNECT", error))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::io("SOCKS5 CONNECT flush", error))?;
    let head = read_exact(&mut stream, 4).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::Engine(format!(
            "{stage} stage SOCKS5 CONNECT refused (code {})",
            head[1]
        )));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => usize::from(read_exact(&mut stream, 1).await?[0]),
        _ => return Err(Error::Engine("Aether SOCKS5 bad address type".into())),
    };
    let _ = read_exact(&mut stream, addr_len + 2).await?;

    let connector = crate::ping::tls_connector()
        .ok_or_else(|| Error::Engine("could not build probe TLS connector".into()))?;
    let server_name = rustls::pki_types::ServerName::try_from("www.cloudflare.com".to_owned())
        .map_err(|_| Error::Validation("invalid probe hostname".into()))?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| Error::Engine(format!("{stage} stage WARP trace TLS failed: {error}")))?;
    tls.write_all(
        b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\n\
          User-Agent: Badban/2.0\r\nConnection: close\r\n\r\n",
    )
    .await
    .map_err(|error| Error::io("WARP trace request", error))?;
    tls.flush()
        .await
        .map_err(|error| Error::io("WARP trace flush", error))?;
    let mut response = Vec::new();
    tls.take(8192)
        .read_to_end(&mut response)
        .await
        .map_err(|error| Error::io("WARP trace response", error))?;
    let text = String::from_utf8_lossy(&response);
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(|| text.as_ref(), |(_, body)| body);
    parse_warp_trace(body)
        .ok_or_else(|| Error::Engine(format!("{stage} stage WARP trace body was invalid")))
}

async fn read_exact(stream: &mut TcpStream, count: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0_u8; count];
    stream
        .read_exact(&mut buffer)
        .await
        .map_err(|error| Error::Engine(format!("Aether SOCKS5 closed early: {error}")))?;
    Ok(buffer)
}

/// SOCKS5 UDP ASSOCIATE probe: sends a real DNS query for
/// `example.com` to 1.1.1.1:53 through the tunnel and waits for the
/// answer. Proves UDP (calls/games) really rides the Aether chain.
pub async fn socks_udp_dns_probe(socks_port: u16, timeout: Duration) -> Result<Duration> {
    tokio::time::timeout(timeout, socks_udp_dns_probe_inner(socks_port))
        .await
        .map_err(|_| Error::Engine("SOCKS5 UDP DNS probe timed out".into()))?
}

async fn socks_udp_dns_probe_inner(socks_port: u16) -> Result<Duration> {
    let started = std::time::Instant::now();
    let mut control = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|error| Error::Engine(format!("SOCKS5 UDP control connect failed: {error}")))?;
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| Error::io("SOCKS5 greeting", error))?;
    if read_exact(&mut control, 2).await? != [0x05, 0x00] {
        return Err(Error::Engine("SOCKS5 greeting refused".into()));
    }
    // UDP ASSOCIATE with 0.0.0.0:0.
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|error| Error::io("SOCKS5 UDP ASSOCIATE", error))?;
    control
        .flush()
        .await
        .map_err(|error| Error::io("SOCKS5 UDP ASSOCIATE flush", error))?;
    let head = read_exact(&mut control, 4).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::Engine(format!(
            "SOCKS5 UDP ASSOCIATE refused (code {})",
            head[1]
        )));
    }
    let relay = match head[3] {
        0x01 => {
            let addr = read_exact(&mut control, 4).await?;
            let port = read_exact(&mut control, 2).await?;
            SocketAddr::from((
                [addr[0], addr[1], addr[2], addr[3]],
                u16::from_be_bytes([port[0], port[1]]),
            ))
        }
        0x03 => {
            let len = usize::from(read_exact(&mut control, 1).await?[0]);
            let host = read_exact(&mut control, len).await?;
            let port = read_exact(&mut control, 2).await?;
            let host = String::from_utf8_lossy(&host).into_owned();
            format!("{host}:{}", u16::from_be_bytes([port[0], port[1]]))
                .parse()
                .map_err(|_| Error::Engine("SOCKS5 UDP relay address invalid".into()))?
        }
        _ => {
            return Err(Error::Engine(
                "SOCKS5 UDP relay address type unsupported".into(),
            ));
        }
    };
    let relay = if relay.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], relay.port()))
    } else {
        relay
    };

    // DNS query: id 0x4242, RD, one A question for example.com.
    let mut query: Vec<u8> = vec![0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        query.push(u8::try_from(label.len()).unwrap_or(0));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    // SOCKS5 UDP header: RSV(2) FRAG(1) ATYP=IPv4 DST 1.1.1.1:53.
    let mut packet: Vec<u8> = vec![0, 0, 0, 0x01, 1, 1, 1, 1, 0, 53];
    packet.extend_from_slice(&query);

    let udp = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| Error::io("bind UDP probe socket", error))?;
    udp.connect(relay)
        .await
        .map_err(|error| Error::io("connect UDP relay", error))?;
    udp.send(&packet)
        .await
        .map_err(|error| Error::io("send UDP DNS probe", error))?;
    let mut buffer = [0_u8; 2048];
    let received = udp
        .recv(&mut buffer)
        .await
        .map_err(|error| Error::Engine(format!("UDP DNS probe receive failed: {error}")))?;
    // Skip the SOCKS5 UDP header and check the DNS id + QR bit.
    let header_len = match buffer.get(3) {
        Some(0x01) => 10,
        Some(0x03) => 7 + usize::from(buffer.get(4).copied().unwrap_or(0)),
        Some(0x04) => 22,
        _ => return Err(Error::Engine("UDP DNS probe reply header invalid".into())),
    };
    let dns = buffer
        .get(header_len..received)
        .ok_or_else(|| Error::Engine("UDP DNS probe reply truncated".into()))?;
    if dns.len() < 12 || dns[0] != 0x42 || dns[1] != 0x42 || dns[2] & 0x80 == 0 {
        return Err(Error::Engine(
            "UDP DNS probe reply was not a DNS answer".into(),
        ));
    }
    drop(control);
    Ok(started.elapsed())
}

/// Download-speed probe through the SOCKS5 (Cloudflare speed
/// endpoint). Returns megabits per second. Best-effort diagnostics:
/// callers report the number, they do not gate connection on it.
pub async fn socks_download_probe(socks_port: u16, timeout: Duration) -> Result<f64> {
    // Retries with smaller payloads: slow/obfuscated carriers
    // (gool) can drop a large TLS speed download early while still
    // carrying real traffic fine.
    let attempt = async {
        if let Ok(mbps) = socks_download_probe_inner(socks_port, 3_000_000, true).await {
            return Ok(mbps);
        }
        if let Ok(mbps) = socks_download_probe_inner(socks_port, 500_000, true).await {
            return Ok(mbps);
        }
        socks_download_probe_inner(socks_port, 200_000, true).await
    };
    tokio::time::timeout(timeout, Box::pin(attempt))
        .await
        .map_err(|_| Error::Engine("download probe timed out".into()))?
}

async fn socks_download_probe_inner(socks_port: u16, bytes: u64, use_tls: bool) -> Result<f64> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|error| Error::Engine(format!("SOCKS5 connect failed: {error}")))?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| Error::io("SOCKS5 greeting", error))?;
    if read_exact(&mut stream, 2).await? != [0x05, 0x00] {
        return Err(Error::Engine("SOCKS5 greeting refused".into()));
    }
    let host = b"speed.cloudflare.com";
    let mut request = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(host.len()).unwrap_or(0),
    ];
    request.extend_from_slice(host);
    let dest_port: u16 = if use_tls { 443 } else { 80 };
    request.extend_from_slice(&dest_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|error| Error::io("SOCKS5 CONNECT", error))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::io("SOCKS5 CONNECT flush", error))?;
    let head = read_exact(&mut stream, 4).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::Engine("SOCKS5 CONNECT refused".into()));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => usize::from(read_exact(&mut stream, 1).await?[0]),
        _ => return Err(Error::Engine("SOCKS5 bad address type".into())),
    };
    let _ = read_exact(&mut stream, addr_len + 2).await?;
    let mut tls: std::pin::Pin<Box<dyn AsyncReadWrite + Send>> = if use_tls {
        let connector = crate::ping::tls_connector()
            .ok_or_else(|| Error::Engine("could not build probe TLS connector".into()))?;
        let server_name =
            rustls::pki_types::ServerName::try_from("speed.cloudflare.com".to_owned())
                .map_err(|_| Error::Validation("invalid probe hostname".into()))?;
        Box::pin(
            connector
                .connect(server_name, stream)
                .await
                .map_err(|error| Error::Engine(format!("speed probe TLS failed: {error}")))?,
        )
    } else {
        Box::pin(stream)
    };
    let request = format!(
        "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: speed.cloudflare.com\r\n\
         User-Agent: Badban/2.0\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| Error::io("speed probe request", error))?;
    tls.flush()
        .await
        .map_err(|error| Error::io("speed probe flush", error))?;
    let started = std::time::Instant::now();
    let mut total: u64 = 0;
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = tls
            .read(&mut buffer)
            .await
            .map_err(|error| Error::io("speed probe read", error))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total >= bytes + 100_000 {
            break;
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    if total < bytes / 2 || total < 50_000 || seconds <= 0.0 {
        return Err(Error::Engine(format!("speed probe got only {total} bytes")));
    }
    #[allow(clippy::cast_precision_loss)]
    Ok((total as f64 * 8.0) / seconds / 1_000_000.0)
}

/// Resolves a hostname to IPv4 by DoH THROUGH the Aether SOCKS5
/// (beta.12): the answer comes from inside WARP, never from the
/// local (possibly filtered/poisoned) resolver.
pub async fn doh_resolve_ipv4(socks_port: u16, hostname: &str) -> Result<std::net::Ipv4Addr> {
    let hostname = validate_proxy_hostname(hostname)?;
    tokio::time::timeout(Duration::from_secs(15), async {
        let connector = crate::ping::tls_connector()
            .ok_or_else(|| Error::Engine("could not build DoH TLS connector".into()))?;
        let stream = socks5_connect(socks_port, "cloudflare-dns.com", 443).await?;
        let name = rustls::pki_types::ServerName::try_from("cloudflare-dns.com".to_owned())
            .map_err(|_| Error::Validation("invalid DoH hostname".into()))?;
        let mut tls = connector
            .connect(name, stream)
            .await
            .map_err(|e| Error::Engine(format!("DoH TLS handshake failed: {e}")))?;
        let request = format!(
            "GET /dns-query?name={hostname}&type=A HTTP/1.1\r\n\
             Host: cloudflare-dns.com\r\n\
             Accept: application/dns-json\r\n\
             User-Agent: Badban/2.0\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes())
            .await
            .map_err(|e| Error::io("DoH request write", e))?;
        tls.flush()
            .await
            .map_err(|e| Error::io("DoH request flush", e))?;
        let mut response = Vec::new();
        tls.take(65536)
            .read_to_end(&mut response)
            .await
            .map_err(|e| Error::io("DoH response read", e))?;
        let text = String::from_utf8_lossy(&response);
        let body = text
            .split_once("\r\n\r\n")
            .map_or_else(|| text.as_ref(), |(_, body)| body);
        let value: serde_json::Value = serde_json::from_str(body)
            .map_err(|_| Error::Engine("DoH response was not JSON".into()))?;
        value
            .get("Answer")
            .and_then(serde_json::Value::as_array)
            .and_then(|answers| {
                answers.iter().find_map(|answer| {
                    if answer.get("type").and_then(serde_json::Value::as_u64) == Some(1) {
                        answer
                            .get("data")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|data| data.parse::<std::net::Ipv4Addr>().ok())
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| Error::Engine(format!("DoH returned no A record for {hostname}")))
    })
    .await
    .map_err(|_| Error::Engine("DoH resolve through Aether timed out".into()))?
}

/// Reverse-chain probe through Aether then Windscribe.
///
/// SOCKS5 (Aether) -> Windscribe HTTPS proxy (TLS + CONNECT with
/// auth) -> probe endpoint. Returns the public IP seen through
/// the whole chain, proving Aether first and Windscribe last.
pub async fn socks_windscribe_probe(
    socks_port: u16,
    hostname: &str,
    creds: &ProxyCreds,
    timeout: Duration,
) -> Result<Option<String>> {
    tokio::time::timeout(
        timeout,
        socks_windscribe_probe_inner(socks_port, hostname, creds),
    )
    .await
    .map_err(|_| Error::Engine("reverse chain probe timed out".into()))?
}

async fn socks_windscribe_probe_inner(
    socks_port: u16,
    hostname: &str,
    creds: &ProxyCreds,
) -> Result<Option<String>> {
    socks_windscribe_probe_inner_pinned(socks_port, hostname, None, creds).await
}

/// Reverse-chain probe to the session's pinned Windscribe IP.
///
/// Beta.14: reconnects must not re-resolve the hostname (DNS
/// rotation could land on a different server and exit IP). TLS
/// still verifies the hostname.
pub async fn socks_windscribe_probe_pinned(
    socks_port: u16,
    hostname: &str,
    address: std::net::IpAddr,
    creds: &ProxyCreds,
    timeout: Duration,
) -> Result<Option<String>> {
    tokio::time::timeout(
        timeout,
        socks_windscribe_probe_inner_pinned(socks_port, hostname, Some(address), creds),
    )
    .await
    .map_err(|_| Error::Engine("reverse chain probe timed out".into()))?
}

async fn socks_windscribe_probe_inner_pinned(
    socks_port: u16,
    hostname: &str,
    pinned: Option<std::net::IpAddr>,
    creds: &ProxyCreds,
) -> Result<Option<String>> {
    let hostname = validate_proxy_hostname(hostname)?;
    let mut last_error: Option<Error> = None;
    for endpoint in ["api.ipify.org", "checkip.amazonaws.com"] {
        match socks_windscribe_probe_endpoint(socks_port, &hostname, pinned, creds, endpoint).await
        {
            Ok(ip) => return Ok(ip),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| Error::Engine("reverse chain probe failed".into())))
}

async fn socks5_connect_ip(
    socks_port: u16,
    address: std::net::IpAddr,
    port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|e| Error::Engine(format!("Aether SOCKS5 connect failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| Error::io("SOCKS5 greeting", e))?;
    if read_exact(&mut stream, 2).await? != [0x05, 0x00] {
        return Err(Error::Engine("Aether SOCKS5 greeting refused".into()));
    }
    let mut request: Vec<u8> = vec![0x05, 0x01, 0x00];
    match address {
        std::net::IpAddr::V4(v4) => {
            request.push(0x01);
            request.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            request.push(0x04);
            request.extend_from_slice(&v6.octets());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| Error::io("SOCKS5 CONNECT", e))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::io("SOCKS5 CONNECT flush", e))?;
    let head = read_exact(&mut stream, 4).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::Engine(format!(
            "Aether SOCKS5 CONNECT refused (code {})",
            head[1]
        )));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => usize::from(read_exact(&mut stream, 1).await?[0]),
        _ => return Err(Error::Engine("Aether SOCKS5 bad address type".into())),
    };
    let _ = read_exact(&mut stream, addr_len + 2).await?;
    Ok(stream)
}

async fn socks5_connect(socks_port: u16, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|e| Error::Engine(format!("Aether SOCKS5 connect failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| Error::io("SOCKS5 greeting", e))?;
    if read_exact(&mut stream, 2).await? != [0x05, 0x00] {
        return Err(Error::Engine("Aether SOCKS5 greeting refused".into()));
    }
    let host_bytes = host.as_bytes();
    let mut request = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(host_bytes.len())
            .map_err(|_| Error::Validation("SOCKS5 host too long".into()))?,
    ];
    request.extend_from_slice(host_bytes);
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| Error::io("SOCKS5 CONNECT", e))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::io("SOCKS5 CONNECT flush", e))?;
    let head = read_exact(&mut stream, 4).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(Error::Engine(format!(
            "Aether SOCKS5 CONNECT refused (code {})",
            head[1]
        )));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => usize::from(read_exact(&mut stream, 1).await?[0]),
        _ => return Err(Error::Engine("Aether SOCKS5 bad address type".into())),
    };
    let _ = read_exact(&mut stream, addr_len + 2).await?;
    Ok(stream)
}

async fn socks_windscribe_probe_endpoint(
    socks_port: u16,
    hostname: &str,
    pinned: Option<std::net::IpAddr>,
    creds: &ProxyCreds,
    endpoint: &str,
) -> Result<Option<String>> {
    let connector = crate::ping::tls_connector()
        .ok_or_else(|| Error::Engine("could not build probe TLS connector".into()))?;
    let stream = match pinned {
        Some(address) => socks5_connect_ip(socks_port, address, 443).await?,
        None => socks5_connect(socks_port, hostname, 443).await?,
    };
    let proxy_name = rustls::pki_types::ServerName::try_from(hostname.to_owned())
        .map_err(|_| Error::Validation("invalid proxy hostname".into()))?;
    let mut tls = connector
        .connect(proxy_name, stream)
        .await
        .map_err(|e| Error::Engine(format!("reverse proxy TLS handshake failed: {e}")))?;
    let request = crate::watchdog::connect_request(endpoint, &creds.username, &creds.password);
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::io("reverse proxy CONNECT write", e))?;
    tls.flush()
        .await
        .map_err(|e| Error::io("reverse proxy CONNECT flush", e))?;
    let head = read_http_head(&mut tls).await?;
    let status = crate::watchdog::parse_http_status(&head)
        .ok_or_else(|| Error::Engine("reverse proxy CONNECT response was not HTTP".into()))?;
    if status != 200 {
        return Err(Error::Engine(format!(
            "reverse proxy CONNECT returned HTTP {status}"
        )));
    }
    let endpoint_name = rustls::pki_types::ServerName::try_from(endpoint.to_owned())
        .map_err(|_| Error::Validation("invalid probe endpoint".into()))?;
    let mut inner = connector
        .connect(endpoint_name, tls)
        .await
        .map_err(|e| Error::Engine(format!("probe endpoint TLS failed: {e}")))?;
    let path = if endpoint == "api.ipify.org" {
        "/?format=json"
    } else {
        "/"
    };
    inner
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {endpoint}\r\nUser-Agent: Badban/2.0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|e| Error::io("probe request write", e))?;
    inner
        .flush()
        .await
        .map_err(|e| Error::io("probe request flush", e))?;
    let mut response = Vec::new();
    inner
        .take(8192)
        .read_to_end(&mut response)
        .await
        .map_err(|e| Error::io("probe response read", e))?;
    let text = String::from_utf8_lossy(&response);
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(|| text.as_ref(), |(_, body)| body);
    let ip = body
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|part| part.parse::<std::net::Ipv4Addr>().is_ok())
        .map(str::to_owned);
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_rejects_non_allowlisted_host() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let host = ResolvedHost {
            hostname: "evil.example.com".into(),
            address: "203.0.113.10".parse().expect("ip"),
        };
        let creds = ProxyCreds {
            username: "u".into(),
            password: zeroize::Zeroizing::new("p".into()),
        };
        assert!(ConnectBridge::start(runtime.handle(), &host, creds).is_err());
    }

    #[test]
    fn socks_probe_request_ip_first_no_dns() {
        assert_eq!(
            socks_connect_request(true),
            vec![0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]
        );
        let domain = socks_connect_request(false);
        assert_eq!(domain[3], 0x03);
        assert!(domain.ends_with(&443_u16.to_be_bytes()));
    }

    #[test]
    fn http_head_reader_stops_at_terminator() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (mut writer, mut reader) = tokio::io::duplex(1024);
            writer
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nTUNNEL-BYTES")
                .await
                .expect("write");
            let head = read_http_head(&mut reader).await.expect("head");
            assert_eq!(head, b"HTTP/1.1 200 OK\r\n\r\n");
            let mut rest = [0_u8; 12];
            reader.read_exact(&mut rest).await.expect("rest");
            assert_eq!(&rest, b"TUNNEL-BYTES");
        });
    }
}
