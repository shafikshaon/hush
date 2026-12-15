//! Encrypted DNS for the DNS proxy.
//!
//! Queries go to the primary resolver over DNS over HTTPS (RFC 8484), TLS
//! (RFC 7858) or QUIC (RFC 9250), then to the fallback, then (if allowed) to
//! the network's own resolver. Names that belong to the local network or to a
//! VPN's split-DNS domains never leave for the encrypted resolver.
//!
//! Resolvers are reached by IP address, so the proxy never needs DNS to find
//! its own upstream.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hush_core::{DnsProtocol, DnsSettings, Resolver};
use hush_ipc::ResolverMetrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;

pub mod policy;
pub mod probe;
mod route;
pub use route::{Route, SplitDomain, route};

/// How long one upstream attempt may take.
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(2500);
/// Connections kept per resolver.
const POOL: usize = 4;

/// Errors from one upstream attempt.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    /// Network failure.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// TLS or QUIC setup failure.
    #[error("tls: {0}")]
    Tls(String),
    /// The upstream answered with something that is not DNS.
    #[error("bad answer: {0}")]
    Protocol(String),
    /// The attempt took too long.
    #[error("timed out")]
    Timeout,
    /// Every option failed.
    #[error("no resolver answered")]
    Exhausted,
}

fn tls_config(alpn: &[u8]) -> Result<Arc<rustls::ClientConfig>, DnsError> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DnsError::Tls(e.to_string()))?;
    let mut cfg = builder.with_platform_verifier().map_err(|e| DnsError::Tls(e.to_string()))?.with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(cfg))
}

/// Replaces the message ID (first two bytes).
fn with_id(msg: &[u8], id: u16) -> Vec<u8> {
    let mut m = msg.to_vec();
    if m.len() >= 2 {
        m[..2].copy_from_slice(&id.to_be_bytes());
    }
    m
}

fn id_of(msg: &[u8]) -> u16 {
    if msg.len() >= 2 { u16::from_be_bytes([msg[0], msg[1]]) } else { 0 }
}

enum Conn {
    Tls(Box<TlsStream<TcpStream>>),
    H2(h2::client::SendRequest<bytes::Bytes>),
    Quic(quinn::Connection),
}

#[derive(Default)]
struct Stats {
    ok: u64,
    failed: u64,
    total_ms: u64,
}

/// One encrypted upstream with a small connection pool.
pub struct Upstream {
    /// Settings.
    pub resolver: Resolver,
    pool: Vec<tokio::sync::Mutex<Option<Conn>>>,
    next: AtomicUsize,
    stats: Mutex<Stats>,
    quic: Mutex<Option<quinn::Endpoint>>,
}

impl Upstream {
    /// An upstream for `resolver`.
    pub fn new(resolver: Resolver) -> Self {
        Upstream {
            resolver,
            pool: (0..POOL).map(|_| tokio::sync::Mutex::new(None)).collect(),
            next: AtomicUsize::new(0),
            stats: Mutex::default(),
            quic: Mutex::new(None),
        }
    }

    fn addrs(&self) -> Vec<SocketAddr> {
        self.resolver.addresses.iter().map(|ip| SocketAddr::new(*ip, self.resolver.port)).collect()
    }

    async fn connect(&self) -> Result<Conn, DnsError> {
        let mut last = DnsError::Exhausted;
        for addr in self.addrs() {
            let attempt = async {
                match self.resolver.protocol {
                    DnsProtocol::Tls | DnsProtocol::Https => {
                        let https = self.resolver.protocol == DnsProtocol::Https;
                        let alpn: &[u8] = if https { b"h2" } else { b"dot" };
                        let tcp = TcpStream::connect(addr).await?;
                        tcp.set_nodelay(true)?;
                        let name = rustls::pki_types::ServerName::try_from(self.resolver.server_name.clone())
                            .map_err(|e| DnsError::Tls(e.to_string()))?;
                        let tls = tokio_rustls::TlsConnector::from(tls_config(alpn)?).connect(name, tcp).await?;
                        if https {
                            let (send, conn) = h2::client::handshake(tls).await.map_err(|e| DnsError::Tls(e.to_string()))?;
                            tokio::spawn(async move {
                                let _ = conn.await;
                            });
                            Ok(Conn::H2(send))
                        } else {
                            Ok(Conn::Tls(Box::new(tls)))
                        }
                    }
                    DnsProtocol::Quic => {
                        let endpoint = self.quic_endpoint(addr)?;
                        let connecting = endpoint.connect(addr, &self.resolver.server_name).map_err(|e| DnsError::Tls(e.to_string()))?;
                        let conn = connecting.await.map_err(|e| DnsError::Tls(e.to_string()))?;
                        Ok(Conn::Quic(conn))
                    }
                }
            };
            match tokio::time::timeout(QUERY_TIMEOUT, attempt).await {
                Ok(Ok(c)) => return Ok(c),
                Ok(Err(e)) => last = e,
                Err(_) => last = DnsError::Timeout,
            }
        }
        Err(last)
    }

    fn quic_endpoint(&self, addr: SocketAddr) -> Result<quinn::Endpoint, DnsError> {
        let mut slot = self.quic.lock().map_err(|_| DnsError::Tls("poisoned".into()))?;
        if let Some(e) = slot.as_ref() {
            return Ok(e.clone());
        }
        let bind: SocketAddr =
            if addr.is_ipv6() { "[::]:0".parse() } else { "0.0.0.0:0".parse() }.map_err(|_| DnsError::Tls("bind".into()))?;
        let mut endpoint = quinn::Endpoint::client(bind)?;
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from((*tls_config(b"doq")?).clone()).map_err(|e| DnsError::Tls(e.to_string()))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    async fn exchange(&self, conn: &mut Conn, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        match conn {
            Conn::H2(send) => doh_exchange(send, &self.resolver, query).await,
            Conn::Tls(tls) => {
                let len = u16::try_from(query.len()).map_err(|_| DnsError::Protocol("query too large".into()))?;
                let mut frame = len.to_be_bytes().to_vec();
                frame.extend_from_slice(query);
                tls.write_all(&frame).await?;
                let n = tls.read_u16().await?;
                let mut buf = vec![0u8; usize::from(n)];
                tls.read_exact(&mut buf).await?;
                Ok(buf)
            }
            Conn::Quic(q) => {
                // RFC 9250: one stream per query, 2-byte length prefix, message ID 0.
                let (mut send, mut recv) = q.open_bi().await.map_err(|e| DnsError::Tls(e.to_string()))?;
                let msg = with_id(query, 0);
                let len = u16::try_from(msg.len()).map_err(|_| DnsError::Protocol("query too large".into()))?;
                let mut frame = len.to_be_bytes().to_vec();
                frame.extend_from_slice(&msg);
                send.write_all(&frame).await.map_err(|e| DnsError::Tls(e.to_string()))?;
                send.finish().map_err(|e| DnsError::Tls(e.to_string()))?;
                let mut lenb = [0u8; 2];
                recv.read_exact(&mut lenb).await.map_err(|e| DnsError::Tls(e.to_string()))?;
                let mut buf = vec![0u8; usize::from(u16::from_be_bytes(lenb))];
                recv.read_exact(&mut buf).await.map_err(|e| DnsError::Tls(e.to_string()))?;
                Ok(buf)
            }
        }
    }

    /// Sends one query; reuses or (re)opens a pooled connection.
    pub async fn query(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let started = Instant::now();
        let slot = &self.pool[self.next.fetch_add(1, Ordering::Relaxed) % POOL];
        let result = tokio::time::timeout(QUERY_TIMEOUT, async {
            let mut guard = slot.lock().await;
            // A pooled connection may have been closed by the server; retry once on a fresh one.
            for attempt in 0..2 {
                if guard.is_none() {
                    *guard = Some(self.connect().await?);
                }
                let Some(conn) = guard.as_mut() else { continue };
                match self.exchange(conn, query).await {
                    Ok(answer) => return Ok(answer),
                    Err(e) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
            Err(DnsError::Exhausted)
        })
        .await
        .unwrap_or(Err(DnsError::Timeout));
        let answer =
            result.and_then(|a| if a.len() < 12 { Err(DnsError::Protocol("short answer".into())) } else { Ok(with_id(&a, id_of(query))) });
        if let Ok(mut s) = self.stats.lock() {
            match &answer {
                Ok(_) => {
                    s.ok += 1;
                    s.total_ms += u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                }
                Err(_) => s.failed += 1,
            }
        }
        answer
    }

    /// Health so far.
    pub fn metrics(&self) -> ResolverMetrics {
        let s = self.stats.lock().map(|s| (s.ok, s.failed, s.total_ms)).unwrap_or_default();
        ResolverMetrics {
            name: self.resolver.name.clone(),
            ok: s.0,
            failed: s.1,
            avg_millis: u32::try_from(s.2.checked_div(s.0).unwrap_or(0)).unwrap_or(u32::MAX),
        }
    }
}

async fn doh_exchange(send: &mut h2::client::SendRequest<bytes::Bytes>, r: &Resolver, query: &[u8]) -> Result<Vec<u8>, DnsError> {
    let h2e = |e: h2::Error| DnsError::Tls(e.to_string());
    // RFC 8484 recommends ID 0 so answers are cacheable.
    let body = bytes::Bytes::from(with_id(query, 0));
    let path = if r.path.is_empty() { "/dns-query" } else { &r.path };
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("https://{}{}", r.server_name, path))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", body.len())
        .body(())
        .map_err(|e| DnsError::Protocol(e.to_string()))?;
    let mut ready = send.clone().ready().await.map_err(h2e)?;
    let (resp, mut stream) = ready.send_request(req, false).map_err(h2e)?;
    stream.send_data(body, true).map_err(h2e)?;
    let resp = resp.await.map_err(h2e)?;
    if resp.status() != http::StatusCode::OK {
        return Err(DnsError::Protocol(format!("HTTP {}", resp.status())));
    }
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(h2e)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        if out.len() > 65_535 {
            return Err(DnsError::Protocol("answer too large".into()));
        }
    }
    Ok(out)
}

/// Sends a query in plain DNS over UDP (to the network's own resolver).
pub async fn plain_udp(query: &[u8], server: SocketAddr) -> Result<Vec<u8>, DnsError> {
    let bind: SocketAddr = if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse().map_err(|_| DnsError::Protocol("bind".into()))?;
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let id = id_of(query);
    let deadline = Instant::now() + QUERY_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let n = tokio::time::timeout(left, sock.recv(&mut buf)).await.map_err(|_| DnsError::Timeout)??;
        if n >= 12 && id_of(&buf[..n]) == id {
            return Ok(buf[..n].to_vec());
        }
    }
}

/// A SERVFAIL answer for a query, so the asking app fails fast instead of waiting.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    let mut m = query.to_vec();
    if m.len() >= 12 {
        m[2] = (m[2] & 0x79) | 0x80; // QR=1, keep opcode and RD
        m[3] = 0x82; // RA=1, RCODE=2
        // No answers, authority or additional records.
        m[6..12].fill(0);
        // Keep only the header and the question section.
        if let Some(end) = question_end(&m) {
            m.truncate(end);
        } else {
            m.truncate(12);
            m[4..6].fill(0);
        }
    }
    m
}

fn question_end(m: &[u8]) -> Option<usize> {
    let qd = u16::from_be_bytes([m[4], m[5]]);
    let mut i = 12usize;
    for _ in 0..qd {
        loop {
            let l = usize::from(*m.get(i)?);
            if l == 0 {
                i += 1;
                break;
            }
            if l & 0xc0 == 0xc0 {
                i += 2;
                break;
            }
            i += 1 + l;
        }
        i += 4;
    }
    (i <= m.len()).then_some(i)
}

/// The name asked for in a query, normalized.
pub fn qname(query: &[u8]) -> Option<String> {
    let msg = hickory_proto::op::Message::from_vec(query).ok()?;
    let q = msg.queries.first()?;
    hush_core::name::normalize(&q.name().to_ascii()).ok()
}

/// Which resolver answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    /// Answer bytes (ID matches the query).
    pub answer: Vec<u8>,
    /// Resolver name, or "Network" for the local resolver.
    pub via: String,
    /// Round trip.
    pub millis: u32,
    /// Why the answer was blocked or rewritten, if it was.
    pub blocked: Option<String>,
}

/// The DNS proxy's resolver chain.
pub struct DnsEngine {
    settings: DnsSettings,
    primary: Upstream,
    fallback: Option<Upstream>,
    split: Vec<SplitDomain>,
    by_name: HashMap<String, usize>,
}

impl DnsEngine {
    /// An engine for these settings.
    pub fn new(settings: DnsSettings) -> Self {
        DnsEngine {
            primary: Upstream::new(settings.primary.clone()),
            fallback: settings.fallback.clone().map(Upstream::new),
            settings,
            split: Vec::new(),
            by_name: HashMap::new(),
        }
    }

    /// The settings this engine was built from.
    pub fn settings(&self) -> &DnsSettings {
        &self.settings
    }

    /// Replaces the network's split-DNS configuration.
    pub fn set_split(&mut self, split: Vec<SplitDomain>) {
        self.split = split;
        self.by_name.clear();
    }

    /// Resolves one query. `original` is where the app sent it.
    pub async fn resolve(&self, query: &[u8], original: Option<SocketAddr>) -> Result<Answered, DnsError> {
        let started = Instant::now();
        let elapsed = || u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let name = qname(query).unwrap_or_default();
        match route(&name, &self.split, original) {
            Route::Network(server) => {
                let answer = plain_udp(query, server).await?;
                return Ok(Answered { answer, via: "Network".into(), millis: elapsed(), blocked: None });
            }
            Route::Encrypted => {}
        }
        // Encryption off: pass the query to the network's resolver unchanged.
        if !self.settings.enabled {
            let server = original.ok_or(DnsError::Exhausted)?;
            let answer = plain_udp(query, server).await?;
            return Ok(Answered { answer, via: "Network".into(), millis: elapsed(), blocked: None });
        }
        if let Ok(a) = self.primary.query(query).await {
            return Ok(Answered { answer: a, via: self.primary.resolver.name.clone(), millis: elapsed(), blocked: None });
        }
        if let Some(f) = &self.fallback
            && let Ok(a) = f.query(query).await
        {
            return Ok(Answered { answer: a, via: f.resolver.name.clone(), millis: elapsed(), blocked: None });
        }
        if self.settings.use_system_when_unavailable
            && let Some(server) = original
        {
            let answer = plain_udp(query, server).await?;
            return Ok(Answered { answer, via: "Network (fallback)".into(), millis: elapsed(), blocked: None });
        }
        Err(DnsError::Exhausted)
    }

    /// Answers a query with every policy applied. `rule_block` is set when a
    /// rule or blocklist denies the name for the asking app.
    /// `trusted` apps (VPN clients) are exempt from bypass protection.
    pub async fn answer(
        &self,
        query: &[u8],
        original: Option<SocketAddr>,
        rule_block: Option<String>,
        trusted: bool,
    ) -> Result<Answered, DnsError> {
        let local = |answer: Option<Vec<u8>>, reason: String| {
            answer
                .map(|a| Answered { answer: a, via: "Hush".into(), millis: 0, blocked: Some(reason) })
                .ok_or_else(|| DnsError::Protocol("malformed query".into()))
        };
        if let Some(reason) = rule_block {
            return local(policy::blocked_answer(query), reason);
        }
        let name = qname(query).unwrap_or_default();
        let exempt;
        let settings = if trusted && self.settings.block_bypass {
            exempt = DnsSettings { block_bypass: false, ..self.settings.clone() };
            &exempt
        } else {
            &self.settings
        };
        match policy::special(&name, settings) {
            policy::Verdict::Pass => {}
            policy::Verdict::Block(reason) => return local(policy::blocked_answer(query), reason),
            policy::Verdict::NxDomain(reason) => return local(policy::nxdomain(query), reason),
            policy::Verdict::Rewrite { target, reason } => {
                let q = policy::retarget(query, &target).ok_or_else(|| DnsError::Protocol("malformed query".into()))?;
                let mut a = self.resolve(&q, original).await?;
                a.answer = policy::rewritten_answer(query, &target, &a.answer).ok_or_else(|| DnsError::Protocol("bad answer".into()))?;
                a.blocked = Some(reason);
                return Ok(a);
            }
        }
        let mut a = self.resolve(query, original).await?;
        // Names that stay on the local network may legitimately have private addresses.
        let public = route(&name, &self.split, original) == Route::Encrypted;
        if self.settings.rebinding_protection && public && policy::is_rebinding(&a.answer) {
            a.answer = policy::blocked_answer(query).unwrap_or(a.answer);
            a.blocked = Some("Rebinding protection".into());
        }
        Ok(a)
    }

    /// Health of each resolver.
    pub fn metrics(&self) -> Vec<ResolverMetrics> {
        std::iter::once(self.primary.metrics()).chain(self.fallback.as_ref().map(Upstream::metrics)).collect()
    }
}

#[cfg(test)]
mod tests;
