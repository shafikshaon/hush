//! Network checks: is there a captive portal (a Wi-Fi sign-in page), and is
//! the network intercepting HTTPS? Blocking; run them off the async runtime.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Sites whose certificates are checked for interception.
pub const TLS_SITES: [&str; 3] = ["www.apple.com", "www.google.com", "www.cloudflare.com"];

/// What a network check found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkCheck {
    /// No internet at all (nothing answered).
    pub offline: bool,
    /// A sign-in page answers instead of the internet.
    pub captive: bool,
    /// Sites whose certificate failed, with the error.
    pub intercepted: Vec<(String, String)>,
    /// Sites that checked out.
    pub verified: usize,
}

impl NetworkCheck {
    /// Interception is reported only when nothing else explains the failures:
    /// not offline, no sign-in page, and at least two sites failed verification.
    pub fn intercepting(&self) -> bool {
        !self.offline && !self.captive && self.intercepted.len() >= 2
    }
}

fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let addr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("no address")?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    Ok(s)
}

/// Apple's captive portal check: `Some(true)` when a sign-in page answers,
/// `Some(false)` when the internet does, `None` when nothing answers.
pub fn captive_portal() -> Option<bool> {
    let mut s = connect("captive.apple.com", 80).ok()?;
    s.write_all(b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\nUser-Agent: CaptiveNetworkSupport\r\n\r\n").ok()?;
    let mut body = Vec::new();
    let _ = s.take(64 * 1024).read_to_end(&mut body);
    if body.is_empty() {
        return None;
    }
    Some(!is_success_page(&String::from_utf8_lossy(&body)))
}

/// Whether a reply is Apple's "Success" page.
pub fn is_success_page(reply: &str) -> bool {
    reply.contains("<TITLE>Success</TITLE>") || reply.contains("<title>Success</title>")
}

/// Completes a TLS handshake with `host`, verifying its certificate against
/// the macOS trust store. `Err` holds why verification failed.
pub fn verify_tls(host: &str) -> Result<(), String> {
    let cfg = crate::tls_config(b"http/1.1").map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut sock = connect(host, 443).map_err(|e| format!("connect: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Runs the whole check.
pub fn check_network() -> NetworkCheck {
    let mut out = NetworkCheck::default();
    match captive_portal() {
        Some(true) => {
            out.captive = true;
            return out;
        }
        Some(false) => {}
        None => {}
    }
    let mut unreachable = 0;
    for site in TLS_SITES {
        match verify_tls(site) {
            Ok(()) => out.verified += 1,
            Err(e) if e.starts_with("connect:") => unreachable += 1,
            Err(e) => out.intercepted.push((site.to_owned(), e)),
        }
    }
    out.offline = unreachable == TLS_SITES.len();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert!(is_success_page("HTTP/1.0 200 OK\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"));
        assert!(!is_success_page("HTTP/1.1 302 Found\r\nLocation: http://login.hotel.example/\r\n\r\n"));
        let mut c = NetworkCheck {
            intercepted: vec![("a".into(), "UnknownIssuer".into()), ("b".into(), "UnknownIssuer".into())],
            ..Default::default()
        };
        assert!(c.intercepting());
        c.captive = true;
        assert!(!c.intercepting(), "a sign-in page explains failures");
        let one = NetworkCheck { intercepted: vec![("a".into(), "x".into())], verified: 2, ..Default::default() };
        assert!(!one.intercepting(), "one odd site is not enough");
    }

    #[test]
    #[ignore = "uses the network"]
    fn live_check() {
        let c = check_network();
        println!("{c:?}");
        assert!(c.offline || c.verified > 0);
    }
}
