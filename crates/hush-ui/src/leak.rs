//! Leak test: checks from this Mac that DNS goes through Hush encrypted, that
//! apps cannot use their own DNS, and that plain-text traffic is blocked.
//! Uses no outside test service: the evidence is Hush's own DNS log.

use std::net::ToSocketAddrs;
use std::time::Duration;

use hush_core::Settings;

/// Outcome of one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Protected.
    Pass(String),
    /// Leaking.
    Fail(String),
    /// Not tested (the feature is off), with the reason.
    Skipped(String),
}

/// One check and its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Name.
    pub name: &'static str,
    /// Result.
    pub outcome: Outcome,
}

/// Judges the DNS path from the log record of a fresh test lookup: the
/// resolver it went to (None: Hush never saw it).
pub fn judge_dns(settings: &Settings, resolver: Option<&str>) -> Outcome {
    match resolver {
        None if settings.dns.needs_proxy() => Outcome::Fail(
            "The test lookup never reached Hush: some lookups bypass DNS protection (is the DNS proxy allowed in System Settings?).".into(),
        ),
        None => Outcome::Skipped("DNS protection is off: lookups go to your network's resolver in plain text.".into()),
        Some(r)
            if settings.dns.enabled && (r == settings.dns.primary.name || settings.dns.fallback.as_ref().is_some_and(|f| f.name == r)) =>
        {
            Outcome::Pass(format!("Lookups go encrypted to {r}."))
        }
        Some(r) if settings.dns.enabled => Outcome::Fail(format!("The test lookup went to {r} instead of your encrypted resolver.")),
        Some(_) => Outcome::Skipped("Encryption is off: lookups pass through Hush to your network's resolver in plain text.".into()),
    }
}

/// Judges bypass protection from what a DoH service's name resolved to.
pub fn judge_bypass(settings: &Settings, addresses: &[std::net::IpAddr]) -> Outcome {
    if !settings.dns.block_bypass {
        return Outcome::Skipped("Bypass protection is off: browsers may use their own DNS.".into());
    }
    if addresses.is_empty() || addresses.iter().all(|a| a.is_unspecified()) {
        Outcome::Pass("Public DNS-over-HTTPS services are unreachable by name.".into())
    } else {
        Outcome::Fail("dns.google resolved to a real address: apps could use it to skip your filters.".into())
    }
}

/// Judges the plain-text block from a connection attempt on port 80.
pub fn judge_plaintext(settings: &Settings, connected: Result<(), String>) -> Outcome {
    match (settings.block_unencrypted, connected) {
        (false, _) => Outcome::Skipped("Block unencrypted connections is off.".into()),
        (true, Err(_)) => Outcome::Pass("A plain HTTP connection to the internet was blocked.".into()),
        (true, Ok(())) => Outcome::Fail("A plain HTTP connection to the internet went through.".into()),
    }
}

fn random_label() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("hush-leak-{:x}", t ^ u128::from(std::process::id()))
}

/// Runs a lookup through the system resolver (as every app does).
fn system_lookup(name: &str) -> Vec<std::net::IpAddr> {
    format!("{name}:443").to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

/// Runs the checks. `resolver_of` finds the resolver Hush logged for a name.
pub async fn run(settings: &Settings, resolver_of: impl AsyncFn(&str) -> Option<String>) -> Vec<Check> {
    let mut out = Vec::new();
    // 1. DNS goes through Hush, encrypted.
    let name = format!("{}.example.com", random_label());
    let n = name.clone();
    let _ = tokio::task::spawn_blocking(move || system_lookup(&n)).await;
    let mut resolver = None;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        resolver = resolver_of(&name).await;
        if resolver.is_some() {
            break;
        }
    }
    out.push(Check { name: "DNS leak", outcome: judge_dns(settings, resolver.as_deref()) });
    // 2. Apps cannot reach their own DNS service.
    let addrs = tokio::task::spawn_blocking(|| system_lookup("dns.google")).await.unwrap_or_default();
    out.push(Check { name: "DNS bypass", outcome: judge_bypass(settings, &addrs) });
    // 3. Plain text cannot leave. Only tried when the block is on: otherwise
    // Alert mode would ask about Hush's own test connection.
    let result = if settings.block_unencrypted {
        tokio::task::spawn_blocking(|| {
            let addr = "example.com:80".to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("no address")?;
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map(|_| ()).map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    } else {
        Err("not tried".into())
    };
    out.push(Check { name: "Plain-text leak", outcome: judge_plaintext(settings, result) });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judgements() {
        let mut s = Settings::default();
        assert!(matches!(judge_dns(&s, None), Outcome::Skipped(_)));
        s.dns.enabled = true;
        let primary = s.dns.primary.name.clone();
        assert!(matches!(judge_dns(&s, Some(&primary)), Outcome::Pass(_)));
        assert!(matches!(judge_dns(&s, Some("System")), Outcome::Fail(_)));
        assert!(matches!(judge_dns(&s, None), Outcome::Fail(_)));
        assert!(matches!(judge_bypass(&s, &["8.8.8.8".parse().unwrap()]), Outcome::Skipped(_)));
        s.dns.block_bypass = true;
        assert!(matches!(judge_bypass(&s, &["0.0.0.0".parse().unwrap()]), Outcome::Pass(_)));
        assert!(matches!(judge_bypass(&s, &[]), Outcome::Pass(_)));
        assert!(matches!(judge_bypass(&s, &["8.8.8.8".parse().unwrap()]), Outcome::Fail(_)));
        assert!(matches!(judge_plaintext(&s, Ok(())), Outcome::Skipped(_)));
        s.block_unencrypted = true;
        assert!(matches!(judge_plaintext(&s, Err("refused".into())), Outcome::Pass(_)));
        assert!(matches!(judge_plaintext(&s, Ok(())), Outcome::Fail(_)));
    }
}
