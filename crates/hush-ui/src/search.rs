//! Token search for the Network Monitor.
//!
//! Syntax: free words plus `app:`, `host:`, `country:`, `city:`, `since:`
//! (`30m`, `2h`, `7d`, `4w`), and the flags `denied`, `allowed`, `incoming`,
//! `outgoing`. Values with spaces go in quotes: `city:"New York"`.

use hush_core::Direction;
use hush_core::UnixTime;
use hush_ipc::{ConnectionEvent, ConnectionQuery, Verdict};

/// A parsed search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    /// Words that must appear in the app, host, address, country or city.
    pub words: Vec<String>,
    /// App name or path contains.
    pub app: Option<String>,
    /// Host name or address contains.
    pub host: Option<String>,
    /// Country code.
    pub country: Option<String>,
    /// City contains.
    pub city: Option<String>,
    /// Only the last this many seconds.
    pub since_secs: Option<u64>,
    /// Only denied.
    pub denied: bool,
    /// Only allowed.
    pub allowed: bool,
    /// Only incoming.
    pub incoming: bool,
    /// Only outgoing.
    pub outgoing: bool,
}

fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in text.chars() {
        match ch {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parses `30m`, `2h`, `7d` or `4w` into seconds.
pub fn duration(s: &str) -> Option<u64> {
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: u64 = n.parse().ok()?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    n.checked_mul(mult)
}

impl Search {
    /// Parses search text. Unknown `key:` tokens are treated as words.
    pub fn parse(text: &str) -> Search {
        let mut s = Search::default();
        for t in tokens(text) {
            let lower = t.to_lowercase();
            match lower.split_once(':') {
                Some(("app", v)) if !v.is_empty() => s.app = Some(v.to_owned()),
                Some(("host", v)) if !v.is_empty() => s.host = Some(v.to_owned()),
                Some(("country", v)) if !v.is_empty() => s.country = Some(v.to_uppercase()),
                Some(("city", v)) if !v.is_empty() => s.city = Some(v.to_owned()),
                Some(("since", v)) if duration(v).is_some() => s.since_secs = duration(v),
                _ => match lower.as_str() {
                    "denied" | "blocked" => s.denied = true,
                    "allowed" => s.allowed = true,
                    "incoming" => s.incoming = true,
                    "outgoing" => s.outgoing = true,
                    _ => s.words.push(lower),
                },
            }
        }
        s
    }

    /// Whether nothing is filtered.
    pub fn is_empty(&self) -> bool {
        *self == Search::default()
    }

    /// Whether a connection matches.
    pub fn matches(&self, c: &ConnectionEvent, now: UnixTime) -> bool {
        let host = c.hostname.clone().unwrap_or_default().to_lowercase();
        let ip = c.remote_ip.to_string();
        let app = format!("{} {}", c.app.name, c.app.path).to_lowercase();
        let country = c.location.country.clone().unwrap_or_default();
        let city = c.location.city.clone().unwrap_or_default().to_lowercase();
        let has = |hay: &str, needle: &str| hay.contains(needle);
        self.app.as_deref().is_none_or(|a| has(&app, a))
            && self.host.as_deref().is_none_or(|h| has(&host, h) || has(&ip, h))
            && self.country.as_deref().is_none_or(|k| country.eq_ignore_ascii_case(k))
            && self.city.as_deref().is_none_or(|k| has(&city, k))
            && self.since_secs.is_none_or(|s| c.ts + s >= now)
            && (!self.denied || c.verdict == Verdict::Denied)
            && (!self.allowed || c.verdict == Verdict::Allowed)
            && (!self.incoming || c.direction == Direction::Incoming)
            && (!self.outgoing || c.direction == Direction::Outgoing)
            && self.words.iter().all(|w| has(&app, w) || has(&host, w) || has(&ip, w) || country.eq_ignore_ascii_case(w) || has(&city, w))
    }

    /// The part of the search the daemon's log query can do; the rest is
    /// applied with [`Search::matches`].
    pub fn to_query(&self, now: UnixTime, limit: u32) -> ConnectionQuery {
        ConnectionQuery {
            since: self.since_secs.map(|s| now.saturating_sub(s)),
            until: None,
            app: self.app.clone(),
            host: self.host.clone(),
            country: self.country.clone(),
            city: self.city.clone(),
            denied_only: self.denied,
            incoming_only: self.incoming,
            limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_ipc::{AppInfo, DecidedBy, Location};

    fn conn(app: &str, host: &str, verdict: Verdict, ts: u64) -> ConnectionEvent {
        ConnectionEvent {
            id: 1,
            ts,
            app: AppInfo { name: app.into(), path: format!("/Applications/{app}.app"), code_id: None, pid: 1, uid: 501, is_system: false },
            helper: None,
            direction: Direction::Outgoing,
            protocol: 6,
            remote_ip: "203.0.113.1".parse().unwrap(),
            remote_port: 443,
            local_port: 5000,
            hostname: Some(host.into()),
            hostname_source: None,
            verdict,
            decided_by: DecidedBy::Fallback,
            bytes_in: 0,
            bytes_out: 0,
            open: false,
            location: Location { country: Some("DE".into()), city: Some("Berlin".into()), lat: None, lon: None },
            site: None,
        }
    }

    #[test]
    fn parses_tokens_and_flags() {
        let s = Search::parse(r#"app:Safari host:apple.com country:de city:"new york" since:2h denied incoming weird:x hello"#);
        assert_eq!(s.app.as_deref(), Some("safari"));
        assert_eq!(s.country.as_deref(), Some("DE"));
        assert_eq!(s.city.as_deref(), Some("new york"));
        assert_eq!(s.since_secs, Some(7200));
        assert!(s.denied && s.incoming);
        assert_eq!(s.words, ["weird:x", "hello"]);
        assert!(Search::parse("").is_empty());
        assert_eq!(duration("15x"), None);
    }

    #[test]
    fn matches_connections() {
        let c = conn("Safari", "www.apple.com", Verdict::Denied, 1000);
        assert!(Search::parse("safari denied").matches(&c, 1000));
        assert!(Search::parse("country:DE city:berl").matches(&c, 1000));
        assert!(Search::parse("203.0.113").matches(&c, 1000));
        assert!(!Search::parse("allowed").matches(&c, 1000));
        assert!(!Search::parse("since:10m").matches(&c, 1000 + 3600));
        assert!(!Search::parse("app:zoom").matches(&c, 1000));
        let q = Search::parse("host:apple since:1h").to_query(10_000, 50);
        assert_eq!((q.since, q.host.as_deref(), q.limit), (Some(6400), Some("apple"), 50));
    }
}
