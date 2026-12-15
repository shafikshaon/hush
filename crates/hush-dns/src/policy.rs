//! DNS policies: bypass protection, SafeSearch and YouTube Restricted Mode,
//! blocked answers and DNS rebinding protection.
//!
//! Sources for the enforcement names:
//! - Google SafeSearch: "Set the DNS entry for www.google.com (and any other Google
//!   country or region domains…) to be a CNAME for forcesafesearch.google.com"
//!   (support.google.com/websearch/answer/186669).
//! - Bing: www.bing.com and edgeservices.bing.com as CNAMEs for strict.bing.com
//!   (support.microsoft.com, "Blocking explicit content with SafeSearch").
//! - YouTube: restrict.youtube.com (strict) and restrictmoderate.youtube.com for
//!   www.youtube.com, m.youtube.com, youtubei.googleapis.com, youtube.googleapis.com,
//!   www.youtube-nocookie.com (Google Workspace Admin Help, "Control YouTube content").
//! - Firefox: NXDOMAIN for use-application-dns.net turns off default DoH
//!   (support.mozilla.org, "Canary domain").
//! - iCloud Private Relay: NXDOMAIN for mask.icloud.com and mask-h2.icloud.com
//!   (developer.apple.com, "Prepare your network for iCloud Private Relay").

use std::net::IpAddr;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hush_core::name::in_domain;
use hush_core::{DnsSettings, YoutubeMode};

/// What to do with a lookup before (or instead of) resolving it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Resolve normally.
    Pass,
    /// Answer 0.0.0.0 / :: (or no data for other types).
    Block(String),
    /// Answer "no such domain".
    NxDomain(String),
    /// Resolve `target` instead and answer with a CNAME to it.
    Rewrite {
        /// Name to resolve.
        target: String,
        /// Why.
        reason: String,
    },
}

/// Hosts of public encrypted DNS services that apps use to bypass the system resolver.
pub const DOH_DOMAINS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "8888.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
    "family.adguard-dns.com",
    "unfiltered.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
    "ordns.he.net",
];

/// Addresses of public resolvers, blocked on ports 443 and 853 by bypass protection.
pub const PUBLIC_RESOLVERS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.11",
    "2620:fe::fe",
    "2620:fe::9",
    "208.67.222.222",
    "208.67.220.220",
    "208.67.222.123",
    "208.67.220.123",
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "194.242.2.2",
    "2a07:e340::2",
    "76.76.2.0",
    "76.76.10.0",
    "185.228.168.9",
    "185.228.169.9",
];

const CANARY: &str = "use-application-dns.net";
const PRIVATE_RELAY: &[&str] = &["mask.icloud.com", "mask-h2.icloud.com"];
const YOUTUBE_HOSTS: &[&str] =
    &["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"];
const BING_HOSTS: &[&str] = &["www.bing.com", "edgeservices.bing.com"];

/// Whether `name` is Google search's www host for a country, e.g. www.google.com,
/// www.google.de, www.google.co.uk, www.google.com.au.
fn is_google_search(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("www.google.") else { return false };
    let labels: Vec<&str> = rest.split('.').collect();
    let short = |l: &&str| l.len() == 2 && l.bytes().all(|b| b.is_ascii_lowercase());
    match labels.as_slice() {
        ["com"] => true,
        [cc] => short(cc),
        ["co" | "com", cc] => short(cc),
        _ => false,
    }
}

/// Decides special names. Rules and blocklists are checked by the caller.
pub fn special(name: &str, s: &DnsSettings) -> Verdict {
    if s.block_bypass {
        if in_domain(name, CANARY) || PRIVATE_RELAY.contains(&name) {
            return Verdict::NxDomain("Bypass protection".into());
        }
        if DOH_DOMAINS.iter().any(|d| in_domain(name, d)) {
            return Verdict::Block("Bypass protection".into());
        }
    }
    if s.safe_search {
        if is_google_search(name) {
            return Verdict::Rewrite { target: "forcesafesearch.google.com".into(), reason: "SafeSearch".into() };
        }
        if BING_HOSTS.contains(&name) {
            return Verdict::Rewrite { target: "strict.bing.com".into(), reason: "SafeSearch".into() };
        }
    }
    let yt = match s.youtube {
        YoutubeMode::Off => None,
        YoutubeMode::Moderate => Some("restrictmoderate.youtube.com"),
        YoutubeMode::Strict => Some("restrict.youtube.com"),
    };
    if let (Some(target), true) = (yt, YOUTUBE_HOSTS.contains(&name)) {
        return Verdict::Rewrite { target: target.into(), reason: "YouTube Restricted Mode".into() };
    }
    Verdict::Pass
}

fn response_for(query: &Message) -> Message {
    let mut m = Message::query();
    m.metadata.id = query.metadata.id;
    m.metadata.message_type = MessageType::Response;
    m.metadata.recursion_desired = query.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    for q in &query.queries {
        m.add_query(q.clone());
    }
    m
}

/// A blocked answer: 0.0.0.0 for A, :: for AAAA, no data otherwise.
pub fn blocked_answer(query: &[u8]) -> Option<Vec<u8>> {
    let q = Message::from_vec(query).ok()?;
    let mut m = response_for(&q);
    if let Some(question) = q.queries.first() {
        let name = question.name().clone();
        match question.query_type() {
            RecordType::A => {
                m.add_answer(Record::from_rdata(name, 60, RData::A(A::new(0, 0, 0, 0))));
            }
            RecordType::AAAA => {
                m.add_answer(Record::from_rdata(name, 60, RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0))));
            }
            _ => {}
        }
    }
    m.to_vec().ok()
}

/// A "no such domain" answer.
pub fn nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    let q = Message::from_vec(query).ok()?;
    let mut m = response_for(&q);
    m.metadata.response_code = ResponseCode::NXDomain;
    m.to_vec().ok()
}

/// The query with its name replaced by `target`.
pub fn retarget(query: &[u8], target: &str) -> Option<Vec<u8>> {
    let mut q = Message::from_vec(query).ok()?;
    let name = Name::from_ascii(format!("{target}.")).ok()?;
    let first = q.queries.first_mut()?;
    first.set_name(name);
    q.to_vec().ok()
}

/// Answer for the original query: a CNAME to `target` followed by the target's answers.
pub fn rewritten_answer(query: &[u8], target: &str, target_answer: &[u8]) -> Option<Vec<u8>> {
    let q = Message::from_vec(query).ok()?;
    let t = Message::from_vec(target_answer).ok()?;
    let mut m = response_for(&q);
    let original = q.queries.first()?.name().clone();
    let target_name = Name::from_ascii(format!("{target}.")).ok()?;
    m.add_answer(Record::from_rdata(original, 300, RData::CNAME(CNAME(target_name))));
    for r in &t.answers {
        m.add_answer(r.clone());
    }
    m.metadata.response_code = t.metadata.response_code;
    m.to_vec().ok()
}

/// Whether an address must not appear in answers for public names.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.octets()[0] == 0
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

/// Whether an answer points a public name at a private address (DNS rebinding).
/// The unspecified addresses that blocking services return are not counted.
pub fn is_rebinding(answer: &[u8]) -> bool {
    let Ok(m) = Message::from_vec(answer) else { return false };
    m.answers.iter().any(|r| match &r.data {
        RData::A(a) => !a.0.is_unspecified() && is_private(IpAddr::V4(a.0)),
        RData::AAAA(a) => !a.0.is_unspecified() && is_private(IpAddr::V6(a.0)),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::Resolver;

    fn settings() -> DnsSettings {
        DnsSettings {
            enabled: false,
            filtering: true,
            safe_search: true,
            youtube: YoutubeMode::Strict,
            block_bypass: true,
            rebinding_protection: true,
            trusted_apps: Vec::new(),
            block_lookalikes: true,
            primary: Resolver::presets().remove(0),
            fallback: None,
            use_system_when_unavailable: true,
        }
    }

    fn query(name: &str, t: RecordType) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = 7;
        m.add_query(hickory_proto::op::Query::query(Name::from_ascii(format!("{name}.")).unwrap(), t));
        m.to_vec().unwrap()
    }

    #[test]
    fn special_names() {
        let s = settings();
        assert_eq!(special("use-application-dns.net", &s), Verdict::NxDomain("Bypass protection".into()));
        assert_eq!(special("mask.icloud.com", &s), Verdict::NxDomain("Bypass protection".into()));
        assert_eq!(special("chrome.cloudflare-dns.com", &s), Verdict::Block("Bypass protection".into()));
        for g in ["www.google.com", "www.google.de", "www.google.co.uk", "www.google.com.au"] {
            assert!(matches!(special(g, &s), Verdict::Rewrite { ref target, .. } if target == "forcesafesearch.google.com"), "{g}");
        }
        assert_eq!(special("www.google.evil.example", &s), Verdict::Pass);
        assert_eq!(special("mail.google.com", &s), Verdict::Pass);
        assert!(matches!(special("www.bing.com", &s), Verdict::Rewrite { ref target, .. } if target == "strict.bing.com"));
        assert!(matches!(special("m.youtube.com", &s), Verdict::Rewrite { ref target, .. } if target == "restrict.youtube.com"));
        let mut off = s.clone();
        off.safe_search = false;
        off.block_bypass = false;
        off.youtube = YoutubeMode::Moderate;
        assert_eq!(special("www.google.com", &off), Verdict::Pass);
        assert_eq!(special("mask.icloud.com", &off), Verdict::Pass);
        assert!(
            matches!(special("www.youtube.com", &off), Verdict::Rewrite { ref target, .. } if target == "restrictmoderate.youtube.com")
        );
    }

    #[test]
    fn builds_answers() {
        let a = Message::from_vec(&blocked_answer(&query("ads.test", RecordType::A)).unwrap()).unwrap();
        assert_eq!(a.metadata.id, 7);
        assert!(matches!(&a.answers[0].data, RData::A(ip) if ip.0.is_unspecified()));
        let aaaa = Message::from_vec(&blocked_answer(&query("ads.test", RecordType::AAAA)).unwrap()).unwrap();
        assert!(matches!(&aaaa.answers[0].data, RData::AAAA(ip) if ip.0.is_unspecified()));
        let https = Message::from_vec(&blocked_answer(&query("ads.test", RecordType::HTTPS)).unwrap()).unwrap();
        assert!(https.answers.is_empty());
        let nx = Message::from_vec(&nxdomain(&query("mask.icloud.com", RecordType::A)).unwrap()).unwrap();
        assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);
        // Rewrite: query for the target, then answer the original name with a CNAME + the target's records.
        let original = query("www.google.com", RecordType::A);
        let retargeted = Message::from_vec(&retarget(&original, "forcesafesearch.google.com").unwrap()).unwrap();
        assert_eq!(retargeted.queries[0].name().to_ascii(), "forcesafesearch.google.com.");
        let mut target_answer = Message::from_vec(&retarget(&original, "forcesafesearch.google.com").unwrap()).unwrap();
        target_answer.metadata.message_type = MessageType::Response;
        target_answer.add_answer(Record::from_rdata(
            Name::from_ascii("forcesafesearch.google.com.").unwrap(),
            300,
            RData::A(A::new(216, 239, 38, 120)),
        ));
        let out = Message::from_vec(&rewritten_answer(&original, "forcesafesearch.google.com", &target_answer.to_vec().unwrap()).unwrap())
            .unwrap();
        assert_eq!(out.queries[0].name().to_ascii(), "www.google.com.");
        assert!(matches!(&out.answers[0].data, RData::CNAME(c) if c.0.to_ascii() == "forcesafesearch.google.com."));
        assert!(matches!(&out.answers[1].data, RData::A(ip) if ip.0 == std::net::Ipv4Addr::new(216, 239, 38, 120)));
    }

    #[test]
    fn detects_rebinding() {
        let mk = |ip: IpAddr| {
            let mut m = Message::from_vec(&query("evil.test", RecordType::A)).unwrap();
            m.metadata.message_type = MessageType::Response;
            let data = match ip {
                IpAddr::V4(a) => RData::A(A(a)),
                IpAddr::V6(a) => RData::AAAA(AAAA(a)),
            };
            m.add_answer(Record::from_rdata(Name::from_ascii("evil.test.").unwrap(), 60, data));
            m.to_vec().unwrap()
        };
        assert!(is_rebinding(&mk("192.168.1.1".parse().unwrap())));
        assert!(is_rebinding(&mk("127.0.0.1".parse().unwrap())));
        assert!(is_rebinding(&mk("fd00::1".parse().unwrap())));
        assert!(!is_rebinding(&mk("93.184.215.14".parse().unwrap())));
        assert!(!is_rebinding(&mk("0.0.0.0".parse().unwrap())), "blocked answers are not rebinding");
    }
}
