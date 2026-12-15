#![allow(clippy::unwrap_used)]

use super::*;

fn query(name: &str) -> Vec<u8> {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};
    let mut m = Message::query();
    m.metadata.id = 0x4242;
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(format!("{name}.")).unwrap(), RecordType::A));
    m.to_vec().unwrap()
}

#[test]
fn routes_local_and_split_names() {
    let net: SocketAddr = "192.168.1.1:53".parse().unwrap();
    let vpn: SocketAddr = "10.8.0.1:53".parse().unwrap();
    let split = vec![SplitDomain { domain: "corp.example".into(), server: vpn }];
    assert_eq!(route("intranet.corp.example", &split, Some(net)), Route::Network(vpn));
    assert_eq!(route("printer.local", &split, Some(net)), Route::Network(net));
    assert_eq!(route("nas", &split, Some(net)), Route::Network(net));
    assert_eq!(route("5.1.168.192.in-addr.arpa", &split, Some(net)), Route::Network(net));
    assert_eq!(route("1.0.20.172.in-addr.arpa", &split, Some(net)), Route::Network(net));
    assert_eq!(route("1.0.40.172.in-addr.arpa", &split, Some(net)), Route::Encrypted);
    assert_eq!(route("www.example.com", &split, Some(net)), Route::Encrypted);
    assert_eq!(route("corp.example.com", &split, Some(net)), Route::Encrypted, "label boundary");
}

#[test]
fn servfail_keeps_id_and_question() {
    let q = query("example.com");
    let f = servfail(&q);
    assert_eq!(id_of(&f), 0x4242);
    assert_eq!(f[3] & 0x0f, 2, "SERVFAIL");
    assert!(f[2] & 0x80 != 0, "is a response");
    assert_eq!(f.len(), q.len());
    let m = hickory_proto::op::Message::from_vec(&f).unwrap();
    assert_eq!(m.queries.len(), 1);
    assert_eq!(qname(&q).as_deref(), Some("example.com"));
}

fn base() -> DnsSettings {
    hush_core::Settings::default().dns
}

#[tokio::test]
async fn policies_answer_without_the_network() {
    let mut s = base();
    s.block_bypass = true;
    let e = DnsEngine::new(s);
    let a = e.answer(&query("ads.test"), None, Some("Adult".into()), false).await.unwrap();
    assert_eq!((a.via.as_str(), a.blocked.as_deref(), id_of(&a.answer)), ("Hush", Some("Adult"), 0x4242));
    let nx = e.answer(&query("use-application-dns.net"), None, None, false).await.unwrap();
    assert_eq!(nx.blocked.as_deref(), Some("Bypass protection"));
    assert_eq!(nx.answer[3] & 0x0f, 3, "NXDOMAIN");
    // A trusted app is not stopped by bypass protection (it would need the network here, so only check it is not blocked locally).
    let trusted =
        tokio::time::timeout(std::time::Duration::from_millis(200), e.answer(&query("use-application-dns.net"), None, None, true)).await;
    assert!(!matches!(trusted, Ok(Ok(ref a)) if a.blocked.is_some()));
}

/// SafeSearch rewrite end to end over real DNS. `--ignored`.
#[tokio::test]
#[ignore = "needs network"]
async fn safe_search_rewrites_google() {
    let mut s = base();
    s.enabled = true;
    s.safe_search = true;
    s.primary = preset("Quad9 (DoH)");
    let e = DnsEngine::new(s);
    let a = e.answer(&query("www.google.com"), None, None, false).await.unwrap();
    assert_eq!(a.blocked.as_deref(), Some("SafeSearch"));
    let m = hickory_proto::op::Message::from_vec(&a.answer).unwrap();
    assert!(matches!(&m.answers[0].data, hickory_proto::rr::RData::CNAME(c) if c.0.to_ascii() == "forcesafesearch.google.com."));
    assert!(m.answers.iter().any(|r| matches!(r.data, hickory_proto::rr::RData::A(_))), "target resolved");
}

fn preset(name: &str) -> Resolver {
    Resolver::presets().into_iter().find(|r| r.name == name).unwrap()
}

/// Live queries against Quad9 over all three protocols. `cargo test -p hush-dns -- --ignored`.
#[tokio::test]
#[ignore = "needs network"]
async fn resolves_over_doh_dot_and_doq() {
    for p in [
        "Quad9 (DoH)",
        "Quad9 (DoT)",
        "Quad9 (DoQ)",
        "AdGuard: blocks ads (DoH)",
        "AdGuard: blocks ads (DoT)",
        "AdGuard: blocks ads (DoQ)",
        "AdGuard Family: blocks ads and adult content (DoQ)",
    ] {
        let up = Upstream::new(preset(p));
        for _ in 0..2 {
            let a = up.query(&query("example.com")).await.unwrap_or_else(|e| panic!("{p}: {e}"));
            assert_eq!(id_of(&a), 0x4242, "{p}: ID restored");
            let parsed = hickory_proto::op::Message::from_vec(&a).unwrap();
            assert!(!parsed.answers.is_empty(), "{p}: has answers");
        }
        assert_eq!(up.metrics().ok, 2, "{p}");
    }
}

/// The fallback answers when the primary cannot.
#[tokio::test]
#[ignore = "needs network"]
async fn falls_back() {
    let mut dead = preset("Quad9 (DoT)");
    dead.addresses = vec!["192.0.2.1".parse().unwrap()]; // TEST-NET, never answers
    let settings = DnsSettings {
        enabled: true,
        primary: dead,
        fallback: Some(preset("Cloudflare (DoH)")),
        use_system_when_unavailable: false,
        ..base()
    };
    let engine = DnsEngine::new(settings);
    let a = engine.resolve(&query("example.com"), None).await.unwrap();
    assert_eq!(a.via, "Cloudflare (DoH)");
    let m = engine.metrics();
    assert_eq!((m[0].failed, m[1].ok), (1, 1));
}

/// AdGuard's servers really block: an ad domain resolves to 0.0.0.0 (or has no answer).
#[tokio::test]
#[ignore = "needs network"]
async fn adguard_blocks_ads() {
    let up = Upstream::new(preset("AdGuard: blocks ads (DoH)"));
    let a = up.query(&query("doubleclick.net")).await.unwrap();
    let m = hickory_proto::op::Message::from_vec(&a).unwrap();
    let blocked = m.answers.iter().all(|r| matches!(&r.data, hickory_proto::rr::RData::A(ip) if ip.0.is_unspecified()));
    assert!(blocked, "{:?}", m.answers);
}
