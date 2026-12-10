//! Which queries stay on the local network.

use std::net::SocketAddr;

/// A domain the system resolves with a specific resolver (VPN or company split DNS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitDomain {
    /// The domain, normalized.
    pub domain: String,
    /// Resolver for it.
    pub server: SocketAddr,
}

/// Where a query goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// To the encrypted resolver chain.
    Encrypted,
    /// Plain DNS to this local resolver.
    Network(SocketAddr),
}

/// Reverse zones of private, link-local and unique-local addresses.
const PRIVATE_REVERSE: &[&str] = &[
    "10.in-addr.arpa",
    "168.192.in-addr.arpa",
    "254.169.in-addr.arpa",
    "d.f.ip6.arpa",
    "c.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
];

fn private_reverse(name: &str) -> bool {
    PRIVATE_REVERSE.iter().any(|z| hush_core::name::in_domain(name, z))
        || (16..32).any(|n| hush_core::name::in_domain(name, &format!("{n}.172.in-addr.arpa")))
}

/// Decides where a query goes.
pub fn route(name: &str, split: &[SplitDomain], original: Option<SocketAddr>) -> Route {
    // The most specific split domain wins.
    if let Some(s) = split.iter().filter(|s| hush_core::name::in_domain(name, &s.domain)).max_by_key(|s| s.domain.len()) {
        return Route::Network(s.server);
    }
    let local = name.is_empty()
        || !name.contains('.')
        || hush_core::name::in_domain(name, "local")
        || hush_core::name::in_domain(name, "home.arpa")
        || private_reverse(name);
    match (local, original) {
        (true, Some(o)) => Route::Network(o),
        _ => Route::Encrypted,
    }
}
