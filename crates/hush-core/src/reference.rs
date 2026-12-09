//! A deliberately naive implementation of rule matching, used as the test
//! oracle for [`crate::Engine`]. It scans every rule and every blocklist entry.
//! Do not use it at runtime.

use crate::engine::{rule_is_active, validate_rule};
use crate::model::{
    Action, Connection, Decision, Direction, Matched, OwnerMatch, ProcessIdentity, ProcessMatcher,
    RemoteMatcher, Rule, RuleSet, UnixTime,
};
use crate::name;
use crate::precedence::{list_traits, rule_traits};

fn process_matches(set: &RuleSet, m: &ProcessMatcher, p: &ProcessIdentity) -> bool {
    match m {
        ProcessMatcher::Any => true,
        ProcessMatcher::Key(k) => p.has_key(k),
        ProcessMatcher::Group(g) => set
            .app_groups
            .iter()
            .any(|grp| grp.id == *g && grp.contains(p)),
    }
}

/// Best (rank, precision) among the remote elements that match, if any.
fn remote_match(set: &RuleSet, remote: &RemoteMatcher, c: &Connection<'_>) -> Option<(u8, u16)> {
    let ip = c.remote_ip;
    let net = &set.network;
    let host = c.hostname.filter(|_| c.direction == Direction::Outgoing);
    match remote {
        RemoteMatcher::Any => Some((0, 0)),
        RemoteMatcher::LocalNetwork => net.is_local_network(ip).then_some((1, 0)),
        RemoteMatcher::Bonjour => crate::net::NetworkContext::is_bonjour(ip).then_some((2, 0)),
        RemoteMatcher::Multicast => crate::net::NetworkContext::is_multicast(ip).then_some((3, 0)),
        RemoteMatcher::Broadcast => net.is_broadcast(ip).then_some((4, 0)),
        RemoteMatcher::DnsServers => net.is_dns_server(ip).then_some((5, 0)),
        RemoteMatcher::Domains(ds) => {
            let h = host?;
            ds.iter()
                .filter_map(|d| name::normalize(d).ok())
                .filter(|d| name::in_domain(h, d))
                .map(|d| (6, name::label_count(&d)))
                .max()
        }
        RemoteMatcher::Hosts(hs) => {
            let h = host?;
            hs.iter()
                .filter_map(|x| name::normalize(x).ok())
                .any(|x| x == h)
                .then_some((7, 0))
        }
        RemoteMatcher::Addresses(ns) => ns
            .iter()
            .filter(|n| n.contains(ip))
            .map(|n| {
                if n.is_any() {
                    (0, 0)
                } else {
                    (8, n.precision())
                }
            })
            .max(),
    }
}

fn rule_applies(set: &RuleSet, r: &Rule, c: &Connection<'_>, now: UnixTime) -> bool {
    rule_is_active(set, r)
        && validate_rule(r).is_ok()
        && r.expires_at.is_none_or(|t| now < t)
        && r.direction.matches(c.direction)
        && r.protocol.is_none_or(|p| p == c.protocol)
        && r.ports.contains(c.port)
        && match r.owner {
            OwnerMatch::Any => true,
            OwnerMatch::System => c.app.is_system,
            OwnerMatch::User(u) => c.app.uid == u,
        }
        && match &r.via {
            Some(v) => {
                process_matches(set, &r.process, c.app) && c.helper.is_some_and(|h| h.has_key(v))
            }
            None => {
                process_matches(set, &r.process, c.app)
                    || c.helper
                        .is_some_and(|h| process_matches(set, &r.process, h))
            }
        }
}

/// Decides by scanning everything. Same contract as [`crate::Engine::decide`].
pub fn decide(set: &RuleSet, c: &Connection<'_>, now: UnixTime) -> Option<Decision> {
    let mut best: Option<Decision> = None;
    let mut offer = |d: Decision| {
        if best.is_none_or(|b| d.specificity > b.specificity) {
            best = Some(d);
        }
    };
    for r in &set.rules {
        if !rule_applies(set, r, c, now) {
            continue;
        }
        if let Some((rank, precision)) = remote_match(set, &r.remote, c) {
            offer(Decision {
                action: r.action,
                matched: Matched::Rule(r.id),
                specificity: rule_traits(r).with_remote(rank, precision),
            });
        }
    }
    if c.direction == Direction::Outgoing {
        for (pos, list) in set.blocklists.iter().filter(|l| l.enabled).enumerate() {
            let as_rule = |remote: RemoteMatcher| remote_match(set, &remote, c);
            let found = [
                as_rule(RemoteMatcher::Hosts(list.hosts.clone()))
                    .filter(|_| !list.hosts.is_empty()),
                as_rule(RemoteMatcher::Domains(list.domains.clone()))
                    .filter(|_| !list.domains.is_empty()),
                as_rule(RemoteMatcher::Addresses(list.networks.clone())),
            ];
            if let Some((rank, precision)) = found.into_iter().flatten().max() {
                offer(Decision {
                    action: Action::Deny,
                    matched: Matched::Blocklist(list.id),
                    specificity: list_traits(pos).with_remote(rank, precision),
                });
            }
        }
    }
    // High priority is the first precedence field, so it is already handled by the comparison.
    best
}

/// Every rule and blocklist that matches, most specific first. Used by the
/// inspector to show why a connection was decided the way it was.
pub fn all_matches(set: &RuleSet, c: &Connection<'_>, now: UnixTime) -> Vec<Decision> {
    let mut out = Vec::new();
    for r in &set.rules {
        if rule_applies(set, r, c, now)
            && let Some((rank, precision)) = remote_match(set, &r.remote, c)
        {
            out.push(Decision {
                action: r.action,
                matched: Matched::Rule(r.id),
                specificity: rule_traits(r).with_remote(rank, precision),
            });
        }
    }
    if c.direction == Direction::Outgoing {
        for (pos, list) in set.blocklists.iter().filter(|l| l.enabled).enumerate() {
            let found = [
                remote_match(set, &RemoteMatcher::Hosts(list.hosts.clone()), c)
                    .filter(|_| !list.hosts.is_empty()),
                remote_match(set, &RemoteMatcher::Domains(list.domains.clone()), c)
                    .filter(|_| !list.domains.is_empty()),
                remote_match(set, &RemoteMatcher::Addresses(list.networks.clone()), c),
            ];
            if let Some((rank, precision)) = found.into_iter().flatten().max() {
                out.push(Decision {
                    action: Action::Deny,
                    matched: Matched::Blocklist(list.id),
                    specificity: list_traits(pos).with_remote(rank, precision),
                });
            }
        }
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.specificity));
    out
}
