//! Rule analysis: invalid, redundant, shadowed and unused rules, and merge suggestions.
//!
//! Every check is conservative: a rule is only reported as redundant or
//! shadowed when removing it provably cannot change any decision.

use serde::{Deserialize, Serialize};

use crate::engine::validate_rule;
use crate::model::{
    Action, DirectionMatch, OwnerMatch, Priority, ProcessMatcher, RemoteMatcher, Rule, RuleId,
    UnixTime, protocol,
};
use crate::name;
use crate::net::IpNet;
use crate::records::RuleRecord;

/// Kind of problem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    /// Cannot match anything as written.
    Invalid,
    /// Another rule with the same action already covers it, and nothing in between disagrees.
    Redundant,
    /// Another rule always wins over it.
    Shadowed,
    /// Has never decided a connection.
    Unused,
    /// Could be merged with others into one rule.
    Merge,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Kind.
    pub kind: FindingKind,
    /// The rule the finding is about, then related rules.
    pub rules: Vec<RuleId>,
    /// Explanation for the user.
    pub message: String,
}

/// Rules younger than this are not reported as unused.
pub const UNUSED_AFTER_SECS: u64 = 30 * 86_400;

fn remote_covers(outer: &RemoteMatcher, inner: &RemoteMatcher) -> bool {
    use RemoteMatcher::*;
    let norm = |v: &Vec<String>| {
        v.iter()
            .filter_map(|n| name::normalize(n).ok())
            .collect::<Vec<_>>()
    };
    let net_in = |n: &IpNet, outer: &[IpNet]| {
        outer
            .iter()
            .any(|o| o.prefix_len() <= n.prefix_len() && o.contains(n.network()))
    };
    match (outer, inner) {
        (Any, _) => true,
        (LocalNetwork, LocalNetwork | Bonjour | Broadcast) => true,
        (Domains(o), Domains(i)) => {
            let (o, i) = (norm(o), norm(i));
            !i.is_empty() && i.iter().all(|d| o.iter().any(|od| name::in_domain(d, od)))
        }
        (Domains(o), Hosts(i)) => {
            let (o, i) = (norm(o), norm(i));
            !i.is_empty() && i.iter().all(|h| o.iter().any(|od| name::in_domain(h, od)))
        }
        (Hosts(o), Hosts(i)) => {
            let (o, i) = (norm(o), norm(i));
            !i.is_empty() && i.iter().all(|h| o.contains(h))
        }
        (Addresses(o), Addresses(i)) => !i.is_empty() && i.iter().all(|n| net_in(n, o)),
        (a, b) => a == b,
    }
}

/// Whether every connection `inner` can match is also matched by `outer`.
pub fn covers(outer: &Rule, inner: &Rule) -> bool {
    let process = match (&outer.process, &inner.process) {
        (ProcessMatcher::Any, _) => true,
        (a, b) => a == b,
    };
    process
        && (outer.via.is_none() || outer.via == inner.via)
        && (outer.owner == OwnerMatch::Any || outer.owner == inner.owner)
        && (outer.direction == DirectionMatch::Both || outer.direction == inner.direction)
        && outer.ports.first <= inner.ports.first
        && outer.ports.last >= inner.ports.last
        && (outer.protocol.is_none() || outer.protocol == inner.protocol)
        && (outer.profile.is_none() || outer.profile == inner.profile)
        && (outer.group.is_none() || outer.group == inner.group)
        && match (outer.expires_at, inner.expires_at) {
            (None, _) => true,
            (Some(o), Some(i)) => o >= i,
            (Some(_), None) => false,
        }
        && remote_covers(&outer.remote, &inner.remote)
}

/// Whether some connection could match both rules (over-approximation: may say yes when it is no).
fn may_overlap(a: &Rule, b: &Rule) -> bool {
    let dirs = !matches!(
        (a.direction, b.direction),
        (DirectionMatch::Outgoing, DirectionMatch::Incoming)
            | (DirectionMatch::Incoming, DirectionMatch::Outgoing)
    );
    let ports = a.ports.first <= b.ports.last && b.ports.first <= a.ports.last;
    let proto = a.protocol.is_none() || b.protocol.is_none() || a.protocol == b.protocol;
    let profile = a.profile.is_none() || b.profile.is_none() || a.profile == b.profile;
    let process = matches!(a.process, ProcessMatcher::Any)
        || matches!(b.process, ProcessMatcher::Any)
        || a.process == b.process
        || matches!(a.process, ProcessMatcher::Group(_))
        || matches!(b.process, ProcessMatcher::Group(_));
    dirs && ports && proto && profile && process
}

fn same_conditions_except_remote(a: &Rule, b: &Rule) -> bool {
    a.process == b.process
        && a.via == b.via
        && a.owner == b.owner
        && a.direction == b.direction
        && a.ports == b.ports
        && a.protocol == b.protocol
        && a.action == b.action
        && a.priority == b.priority
        && a.profile == b.profile
        && a.group == b.group
        && a.expires_at == b.expires_at
        && std::mem::discriminant(&a.remote) == std::mem::discriminant(&b.remote)
}

/// Analyses rules. `now` decides which rules are old enough to count as unused.
pub fn analyze(records: &[RuleRecord], now: UnixTime) -> Vec<Finding> {
    let mut out = Vec::new();
    let rules: Vec<&Rule> = records
        .iter()
        .map(|r| &r.rule)
        .filter(|r| r.enabled)
        .collect();

    for r in &rules {
        if let Err(e) = validate_rule(r) {
            out.push(Finding {
                kind: FindingKind::Invalid,
                rules: vec![r.id],
                message: e.to_string(),
            });
        } else if r.ports != crate::model::PortRange::ANY
            && matches!(r.protocol, Some(p) if p != protocol::TCP && p != protocol::UDP)
        {
            out.push(Finding {
                kind: FindingKind::Invalid,
                rules: vec![r.id],
                message: "port limits only apply to TCP and UDP".into(),
            });
        } else if r.via.is_some() && r.process == ProcessMatcher::Any {
            out.push(Finding {
                kind: FindingKind::Invalid,
                rules: vec![r.id],
                message: "a \"via\" rule needs a specific program".into(),
            });
        }
    }
    let valid: Vec<&Rule> = rules
        .iter()
        .copied()
        .filter(|r| validate_rule(r).is_ok())
        .collect();

    for a in &valid {
        for b in &valid {
            if a.id == b.id || !covers(b, a) {
                continue;
            }
            // b covers a. If b also beats a on priority, or they are identical and b wins the tie, a never decides.
            let b_always_wins = (b.priority == Priority::High && a.priority == Priority::Regular)
                || (covers(a, b) && a.priority == b.priority && {
                    let rank = |x: Action| match x {
                        Action::Deny => 2,
                        Action::Allow => 1,
                        Action::Ask => 0,
                    };
                    (rank(b.action), std::cmp::Reverse(b.id.0))
                        > (rank(a.action), std::cmp::Reverse(a.id.0))
                });
            if b_always_wins {
                let kind = if a.action == b.action {
                    FindingKind::Redundant
                } else {
                    FindingKind::Shadowed
                };
                out.push(Finding {
                    kind,
                    rules: vec![a.id, b.id],
                    message: format!("rule {} always takes precedence", b.id.0),
                });
                break;
            }
            // Same action, and no rule with another action could match any of a's connections.
            if a.action == b.action
                && !valid
                    .iter()
                    .any(|c| c.action != a.action && may_overlap(a, c))
            {
                out.push(Finding {
                    kind: FindingKind::Redundant,
                    rules: vec![a.id, b.id],
                    message: format!("rule {} already covers this with the same action", b.id.0),
                });
                break;
            }
        }
    }

    for r in records.iter().filter(|r| r.rule.enabled) {
        if r.meta.hit_count == 0 && now.saturating_sub(r.meta.created) >= UNUSED_AFTER_SECS {
            out.push(Finding {
                kind: FindingKind::Unused,
                rules: vec![r.rule.id],
                message: "has not matched a connection in 30 days or more".into(),
            });
        }
    }

    let mut grouped: Vec<Vec<RuleId>> = Vec::new();
    let mut taken = std::collections::BTreeSet::new();
    for (i, a) in valid.iter().enumerate() {
        if taken.contains(&a.id)
            || !matches!(
                a.remote,
                RemoteMatcher::Domains(_) | RemoteMatcher::Hosts(_) | RemoteMatcher::Addresses(_)
            )
        {
            continue;
        }
        let group: Vec<RuleId> = std::iter::once(a.id)
            .chain(
                valid[i + 1..]
                    .iter()
                    .filter(|b| !taken.contains(&b.id) && same_conditions_except_remote(a, b))
                    .map(|b| b.id),
            )
            .collect();
        if group.len() > 1 {
            taken.extend(group.iter().copied());
            grouped.push(group);
        }
    }
    for g in grouped {
        out.push(Finding {
            kind: FindingKind::Merge,
            message: format!(
                "{} rules differ only in their remote and could be one rule",
                g.len()
            ),
            rules: g,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PortRange, ProcessKey, RuleId};
    use crate::records::{RuleMeta, RuleOrigin};

    fn rec(rule: Rule) -> RuleRecord {
        RuleRecord {
            rule,
            meta: RuleMeta::new(RuleOrigin::User, 1000),
        }
    }
    fn dom(id: u64, action: Action, d: &str) -> Rule {
        Rule::new(id, action, RemoteMatcher::Domains(vec![d.into()]))
    }
    fn kinds(f: &[Finding], id: u64) -> Vec<FindingKind> {
        f.iter()
            .filter(|x| x.rules[0] == RuleId(id))
            .map(|x| x.kind)
            .collect()
    }

    #[test]
    fn finds_redundant_rule_only_without_conflicts() {
        let rules = vec![
            rec(dom(1, Action::Deny, "example.com")),
            rec(dom(2, Action::Deny, "ads.example.com")),
        ];
        assert_eq!(
            kinds(&analyze(&rules, 1000), 2),
            vec![FindingKind::Redundant]
        );
        // An allow in between makes rule 2 meaningful.
        let rules = vec![
            rec(dom(1, Action::Deny, "example.com")),
            rec(dom(2, Action::Deny, "ads.example.com")),
            rec(dom(3, Action::Allow, "x.ads.example.com")),
        ];
        assert!(kinds(&analyze(&rules, 1000), 2).is_empty());
    }

    #[test]
    fn finds_shadowed_rules() {
        let mut high = Rule::new(1, Action::Deny, RemoteMatcher::Any);
        high.priority = Priority::High;
        let rules = vec![rec(high), rec(dom(2, Action::Allow, "example.com"))];
        assert_eq!(
            kinds(&analyze(&rules, 1000), 2),
            vec![FindingKind::Shadowed]
        );
        // Identical conditions: deny wins, the allow is shadowed.
        let rules = vec![
            rec(dom(1, Action::Allow, "example.com")),
            rec(dom(2, Action::Deny, "example.com")),
        ];
        let f = analyze(&rules, 1000);
        assert_eq!(kinds(&f, 1), vec![FindingKind::Shadowed]);
        assert!(kinds(&f, 2).is_empty());
    }

    #[test]
    fn finds_invalid_unused_and_merges() {
        let mut icmp_port = Rule::new(1, Action::Deny, RemoteMatcher::Any);
        icmp_port.protocol = Some(protocol::ICMP);
        icmp_port.ports = PortRange::single(80);
        let mut app_a = dom(2, Action::Allow, "a.test");
        app_a.process = ProcessMatcher::Key(ProcessKey::Path("/bin/x".into()));
        let mut app_b = dom(3, Action::Allow, "b.test");
        app_b.process = ProcessMatcher::Key(ProcessKey::Path("/bin/x".into()));
        let rules = vec![rec(icmp_port), rec(app_a), rec(app_b)];
        let f = analyze(&rules, 1000 + UNUSED_AFTER_SECS);
        assert!(kinds(&f, 1).contains(&FindingKind::Invalid));
        assert!(kinds(&f, 2).contains(&FindingKind::Unused));
        assert!(
            f.iter()
                .any(|x| x.kind == FindingKind::Merge && x.rules == vec![RuleId(2), RuleId(3)])
        );
        assert!(
            !analyze(&rules, 1000)
                .iter()
                .any(|x| x.kind == FindingKind::Unused)
        );
    }

    #[test]
    fn coverage_of_networks_and_hosts() {
        let wide = Rule::new(
            1,
            Action::Deny,
            RemoteMatcher::Addresses(vec!["10.0.0.0/8".parse().unwrap()]),
        );
        let narrow = Rule::new(
            2,
            Action::Deny,
            RemoteMatcher::Addresses(vec!["10.1.0.0/16".parse().unwrap()]),
        );
        let v6 = Rule::new(
            3,
            Action::Deny,
            RemoteMatcher::Addresses(vec!["::/0".parse().unwrap()]),
        );
        assert!(covers(&wide, &narrow));
        assert!(!covers(&narrow, &wide));
        assert!(!covers(&v6, &narrow));
        let domain = dom(4, Action::Deny, "example.com");
        let host = Rule::new(
            5,
            Action::Deny,
            RemoteMatcher::Hosts(vec!["www.example.com".into()]),
        );
        assert!(covers(&domain, &host));
        assert!(!covers(&host, &domain));
    }
}
