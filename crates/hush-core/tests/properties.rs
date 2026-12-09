//! Property tests: the indexed engine must agree with the naive reference on
//! arbitrary rule sets, and decisions must not depend on rule order or on how
//! remote lists are split across rules.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use hush_core::net::{IpNet, NetworkContext};
use hush_core::{
    Action, AppGroup, Blocklist, Connection, Direction, DirectionMatch, Engine, GroupId,
    GroupMembers, ListId, OwnerMatch, PortRange, Priority, ProcessIdentity, ProcessMatcher,
    ProfileId, RemoteMatcher, Rule, RuleGroup, RuleGroupId, RuleSet, reference,
};
use proptest::prelude::*;
use proptest::sample::select;

const NAMES: &[&str] = &[
    "a.com",
    "x.a.com",
    "y.x.a.com",
    "b.com",
    "x.b.com",
    "com",
    "Bad Name",
];
const IPS: &[&str] = &[
    "10.0.0.1",
    "10.0.0.200",
    "10.1.0.1",
    "8.8.8.8",
    "9.9.9.9",
    "224.0.0.251",
    "239.1.2.3",
    "255.255.255.255",
    "192.168.1.255",
    "192.168.1.7",
    "fe80::1",
    "2001:db8::1",
    "2001:db8:1::1",
    "::ffff:10.0.0.1",
    "ff02::fb",
];
const NETS: &[&str] = &[
    "0.0.0.0/0",
    "10.0.0.0/8",
    "10.0.0.0/24",
    "10.0.0.1/32",
    "8.8.0.0/16",
    "::/0",
    "2001:db8::/32",
    "2001:db8::1/128",
    "fe80::/10",
    "224.0.0.0/4",
];

fn apps() -> Vec<ProcessIdentity> {
    let mut sys = proc("/usr/libexec/sysd");
    sys.uid = 0;
    sys.is_system = true;
    vec![
        proc("/usr/bin/a"),
        signed("/Applications/B.app/Contents/MacOS/B", "T1", "com.b"),
        signed("/Applications/C.app/Contents/MacOS/C", "T2", "com.c"),
        sys,
    ]
}

fn groups(apps: &[ProcessIdentity]) -> Vec<AppGroup> {
    vec![
        AppGroup {
            id: GroupId(0),
            members: GroupMembers::System,
        },
        AppGroup {
            id: GroupId(1),
            members: GroupMembers::Keys(vec![key(&apps[0]), key(&apps[1])]),
        },
        AppGroup {
            id: GroupId(2),
            members: GroupMembers::PathPrefix("/Applications/".into()),
        },
    ]
}

fn strings(src: &'static [&'static str], max: usize) -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(select(src).prop_map(str::to_owned), 0..=max)
}

fn arb_remote() -> impl Strategy<Value = RemoteMatcher> {
    prop_oneof![
        Just(RemoteMatcher::Any),
        Just(RemoteMatcher::LocalNetwork),
        Just(RemoteMatcher::Bonjour),
        Just(RemoteMatcher::Multicast),
        Just(RemoteMatcher::Broadcast),
        Just(RemoteMatcher::DnsServers),
        strings(NAMES, 3).prop_map(RemoteMatcher::Domains),
        strings(NAMES, 3).prop_map(RemoteMatcher::Hosts),
        proptest::collection::vec(
            select(NETS).prop_map(|n| n.parse::<IpNet>().unwrap()),
            0..=3
        )
        .prop_map(RemoteMatcher::Addresses),
    ]
}

fn arb_process() -> impl Strategy<Value = ProcessMatcher> {
    let apps = apps();
    prop_oneof![
        Just(ProcessMatcher::Any),
        (0u32..4).prop_map(|g| ProcessMatcher::Group(GroupId(g))),
        (0usize..4, any::<bool>()).prop_map(move |(i, by_path)| ProcessMatcher::Key(if by_path {
            hush_core::ProcessKey::Path(apps[i].path.clone())
        } else {
            key(&apps[i])
        })),
    ]
}

fn arb_rule() -> impl Strategy<Value = Rule> {
    let shape = (
        arb_process(),
        proptest::option::weighted(0.2, (0usize..4).prop_map(|i| key(&apps()[i]))),
        select(vec![
            OwnerMatch::Any,
            OwnerMatch::System,
            OwnerMatch::User(501),
        ]),
        select(vec![
            DirectionMatch::Outgoing,
            DirectionMatch::Incoming,
            DirectionMatch::Both,
        ]),
        arb_remote(),
    );
    let details = (
        select(vec![
            PortRange::ANY,
            PortRange::single(443),
            PortRange {
                first: 80,
                last: 443,
            },
            PortRange::single(0),
            PortRange { first: 9, last: 1 },
        ]),
        select(vec![None, Some(6u8), Some(17u8)]),
        select(vec![Action::Allow, Action::Deny, Action::Ask]),
        proptest::bool::weighted(0.1),
        select(vec![None, Some(50u64), Some(150u64)]),
        proptest::bool::weighted(0.9),
        select(vec![None, Some(RuleGroupId(0)), Some(RuleGroupId(1))]),
        select(vec![None, Some(ProfileId(1)), Some(ProfileId(2))]),
    );
    (shape, details).prop_map(
        |(
            (process, via, owner, direction, remote),
            (ports, protocol, action, high, expires_at, enabled, group, profile),
        )| Rule {
            id: hush_core::RuleId(0),
            enabled,
            group,
            profile,
            process,
            via,
            owner,
            direction,
            remote,
            ports,
            protocol,
            action,
            priority: if high {
                Priority::High
            } else {
                Priority::Regular
            },
            expires_at,
        },
    )
}

fn arb_list() -> impl Strategy<Value = Blocklist> {
    (
        any::<bool>(),
        strings(NAMES, 3),
        strings(NAMES, 3),
        proptest::collection::vec(
            select(NETS).prop_map(|n| n.parse::<IpNet>().unwrap()),
            0..=2,
        ),
    )
        .prop_map(|(enabled, hosts, domains, networks)| Blocklist {
            id: ListId(0),
            enabled: enabled || hosts.len() % 2 == 0,
            hosts,
            domains,
            networks,
        })
}

fn arb_set() -> impl Strategy<Value = RuleSet> {
    (
        proptest::collection::vec(arb_rule(), 0..25),
        proptest::collection::vec(arb_list(), 0..4),
    )
        .prop_map(|(mut rules, mut lists)| {
            for (i, r) in rules.iter_mut().enumerate() {
                r.id = hush_core::RuleId(i as u64 + 1);
            }
            for (i, l) in lists.iter_mut().enumerate() {
                l.id = ListId(i as u32 + 1);
            }
            RuleSet {
                rules,
                rule_groups: vec![
                    RuleGroup {
                        id: RuleGroupId(0),
                        enabled: true,
                    },
                    RuleGroup {
                        id: RuleGroupId(1),
                        enabled: false,
                    },
                ],
                app_groups: groups(&apps()),
                blocklists: lists,
                network: NetworkContext {
                    dns_servers: vec![ip("9.9.9.9")],
                    local_networks: vec!["192.168.1.0/24".parse().unwrap()],
                },
                profile: Some(ProfileId(1)),
            }
        })
}

#[derive(Debug, Clone)]
struct Conn {
    app: usize,
    helper: Option<usize>,
    direction: Direction,
    protocol: u8,
    ip: &'static str,
    port: u16,
    host: Option<String>,
}

fn arb_conn() -> impl Strategy<Value = Conn> {
    (
        0usize..4,
        proptest::option::weighted(0.3, 0usize..4),
        select(vec![Direction::Outgoing, Direction::Incoming]),
        select(vec![6u8, 17, 1]),
        select(IPS),
        select(vec![443u16, 80, 0, 53, 5353]),
        proptest::option::of(select(&NAMES[..6]).prop_map(str::to_owned)),
    )
        .prop_map(|(app, helper, direction, protocol, ip, port, host)| Conn {
            app,
            helper,
            direction,
            protocol,
            ip,
            port,
            host,
        })
}

fn with_conn<R>(c: &Conn, f: impl FnOnce(&Connection<'_>) -> R) -> R {
    let apps = apps();
    let conn = Connection {
        app: &apps[c.app],
        helper: c.helper.map(|h| &apps[h]),
        direction: c.direction,
        protocol: c.protocol,
        remote_ip: ip(c.ip),
        port: c.port,
        hostname: c.host.as_deref(),
    };
    f(&conn)
}

proptest! {
    // 2000 cases by default; set PROPTEST_CASES for longer runs.
    #![proptest_config(ProptestConfig { cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2000), ..ProptestConfig::default() })]

    #[test]
    fn engine_matches_reference(set in arb_set(), conns in proptest::collection::vec(arb_conn(), 1..8)) {
        let (engine, _) = Engine::build(&set).unwrap();
        for c in &conns {
            with_conn(c, |conn| {
                prop_assert_eq!(engine.decide(conn, 100), reference::decide(&set, conn, 100), "connection {:?}", c);
                prop_assert_eq!(reference::all_matches(&set, conn, 100).first().copied(), reference::decide(&set, conn, 100));
                Ok(())
            })?;
        }
    }

    #[test]
    fn rule_order_does_not_matter(set in arb_set(), c in arb_conn(), seed in any::<u64>()) {
        let (engine, _) = Engine::build(&set).unwrap();
        let mut shuffled = set.clone();
        // Deterministic shuffle by sorting on a keyed hash of the rule ID.
        shuffled.rules.sort_by_key(|r| r.id.0.wrapping_mul(seed | 1).rotate_left(17));
        let (engine2, _) = Engine::build(&shuffled).unwrap();
        with_conn(&c, |conn| {
            prop_assert_eq!(engine.decide(conn, 100), engine2.decide(conn, 100));
            Ok(())
        })?;
    }

    /// Splitting a rule with several remotes into one rule per remote never
    /// changes the action: only the element that matched counts.
    #[test]
    fn splitting_remote_lists_keeps_the_action(set in arb_set(), c in arb_conn()) {
        let (engine, _) = Engine::build(&set).unwrap();
        let mut split = set.clone();
        split.rules.clear();
        let mut next = 1000u64;
        for r in &set.rules {
            let parts: Vec<RemoteMatcher> = match &r.remote {
                RemoteMatcher::Domains(v) if v.len() > 1 => v.iter().map(|x| RemoteMatcher::Domains(vec![x.clone()])).collect(),
                RemoteMatcher::Hosts(v) if v.len() > 1 => v.iter().map(|x| RemoteMatcher::Hosts(vec![x.clone()])).collect(),
                RemoteMatcher::Addresses(v) if v.len() > 1 => v.iter().map(|x| RemoteMatcher::Addresses(vec![*x])).collect(),
                other => vec![other.clone()],
            };
            // An invalid name makes the whole original rule invalid; keep that rule whole.
            if hush_core::engine::validate_rule(r).is_err() {
                split.rules.push(r.clone());
                continue;
            }
            for remote in parts {
                next += 1;
                split.rules.push(Rule { id: hush_core::RuleId(next), remote, ..r.clone() });
            }
        }
        let (engine2, _) = Engine::build(&split).unwrap();
        with_conn(&c, |conn| {
            let a = engine.decide(conn, 100).map(|d| d.action);
            let b = engine2.decide(conn, 100).map(|d| d.action);
            prop_assert_eq!(a, b);
            Ok(())
        })?;
    }
}
