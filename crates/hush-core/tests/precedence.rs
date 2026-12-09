//! Worked examples from docs/DESIGN.md section 8, plus one test per precedence step.
//! Every case is also checked against the reference implementation.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use hush_core::net::{IpNet, NetworkContext};
use hush_core::{
    Action, AppGroup, Blocklist, Connection, Direction, DirectionMatch, Engine, GroupId,
    GroupMembers, ListId, Matched, OwnerMatch, PortRange, Priority, ProcessMatcher, ProfileId,
    RemoteMatcher, Rule, RuleGroup, RuleGroupId, RuleId, RuleSet, protocol, reference,
};

fn domains(d: &[&str]) -> RemoteMatcher {
    RemoteMatcher::Domains(d.iter().map(|s| s.to_string()).collect())
}
fn hosts(d: &[&str]) -> RemoteMatcher {
    RemoteMatcher::Hosts(d.iter().map(|s| s.to_string()).collect())
}
fn nets(d: &[&str]) -> RemoteMatcher {
    RemoteMatcher::Addresses(d.iter().map(|s| s.parse::<IpNet>().unwrap()).collect())
}
fn for_app(mut r: Rule, p: &hush_core::ProcessIdentity) -> Rule {
    r.process = ProcessMatcher::Key(key(p));
    r
}

/// Decides with the engine, asserts the reference agrees, returns the action and the deciding rule.
fn decide(set: &RuleSet, c: &Connection<'_>) -> Option<(Action, Matched)> {
    let (engine, report) = Engine::build(set).unwrap();
    assert!(report.invalid_rules.is_empty(), "{report:?}");
    let fast = engine.decide(c, 100);
    assert_eq!(
        fast,
        reference::decide(set, c, 100),
        "engine and reference disagree"
    );
    fast.map(|d| (d.action, d.matched))
}

fn rules(rules: Vec<Rule>) -> RuleSet {
    RuleSet {
        rules,
        ..RuleSet::default()
    }
}

#[test]
fn example_domain_deny_beats_any_remote_allow() {
    let browser = signed(
        "/Applications/Browser.app/Contents/MacOS/Browser",
        "T1",
        "com.example.browser",
    );
    let set = rules(vec![
        for_app(Rule::new(1, Action::Allow, RemoteMatcher::Any), &browser),
        Rule::new(2, Action::Deny, domains(&["example.com"])),
    ]);
    assert_eq!(
        decide(
            &set,
            &out(&browser, Some("ads.example.com"), "203.0.113.1", 443)
        ),
        Some((Action::Deny, Matched::Rule(RuleId(2))))
    );
}

#[test]
fn example_deeper_domain_wins() {
    let app = proc("/usr/bin/app");
    let set = rules(vec![
        Rule::new(1, Action::Deny, domains(&["example.com"])),
        Rule::new(2, Action::Allow, domains(&["ads.example.com"])),
    ]);
    assert_eq!(
        decide(
            &set,
            &out(&app, Some("ads.example.com"), "203.0.113.1", 443)
        )
        .map(|d| d.0),
        Some(Action::Allow)
    );
    assert_eq!(
        decide(
            &set,
            &out(&app, Some("www.example.com"), "203.0.113.1", 443)
        )
        .map(|d| d.0),
        Some(Action::Deny)
    );
}

#[test]
fn example_specific_process_beats_any_process() {
    let mail = signed(
        "/Applications/Mail.app/Contents/MacOS/Mail",
        "APPLE",
        "com.apple.mail",
    );
    let other = proc("/usr/bin/other");
    let set = rules(vec![
        Rule::new(1, Action::Deny, domains(&["example.com"])),
        for_app(
            Rule::new(2, Action::Allow, domains(&["example.com"])),
            &mail,
        ),
    ]);
    assert_eq!(
        decide(&set, &out(&mail, Some("example.com"), "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Allow)
    );
    assert_eq!(
        decide(&set, &out(&other, Some("example.com"), "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Deny)
    );
}

#[test]
fn example_user_rule_beats_blocklist_at_same_remote() {
    let app = proc("/usr/bin/app");
    let mut allow = Rule::new(1, Action::Allow, domains(&["tracker.test"]));
    allow.direction = DirectionMatch::Both;
    let list = Blocklist {
        id: ListId(7),
        enabled: true,
        domains: vec!["tracker.test".into()],
        ..Blocklist::default()
    };
    let with_rule = RuleSet {
        rules: vec![allow],
        blocklists: vec![list.clone()],
        ..RuleSet::default()
    };
    let without = RuleSet {
        blocklists: vec![list],
        ..RuleSet::default()
    };
    let c = out(&app, Some("tracker.test"), "203.0.113.9", 443);
    assert_eq!(
        decide(&with_rule, &c),
        Some((Action::Allow, Matched::Rule(RuleId(1))))
    );
    assert_eq!(
        decide(&without, &c),
        Some((Action::Deny, Matched::Blocklist(ListId(7))))
    );
}

#[test]
fn example_longer_prefix_wins() {
    let app = proc("/usr/bin/app");
    let set = rules(vec![
        for_app(Rule::new(1, Action::Allow, nets(&["10.0.0.0/8"])), &app),
        for_app(Rule::new(2, Action::Deny, nets(&["10.0.0.0/24"])), &app),
    ]);
    assert_eq!(
        decide(&set, &out(&app, None, "10.0.0.5", 22)).map(|d| d.0),
        Some(Action::Deny)
    );
    assert_eq!(
        decide(&set, &out(&app, None, "10.9.0.5", 22)).map(|d| d.0),
        Some(Action::Allow)
    );
}

#[test]
fn example_deny_wins_a_full_tie() {
    let app = proc("/usr/bin/app");
    let set = rules(vec![
        for_app(Rule::new(1, Action::Allow, hosts(&["x.test"])), &app),
        for_app(Rule::new(2, Action::Deny, hosts(&["x.test"])), &app),
    ]);
    assert_eq!(
        decide(&set, &out(&app, Some("x.test"), "203.0.113.1", 443)),
        Some((Action::Deny, Matched::Rule(RuleId(2))))
    );
}

#[test]
fn step1_high_priority_beats_more_specific_regular() {
    let app = proc("/usr/bin/app");
    let mut high = Rule::new(1, Action::Allow, RemoteMatcher::Any);
    high.priority = Priority::High;
    let set = rules(vec![
        high,
        Rule::new(2, Action::Deny, nets(&["203.0.113.1"])),
    ]);
    assert_eq!(
        decide(&set, &out(&app, None, "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Allow)
    );
}

#[test]
fn step2_remote_kind_order() {
    // Each rule is more specific than the next; removing the winner exposes the next one.
    let app = proc("/usr/bin/app");
    let ctx = NetworkContext {
        dns_servers: vec![ip("192.168.1.255")],
        local_networks: vec!["192.168.1.0/24".parse().unwrap()],
    };
    let ladder = [
        Rule::new(1, Action::Deny, nets(&["192.168.1.255"])),
        Rule::new(2, Action::Allow, hosts(&["printer.lan"])),
        Rule::new(3, Action::Deny, domains(&["lan"])),
        Rule::new(4, Action::Allow, RemoteMatcher::DnsServers),
        Rule::new(5, Action::Deny, RemoteMatcher::Broadcast),
        Rule::new(6, Action::Allow, RemoteMatcher::LocalNetwork),
        Rule::new(7, Action::Deny, RemoteMatcher::Any),
    ];
    for start in 0..ladder.len() {
        let set = RuleSet {
            rules: ladder[start..].to_vec(),
            network: ctx.clone(),
            ..RuleSet::default()
        };
        let got = decide(&set, &out(&app, Some("printer.lan"), "192.168.1.255", 53));
        assert_eq!(
            got.map(|d| d.1),
            Some(Matched::Rule(RuleId(start as u64 + 1)))
        );
    }
    // Bonjour and multicast, which need a different address.
    let ladder = [
        Rule::new(1, Action::Deny, RemoteMatcher::Multicast),
        Rule::new(2, Action::Allow, RemoteMatcher::Bonjour),
        Rule::new(3, Action::Deny, RemoteMatcher::LocalNetwork),
    ];
    for start in 0..ladder.len() {
        let set = rules(ladder[start..].to_vec());
        let got = decide(&set, &out(&app, None, "224.0.0.251", 5353));
        assert_eq!(
            got.map(|d| d.1),
            Some(Matched::Rule(RuleId(start as u64 + 1)))
        );
    }
}

#[test]
fn catch_all_network_counts_as_any() {
    let app = proc("/usr/bin/app");
    let set = rules(vec![
        Rule::new(1, Action::Deny, nets(&["0.0.0.0/0", "::/0"])),
        Rule::new(2, Action::Allow, domains(&["ok.test"])),
    ]);
    assert_eq!(
        decide(&set, &out(&app, Some("ok.test"), "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Allow)
    );
    let list = Blocklist {
        id: ListId(1),
        enabled: true,
        networks: vec!["0.0.0.0/0".parse().unwrap()],
        ..Blocklist::default()
    };
    let set = RuleSet {
        rules: vec![Rule::new(2, Action::Allow, domains(&["ok.test"]))],
        blocklists: vec![list],
        ..RuleSet::default()
    };
    assert_eq!(
        decide(&set, &out(&app, Some("ok.test"), "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Allow)
    );
    assert_eq!(
        decide(&set, &out(&app, Some("other.test"), "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Deny)
    );
    // An IPv4 catch-all does not cover IPv6.
    assert_eq!(
        decide(&set, &out(&app, Some("other.test"), "2001:db8::1", 443)),
        None
    );
    let v4_only = rules(vec![Rule::new(1, Action::Deny, nets(&["0.0.0.0/0"]))]);
    assert_eq!(decide(&v4_only, &out(&app, None, "2001:db8::1", 443)), None);
}

#[test]
fn steps3_and_4_ports_then_protocol() {
    let app = proc("/usr/bin/app");
    let mut narrow = Rule::new(1, Action::Allow, RemoteMatcher::Any);
    narrow.ports = PortRange::single(443);
    let mut wide = Rule::new(2, Action::Deny, RemoteMatcher::Any);
    wide.ports = PortRange {
        first: 1,
        last: 1024,
    };
    wide.protocol = Some(protocol::TCP);
    assert_eq!(
        decide(
            &rules(vec![narrow.clone(), wide]),
            &out(&app, None, "203.0.113.1", 443)
        )
        .map(|d| d.0),
        Some(Action::Allow)
    );
    // Same width: the range starting lower wins.
    let mut low = Rule::new(3, Action::Deny, RemoteMatcher::Any);
    low.ports = PortRange {
        first: 400,
        last: 500,
    };
    let mut high = Rule::new(4, Action::Allow, RemoteMatcher::Any);
    high.ports = PortRange {
        first: 443,
        last: 543,
    };
    assert_eq!(
        decide(
            &rules(vec![low, high]),
            &out(&app, None, "203.0.113.1", 443)
        )
        .map(|d| d.1),
        Some(Matched::Rule(RuleId(3)))
    );
    let mut tcp = Rule::new(5, Action::Allow, RemoteMatcher::Any);
    tcp.protocol = Some(protocol::TCP);
    assert_eq!(
        decide(
            &rules(vec![Rule::new(6, Action::Deny, RemoteMatcher::Any), tcp]),
            &out(&app, None, "203.0.113.1", 443)
        )
        .map(|d| d.0),
        Some(Action::Allow)
    );
}

#[test]
fn step5_program_beats_group_beats_any() {
    let app = proc("/Applications/Tool.app/Contents/MacOS/Tool");
    let groups = vec![AppGroup {
        id: GroupId(1),
        members: GroupMembers::PathPrefix("/Applications/".into()),
    }];
    let mut grp = Rule::new(2, Action::Deny, RemoteMatcher::Any);
    grp.process = ProcessMatcher::Group(GroupId(1));
    let set = RuleSet {
        rules: vec![Rule::new(3, Action::Allow, RemoteMatcher::Any), grp.clone()],
        app_groups: groups.clone(),
        ..RuleSet::default()
    };
    assert_eq!(
        decide(&set, &out(&app, None, "203.0.113.1", 443)).map(|d| d.1),
        Some(Matched::Rule(RuleId(2)))
    );
    let set = RuleSet {
        rules: vec![
            grp,
            for_app(Rule::new(1, Action::Allow, RemoteMatcher::Any), &app),
        ],
        app_groups: groups,
        ..RuleSet::default()
    };
    assert_eq!(
        decide(&set, &out(&app, None, "203.0.113.1", 443)).map(|d| d.1),
        Some(Matched::Rule(RuleId(1)))
    );
}

#[test]
fn step6_via_pairs() {
    let terminal = proc("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal");
    let ping = proc("/sbin/ping");
    let mut pair = for_app(Rule::new(1, Action::Deny, RemoteMatcher::Any), &terminal);
    pair.via = Some(key(&ping));
    let single = for_app(Rule::new(2, Action::Allow, RemoteMatcher::Any), &terminal);
    let tool_only = for_app(Rule::new(3, Action::Allow, RemoteMatcher::Any), &ping);
    let set = rules(vec![pair, single]);
    let mut c = out(&terminal, None, "203.0.113.1", 0);
    c.helper = Some(&ping);
    assert_eq!(
        decide(&set, &c).map(|d| d.1),
        Some(Matched::Rule(RuleId(1)))
    );
    // Without the helper, the pair rule does not apply.
    assert_eq!(
        decide(&set, &out(&terminal, None, "203.0.113.1", 0)).map(|d| d.1),
        Some(Matched::Rule(RuleId(2)))
    );
    // A rule for just the tool matches the pair too.
    assert_eq!(
        decide(&rules(vec![tool_only]), &c).map(|d| d.1),
        Some(Matched::Rule(RuleId(3)))
    );
}

#[test]
fn steps7_and_8_owner_then_direction() {
    let mut root_app = proc("/usr/sbin/daemon");
    root_app.uid = 0;
    root_app.is_system = true;
    let mut system = Rule::new(1, Action::Deny, RemoteMatcher::Any);
    system.owner = OwnerMatch::System;
    system.direction = DirectionMatch::Both;
    let mut any_owner = Rule::new(2, Action::Allow, RemoteMatcher::Any);
    any_owner.direction = DirectionMatch::Both;
    assert_eq!(
        decide(
            &rules(vec![system.clone(), any_owner.clone()]),
            &out(&root_app, None, "203.0.113.1", 443)
        )
        .map(|d| d.1),
        Some(Matched::Rule(RuleId(1)))
    );
    assert_eq!(
        decide(
            &rules(vec![system, any_owner.clone()]),
            &out(&proc("/usr/bin/x"), None, "203.0.113.1", 443)
        )
        .map(|d| d.1),
        Some(Matched::Rule(RuleId(2)))
    );
    let outgoing = Rule::new(3, Action::Deny, RemoteMatcher::Any);
    assert_eq!(
        decide(
            &rules(vec![any_owner, outgoing]),
            &out(&root_app, None, "203.0.113.1", 443)
        )
        .map(|d| d.1),
        Some(Matched::Rule(RuleId(3)))
    );
}

#[test]
fn step10_allow_beats_ask() {
    let app = proc("/usr/bin/app");
    let set = rules(vec![
        Rule::new(1, Action::Ask, RemoteMatcher::Any),
        Rule::new(2, Action::Allow, RemoteMatcher::Any),
    ]);
    assert_eq!(
        decide(&set, &out(&app, None, "203.0.113.1", 443)).map(|d| d.0),
        Some(Action::Allow)
    );
}

#[test]
fn incoming_connections_ignore_names_and_blocklists() {
    let app = proc("/usr/sbin/sshd");
    let mut by_name = Rule::new(1, Action::Allow, hosts(&["laptop.lan"]));
    by_name.direction = DirectionMatch::Incoming;
    let list = Blocklist {
        id: ListId(1),
        enabled: true,
        networks: vec!["203.0.113.0/24".parse().unwrap()],
        ..Blocklist::default()
    };
    let set = RuleSet {
        rules: vec![by_name],
        blocklists: vec![list],
        ..RuleSet::default()
    };
    let mut c = out(&app, Some("laptop.lan"), "203.0.113.4", 22);
    c.direction = Direction::Incoming;
    assert_eq!(decide(&set, &c), None);
}

#[test]
fn inactive_rules_are_ignored() {
    let app = proc("/usr/bin/app");
    let mut disabled = Rule::new(1, Action::Deny, RemoteMatcher::Any);
    disabled.enabled = false;
    let mut expired = Rule::new(2, Action::Deny, RemoteMatcher::Any);
    expired.expires_at = Some(100);
    let mut off_group = Rule::new(3, Action::Deny, RemoteMatcher::Any);
    off_group.group = Some(RuleGroupId(9));
    let mut other_profile = Rule::new(4, Action::Deny, RemoteMatcher::Any);
    other_profile.profile = Some(ProfileId(2));
    let mut this_profile = Rule::new(5, Action::Allow, RemoteMatcher::Any);
    this_profile.profile = Some(ProfileId(1));
    let set = RuleSet {
        rules: vec![disabled, expired, off_group, other_profile, this_profile],
        rule_groups: vec![RuleGroup {
            id: RuleGroupId(9),
            enabled: false,
        }],
        profile: Some(ProfileId(1)),
        ..RuleSet::default()
    };
    assert_eq!(
        decide(&set, &out(&app, None, "203.0.113.1", 443)).map(|d| d.1),
        Some(Matched::Rule(RuleId(5)))
    );
}

#[test]
fn invalid_rules_are_reported_and_skipped() {
    let mut reversed = Rule::new(1, Action::Deny, RemoteMatcher::Any);
    reversed.ports = PortRange { first: 10, last: 1 };
    let set = rules(vec![
        reversed,
        Rule::new(2, Action::Deny, hosts(&["bad name"])),
        Rule::new(3, Action::Deny, RemoteMatcher::Hosts(vec![])),
    ]);
    let (engine, report) = Engine::build(&set).unwrap();
    assert_eq!(engine.rule_count(), 0);
    assert_eq!(report.invalid_rules.len(), 3);
}

#[test]
fn too_many_blocklists_is_an_error() {
    let lists = (0..65)
        .map(|i| Blocklist {
            id: ListId(i),
            enabled: true,
            ..Blocklist::default()
        })
        .collect();
    assert!(
        Engine::build(&RuleSet {
            blocklists: lists,
            ..RuleSet::default()
        })
        .is_err()
    );
}

#[test]
fn nothing_matches_returns_none() {
    let app = proc("/usr/bin/app");
    assert_eq!(
        decide(
            &rules(vec![Rule::new(1, Action::Deny, domains(&["a.test"]))]),
            &out(&app, Some("b.test"), "203.0.113.1", 443)
        ),
        None
    );
}
