#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use hush_core::{Action, Direction, RemoteMatcher, Rule, RuleMeta, RuleOrigin};
use hush_ipc::{
    AppInfo, ConnectionEvent, ConnectionQuery, DecidedBy, DnsQuery, DnsRecord, Location,
    Resolution, TrafficQuery, Verdict,
};

use super::*;

fn app(name: &str) -> AppInfo {
    AppInfo {
        name: name.into(),
        path: format!("/Applications/{name}.app/Contents/MacOS/{name}"),
        code_id: None,
        pid: 7,
        uid: 501,
        is_system: false,
    }
}

fn conn(ts: u64, a: &str, host: &str, verdict: Verdict) -> ConnectionEvent {
    ConnectionEvent {
        id: 0,
        ts,
        app: app(a),
        helper: None,
        direction: Direction::Outgoing,
        protocol: 6,
        remote_ip: "203.0.113.5".parse().unwrap(),
        remote_port: 443,
        local_port: 50000,
        hostname: Some(host.into()),
        hostname_source: None,
        verdict,
        decided_by: DecidedBy::Rule(RuleId(3)),
        bytes_in: 10,
        bytes_out: 20,
        open: false,
        location: Location {
            country: Some("DE".into()),
            city: Some("Berlin".into()),
            lat: Some(52.5),
            lon: Some(13.4),
        },
    }
}

fn log(s: &Store, c: &ConnectionEvent) -> i64 {
    let a = s.app_id(&c.app).unwrap();
    let r = s
        .remote_id(c.hostname.as_deref(), c.remote_ip, &c.location)
        .unwrap();
    s.insert_connection(c, a, r).unwrap()
}

#[test]
fn rules_round_trip_with_hits() {
    let s = Store::open_in_memory().unwrap();
    let mut rec = RuleRecord {
        rule: Rule::new(
            0,
            Action::Deny,
            RemoteMatcher::Domains(vec!["x.test".into()]),
        ),
        meta: RuleMeta::new(RuleOrigin::User, 5),
    };
    s.put_rule(&mut rec).unwrap();
    assert_eq!(rec.rule.id, RuleId(1));
    s.record_hits(&[(RuleId(1), 3, 100), (RuleId(1), 2, 90)])
        .unwrap();
    // Editing the rule keeps its statistics.
    rec.meta.notes = "edited".into();
    s.put_rule(&mut rec).unwrap();
    let rules = s.rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        (
            rules[0].meta.hit_count,
            rules[0].meta.last_hit,
            rules[0].meta.notes.as_str()
        ),
        (5, Some(100), "edited")
    );
    s.delete_rules(&[RuleId(1)]).unwrap();
    assert!(s.rules().unwrap().is_empty());
}

#[test]
fn settings_default_then_persist() {
    let s = Store::open_in_memory().unwrap();
    let mut st = s.settings().unwrap();
    assert_eq!(st, Settings::default());
    st.fail_open = false;
    s.put_settings(&st).unwrap();
    assert!(!s.settings().unwrap().fail_open);
}

#[test]
fn connection_log_filters() {
    let s = Store::open_in_memory().unwrap();
    log(&s, &conn(100, "Safari", "apple.com", Verdict::Allowed));
    let row = log(&s, &conn(200, "Zoom", "tracker_x.test", Verdict::Denied));
    s.update_connection(
        row,
        Verdict::Denied,
        DecidedBy::Blocklist(ListId(2)),
        1,
        2,
        true,
    )
    .unwrap();
    let all = s.connections(&ConnectionQuery::default()).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].app.name, "Zoom", "newest first");
    assert_eq!(all[0].decided_by, DecidedBy::Blocklist(ListId(2)));
    let q = |f: fn(&mut ConnectionQuery)| {
        let mut q = ConnectionQuery::default();
        f(&mut q);
        s.connections(&q).unwrap().len()
    };
    assert_eq!(q(|q| q.denied_only = true), 1);
    assert_eq!(q(|q| q.app = Some("saf".into())), 1);
    assert_eq!(
        q(|q| q.host = Some("x_".into())),
        0,
        "underscore is literal, not a wildcard"
    );
    assert_eq!(q(|q| q.host = Some("r_x".into())), 1);
    assert_eq!(q(|q| q.country = Some("de".into())), 2);
    assert_eq!(q(|q| q.since = Some(150)), 1);
    assert_eq!(q(|q| q.incoming_only = true), 0);
}

#[test]
fn traffic_rolls_up_and_reads_across_tables() {
    let s = Store::open_in_memory().unwrap();
    let a = s.app_id(&app("Safari")).unwrap();
    let r = s
        .remote_id(
            Some("apple.com"),
            "203.0.113.5".parse::<IpAddr>().unwrap(),
            &Location::default(),
        )
        .unwrap();
    let day = 86_400 * 100;
    // Yesterday, two hours ago, and now.
    s.add_traffic(
        day - 3600,
        a,
        r,
        TrafficDelta {
            bytes_in: 100,
            bytes_out: 10,
            allowed: 1,
            denied: 0,
        },
    )
    .unwrap();
    s.add_traffic(
        day + 3600,
        a,
        r,
        TrafficDelta {
            bytes_in: 200,
            bytes_out: 20,
            allowed: 1,
            denied: 0,
        },
    )
    .unwrap();
    s.add_traffic(
        day + 3 * 3600 + 30,
        a,
        r,
        TrafficDelta {
            bytes_in: 5,
            bytes_out: 1,
            allowed: 0,
            denied: 1,
        },
    )
    .unwrap();
    s.add_traffic(
        day + 3 * 3600 + 40,
        a,
        r,
        TrafficDelta {
            bytes_in: 5,
            bytes_out: 1,
            allowed: 0,
            denied: 0,
        },
    )
    .unwrap();
    let now = day + 3 * 3600 + 50;
    s.rollup(day - 86_400, now).unwrap();
    s.rollup(day - 86_400, now).unwrap(); // idempotent

    let q = |from, resolution| {
        s.traffic(
            &TrafficQuery {
                from,
                to: now + 1,
                resolution: Some(resolution),
                app: None,
            },
            now,
        )
        .unwrap()
    };
    let by_day = q(day - 86_400, Resolution::Day);
    assert_eq!(
        by_day
            .iter()
            .map(|p| (p.ts, p.bytes_in))
            .collect::<Vec<_>>(),
        vec![(day - 86_400, 100), (day, 210)]
    );
    assert_eq!(by_day[1].denied, 1);
    let by_hour = q(day, Resolution::Hour);
    assert_eq!(by_hour.iter().map(|p| p.bytes_in).sum::<u64>(), 210);
    let by_minute = q(day + 3 * 3600, Resolution::Minute);
    assert_eq!(
        by_minute,
        vec![TrafficPoint {
            ts: day + 3 * 3600,
            bytes_in: 10,
            bytes_out: 2,
            allowed: 0,
            denied: 1
        }]
    );
    // Filtering by app.
    let other = s
        .traffic(
            &TrafficQuery {
                from: 0,
                to: now + 1,
                resolution: Some(Resolution::Day),
                app: Some("/nope".into()),
            },
            now,
        )
        .unwrap();
    assert!(other.is_empty());
}

#[test]
fn retention_and_clear() {
    let s = Store::open_in_memory().unwrap();
    log(&s, &conn(10, "Old", "old.test", Verdict::Allowed));
    log(&s, &conn(40 * 86_400, "New", "new.test", Verdict::Allowed));
    s.insert_dns(&DnsRecord {
        ts: 10,
        app: None,
        name: "old.test".into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        answers: vec![],
        resolver: "x".into(),
        millis: 3,
    })
    .unwrap();
    s.apply_retention(40 * 86_400 + 1, &Settings::default())
        .unwrap();
    let left = s.connections(&ConnectionQuery::default()).unwrap();
    assert_eq!(
        left.iter().map(|c| c.app.name.as_str()).collect::<Vec<_>>(),
        vec!["New"]
    );
    assert!(s.dns(&DnsQuery::default()).unwrap().is_empty());
    s.clear_history().unwrap();
    assert!(
        s.connections(&ConnectionQuery::default())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn dns_search() {
    let s = Store::open_in_memory().unwrap();
    for (ts, name) in [(1, "apple.com"), (2, "example.org")] {
        s.insert_dns(&DnsRecord {
            ts,
            app: Some("Safari".into()),
            name: name.into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            answers: vec!["1.2.3.4".parse().unwrap()],
            resolver: "Quad9".into(),
            millis: 12,
        })
        .unwrap();
    }
    assert_eq!(
        s.dns(&DnsQuery {
            search: Some("apple".into()),
            ..DnsQuery::default()
        })
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        s.dns(&DnsQuery {
            search: Some("safari".into()),
            ..DnsQuery::default()
        })
        .unwrap()
        .len(),
        2
    );
}

#[test]
fn backup_restore_round_trip() {
    let s = Store::open_in_memory().unwrap();
    ensure_builtin_groups(&s).unwrap();
    s.put_rule(&mut RuleRecord {
        rule: Rule::new(0, Action::Allow, RemoteMatcher::Any),
        meta: RuleMeta::new(RuleOrigin::User, 1),
    })
    .unwrap();
    let mut p = Profile {
        id: ProfileId(0),
        name: "Home".into(),
        triggers: vec![],
    };
    s.put_profile(&mut p).unwrap();
    let b = s.backup().unwrap();
    let json = serde_json::to_string(&b).unwrap();
    let mut t = Store::open_in_memory().unwrap();
    t.restore(&serde_json::from_str(&json).unwrap()).unwrap();
    assert_eq!(t.backup().unwrap(), b);
}

#[test]
fn reopening_a_file_keeps_data() {
    let dir = std::env::temp_dir().join(format!("hush-store-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("db.sqlite");
    {
        let s = Store::open(&path).unwrap();
        s.put_rule(&mut RuleRecord {
            rule: Rule::new(0, Action::Allow, RemoteMatcher::Any),
            meta: RuleMeta::new(RuleOrigin::User, 1),
        })
        .unwrap();
    }
    assert_eq!(Store::open(&path).unwrap().rules().unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
