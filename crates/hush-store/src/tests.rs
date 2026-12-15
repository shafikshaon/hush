#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use hush_core::{Action, Direction, RemoteMatcher, Rule, RuleMeta, RuleOrigin};
use hush_ipc::{AppInfo, ConnectionEvent, ConnectionQuery, DecidedBy, DnsQuery, DnsRecord, Location, Resolution, TrafficQuery, Verdict};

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
        location: Location { country: Some("DE".into()), city: Some("Berlin".into()), lat: Some(52.5), lon: Some(13.4) },
        site: None,
    }
}

fn log(s: &Store, c: &ConnectionEvent) -> i64 {
    let a = s.app_id(&c.app).unwrap();
    let r = s.remote_id(c.hostname.as_deref(), c.remote_ip, &c.location).unwrap();
    s.insert_connection(c, a, r).unwrap()
}

#[test]
fn rules_round_trip_with_hits() {
    let s = Store::open_in_memory().unwrap();
    let mut rec = RuleRecord {
        rule: Rule::new(0, Action::Deny, RemoteMatcher::Domains(vec!["x.test".into()])),
        meta: RuleMeta::new(RuleOrigin::User, 5),
    };
    s.put_rule(&mut rec).unwrap();
    assert_eq!(rec.rule.id, RuleId(1));
    s.record_hits(&[(RuleId(1), 3, 100), (RuleId(1), 2, 90)]).unwrap();
    // Editing the rule keeps its statistics.
    rec.meta.notes = "edited".into();
    s.put_rule(&mut rec).unwrap();
    let rules = s.rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!((rules[0].meta.hit_count, rules[0].meta.last_hit, rules[0].meta.notes.as_str()), (5, Some(100), "edited"));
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
    s.update_connection(row, Verdict::Denied, DecidedBy::Blocklist(ListId(2)), 1, 2, true).unwrap();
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
    assert_eq!(q(|q| q.host = Some("x_".into())), 0, "underscore is literal, not a wildcard");
    assert_eq!(q(|q| q.host = Some("r_x".into())), 1);
    assert_eq!(q(|q| q.country = Some("de".into())), 2);
    assert_eq!(q(|q| q.since = Some(150)), 1);
    assert_eq!(q(|q| q.incoming_only = true), 0);
}

#[test]
fn traffic_rolls_up_and_reads_across_tables() {
    let s = Store::open_in_memory().unwrap();
    let a = s.app_id(&app("Safari")).unwrap();
    let r = s.remote_id(Some("apple.com"), "203.0.113.5".parse::<IpAddr>().unwrap(), &Location::default()).unwrap();
    let day = 86_400 * 100;
    // Yesterday, two hours ago, and now.
    s.add_traffic(day - 3600, a, r, TrafficDelta { bytes_in: 100, bytes_out: 10, allowed: 1, denied: 0 }).unwrap();
    s.add_traffic(day + 3600, a, r, TrafficDelta { bytes_in: 200, bytes_out: 20, allowed: 1, denied: 0 }).unwrap();
    s.add_traffic(day + 3 * 3600 + 30, a, r, TrafficDelta { bytes_in: 5, bytes_out: 1, allowed: 0, denied: 1 }).unwrap();
    s.add_traffic(day + 3 * 3600 + 40, a, r, TrafficDelta { bytes_in: 5, bytes_out: 1, allowed: 0, denied: 0 }).unwrap();
    let now = day + 3 * 3600 + 50;
    s.rollup(day - 86_400, now).unwrap();
    s.rollup(day - 86_400, now).unwrap(); // idempotent

    let q = |from, resolution| s.traffic(&TrafficQuery { from, to: now + 1, resolution: Some(resolution), app: None }, now).unwrap();
    let by_day = q(day - 86_400, Resolution::Day);
    assert_eq!(by_day.iter().map(|p| (p.ts, p.bytes_in)).collect::<Vec<_>>(), vec![(day - 86_400, 100), (day, 210)]);
    assert_eq!(by_day[1].denied, 1);
    let by_hour = q(day, Resolution::Hour);
    assert_eq!(by_hour.iter().map(|p| p.bytes_in).sum::<u64>(), 210);
    let by_minute = q(day + 3 * 3600, Resolution::Minute);
    assert_eq!(by_minute, vec![TrafficPoint { ts: day + 3 * 3600, bytes_in: 10, bytes_out: 2, allowed: 0, denied: 1 }]);
    // Filtering by app.
    let other =
        s.traffic(&TrafficQuery { from: 0, to: now + 1, resolution: Some(Resolution::Day), app: Some("/nope".into()) }, now).unwrap();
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
        blocked: None,
    })
    .unwrap();
    s.apply_retention(40 * 86_400 + 1, &Settings::default()).unwrap();
    let left = s.connections(&ConnectionQuery::default()).unwrap();
    assert_eq!(left.iter().map(|c| c.app.name.as_str()).collect::<Vec<_>>(), vec!["New"]);
    assert!(s.dns(&DnsQuery::default()).unwrap().is_empty());
    s.clear_history().unwrap();
    assert!(s.connections(&ConnectionQuery::default()).unwrap().is_empty());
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
            blocked: None,
        })
        .unwrap();
    }
    assert_eq!(s.dns(&DnsQuery { search: Some("apple".into()), ..DnsQuery::default() }).unwrap().len(), 1);
    assert_eq!(s.dns(&DnsQuery { search: Some("safari".into()), ..DnsQuery::default() }).unwrap().len(), 2);
}

#[test]
fn backup_restore_round_trip() {
    let s = Store::open_in_memory().unwrap();
    ensure_builtin_groups(&s).unwrap();
    s.put_rule(&mut RuleRecord { rule: Rule::new(0, Action::Allow, RemoteMatcher::Any), meta: RuleMeta::new(RuleOrigin::User, 1) })
        .unwrap();
    let mut p = Profile { id: ProfileId(0), name: "Home".into(), triggers: vec![] };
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
        s.put_rule(&mut RuleRecord { rule: Rule::new(0, Action::Allow, RemoteMatcher::Any), meta: RuleMeta::new(RuleOrigin::User, 1) })
            .unwrap();
    }
    assert_eq!(Store::open(&path).unwrap().rules().unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn dns_stats_and_blocked_filter() {
    let s = Store::open_in_memory().unwrap();
    for (ts, name, app, blocked) in [
        (10, "ads.test", "Safari", Some("Ads & trackers")),
        (11, "ads.test", "Safari", Some("Ads & trackers")),
        (12, "ok.test", "Mail", None),
        (13, "adult.test", "Safari", Some("Adult")),
    ] {
        s.insert_dns(&DnsRecord {
            ts,
            app: Some(app.into()),
            name: name.into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            answers: vec![],
            resolver: "x".into(),
            millis: 1,
            blocked: blocked.map(str::to_owned),
        })
        .unwrap();
    }
    let st = s.dns_stats(0).unwrap();
    assert_eq!((st.total, st.blocked), (4, 3));
    assert_eq!(st.by_reason[0], ("Ads & trackers".to_owned(), 2));
    assert_eq!(st.top_blocked[0], ("ads.test".to_owned(), 2));
    assert_eq!(st.top_apps[0], ("Safari".to_owned(), 3));
    assert_eq!(s.dns(&DnsQuery { blocked_only: true, ..DnsQuery::default() }).unwrap().len(), 3);
    assert_eq!(s.dns_stats(13).unwrap().total, 1);
}

#[test]
fn migrates_version_1_databases() {
    let dir = std::env::temp_dir().join(format!("hush-migrate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("db.sqlite");
    {
        // A version 1 database: the DNS table without the `blocked` column.
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE dns_lookup(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, app TEXT, name TEXT NOT NULL, qtype TEXT NOT NULL, rcode TEXT NOT NULL, answers TEXT NOT NULL, resolver TEXT NOT NULL, millis INTEGER NOT NULL); PRAGMA user_version = 1;").unwrap();
        db.execute(
            "INSERT INTO dns_lookup(ts, name, qtype, rcode, answers, resolver, millis) VALUES(1, 'old.test', 'A', 'NOERROR', '[]', 'x', 1)",
            [],
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    let rows = s.dns(&DnsQuery::default()).unwrap();
    assert_eq!((rows[0].name.as_str(), rows[0].blocked.as_deref()), ("old.test", None));
    s.insert_dns(&DnsRecord {
        ts: 2,
        app: None,
        name: "new.test".into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        answers: vec![],
        resolver: "x".into(),
        millis: 1,
        blocked: Some("Adult".into()),
    })
    .unwrap();
    assert_eq!(s.dns_stats(0).unwrap().blocked, 1);
    drop(s);
    // Reopening a current database changes nothing.
    let s = Store::open(&path).unwrap();
    assert_eq!(s.dns_stats(0).unwrap().blocked, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn first_seen_and_app_reports() {
    let s = Store::open_in_memory().unwrap();
    let c = conn(10, "Safari", "apple.com", Verdict::Allowed);
    let (a, new) = s.app_id_first(&c.app, 100).unwrap();
    assert!(new);
    assert_eq!(s.app_id_first(&c.app, 200).unwrap(), (a, false));
    assert_eq!(s.app_id(&c.app).unwrap(), a, "both lookups agree");
    let r = s.remote_id(c.hostname.as_deref(), c.remote_ip, &c.location).unwrap();
    s.add_traffic(1_000, a, r, TrafficDelta { bytes_in: 10, bytes_out: 2_000_000, allowed: 3, denied: 1 }).unwrap();
    let rows = s.app_traffic(900, 1_100).unwrap();
    assert_eq!(rows.len(), 1);
    let (app, first, bi, bo, al, de) = &rows[0];
    assert_eq!((app.name.as_str(), *first, *bi, *bo, *al, *de), (c.app.name.as_str(), 100, 10, 2_000_000, 3, 1));
    let mut c2 = conn(11, "Safari", "i.ytimg.com", Verdict::Allowed);
    c2.site = Some("youtube.com".into());
    let id = s.insert_connection(&c2, a, r).unwrap();
    let back = s.connections(&ConnectionQuery::default()).unwrap();
    assert_eq!(back.iter().find(|x| x.id == u64::try_from(id).unwrap()).unwrap().site.as_deref(), Some("youtube.com"));
}

#[test]
fn encrypted_databases_migrate_and_need_the_key() {
    let dir = std::env::temp_dir().join(format!("hush-encrypt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hush.sqlite");
    let key = [7u8; 32];
    {
        let s = Store::open(&path).unwrap();
        s.insert_dns(&DnsRecord {
            ts: 1,
            app: Some("Safari".into()),
            name: "secret.example".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            answers: vec![],
            resolver: "x".into(),
            millis: 1,
            blocked: None,
        })
        .unwrap();
    }
    assert!(is_plaintext(&path));
    let raw = std::fs::read(&path).unwrap();
    assert!(raw.windows(14).any(|w| w == b"secret.example"), "plain before");
    let s = Store::open_encrypted(&path, &key).unwrap();
    assert_eq!(s.dns(&DnsQuery::default()).unwrap()[0].name, "secret.example", "data survives the migration");
    drop(s);
    assert!(!is_plaintext(&path));
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(14).any(|w| w == b"secret.example"), "unreadable on disk");
    assert!(matches!(Store::open_encrypted(&path, &[8u8; 32]), Err(StoreError::WrongKey)));
    let s = Store::open_encrypted(&path, &key).unwrap();
    assert_eq!(s.dns(&DnsQuery::default()).unwrap().len(), 1, "reopens");
    // A new database starts encrypted.
    let fresh = dir.join("new.sqlite");
    Store::open_encrypted(&fresh, &key).unwrap();
    assert!(!is_plaintext(&fresh));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn devices_sensors_and_budget_minutes() {
    let s = Store::open_in_memory().unwrap();
    let dev = |mac: &str| hush_ipc::Device {
        network: String::new(),
        mac: mac.into(),
        ip: "192.168.1.9".into(),
        name: None,
        vendor: Some("Apple".into()),
        first_seen: 0,
        last_seen: 0,
    };
    assert!(!s.network_known("Home").unwrap());
    assert_eq!(s.upsert_devices("Home", &[dev("aa:bb"), dev("cc:dd")], 10).unwrap().len(), 2);
    assert!(s.network_known("Home").unwrap());
    let new = s.upsert_devices("Home", &[dev("aa:bb"), dev("ee:ff")], 20).unwrap();
    assert_eq!(new.iter().map(|d| d.mac.as_str()).collect::<Vec<_>>(), vec!["ee:ff"]);
    let all = s.devices(Some("Home")).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all.iter().find(|d| d.mac == "aa:bb").unwrap().first_seen, 10, "first seen kept");
    assert!(s.devices(Some("Cafe")).unwrap().is_empty());

    s.sensor_started("Microphone", "net.whatsapp.WhatsApp", 1_000).unwrap();
    let c = conn(1_000, "WhatsApp", "g.whatsapp.net", Verdict::Allowed);
    let mut app = c.app.clone();
    app.code_id = Some(hush_core::CodeId { team: Some("57T9237FN3".into()), signing_id: "net.whatsapp.WhatsApp".into() });
    let a = s.app_id(&app).unwrap();
    let r = s.remote_id(c.hostname.as_deref(), c.remote_ip, &c.location).unwrap();
    s.add_traffic(1_030, a, r, TrafficDelta { bytes_in: 0, bytes_out: 5_000, allowed: 1, denied: 0 }).unwrap();
    s.sensor_stopped("Microphone", "net.whatsapp.WhatsApp", 1_100).unwrap();
    let log = s.sensor_log(0, 2_000).unwrap();
    assert_eq!((log[0].end, log[0].bytes_out), (Some(1_100), 5_000));

    let yt = conn(0, "Chrome", "rr1.googlevideo.com", Verdict::Allowed);
    let ca = s.app_id(&yt.app).unwrap();
    let cr = s.remote_id(yt.hostname.as_deref(), yt.remote_ip, &yt.location).unwrap();
    for m in 0..5 {
        s.add_traffic(
            3_000 + m * 60,
            ca,
            cr,
            TrafficDelta { bytes_in: if m == 4 { 10 } else { 500_000 }, bytes_out: 0, allowed: 1, denied: 0 },
        )
        .unwrap();
    }
    assert_eq!(s.active_minutes(2_900, &["googlevideo.com".into()]).unwrap(), 4, "quiet minutes do not count");
    assert_eq!(s.active_minutes(2_900, &["example.com".into()]).unwrap(), 0);
}
