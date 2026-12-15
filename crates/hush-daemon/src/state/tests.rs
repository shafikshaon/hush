use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hush_core::{CodeId, FilterMode, ListFormat, UpdateInterval};
use hush_geoip::NoGeo;
use hush_ipc::ext::FlowProcess;
use hush_ipc::{Resolution, TrafficQuery};

use super::*;

struct Rig {
    d: Daemon,
    alive: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rig() -> Rig {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("hushd-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let alive = Arc::new(AtomicBool::new(true));
    let a = alive.clone();
    let platform = Platform {
        boot_time: 1000,
        process_alive: Box::new(move |_| a.load(Ordering::SeqCst)),
        network: Box::new(NetworkContext::default),
        utc_offset: 0,
    };
    let mut d = Daemon::new(Store::open_in_memory().unwrap(), dir.clone(), Box::new(NoGeo), platform, 10_000).unwrap();
    // Start without the downloadable catalog so tests are offline.
    for l in d.lists.clone() {
        d.handle_request(Request::DeleteBlocklist(l.id), 10_000);
    }
    d.extension_connected();
    d.set_app_clients(1);
    Rig { d, alive, dir }
}

fn safari() -> FlowProcess {
    FlowProcess {
        identity: ProcessIdentity {
            path: "/Applications/Safari.app/Contents/MacOS/Safari".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.Safari".into() }),
            uid: 501,
            is_system: false,
        },
        pid: 42,
    }
}

fn flow(id: u64, host: &str, port: u16) -> FlowInfo {
    FlowInfo {
        flow_id: id,
        ts: 10_000,
        app: safari(),
        helper: None,
        direction: Direction::Outgoing,
        protocol: 6,
        local: Some("192.168.1.5:50000".parse().unwrap()),
        remote: format!("203.0.113.9:{port}").parse().unwrap(),
        hostname: Some(host.into()),
        hostname_source: None,
    }
}

fn resolves(out: &[Effect]) -> Vec<(u64, Action)> {
    out.iter()
        .filter_map(|e| match e {
            Effect::ToExt(DaemonToExt::Resolve { flow_id, action }) => Some((*flow_id, *action)),
            _ => None,
        })
        .collect()
}

fn alerts(d: &mut Daemon) -> Vec<Alert> {
    match d.handle_request(Request::ListAlerts, 0).0 {
        Response::Alerts(a) => a,
        r => panic!("{r:?}"),
    }
}

fn connections(d: &mut Daemon) -> Vec<ConnectionEvent> {
    match d.handle_request(Request::QueryConnections(ConnectionQuery::default()), 0).0 {
        Response::Connections(c) => c,
        r => panic!("{r:?}"),
    }
}

fn answer(action: Action, remote: RemoteScope, duration: Duration) -> AlertAnswer {
    AlertAnswer { action, process: ProcessScope::ThisApp, remote, this_port: false, this_protocol: false, duration }
}

fn user_rule(rule: Rule) -> Request {
    Request::PutRule(Box::new(RuleRecord { rule, meta: RuleMeta::new(RuleOrigin::User, 0) }))
}

#[test]
fn paused_flows_become_one_alert_and_an_answer_creates_a_rule() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "api.example.com", 443), outcome: FlowOutcome::Paused }, 10_000);
    d.handle_ext(ExtToDaemon::Flow { info: flow(2, "api.example.com", 443), outcome: FlowOutcome::Paused }, 10_001);
    d.handle_ext(ExtToDaemon::Flow { info: flow(3, "cdn.example.com", 443), outcome: FlowOutcome::Paused }, 10_001);
    let open = alerts(d);
    assert_eq!(open.len(), 2);
    assert_eq!(open[0].attempts, 2);
    assert!(open[0].pending);

    let (resp, out) = d.handle_request(
        Request::AnswerAlert {
            alert: open[0].id,
            answer: answer(Action::Deny, RemoteScope::Domain("example.com".into()), Duration::Forever),
        },
        10_002,
    );
    let Response::Rule(rule) = resp else { panic!("{resp:?}") };
    assert_eq!(rule.rule.remote, RemoteMatcher::Domains(vec!["example.com".into()]));
    assert_eq!(rule.rule.process, ProcessMatcher::Key(ProcessKey::Code(CodeId { team: None, signing_id: "com.apple.Safari".into() })));
    // Both flows of the alert, and the other alert's flow (now covered by the domain rule), are settled.
    let mut settled = resolves(&out);
    settled.sort_unstable_by_key(|x| x.0);
    assert_eq!(settled, vec![(1, Action::Deny), (2, Action::Deny), (3, Action::Deny)]);
    assert!(out.iter().any(|e| matches!(e, Effect::ToExt(DaemonToExt::Chunk { .. }))), "rule set sent");
    assert!(alerts(d).is_empty());
    let again =
        d.handle_request(Request::AnswerAlert { alert: open[0].id, answer: answer(Action::Deny, RemoteScope::Any, Duration::Once) }, 0);
    assert!(matches!(again.0, Response::Error(_)));
}

#[test]
fn domain_answers_must_contain_the_host() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "api.example.com", 443), outcome: FlowOutcome::Paused }, 10_000);
    let id = alerts(d)[0].id;
    let (resp, _) = d.handle_request(
        Request::AnswerAlert { alert: id, answer: answer(Action::Deny, RemoteScope::Domain("other.com".into()), Duration::Forever) },
        0,
    );
    assert!(matches!(resp, Response::Error(_)));
    assert_eq!(alerts(d).len(), 1, "the alert stays open after a bad answer");
}

#[test]
fn once_answers_settle_without_rules() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "x.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let id = alerts(d)[0].id;
    let (resp, out) =
        d.handle_request(Request::AnswerAlert { alert: id, answer: answer(Action::Allow, RemoteScope::Host, Duration::Once) }, 10_001);
    assert_eq!(resp, Response::Ok);
    assert_eq!(resolves(&out), vec![(1, Action::Allow)]);
    assert!(d.rules.is_empty());
}

#[test]
fn without_a_ui_alerts_fall_back_and_queue_for_review() {
    let mut r = rig();
    let d = &mut r.d;
    d.set_app_clients(0);
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(1, "x.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    assert_eq!(resolves(&out), vec![(1, Action::Allow)], "fail-open by default");
    let a = alerts(d);
    assert_eq!(a.len(), 1);
    assert!(!a[0].pending);
    assert_eq!((a[0].connection.verdict, a[0].connection.decided_by), (Verdict::Allowed, DecidedBy::Fallback), "shows what happened");
    // Answering a review item creates the rule but settles nothing.
    let (resp, out) = d.handle_request(
        Request::AnswerAlert { alert: a[0].id, answer: answer(Action::Deny, RemoteScope::Host, Duration::Forever) },
        10_001,
    );
    assert!(matches!(resp, Response::Rule(_)));
    assert!(resolves(&out).is_empty());
}

#[test]
fn silent_mode_connections_queue_for_review_once() {
    let mut r = rig();
    let d = &mut r.d;
    for id in 1..=3 {
        d.handle_ext(ExtToDaemon::Flow { info: flow(id, "x.test", 443), outcome: FlowOutcome::Silent(Action::Allow) }, 10_000);
    }
    let a = alerts(d);
    assert_eq!((a.len(), a[0].attempts, a[0].pending), (1, 3, false));
}

#[test]
fn closed_or_timed_out_flows_turn_alerts_into_review_items() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "x.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let before = connections(d);
    d.handle_ext(ExtToDaemon::PauseEnded { flow_id: 1, action: Action::Deny }, 10_009);
    assert!(!alerts(d)[0].pending);
    d.tick(10_010);
    let after = connections(d);
    assert_eq!(before[0].verdict, Verdict::Pending);
    assert_eq!((after[0].verdict, after[0].decided_by), (Verdict::Denied, DecidedBy::Fallback));
}

#[test]
fn traffic_and_hits_are_recorded() {
    let mut r = rig();
    let d = &mut r.d;
    let (Response::Rule(rule), _) = d.handle_request(user_rule(Rule::new(0, Action::Allow, RemoteMatcher::Any)), 10_000) else { panic!() };
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "x.test", 443), outcome: FlowOutcome::Allowed(Matched::Rule(rule.rule.id)) }, 10_000);
    d.handle_ext(ExtToDaemon::Stats { flow_id: 1, bytes_in: 1000, bytes_out: 100 }, 10_001);
    d.handle_ext(ExtToDaemon::Closed { flow_id: 1, bytes_in: 1500, bytes_out: 150 }, 10_002);
    d.tick(10_003);
    let q = TrafficQuery { from: 9_000, to: 11_000, resolution: Some(Resolution::Minute), app: None };
    let Response::Traffic(points) = d.handle_request(Request::QueryTraffic(q), 10_003).0 else { panic!() };
    let total = points.iter().fold((0, 0, 0), |a, p| (a.0 + p.bytes_in, a.1 + p.bytes_out, a.2 + p.allowed));
    assert_eq!(total, (1500, 150, 1));
    let Response::Rules(rules) = d.handle_request(Request::ListRules, 0).0 else { panic!() };
    assert_eq!((rules[0].meta.hit_count, rules[0].meta.last_hit), (1, Some(10_000)));
    let c = connections(d);
    assert_eq!((c[0].bytes_in, c[0].open), (1500, false));
}

#[test]
fn temporary_rules_expire() {
    let mut r = rig();
    r.d.handle_ext(ExtToDaemon::Flow { info: flow(1, "a.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    r.d.handle_ext(ExtToDaemon::Flow { info: flow(2, "b.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let a = alerts(&mut r.d);
    r.d.handle_request(
        Request::AnswerAlert { alert: a[0].id, answer: answer(Action::Allow, RemoteScope::Host, Duration::Minutes(5)) },
        10_000,
    );
    r.d.handle_request(
        Request::AnswerAlert { alert: a[1].id, answer: answer(Action::Allow, RemoteScope::Host, Duration::UntilQuit) },
        10_000,
    );
    assert_eq!(r.d.rules.len(), 2);
    r.d.tick(10_100);
    assert_eq!(r.d.rules.len(), 2);
    r.alive.store(false, Ordering::SeqCst);
    r.d.tick(10_200);
    assert_eq!(r.d.rules.len(), 1, "until-quit rule gone");
    r.d.tick(10_400);
    assert!(r.d.rules.is_empty(), "5-minute rule gone");
}

#[test]
fn profiles_switch_with_the_network() {
    let mut r = rig();
    let d = &mut r.d;
    let home = Profile { id: ProfileId(0), name: "Home".into(), triggers: vec![NetworkTrigger::WifiSsid("HomeNet".into())] };
    let (Response::Profile(home), _) = d.handle_request(Request::PutProfile(home), 0) else { panic!() };
    d.handle_request(Request::NetworkChanged(NetworkInfo { ssid: Some("HomeNet".into()), ..NetworkInfo::default() }), 0);
    assert_eq!(d.settings().profile, Some(home.id));
    d.handle_request(Request::NetworkChanged(NetworkInfo { ssid: Some("Cafe".into()), ..NetworkInfo::default() }), 0);
    assert_eq!(d.settings().profile, None);
    // Rules from alerts belong to the active profile.
    d.handle_request(Request::SetProfile(Some(home.id)), 0);
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "a.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let a = alerts(d);
    let (Response::Rule(rule), _) = d.handle_request(
        Request::AnswerAlert { alert: a[0].id, answer: answer(Action::Allow, RemoteScope::Host, Duration::Forever) },
        10_000,
    ) else {
        panic!()
    };
    assert_eq!(rule.rule.profile, Some(home.id));
}

#[test]
fn import_export_and_inspect() {
    let mut r = rig();
    let d = &mut r.d;
    let json = r#"{"name":"Blocks","rules":[{"process":"any","remote-domains":"example.com","action":"deny"}],"denied-remote-hosts":["evil.test"]}"#;
    let (Response::RuleGroup(g), _) = d.handle_request(Request::ImportRules { name: String::new(), json: json.into() }, 0) else {
        panic!()
    };
    assert_eq!(g.name, "Blocks");
    assert_eq!(d.rules.len(), 2);
    let (Response::Text(text), _) = d.handle_request(Request::ExportRules(Some(g.id)), 0) else { panic!() };
    assert!(text.contains("evil.test") && text.contains("example.com"));
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "www.example.com", 443), outcome: FlowOutcome::Paused }, 10_000);
    let row = alerts(d)[0].connection.id;
    let (Response::Inspection(m), _) = d.handle_request(Request::Inspect(row), 10_000) else { panic!() };
    assert_eq!(m.len(), 1);
    assert!(m[0].decides);
    assert_eq!(m[0].action, Action::Deny);
}

#[test]
fn subscriptions_hold_allow_rules_for_approval() {
    let mut r = rig();
    let d = &mut r.d;
    let g = RuleGroupInfo {
        id: RuleGroupId(0),
        name: "Sub".into(),
        description: String::new(),
        enabled: true,
        source: GroupSource::Subscription {
            url: "https://example.com/x.lsrules".into(),
            interval: UpdateInterval::Daily,
            last_update: None,
            etag: None,
            error: None,
        },
    };
    let (Response::RuleGroup(g), out) = d.handle_request(Request::PutRuleGroup(g), 0) else { panic!() };
    assert!(out.iter().any(|e| matches!(e, Effect::RefreshGroup(_))));
    let text = r#"{"name":"Sub","rules":[{"process":"any","remote":"any","action":"allow"},{"process":"any","remote-hosts":"x.test","action":"deny"}]}"#;
    d.group_refreshed(g.id, Ok(Some((text.into(), Some("e1".into())))), 5);
    let mine: Vec<_> = d.rules.iter().filter(|r| r.rule.group == Some(g.id)).collect();
    assert_eq!(mine.len(), 2);
    assert!(mine.iter().any(|r| r.rule.action == Action::Allow && !r.rule.enabled));
    // A refresh replaces the group's rules.
    d.group_refreshed(g.id, Ok(Some((r#"{"name":"Sub","rules":[]}"#.into(), None))), 6);
    assert!(d.rules.iter().all(|r| r.rule.group != Some(g.id)));
    let http = RuleGroupInfo {
        source: GroupSource::Subscription {
            url: "http://x".into(),
            interval: UpdateInterval::Daily,
            last_update: None,
            etag: None,
            error: None,
        },
        ..g
    };
    assert!(matches!(d.handle_request(Request::PutRuleGroup(http), 0).0, Response::Error(_)));
}

#[test]
fn local_blocklists_publish_entries_once() {
    let mut r = rig();
    let d = &mut r.d;
    let info = BlocklistInfo {
        id: ListId(0),
        name: "Mine".into(),
        description: String::new(),
        url: None,
        format: ListFormat::Domains,
        interval: UpdateInterval::Manual,
        enabled: true,
        license: "mine".into(),
        etag: None,
        last_modified: None,
        last_update: None,
        entries: 0,
        error: None,
        category: "Custom".into(),
    };
    let (Response::Blocklist(l), _) = d.handle_request(Request::PutBlocklist(info), 0) else { panic!() };
    let (_, out) = d.handle_request(Request::SetBlocklistText { id: l.id, text: "ads.test\ntracker.test\n".into() }, 0);
    let list_chunks =
        |out: &[Effect]| out.iter().filter(|e| matches!(e, Effect::ToExt(DaemonToExt::Chunk { kind: BlobKind::List { .. }, .. }))).count();
    assert!(list_chunks(&out) >= 1);
    // An unrelated rule change re-sends the rule set but not the unchanged list.
    let (_, out) = d.handle_request(user_rule(Rule::new(0, Action::Allow, RemoteMatcher::Any)), 0);
    assert_eq!(list_chunks(&out), 0);
    let Response::Status(s) = d.handle_request(Request::Status, 0).0 else { panic!() };
    assert_eq!(s.blocklist_entries, 2);
}

#[test]
fn settings_and_permissions() {
    let mut r = rig();
    let d = &mut r.d;
    let (_, out) = d.handle_request(Request::SetMode(FilterMode::SilentDeny), 0);
    assert!(out.iter().any(|e| matches!(e, Effect::ToExt(DaemonToExt::Config { mode: FilterMode::SilentDeny, .. }))));
    assert!(d.is_silent());
    assert!(is_mutating(&Request::SetMode(FilterMode::Alert)));
    assert!(!is_mutating(&Request::ListRules));
    assert!(matches!(d.handle_request(Request::SetProfile(Some(ProfileId(99))), 0).0, Response::Error(_)));
    let (Response::Text(b), _) = d.handle_request(Request::Backup, 0) else { panic!() };
    assert!(matches!(d.handle_request(Request::Restore(b), 0).0, Response::Ok));
    assert!(matches!(d.handle_request(Request::Restore("nope".into()), 0).0, Response::Error(_)));
}

#[test]
fn builtin_groups_are_protected_and_catalog_is_seeded() {
    let dir = std::env::temp_dir().join(format!("hushd-test-seed-{}", std::process::id()));
    let platform = Platform { boot_time: 1, process_alive: Box::new(|_| true), network: Box::new(NetworkContext::default), utc_offset: 0 };
    let mut d = Daemon::new(Store::open_in_memory().unwrap(), dir.clone(), Box::new(NoGeo), platform, 0).unwrap();
    let Response::Blocklists(l) = d.handle_request(Request::ListBlocklists, 0).0 else { panic!() };
    assert_eq!(l.len(), hush_blocklists::catalog().len());
    assert!(matches!(d.handle_request(Request::DeleteAppGroup(hush_core::GroupId(1)), 0).0, Response::Error(_)));
    assert!(d.app_group(hush_core::GroupId(1)).is_some());
    // Due lists are scheduled for download, once.
    let out = d.tick(100);
    let n = out.iter().filter(|e| matches!(e, Effect::RefreshList(_))).count();
    assert_eq!(n, 2, "the two default-enabled lists");
    assert_eq!(d.tick(200).iter().filter(|e| matches!(e, Effect::RefreshList(_))).count(), 0, "not while in flight");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn switching_to_silent_mode_releases_waiting_connections() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "a.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    d.handle_ext(ExtToDaemon::Flow { info: flow(2, "b.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let (_, out) = d.handle_request(Request::SetMode(FilterMode::SilentAllow), 10_001);
    let mut settled = resolves(&out);
    settled.sort_unstable_by_key(|x| x.0);
    assert_eq!(settled, vec![(1, Action::Allow), (2, Action::Allow)]);
    let a = alerts(d);
    assert_eq!(a.len(), 2, "kept for review");
    assert!(a.iter().all(|x| !x.pending));
    assert!(
        a.iter().all(|x| x.connection.verdict == Verdict::Allowed && x.connection.decided_by == DecidedBy::SilentMode),
        "review items show the outcome"
    );
    let Response::Status(st) = d.handle_request(Request::Status, 0).0 else { panic!() };
    assert_eq!(st.pending_alerts, 0);
}

#[test]
fn bypass_protection_adds_builtin_rules_and_dns_reasons_are_readable() {
    let mut r = rig();
    let d = &mut r.d;
    assert!(bypass_rules(&d.settings().dns).is_empty());
    let mut st = d.settings().clone();
    st.dns.block_bypass = true;
    d.handle_request(Request::SetSettings(Box::new(st)), 0);
    let set = d.rule_set();
    assert!(set.rules.iter().any(|r| r.id.0 >= BUILTIN_RULE_IDS && r.ports == PortRange::single(853)));
    let engine = Engine::build(&set).unwrap().0;
    let app = safari().identity;
    let conn = |ip: &str, port| Connection {
        app: &app,
        helper: None,
        direction: Direction::Outgoing,
        protocol: 6,
        remote_ip: ip.parse().unwrap(),
        port,
        hostname: None,
    };
    assert_eq!(engine.decide(&conn("8.8.8.8", 443), 0).map(|d| d.action), Some(Action::Deny));
    assert_eq!(engine.decide(&conn("203.0.113.1", 853), 0).map(|d| d.action), Some(Action::Deny));
    assert_eq!(engine.decide(&conn("203.0.113.1", 443), 0), None, "ordinary HTTPS untouched");
    // Readable reasons in the DNS log.
    let list = d.lists.first().cloned();
    assert_eq!(d.block_reason("rule:12"), "Rule 12");
    assert_eq!(d.block_reason("SafeSearch"), "SafeSearch");
    if let Some(l) = list {
        assert_eq!(d.block_reason(&format!("list:{}", l.id.0)), if l.category.is_empty() { l.name } else { l.category });
    }
}

#[test]
fn catalog_is_merged_into_existing_installs() {
    let dir = std::env::temp_dir().join(format!("hushd-test-catalog-{}", std::process::id()));
    let store = Store::open_in_memory().unwrap();
    // An older install: one list without a category.
    let mut old = hush_blocklists::catalog().remove(0);
    old.category = String::new();
    store.put_blocklist(&mut old).unwrap();
    let platform = Platform { boot_time: 1, process_alive: Box::new(|_| true), network: Box::new(NetworkContext::default), utc_offset: 0 };
    let mut d = Daemon::new(store, dir.clone(), Box::new(NoGeo), platform, 0).unwrap();
    let Response::Blocklists(l) = d.handle_request(Request::ListBlocklists, 0).0 else { panic!() };
    assert_eq!(l.len(), hush_blocklists::catalog().len(), "new lists added, none duplicated");
    assert!(l.iter().all(|x| !x.category.is_empty()));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn review_items_can_be_dismissed_but_waiting_ones_cannot() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "a.test", 443), outcome: FlowOutcome::Silent(Action::Deny) }, 10_000);
    d.handle_ext(ExtToDaemon::Flow { info: flow(2, "b.test", 443), outcome: FlowOutcome::Paused }, 10_000);
    let ids: Vec<u64> = alerts(d).iter().map(|a| a.id).collect();
    d.handle_request(Request::DismissAlerts(ids), 0);
    let left = alerts(d);
    assert_eq!(left.len(), 1);
    assert!(left[0].pending);
}

#[test]
fn unencrypted_block_spares_local_devices_and_trusted_apps() {
    let mut r = rig();
    let d = &mut r.d;
    let mut st = d.settings().clone();
    st.block_unencrypted = true;
    st.dns.block_bypass = true;
    let warp = ProcessKey::Code(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() });
    st.dns.trusted_apps = vec![warp.clone()];
    d.handle_request(Request::SetSettings(Box::new(st)), 0);
    let engine = Engine::build(&d.rule_set()).unwrap().0;
    let safari = safari().identity;
    let warp_app = ProcessIdentity {
        path: "/Applications/Cloudflare WARP.app/Contents/Resources/CloudflareWARP".into(),
        code_id: Some(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() }),
        uid: 0,
        is_system: true,
    };
    let c = |app: &ProcessIdentity, ip: &str, port, host: Option<&'static str>| {
        engine
            .decide(
                &Connection {
                    app,
                    helper: None,
                    direction: Direction::Outgoing,
                    protocol: 6,
                    remote_ip: ip.parse().unwrap(),
                    port,
                    hostname: host,
                },
                0,
            )
            .map(|d| d.action)
    };
    let safari = &safari;
    assert_eq!(c(safari, "93.184.215.14", 80, None), Some(Action::Deny), "plain HTTP to the internet");
    assert_eq!(c(safari, "93.184.215.14", 21, None), Some(Action::Deny), "FTP");
    assert_eq!(c(safari, "192.168.1.1", 80, None), Some(Action::Allow), "router admin page");
    assert_eq!(c(safari, "17.253.1.1", 80, Some("captive.apple.com")), Some(Action::Allow), "captive portal check");
    assert_eq!(c(safari, "93.184.215.14", 443, None), None, "HTTPS untouched");
    assert_eq!(c(&warp_app, "1.1.1.1", 443, None), Some(Action::Allow), "trusted app keeps its resolver");
    assert_eq!(c(&warp_app, "162.159.1.1", 80, None), Some(Action::Allow), "trusted app keeps port 80");
    assert_eq!(c(safari, "1.1.1.1", 443, None), Some(Action::Deny), "others do not");
}

#[test]
fn a_finished_download_keeps_changes_made_meanwhile() {
    let mut r = rig();
    let d = &mut r.d;
    let mut list = hush_blocklists::catalog().remove(0);
    list.enabled = false;
    let Response::Blocklist(list) = d.handle_request(Request::PutBlocklist(list), 0).0 else { panic!() };
    // A download starts from this snapshot; meanwhile the user turns the list on.
    let snapshot = list.clone();
    let mut on = list.clone();
    on.enabled = true;
    d.handle_request(Request::PutBlocklist(on), 0);
    d.list_refreshed(snapshot, Err("timeout".into()));
    let Response::Blocklists(now) = d.handle_request(Request::ListBlocklists, 0).0 else { panic!() };
    let live = now.iter().find(|x| x.id == list.id).unwrap();
    assert_eq!((live.enabled, live.error.as_deref()), (true, Some("timeout")));
    let saved = d.store.blocklists().unwrap().into_iter().find(|x| x.id == list.id).unwrap();
    assert!(saved.enabled, "the stale snapshot must not be saved over the user's change");
}

fn notices(out: &[Effect]) -> Vec<hush_ipc::Notice> {
    out.iter()
        .filter_map(|e| match e {
            Effect::Event(Event::Notice(n)) => Some((**n).clone()),
            _ => None,
        })
        .collect()
}

fn ext_mode(out: &[Effect]) -> Option<FilterMode> {
    out.iter().rev().find_map(|e| match e {
        Effect::ToExt(DaemonToExt::Config { mode, .. }) => Some(*mode),
        _ => None,
    })
}

fn set(d: &mut Daemon, now: u64, f: impl FnOnce(&mut Settings)) -> Vec<Effect> {
    let mut s = d.settings().clone();
    f(&mut s);
    let (resp, out) = d.handle_request(Request::SetSettings(Box::new(s)), now);
    assert!(matches!(resp, Response::Ok), "{resp:?}");
    out
}

#[test]
fn snooze_allows_then_ends_with_a_notice() {
    let mut r = rig();
    let d = &mut r.d;
    let out = set(d, 10_000, |s| s.snooze_until = Some(10_900));
    assert_eq!(ext_mode(&out), Some(FilterMode::SilentAllow));
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(1, "new.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, 10_001);
    let Some(Effect::Event(Event::Connection(c))) = out.iter().find(|e| matches!(e, Effect::Event(Event::Connection(_)))) else { panic!() };
    assert_eq!(c.decided_by, DecidedBy::Snooze);
    let out = d.tick(11_000);
    assert_eq!(ext_mode(&out), Some(FilterMode::Alert), "back to the chosen mode");
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::TemporaryModeEnded { mode, .. } if mode == "Snooze")));
    assert_eq!(d.settings().snooze_until, None, "cleared once over");
}

#[test]
fn learning_counts_what_it_recorded() {
    let mut r = rig();
    let d = &mut r.d;
    set(d, 10_000, |s| s.learning_until = Some(10_500));
    for i in 0..3 {
        d.handle_ext(
            ExtToDaemon::Flow { info: flow(i, &format!("h{i}.example"), 443), outcome: FlowOutcome::Silent(Action::Allow) },
            10_001,
        );
    }
    assert_eq!(alerts(d).iter().filter(|a| !a.pending).count(), 3, "kept for review");
    let out = d.tick(10_600);
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::TemporaryModeEnded { mode, recorded: 3 } if mode == "Learning")));
}

#[test]
fn away_mode_denies_while_locked() {
    let mut r = rig();
    let d = &mut r.d;
    set(d, 10_000, |s| s.away_mode = true);
    let (_, out) = d.handle_request(Request::SetLocked(true), 10_001);
    assert_eq!(ext_mode(&out), Some(FilterMode::SilentDeny));
    let Response::Status(st) = d.handle_request(Request::Status, 10_002).0 else { panic!() };
    assert!(st.guard.away);
    let (_, out) = d.handle_request(Request::SetLocked(false), 10_003);
    assert_eq!(ext_mode(&out), Some(FilterMode::Alert));
}

#[test]
fn smart_alerts_allow_servers_of_an_allowed_site() {
    let mut r = rig();
    let d = &mut r.d;
    let mut rule = Rule::new(0, Action::Allow, RemoteMatcher::Hosts(vec!["www.youtube.com".into()]));
    rule.process = ProcessMatcher::Key(ProcessKey::Code(CodeId { team: None, signing_id: "com.apple.Safari".into() }));
    d.handle_request(user_rule(rule), 10_000);
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(1, "i.ytimg.com", 443), outcome: FlowOutcome::Paused }, 10_001);
    assert_eq!(resolves(&out), vec![(1, Action::Allow)]);
    assert!(alerts(d).iter().all(|a| !a.pending), "nothing waits");
    d.tick(10_001);
    assert_eq!(connections(d)[0].decided_by, DecidedBy::Smart);
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(2, "tracker.example", 443), outcome: FlowOutcome::Paused }, 10_002);
    assert!(resolves(&out).is_empty(), "other sites still ask");
    set(d, 10_003, |s| s.smart_alerts = false);
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(3, "i.ytimg.com", 443), outcome: FlowOutcome::Paused }, 10_004);
    assert!(resolves(&out).is_empty(), "can be switched off");
}

#[test]
fn kill_switch_rules_follow_the_vpn() {
    let mut r = rig();
    let d = &mut r.d;
    let has_kill = |d: &Daemon| d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::KILL_DENY);
    assert!(!has_kill(d));
    let out = set(d, 10_000, |s| s.kill_switch = hush_core::KillSwitch::Always);
    assert!(has_kill(d));
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::KillSwitch { active: true })));
    d.network.tunnel = Some("utun4".into());
    d.refresh_guard(10_001);
    assert!(!has_kill(d), "VPN up");
}

#[test]
fn untrusted_networks_are_announced_once() {
    let mut r = rig();
    let d = &mut r.d;
    set(d, 10_000, |s| s.trusted_networks = vec!["Home".into()]);
    let info = |ssid: &str| NetworkInfo { ssid: Some(ssid.into()), gateway_mac: None, dns_domains: Vec::new() };
    let (_, out) = d.handle_request(Request::NetworkChanged(info("Home")), 10_001);
    assert!(notices(&out).is_empty());
    let (_, out) = d.handle_request(Request::NetworkChanged(info("Airport")), 10_002);
    assert!(
        notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::UntrustedNetwork { ssid, kill_switch: false } if ssid == "Airport"))
    );
    d.handle_request(Request::NetworkChanged(info("Home")), 10_003);
    let (_, out) = d.handle_request(Request::NetworkChanged(info("Airport")), 10_004);
    assert!(notices(&out).is_empty(), "not again within half an hour");
}

#[test]
fn undo_reverts_new_changed_and_deleted_rules() {
    let mut r = rig();
    let d = &mut r.d;
    let Response::Rule(rec) = d.handle_request(user_rule(Rule::new(0, Action::Deny, RemoteMatcher::Hosts(vec!["a.example".into()]))), 1).0
    else {
        panic!()
    };
    let id = rec.rule.id;
    let mut changed = (*rec).clone();
    changed.rule.action = Action::Allow;
    d.handle_request(Request::PutRule(Box::new(changed)), 2);
    d.handle_request(Request::DeleteRules(vec![id]), 3);
    let Response::Status(st) = d.handle_request(Request::Status, 4).0 else { panic!() };
    assert_eq!(st.undo.as_deref(), Some("Delete rule"));
    let rule = |d: &mut Daemon| match d.handle_request(Request::ListRules, 5).0 {
        Response::Rules(r) => r.into_iter().find(|x| x.rule.id == id).map(|x| x.rule.action),
        _ => panic!(),
    };
    d.handle_request(Request::Undo, 5);
    assert_eq!(rule(d), Some(Action::Allow), "deletion undone");
    d.handle_request(Request::Undo, 6);
    assert_eq!(rule(d), Some(Action::Deny), "change undone");
    d.handle_request(Request::Undo, 7);
    assert_eq!(rule(d), None, "creation undone");
    assert!(matches!(d.handle_request(Request::Undo, 8).0, Response::Error(_)));
    assert!(d.store.rules().unwrap().iter().all(|r| r.rule.id != id), "the store agrees");
}

#[test]
fn first_connections_and_blocked_sites_notify() {
    let mut r = rig();
    let d = &mut r.d;
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(1, "a.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, 10_000);
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::FirstConnection { server, .. } if server == "a.example")));
    let out = d.handle_ext(ExtToDaemon::Flow { info: flow(2, "b.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, 10_001);
    assert!(notices(&out).is_empty(), "only the first time");
    let dns = |name: &str, blocked: &str| hush_ipc::DnsRecord {
        ts: 10_002,
        app: Some("Safari".into()),
        name: name.into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        answers: vec![],
        resolver: "x".into(),
        millis: 1,
        blocked: Some(blocked.into()),
    };
    let out = d.handle_ext(ExtToDaemon::Dns(dns("www.adult.example", "rule:5")), 10_002);
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::Blocked { name, .. } if name == "adult.example")));
    let out = d.handle_ext(ExtToDaemon::Dns(dns("cdn.adult.example", "rule:5")), 10_003);
    assert!(notices(&out).is_empty(), "one notice per site");
}

#[test]
fn data_limits_warn_and_block_until_midnight() {
    let mut r = rig();
    let d = &mut r.d;
    let now = 1_797_364_800;
    let key = ProcessKey::Code(CodeId { team: None, signing_id: "com.apple.Safari".into() });
    set(d, now, |s| s.data_limits = vec![hush_core::DataLimit { app: key, name: "Safari".into(), daily_mb: 100, block: true }]);
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "big.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, now);
    d.handle_ext(ExtToDaemon::Stats { flow_id: 1, bytes_in: 150_000_000, bytes_out: 0 }, now + 1);
    let mut out = d.tick(now + 2);
    out.extend(d.check_usage(now + 120));
    let n = notices(&out);
    assert!(n.iter().any(|n| matches!(n, hush_ipc::Notice::DataLimit { blocked: true, megabytes: 150, .. })), "{n:?}");
    let block = d.rules.iter().find(|r| r.meta.notes == DATA_LIMIT_NOTE).expect("a blocking rule");
    assert_eq!(block.rule.expires_at, Some(local_midnight(now, 0) + 86_400));
    assert!(notices(&d.check_usage(now + 240)).is_empty(), "once a day");
}

#[test]
fn uploads_warn_once_an_hour() {
    let mut r = rig();
    let d = &mut r.d;
    let now = 1_797_364_800;
    set(d, now, |s| s.upload_alert_mb = 50);
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "upload.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, now);
    d.handle_ext(ExtToDaemon::Stats { flow_id: 1, bytes_in: 0, bytes_out: 80_000_000 }, now + 1);
    let mut out = d.tick(now + 2);
    out.extend(d.check_usage(now + 61));
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::Upload { megabytes: 80, .. })));
    assert!(notices(&d.check_usage(now + 122)).is_empty());
}

#[test]
fn daily_backups_can_be_listed_and_restored() {
    let mut r = rig();
    let d = &mut r.d;
    d.backups_dir = r.dir.join("backups");
    d.handle_request(user_rule(Rule::new(0, Action::Deny, RemoteMatcher::Hosts(vec!["keep.example".into()]))), 1);
    assert!(d.daily_backup(d.last_backup_day * 86_400 + 86_400 + 5).is_empty());
    let list = match d.handle_request(Request::ListBackups, 0).0 {
        Response::Backups(b) => b,
        r => panic!("{r:?}"),
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].rules, 1);
    let ids: Vec<RuleId> = d.rules.iter().map(|r| r.rule.id).collect();
    d.handle_request(Request::DeleteRules(ids), 2);
    assert!(d.rules.is_empty());
    assert!(matches!(d.handle_request(Request::RestoreBackup(list[0].name.clone()), 3).0, Response::Ok));
    assert_eq!(d.rules.len(), 1);
    assert!(matches!(d.handle_request(Request::RestoreBackup("../etc/passwd".into()), 4).0, Response::Error(_)));
}

#[test]
fn browser_helper_labels_connections_with_their_page() {
    let mut r = rig();
    let d = &mut r.d;
    d.handle_request(
        Request::BrowserVisits(vec![hush_ipc::BrowserVisit {
            browser: "chrome".into(),
            site: "youtube.com".into(),
            host: "i.ytimg.com".into(),
            ts: 10_000,
        }]),
        10_000,
    );
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "i.ytimg.com", 443), outcome: FlowOutcome::Silent(Action::Allow) }, 10_001);
    assert_eq!(connections(d)[0].site.as_deref(), Some("youtube.com"));
}

#[test]
fn quiet_services_rule_is_built_in_and_optional() {
    let mut r = rig();
    let d = &mut r.d;
    let quiet = |d: &Daemon| d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::QUIET);
    assert!(quiet(d), "on by default");
    set(d, 1, |s| s.quiet_system = false);
    assert!(!quiet(d));
    assert!(d.app_groups.iter().any(|g| g.group.id == crate::guard::MACOS_SERVICES_GROUP));
}

#[test]
fn settings_changes_reach_the_extension() {
    let mut r = rig();
    let d = &mut r.d;
    let out = set(d, 1, |s| s.block_unencrypted = true);
    assert!(out.iter().any(|e| matches!(e, Effect::ToExt(DaemonToExt::Chunk { .. }))), "the new built-in rules are sent");
}

#[test]
fn blocked_countries_become_a_generated_list() {
    let mut r = rig();
    let d = &mut r.d;
    let out = set(d, 1, |s| s.blocked_countries = vec!["KP".into()]);
    assert!(out.iter().any(|e| matches!(e, Effect::BuildCountries(c) if c == &vec!["KP".to_owned()])));
    let nets = vec!["175.45.176.0/22".parse().unwrap()];
    d.countries_built(vec!["KP".into()], Ok(nets), 2);
    let list = d.lists.iter().find(|l| l.category == COUNTRY_CATEGORY).expect("generated").clone();
    assert!(list.enabled && list.entries == 1 && list.name.contains("KP"));
    let engine = Engine::build(&d.full_rule_set()).unwrap().0;
    let app = safari().identity;
    let c = Connection {
        app: &app,
        helper: None,
        direction: Direction::Outgoing,
        protocol: 6,
        remote_ip: "175.45.176.10".parse().unwrap(),
        port: 443,
        hostname: None,
    };
    assert_eq!(engine.decide(&c, 3).map(|x| x.action), Some(Action::Deny));
    // A stale result for older settings is ignored.
    d.countries_built(vec!["RU".into()], Ok(vec![]), 4);
    assert_eq!(d.lists.iter().filter(|l| l.category == COUNTRY_CATEGORY).count(), 1);
    set(d, 5, |s| s.blocked_countries.clear());
    d.countries_built(Vec::new(), Ok(Vec::new()), 6);
    assert!(d.lists.iter().all(|l| l.category != COUNTRY_CATEGORY), "removed when no country is blocked");
}

fn item(path: &str, program: &str) -> hush_ipc::StartupItem {
    hush_ipc::StartupItem { kind: "Launch agent for all users".into(), path: path.into(), program: program.into(), team: None, modified: 0 }
}

#[test]
fn startup_items_baseline_then_report_new_ones() {
    let mut r = rig();
    let d = &mut r.d;
    d.backups_dir = r.dir.join("backups");
    let base = vec![item("/Library/LaunchAgents/a.plist", "/opt/a")];
    assert!(notices(&d.startup_scanned(base.clone(), 1)).is_empty(), "the first scan is the baseline");
    assert!(notices(&d.startup_scanned(base.clone(), 2)).is_empty());
    let mut more = base.clone();
    more.push(item("/Library/LaunchAgents/evil.plist", "/tmp/.x"));
    let n = notices(&d.startup_scanned(more.clone(), 3));
    assert!(matches!(&n[..], [hush_ipc::Notice::StartupItem(i)] if i.program == "/tmp/.x"));
    // The baseline survives a restart of the service.
    d.startup = None;
    assert!(notices(&d.startup_scanned(more, 4)).is_empty());
    let Response::StartupItems(list) = d.handle_request(Request::StartupItems, 5).0 else { panic!() };
    assert_eq!(list.len(), 2);
}

#[test]
fn scans_are_reported_and_blocked_for_a_day() {
    let mut r = rig();
    let d = &mut r.d;
    let attacker = "198.51.100.9";
    let mut seen = Vec::new();
    for i in 0..30u64 {
        let mut f = flow(100 + i, "x", 22);
        f.direction = Direction::Incoming;
        f.hostname = None;
        f.remote = format!("{attacker}:{}", 40000 + i).parse().unwrap();
        f.local = Some("192.168.1.5:22".parse().unwrap());
        seen.extend(notices(&d.handle_ext(ExtToDaemon::Flow { info: f, outcome: FlowOutcome::Silent(Action::Allow) }, 10_000)));
    }
    assert!(matches!(&seen[..], [hush_ipc::Notice::Scan { attempts: 30, blocked: true, .. }]), "{seen:?}");
    let rule = d.rules.iter().find(|r| r.meta.notes == SCANNER_NOTE).expect("blocked");
    assert_eq!(rule.rule.expires_at, Some(10_000 + 86_400));
}

#[test]
fn devices_baseline_then_new_ones() {
    let mut r = rig();
    let d = &mut r.d;
    d.ssid = Some("Home".into());
    let dev = |mac: &str| hush_ipc::Device {
        network: String::new(),
        mac: mac.into(),
        ip: "192.168.1.20".into(),
        name: None,
        vendor: None,
        first_seen: 0,
        last_seen: 0,
    };
    assert!(notices(&d.devices_scanned(None, vec![dev("aa:aa:aa:aa:aa:aa")], 1)).is_empty(), "first sweep of a network");
    let n = notices(&d.devices_scanned(None, vec![dev("aa:aa:aa:aa:aa:aa"), dev("bb:bb:bb:bb:bb:bb")], 2));
    assert!(matches!(&n[..], [hush_ipc::Notice::NewDevice(x)] if x.mac == "bb:bb:bb:bb:bb:bb" && x.network == "Home"));
    let Response::Devices(list) = d.handle_request(Request::Devices, 3).0 else { panic!() };
    assert_eq!(list.len(), 2);
}

#[test]
fn sensors_are_logged_and_flagged_when_locked() {
    let mut r = rig();
    let d = &mut r.d;
    assert!(notices(&d.sensors_changed(vec![("Microphone".into(), "net.whatsapp.WhatsApp".into())], 100)).is_empty());
    d.sensors_changed(vec![], 160);
    d.locked = true;
    let n = notices(&d.sensors_changed(vec![("Camera".into(), "com.example.spy".into())], 200));
    assert!(matches!(&n[..], [hush_ipc::Notice::SensorWhileLocked { sensor, .. }] if sensor == "Camera"));
    let Response::SensorLog(log) = d.handle_request(Request::SensorLog(0), 300).0 else { panic!() };
    assert_eq!(log.len(), 2);
    assert!(log.iter().any(|l| l.app == "net.whatsapp.WhatsApp" && l.end == Some(160)));
}

#[test]
fn unlocking_after_a_while_summarises_what_connected() {
    let mut r = rig();
    let d = &mut r.d;
    let t = 1_797_364_800;
    d.handle_request(Request::SetLocked(true), t);
    d.handle_ext(ExtToDaemon::Flow { info: flow(1, "sync.example", 443), outcome: FlowOutcome::Silent(Action::Allow) }, t + 60);
    d.handle_ext(ExtToDaemon::Stats { flow_id: 1, bytes_in: 10, bytes_out: 9_000 }, t + 61);
    d.tick(t + 62);
    let (_, out) = d.handle_request(Request::SetLocked(false), t + 1_200);
    let n = notices(&out);
    let Some(hush_ipc::Notice::WhileAway(s)) = n.first() else { panic!("{n:?}") };
    assert_eq!(s.apps[0].0, "Safari");
    assert_eq!(s.apps[0].2, 9_000, "bytes sent");
    let (_, out) = d.handle_request(Request::SetLocked(true), t + 1_300);
    let (_, out2) = d.handle_request(Request::SetLocked(false), t + 1_310);
    assert!(notices(&out).is_empty() && notices(&out2).is_empty(), "short locks are not summarised");
}

#[test]
fn schedules_switch_rules_on_and_off_with_the_clock() {
    let mut r = rig();
    let d = &mut r.d;
    let monday = 1_797_206_400;
    set(d, monday, |s| {
        s.schedules = vec![hush_core::schedule::Schedule {
            name: "Focus".into(),
            enabled: true,
            days: [true; 7],
            start: 9 * 60,
            end: 10 * 60,
            block: hush_core::schedule::BlockTarget::Domains(vec!["youtube.com".into()]),
        }]
    });
    let blocking = |d: &Daemon| d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::SCHEDULE_FIRST);
    assert!(!blocking(d));
    let out = d.refresh_guard(monday + 9 * 3600 + 5);
    assert!(blocking(d));
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::ScheduleStarted(x) if x == "Focus")));
    d.refresh_guard(monday + 10 * 3600);
    assert!(!blocking(d), "ends on time");
}

#[test]
fn budgets_block_after_the_daily_minutes() {
    let mut r = rig();
    let d = &mut r.d;
    let t = 1_797_364_800;
    set(d, t, |s| {
        s.budgets = vec![hush_core::schedule::Budget { name: "YouTube".into(), domains: vec!["youtube.com".into()], minutes: 3 }]
    });
    let mut out = Vec::new();
    for m in 0..4u64 {
        d.handle_ext(
            ExtToDaemon::Flow { info: flow(10 + m, "rr1.googlevideo.com", 443), outcome: FlowOutcome::Silent(Action::Allow) },
            t + m * 60,
        );
        d.handle_ext(ExtToDaemon::Stats { flow_id: 10 + m, bytes_in: 1_000_000, bytes_out: 0 }, t + m * 60 + 1);
        out.extend(d.tick(t + m * 60 + 2));
    }
    out.extend(d.check_usage(t + 300));
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::Budget { used: 3, limit: 3, .. })), "{:?}", notices(&out));
    assert!(d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::BUDGET_FIRST));
    let Response::BudgetUsage(u) = d.handle_request(Request::BudgetUsage, t + 301).0 else { panic!() };
    assert_eq!(u, vec![("YouTube".to_owned(), 4, 3)]);
}

#[test]
fn lookalikes_notify_as_threats() {
    let mut r = rig();
    let d = &mut r.d;
    let rec = |name: &str, blocked: Option<&str>| hush_ipc::DnsRecord {
        ts: 1,
        app: Some("Safari".into()),
        name: name.into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        answers: vec![],
        resolver: "x".into(),
        millis: 1,
        blocked: blocked.map(str::to_owned),
    };
    let n = notices(&d.handle_ext(ExtToDaemon::Dns(rec("xn--pypal-4ve.com", Some("lookalike:paypal.com"))), 1));
    assert!(
        matches!(&n[..], [hush_ipc::Notice::Lookalike { imitates, blocked: true, name, .. }] if imitates == "paypal.com" && name == "pаypal.com"),
        "{n:?}"
    );
    // With blocking off, a lookalike is still reported.
    set(d, 2, |s| s.dns.block_lookalikes = false);
    let n = notices(&d.handle_ext(ExtToDaemon::Dns(rec("paypa1.com", None)), 3));
    assert!(matches!(&n[..], [hush_ipc::Notice::Lookalike { blocked: false, .. }]));
    assert!(notices(&d.handle_ext(ExtToDaemon::Dns(rec("www.paypal.com", None)), 4)).is_empty());
}

#[test]
fn lockdown_is_a_builtin_rule() {
    let mut r = rig();
    let d = &mut r.d;
    set(d, 1, |s| s.lockdown = true);
    assert!(d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::LOCK_DENY && r.priority == hush_core::Priority::High));
    set(d, 2, |s| s.lockdown = false);
    assert!(!d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::LOCK_DENY));
}

#[test]
fn sign_in_pages_pause_the_kill_switch_until_signed_in() {
    let mut r = rig();
    let d = &mut r.d;
    set(d, 100, |s| s.kill_switch = hush_core::KillSwitch::Always);
    assert!(d.applied.2, "kill switch active: no VPN");
    let captive = hush_dns::probe::NetworkCheck { captive: true, ..Default::default() };
    let n = notices(&d.network_checked(captive.clone(), 200));
    assert!(n.iter().any(|x| matches!(x, hush_ipc::Notice::CaptivePortal { paused_kill_switch: true, .. })), "{n:?}");
    assert!(!d.applied.2, "paused for the sign-in page");
    assert_eq!(d.net_check_due, Some(230), "checked again soon");
    d.network_checked(hush_dns::probe::NetworkCheck { verified: 3, ..Default::default() }, 260);
    assert!(d.applied.2, "back on once signed in");
    assert_eq!(d.settings().kill_switch_paused_until, None);
}

#[test]
fn interception_is_reported_once_a_day() {
    let mut r = rig();
    let d = &mut r.d;
    d.ssid = Some("Hotel".into());
    let bad = hush_dns::probe::NetworkCheck {
        intercepted: vec![("www.apple.com".into(), "UnknownIssuer".into()), ("www.google.com".into(), "UnknownIssuer".into())],
        verified: 1,
        ..Default::default()
    };
    let n = notices(&d.network_checked(bad.clone(), 10));
    assert!(matches!(&n[..], [hush_ipc::Notice::Interception { network, .. }] if network == "Hotel"));
    let Response::Status(st) = d.handle_request(Request::Status, 11).0 else { panic!() };
    assert!(st.guard.intercepted);
    assert!(notices(&d.network_checked(bad, 20)).is_empty());
}

#[test]
fn hotspots_pause_background_downloads() {
    let mut r = rig();
    let d = &mut r.d;
    d.network.local_networks = vec!["172.20.10.0/28".parse().unwrap()];
    let out = d.refresh_guard(10);
    assert!(notices(&out).iter().any(|n| matches!(n, hush_ipc::Notice::Metered { active: true, .. })));
    assert!(d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::METERED_APPLE));
    d.network.local_networks = vec!["192.168.1.0/24".parse().unwrap()];
    d.refresh_guard(20);
    assert!(!d.rule_set().rules.iter().any(|r| r.id.0 == crate::guard::ids::METERED_APPLE));
    assert!(d.app_groups.iter().any(|g| g.group.id == crate::guard::BACKGROUND_APPS_GROUP));
}
