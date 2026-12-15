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
    let platform = Platform { boot_time: 1, process_alive: Box::new(|_| true), network: Box::new(NetworkContext::default) };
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
    let platform = Platform { boot_time: 1, process_alive: Box::new(|_| true), network: Box::new(NetworkContext::default) };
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
