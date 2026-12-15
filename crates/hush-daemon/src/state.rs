//! The daemon's state machine.
//!
//! Inputs: requests from clients, messages from the extension, timer ticks and
//! results of background downloads. Outputs: responses and [`Effect`]s, which
//! the runtime carries out. Nothing here touches sockets or the network, so
//! all of it is unit-tested.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use hush_blocklists::Parsed;
use hush_core::net::{IpNet, NetworkContext};
use hush_core::{
    Action, AppGroup, Blocklist, BlocklistInfo, Connection, Direction, DirectionMatch, Engine, FilterMode, GroupSource, Lifetime, ListId,
    Matched, NetworkTrigger, PortRange, ProcessIdentity, ProcessKey, ProcessMatcher, Profile, ProfileId, RemoteMatcher, Rule, RuleGroup,
    RuleGroupId, RuleGroupInfo, RuleId, RuleMeta, RuleOrigin, RuleRecord, RuleSet, Settings, UnixTime, lsrules, reference, tidy,
};
use hush_geoip::GeoLookup;
use hush_ipc::ext::{BlobKind, DaemonToExt, ExtToDaemon, FlowInfo, FlowOutcome, chunks};
use hush_ipc::{
    Alert, AlertAnswer, AppGroupInfo, AppInfo, ConnectionEvent, ConnectionQuery, DecidedBy, Duration, Event, ExtensionState, NetworkInfo,
    ProcessScope, RemoteScope, Request, ResolverMetrics, Response, RuleMatch, Status, Verdict,
};
use hush_store::{Store, TrafficDelta};

use crate::names::app_name;

/// Something the runtime must do.
#[derive(Debug)]
pub enum Effect {
    /// Send to the extension (dropped if it is not connected).
    ToExt(DaemonToExt),
    /// Push to subscribed clients.
    Event(Event),
    /// Download a blocklist, then call [`Daemon::list_refreshed`].
    RefreshList(BlocklistInfo),
    /// Download a subscribed rule group, then call [`Daemon::group_refreshed`].
    RefreshGroup(RuleGroupInfo),
    /// Compute the networks of these countries, then call [`Daemon::countries_built`].
    BuildCountries(Vec<String>),
    /// Scan startup items, then call [`Daemon::startup_scanned`].
    ScanStartup,
    /// List programs accepting connections, then call [`Daemon::listening_scanned`].
    ScanPorts,
    /// Probe these local networks for devices, then call [`Daemon::devices_scanned`].
    SweepDevices(Vec<IpNet>),
    /// Check the network for a sign-in page and HTTPS interception, then call [`Daemon::network_checked`].
    CheckNetwork,
}

/// OS facts the daemon needs, injectable for tests.
pub struct Platform {
    /// Current boot time.
    pub boot_time: u64,
    /// Whether a PID is running.
    pub process_alive: Box<dyn Fn(u32) -> bool + Send>,
    /// Current resolvers and attached networks.
    pub network: Box<dyn Fn() -> NetworkContext + Send>,
    /// Seconds east of UTC for local time (for "today" in data limits).
    pub utc_offset: i64,
}

/// One undoable rule change: the rules' previous versions (None: did not exist).
#[derive(Debug, Clone)]
struct UndoStep {
    label: String,
    before: Vec<(RuleId, Option<RuleRecord>)>,
}

/// Most undo steps kept.
const MAX_UNDO: usize = 50;
/// Daily backups kept.
const MAX_BACKUPS: usize = 14;

#[derive(Debug)]
struct Flow {
    row: i64,
    app_id: i64,
    remote_id: i64,
    info: FlowInfo,
    event: ConnectionEvent,
    rule: Option<RuleId>,
}

#[derive(Debug)]
struct AlertEntry {
    alert: Alert,
    flows: Vec<u64>,
    key: String,
    app: ProcessIdentity,
    helper: Option<ProcessIdentity>,
}

/// Most review items kept.
pub const MAX_REVIEW: usize = 1000;

/// The daemon.
pub struct Daemon {
    store: Store,
    settings: Settings,
    rules: Vec<RuleRecord>,
    rule_groups: Vec<RuleGroupInfo>,
    app_groups: Vec<AppGroupInfo>,
    profiles: Vec<Profile>,
    lists: Vec<BlocklistInfo>,
    list_data: HashMap<ListId, (u64, Parsed)>,
    list_versions_sent: HashMap<ListId, u64>,
    list_version_counter: u64,
    refreshing: HashSet<String>,
    lists_dir: PathBuf,
    geo: Box<dyn GeoLookup>,
    platform: Platform,
    network: NetworkContext,
    generation: u64,
    engine: Engine,
    flows: HashMap<u64, Flow>,
    alerts: BTreeMap<u64, AlertEntry>,
    next_alert: u64,
    hits: HashMap<RuleId, (u64, u64)>,
    traffic: HashMap<(i64, i64), TrafficDelta>,
    dirty: HashSet<u64>,
    ext_connected: bool,
    app_clients: usize,
    started: UnixTime,
    resolver_metrics: Vec<ResolverMetrics>,
    counters: BTreeMap<String, u64>,
    last_rollup: UnixTime,
    last_retention: UnixTime,
    last_slow_tick: UnixTime,
    locked: bool,
    ssid: Option<String>,
    applied: (FilterMode, Option<crate::guard::Temporary>, bool),
    undo: Vec<UndoStep>,
    backups_dir: PathBuf,
    last_backup_day: u64,
    last_usage_check: UnixTime,
    /// Notices already sent, by key, to avoid repeats.
    noticed: HashMap<String, UnixTime>,
    learned: usize,
    browser_visits: HashMap<String, (String, UnixTime)>,
    startup: Option<Vec<hush_ipc::StartupItem>>,
    listening: Vec<hush_ipc::ListeningPort>,
    scans: crate::watch::ScanDetector,
    sensors_active: std::collections::BTreeSet<(String, String)>,
    locked_since: Option<UnixTime>,
    away_summary: Option<hush_ipc::AwaySummary>,
    devices_gateway: Option<String>,
    active_schedules: Vec<usize>,
    budget_exhausted: Vec<usize>,
    budget_usage: Vec<(String, u32, u32)>,
    last_scans: (UnixTime, UnixTime, UnixTime),
    metered: bool,
    net_check: Option<hush_dns::probe::NetworkCheck>,
    net_check_due: Option<UnixTime>,
    auto_paused: bool,
}

fn verdict_of(outcome: &FlowOutcome) -> (Verdict, DecidedBy) {
    let by = |m: &Matched| match m {
        Matched::Rule(r) => DecidedBy::Rule(*r),
        Matched::Blocklist(l) => DecidedBy::Blocklist(*l),
    };
    match outcome {
        FlowOutcome::Allowed(m) => (Verdict::Allowed, by(m)),
        FlowOutcome::Denied(m) => (Verdict::Denied, by(m)),
        FlowOutcome::Silent(a) => (if *a == Action::Allow { Verdict::Allowed } else { Verdict::Denied }, DecidedBy::SilentMode),
        FlowOutcome::Paused => (Verdict::Pending, DecidedBy::Pending),
        FlowOutcome::Fallback(a) => (if *a == Action::Allow { Verdict::Allowed } else { Verdict::Denied }, DecidedBy::Fallback),
    }
}

fn app_info(p: &hush_ipc::ext::FlowProcess) -> AppInfo {
    AppInfo {
        name: app_name(&p.identity.path),
        path: p.identity.path.to_string(),
        code_id: p.identity.code_id.clone(),
        pid: p.pid,
        uid: p.identity.uid,
        is_system: p.identity.is_system,
    }
}

fn identity_of(a: &AppInfo) -> ProcessIdentity {
    ProcessIdentity { path: a.path.clone().into(), code_id: a.code_id.clone(), uid: a.uid, is_system: a.is_system }
}

fn key_of(p: &ProcessIdentity) -> ProcessKey {
    match &p.code_id {
        Some(c) => ProcessKey::Code(c.clone()),
        None => ProcessKey::Path(p.path.clone()),
    }
}

fn alert_key(e: &ConnectionEvent, app: &ProcessIdentity) -> String {
    let who = match &app.code_id {
        Some(c) => format!("{}/{}", c.team.as_deref().unwrap_or("apple"), c.signing_id),
        None => app.path.to_string(),
    };
    let port = if e.direction == Direction::Outgoing { e.remote_port } else { e.local_port };
    let remote = e.hostname.clone().unwrap_or_else(|| e.remote_ip.to_string());
    format!("{who}|{remote}|{port}|{}|{:?}", e.protocol, e.direction)
}

/// Rule IDs at or above this are built in (not stored, not editable).
pub const BUILTIN_RULE_IDS: u64 = hush_core::builtin::FIRST;

/// While bypass protection is on: no app may reach DNS over TLS or QUIC
/// (port 853) or public resolvers over HTTPS.
pub fn bypass_rules(dns: &hush_core::DnsSettings) -> Vec<Rule> {
    if !dns.block_bypass {
        return Vec::new();
    }
    let resolvers: Vec<IpNet> = hush_dns::policy::PUBLIC_RESOLVERS.iter().filter_map(|a| a.parse().ok()).collect();
    let mut dot = Rule::new(crate::guard::ids::BYPASS_DOT, Action::Deny, RemoteMatcher::Any);
    dot.ports = PortRange::single(853);
    let mut doh = Rule::new(crate::guard::ids::BYPASS_DOH, Action::Deny, RemoteMatcher::Addresses(resolvers));
    doh.ports = PortRange::single(443);
    vec![dot, doh]
}

/// Plain-text protocols blocked by "Block unencrypted connections".
pub const PLAINTEXT_PORTS: [(u16, &str); 5] = [(80, "HTTP"), (21, "FTP"), (23, "Telnet"), (110, "POP3"), (143, "IMAP")];

/// While the unencrypted-traffic block is on: plain-text protocols are denied
/// to the internet. Local devices (printers, routers) and Apple's captive
/// portal check stay reachable.
pub fn plaintext_rules(settings: &Settings) -> Vec<Rule> {
    if !settings.block_unencrypted {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, (port, _)) in PLAINTEXT_PORTS.iter().enumerate() {
        let base = crate::guard::ids::PLAINTEXT_FIRST - 2 * i as u64;
        let mut deny = Rule::new(base, Action::Deny, RemoteMatcher::Any);
        deny.ports = PortRange::single(*port);
        let mut local = Rule::new(base - 1, Action::Allow, RemoteMatcher::LocalNetwork);
        local.ports = PortRange::single(*port);
        out.push(deny);
        out.push(local);
    }
    let mut captive =
        Rule::new(crate::guard::ids::PLAINTEXT_FIRST - 20, Action::Allow, RemoteMatcher::Hosts(vec!["captive.apple.com".into()]));
    captive.ports = PortRange::single(80);
    out.push(captive);
    out
}

/// Built-in rules, plus allow rules that mirror every built-in deny for each
/// trusted app: same server and port, but a specific program, so they win by
/// precedence (step 5) without opening anything else. The kill switch has its
/// own exemptions (it is high priority).
pub fn builtin_rules(settings: &Settings, kill_switch: bool) -> Vec<Rule> {
    let mut rules = bypass_rules(&settings.dns);
    rules.extend(plaintext_rules(settings));
    let denies: Vec<Rule> = rules.iter().filter(|r| r.action == Action::Deny).cloned().collect();
    rules.extend(crate::guard::kill_switch_rules(settings, kill_switch));
    rules.extend(crate::guard::quiet_rules(settings));
    let mut next = crate::guard::ids::TRUSTED_FIRST;
    for app in &settings.dns.trusted_apps {
        for d in &denies {
            if next < crate::guard::ids::TRUSTED_LAST {
                break;
            }
            let mut allow = d.clone();
            allow.id = hush_core::RuleId(next);
            next -= 1;
            allow.action = Action::Allow;
            allow.process = ProcessMatcher::Key(app.clone());
            rules.push(allow);
        }
    }
    rules
}

/// Whether a request changes state (and so needs admin rights).
pub fn is_mutating(r: &Request) -> bool {
    !matches!(
        r,
        Request::Status
            | Request::Metrics
            | Request::Subscribe
            | Request::GetSettings
            | Request::ListRules
            | Request::ListRuleGroups
            | Request::ListAppGroups
            | Request::ListProfiles
            | Request::ListBlocklists
            | Request::ListAlerts
            | Request::QueryConnections(_)
            | Request::QueryTraffic(_)
            | Request::QueryDns(_)
            | Request::Inspect(_)
            | Request::TidyUp
            | Request::ExportRules(_)
            | Request::Backup
            | Request::Explain(_)
            | Request::DnsStats(_)
            | Request::ListBackups
            | Request::AppReport(_)
            | Request::BrowserVisits(_)
            | Request::StartupItems
            | Request::ListeningPorts
            | Request::Devices
            | Request::SensorLog(_)
            | Request::AppTrackers { .. }
            | Request::BudgetUsage
            | Request::AwaySummary
    )
}

impl Daemon {
    /// Loads state from the store and prepares the first rule set.
    pub fn new(store: Store, lists_dir: PathBuf, geo: Box<dyn GeoLookup>, platform: Platform, now: UnixTime) -> Result<Self, String> {
        let e = |x: hush_store::StoreError| x.to_string();
        hush_store::ensure_builtin_groups(&store).map_err(e)?;
        // Add catalog lists this install does not have yet, and fill in categories.
        let existing = store.blocklists().map_err(e)?;
        for mut l in hush_blocklists::catalog() {
            match existing.iter().find(|x| x.url.is_some() && x.url == l.url) {
                None => store.put_blocklist(&mut l).map_err(e)?,
                Some(x) if x.category.is_empty() => {
                    let mut x = x.clone();
                    x.category = l.category.clone();
                    store.put_blocklist(&mut x).map_err(e)?;
                }
                Some(_) => {}
            }
        }
        store.close_all_connections().map_err(e)?;
        let network = (platform.network)();
        let backups_dir = lists_dir.with_file_name("backups");
        let mut d = Daemon {
            settings: store.settings().map_err(e)?,
            rules: store.rules().map_err(e)?,
            rule_groups: store.rule_groups().map_err(e)?,
            app_groups: store.app_groups().map_err(e)?,
            profiles: store.profiles().map_err(e)?,
            lists: store.blocklists().map_err(e)?,
            store,
            list_data: HashMap::new(),
            list_versions_sent: HashMap::new(),
            list_version_counter: 0,
            refreshing: HashSet::new(),
            lists_dir,
            geo,
            platform,
            network,
            generation: 0,
            engine: Engine::build(&RuleSet::default()).map_err(|x| x.to_string())?.0,
            flows: HashMap::new(),
            alerts: BTreeMap::new(),
            next_alert: 1,
            hits: HashMap::new(),
            traffic: HashMap::new(),
            dirty: HashSet::new(),
            ext_connected: false,
            app_clients: 0,
            started: now,
            resolver_metrics: Vec::new(),
            counters: BTreeMap::new(),
            last_rollup: now,
            last_retention: 0,
            last_slow_tick: 0,
            locked: false,
            ssid: None,
            applied: (FilterMode::Alert, None, false),
            undo: Vec::new(),
            backups_dir,
            last_backup_day: now / 86_400,
            last_usage_check: now,
            noticed: HashMap::new(),
            learned: 0,
            browser_visits: HashMap::new(),
            startup: None,
            listening: Vec::new(),
            scans: crate::watch::ScanDetector::default(),
            sensors_active: std::collections::BTreeSet::new(),
            locked_since: None,
            away_summary: None,
            devices_gateway: None,
            active_schedules: Vec::new(),
            budget_exhausted: Vec::new(),
            budget_usage: Vec::new(),
            last_scans: (0, 0, 0),
            metered: false,
            net_check: None,
            net_check_due: Some(now + 20),
            auto_paused: false,
        };
        for info in d.lists.clone() {
            if let Some(parsed) = hush_blocklists::load(&d.lists_dir, &info) {
                d.list_version_counter += 1;
                d.list_data.insert(info.id, (d.list_version_counter, parsed));
            }
        }
        d.expire_rules(now);
        let sit = d.situation(now);
        let (mode, temp) = crate::guard::effective_mode(&d.settings, &sit);
        d.applied = (mode, temp, crate::guard::kill_switch_active(&d.settings, &sit));
        d.rebuild_engine();
        Ok(d)
    }

    fn count(&mut self, name: &str) {
        *self.counters.entry(name.to_owned()).or_default() += 1;
    }

    // ---------- rule set ----------

    fn rule_alive(&self, r: &RuleRecord, now: UnixTime) -> bool {
        match r.meta.lifetime {
            Lifetime::Forever => true,
            Lifetime::Until(t) => now < t,
            Lifetime::UntilQuit { pid, .. } => (self.platform.process_alive)(pid),
            Lifetime::UntilRestart { boot } => boot == self.platform.boot_time,
        }
    }

    /// Removes rules whose lifetime is over; true if any were removed.
    fn expire_rules(&mut self, now: UnixTime) -> bool {
        let dead: Vec<RuleId> = self.rules.iter().filter(|r| !self.rule_alive(r, now)).map(|r| r.rule.id).collect();
        if dead.is_empty() {
            return false;
        }
        if let Err(e) = self.store.delete_rules(&dead) {
            tracing::error!(%e, "could not delete expired rules");
        }
        self.rules.retain(|r| !dead.contains(&r.rule.id));
        true
    }

    /// The rule set the extension enforces. Blocklists carry no entries.
    fn rule_set(&self) -> RuleSet {
        let mut rules: Vec<Rule> = self.rules.iter().map(|r| r.rule.clone()).collect();
        rules.extend(builtin_rules(&self.settings, self.applied.2));
        rules.extend(crate::guard::lockdown_rules(&self.settings));
        rules.extend(crate::guard::schedule_rules(&self.settings, &self.active_schedules));
        rules.extend(crate::guard::budget_rules(&self.settings, &self.budget_exhausted));
        rules.extend(crate::guard::metered_rules(self.metered));
        let scheduled = crate::guard::schedule_categories(&self.settings, &self.active_schedules);
        RuleSet {
            rules,
            rule_groups: self.rule_groups.iter().map(|g| RuleGroup { id: g.id, enabled: g.enabled }).collect(),
            app_groups: self.app_groups.iter().map(|g| g.group.clone()).collect(),
            blocklists: self
                .lists
                .iter()
                .filter(|l| l.enabled || scheduled.contains(&l.category))
                .map(|l| Blocklist { id: l.id, enabled: true, ..Blocklist::default() })
                .collect(),
            network: self.network.clone(),
            profile: self.settings.profile,
        }
    }

    /// The rule set with list entries, for the inspector.
    fn full_rule_set(&self) -> RuleSet {
        let mut set = self.rule_set();
        for b in &mut set.blocklists {
            if let Some((_, p)) = self.list_data.get(&b.id) {
                b.hosts.clone_from(&p.hosts);
                b.domains.clone_from(&p.domains);
                b.networks.clone_from(&p.networks);
            }
        }
        set
    }

    /// The daemon's own engine has rules but no list entries: it is only used
    /// to settle pending alerts after a new rule, and paused flows never match a list.
    fn rebuild_engine(&mut self) {
        match Engine::build(&self.rule_set()) {
            Ok((engine, _)) => self.engine = engine,
            Err(e) => tracing::error!(%e, "engine build failed"),
        }
    }

    /// Rebuilds and sends the rule set (and changed lists) to the extension.
    fn publish(&mut self) -> Vec<Effect> {
        self.generation += 1;
        self.rebuild_engine();
        let mut out = vec![Effect::Event(Event::RulesChanged)];
        if !self.ext_connected {
            return out;
        }
        for l in self.lists.iter().filter(|l| l.enabled) {
            if let Some((version, parsed)) = self.list_data.get(&l.id)
                && self.list_versions_sent.get(&l.id) != Some(version)
            {
                let list = parsed.clone().into_blocklist(l.id, true);
                match chunks(&list, BlobKind::List { id: l.id, version: *version }) {
                    Ok(c) => {
                        out.extend(c.into_iter().map(Effect::ToExt));
                        self.list_versions_sent.insert(l.id, *version);
                    }
                    Err(e) => tracing::error!(%e, "could not encode blocklist"),
                }
            }
        }
        match chunks(&self.rule_set(), BlobKind::RuleSet { generation: self.generation }) {
            Ok(c) => out.extend(c.into_iter().map(Effect::ToExt)),
            Err(e) => tracing::error!(%e, "could not encode rule set"),
        }
        out
    }

    /// The moment, as the guard sees it.
    fn situation(&self, now: UnixTime) -> crate::guard::Situation {
        crate::guard::Situation { now, locked: self.locked, ssid: self.ssid.clone(), tunnel: self.network.tunnel.clone() }
    }

    /// Re-evaluates temporary modes and the kill switch; sends what changed.
    fn refresh_guard(&mut self, now: UnixTime) -> Vec<Effect> {
        let sit = self.situation(now);
        let (mode, temp) = crate::guard::effective_mode(&self.settings, &sit);
        let kill = crate::guard::kill_switch_active(&self.settings, &sit);
        let before = self.applied;
        let mut out = Vec::new();
        // Metered networks pause background downloads.
        let metered = crate::guard::metered_network(&self.settings, &sit, &self.network.local_networks);
        if metered != self.metered {
            self.metered = metered;
            out.extend(self.publish());
            let network = self.ssid.clone().unwrap_or_else(|| "this network".into());
            out.extend(self.notice_once(
                &format!("metered:{metered}:{network}"),
                now,
                600,
                hush_ipc::Notice::Metered { active: metered, network },
            ));
        }
        // Schedules starting or ending change the built-in rules.
        let active = crate::guard::active_schedules(&self.settings, now, self.platform.utc_offset);
        if active != self.active_schedules {
            let started: Vec<String> = active
                .iter()
                .filter(|i| !self.active_schedules.contains(i))
                .filter_map(|i| self.settings.schedules.get(*i).map(|x| x.name.clone()))
                .collect();
            for name in started {
                out.extend(self.notice_once(&format!("schedule:{name}:{now}"), now, 60, hush_ipc::Notice::ScheduleStarted(name)));
            }
            self.active_schedules = active;
            out.extend(self.publish());
        }
        if (mode, temp, kill) == before {
            return out;
        }
        // A temporary mode that just ended.
        if let Some(old) = before.1
            && temp != Some(old)
            && old != crate::guard::Temporary::Away
        {
            let (field, name) = match old {
                crate::guard::Temporary::Snooze => (&mut self.settings.snooze_until, "Snooze"),
                _ => (&mut self.settings.learning_until, "Learning"),
            };
            if field.is_some_and(|t| t <= now) {
                *field = None;
                if let Err(e) = self.store.put_settings(&self.settings) {
                    tracing::warn!(%e, "could not save settings");
                }
            }
            let recorded = if name == "Learning" { std::mem::take(&mut self.learned) } else { 0 };
            out.push(Effect::Event(Event::Notice(Box::new(hush_ipc::Notice::TemporaryModeEnded { mode: name.into(), recorded }))));
        }
        self.applied = (mode, temp, kill);
        out.extend(self.config_effects());
        out.extend(self.settle_pending_for_mode(now));
        if kill != before.2 {
            out.extend(self.publish());
            out.push(Effect::Event(Event::Notice(Box::new(hush_ipc::Notice::KillSwitch { active: kill }))));
        }
        out
    }

    fn config_effects(&self) -> Vec<Effect> {
        vec![
            Effect::ToExt(DaemonToExt::Config { mode: self.applied.0, fail_open: self.settings.fail_open }),
            Effect::ToExt(DaemonToExt::Dns(self.settings.dns.clone())),
            Effect::Event(Event::Status(Box::new(self.status()))),
            // Pages that show settings reload on this.
            Effect::Event(Event::RulesChanged),
        ]
    }

    // ---------- connections from the extension ----------

    /// The extension connected: send everything.
    pub fn extension_connected(&mut self) -> Vec<Effect> {
        self.ext_connected = true;
        self.list_versions_sent.clear();
        let mut out = self.config_effects();
        out.extend(self.publish());
        out
    }

    /// The extension went away. Its paused flows are settled by its own fallback.
    pub fn extension_disconnected(&mut self) -> Vec<Effect> {
        self.ext_connected = false;
        vec![Effect::Event(Event::Status(Box::new(self.status())))]
    }

    /// Number of connected app windows that can answer alerts.
    pub fn set_app_clients(&mut self, n: usize) {
        self.app_clients = n;
    }

    /// Handles a message from the extension.
    pub fn handle_ext(&mut self, msg: ExtToDaemon, now: UnixTime) -> Vec<Effect> {
        match msg {
            ExtToDaemon::Flow { info, outcome } => self.new_flow(info, outcome, now),
            ExtToDaemon::Stats { flow_id, bytes_in, bytes_out } => {
                self.update_bytes(flow_id, bytes_in, bytes_out, now);
                Vec::new()
            }
            ExtToDaemon::Closed { flow_id, bytes_in, bytes_out } => self.flow_closed(flow_id, bytes_in, bytes_out, now),
            ExtToDaemon::PauseEnded { flow_id, action } => {
                let mut out = self.settle_flow(flow_id, action, DecidedBy::Fallback, now);
                out.extend(self.detach_flow_from_alerts(flow_id));
                out
            }
            ExtToDaemon::Dns(mut record) => {
                record.blocked = record.blocked.map(|b| self.block_reason(&b));
                if let Err(e) = self.store.insert_dns(&record) {
                    tracing::warn!(%e, "dns log write failed");
                }
                let mut out = Vec::new();
                // Lookalike sites are threats, reported as such.
                let lookalike = match record.blocked.as_deref().and_then(|r| r.strip_prefix("Lookalike of ")) {
                    Some(brand) => Some((brand.to_owned(), true)),
                    None if record.blocked.is_none() && !self.settings.dns.block_lookalikes => {
                        hush_core::lookalike::imitates(&record.name).map(|b| (b.to_owned(), false))
                    }
                    None => None,
                };
                if let Some((imitates, blocked)) = lookalike {
                    let name = hush_core::lookalike::display_form(record.name.trim_end_matches('.'));
                    out.extend(self.notice_once(
                        &format!("lookalike:{name}"),
                        now,
                        3600,
                        hush_ipc::Notice::Lookalike { name, imitates, app: record.app.clone(), blocked },
                    ));
                }
                // Tell the user about sites blocked for a reason they chose,
                // not about every ad or tracker (that would be constant).
                if let Some(reason) = record.blocked.clone().filter(|r| !r.starts_with("Lookalike of "))
                    && !extra::TRACKER_CATEGORIES.contains(&reason.as_str())
                    && !matches!(reason.as_str(), "SafeSearch" | "YouTube Restricted Mode" | "Bypass protection")
                {
                    let site = hush_core::name::registrable_domain(record.name.trim_end_matches('.'));
                    out.extend(self.notice_once(
                        &format!("blocked:{site}"),
                        now,
                        600,
                        hush_ipc::Notice::Blocked { app: record.app.clone(), name: site, reason },
                    ));
                }
                out.push(Effect::Event(Event::Dns(Box::new(record))));
                out
            }
            ExtToDaemon::ResolverMetrics(m) => {
                self.resolver_metrics = m;
                Vec::new()
            }
        }
    }

    /// Turns "rule:12" / "list:3" from the extension into words for the DNS log.
    fn block_reason(&self, raw: &str) -> String {
        match raw.split_once(':') {
            Some(("rule", id)) => format!("Rule {id}"),
            Some(("lookalike", brand)) => format!("Lookalike of {brand}"),
            Some(("list", id)) => id
                .parse::<u32>()
                .ok()
                .and_then(|id| self.lists.iter().find(|l| l.id.0 == id))
                .map(|l| if l.category.is_empty() { l.name.clone() } else { l.category.clone() })
                .unwrap_or_else(|| "Blocklist".into()),
            _ => raw.to_owned(),
        }
    }

    fn new_flow(&mut self, info: FlowInfo, outcome: FlowOutcome, now: UnixTime) -> Vec<Effect> {
        self.count("flows");
        let (verdict, mut decided_by) = verdict_of(&outcome);
        if matches!(outcome, FlowOutcome::Silent(_)) {
            decided_by = match self.applied.1 {
                Some(crate::guard::Temporary::Snooze) => DecidedBy::Snooze,
                Some(crate::guard::Temporary::Learning) => {
                    self.learned += 1;
                    DecidedBy::Learning
                }
                Some(crate::guard::Temporary::Away) => DecidedBy::Away,
                None => decided_by,
            };
        }
        let site = info
            .hostname
            .as_deref()
            .and_then(|h| self.browser_visits.get(&h.to_ascii_lowercase()))
            .filter(|(_, t)| now.saturating_sub(*t) < 60)
            .map(|(s, _)| s.clone());
        let event = ConnectionEvent {
            id: 0,
            ts: if info.ts == 0 { now } else { info.ts },
            app: app_info(&info.app),
            helper: info.helper.as_ref().map(app_info),
            direction: info.direction,
            protocol: info.protocol,
            remote_ip: info.remote.ip(),
            remote_port: info.remote.port(),
            local_port: info.local.map_or(0, |l| l.port()),
            hostname: info.hostname.clone(),
            hostname_source: info.hostname_source,
            verdict,
            decided_by,
            bytes_in: 0,
            bytes_out: 0,
            open: true,
            location: self.geo.lookup(info.remote.ip()),
            site,
        };
        let ids = self.store.app_id_first(&event.app, now).and_then(|(a, first)| {
            let r = self.store.remote_id(event.hostname.as_deref(), event.remote_ip, &event.location)?;
            let row = self.store.insert_connection(&event, a, r)?;
            Ok((a, r, row, first))
        });
        let (app_id, remote_id, row, first) = match ids {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(%e, "connection log write failed");
                (0, 0, 0, false)
            }
        };
        let mut event = event;
        event.id = u64::try_from(row).unwrap_or(0);
        let rule = match decided_by {
            DecidedBy::Rule(r) => Some(r),
            _ => None,
        };
        let mut out = Vec::new();
        if let Some(r) = rule {
            let e = self.hits.entry(r).or_default();
            e.0 += 1;
            e.1 = now;
            if self.settings.sounds
                && let Some(t) = self.rules.iter().find(|x| x.rule.id == r).and_then(|x| x.meta.sound).filter(|t| !t.scales_with_volume())
            {
                out.push(Effect::Event(Event::Sound { tone: t, bytes: 0 }));
            }
        }
        if verdict == Verdict::Denied
            && self.settings.sounds
            && let Some(t) = self.settings.deny_tone
        {
            out.push(Effect::Event(Event::Sound { tone: t, bytes: 0 }));
        }
        let delta = self.traffic.entry((app_id, remote_id)).or_default();
        match verdict {
            Verdict::Allowed => delta.allowed += 1,
            Verdict::Denied => delta.denied += 1,
            Verdict::Pending => {}
        }
        let flow_id = info.flow_id;
        let app = info.app.identity.clone();
        let helper = info.helper.as_ref().map(|h| h.identity.clone());
        if event.direction == Direction::Incoming {
            out.extend(self.incoming_attempt(event.remote_ip, event.local_port, now));
        }
        if first && event.direction == Direction::Outgoing {
            let server = event.hostname.clone().unwrap_or_else(|| event.remote_ip.to_string());
            out.push(Effect::Event(Event::Notice(Box::new(hush_ipc::Notice::FirstConnection { app: event.app.clone(), server }))));
        }
        out.push(Effect::Event(Event::Connection(Box::new(event.clone()))));
        self.flows.insert(flow_id, Flow { row, app_id, remote_id, info, event: event.clone(), rule });
        // Smart alerts: a server of a site this app is already allowed to use.
        let smart = matches!(outcome, FlowOutcome::Paused) && self.settings.smart_alerts && event.direction == Direction::Outgoing;
        if let Some(r) =
            smart.then(|| event.hostname.as_deref().and_then(|h| crate::guard::smart_match(&self.rules, &app, h, now))).flatten()
        {
            let _ = r;
            out.extend(self.settle_flow(flow_id, Action::Allow, DecidedBy::Smart, now));
            let event = self.flows.get(&flow_id).map_or(event, |f| f.event.clone());
            out.extend(self.add_alert(flow_id, event, app, helper, false, now));
            self.count("smart_allowed");
            return out;
        }
        match outcome {
            FlowOutcome::Paused => out.extend(self.add_alert(flow_id, event, app, helper, true, now)),
            FlowOutcome::Silent(_) | FlowOutcome::Fallback(_) => out.extend(self.add_alert(flow_id, event, app, helper, false, now)),
            _ => {}
        }
        out
    }

    fn add_alert(
        &mut self,
        flow_id: u64,
        event: ConnectionEvent,
        app: ProcessIdentity,
        helper: Option<ProcessIdentity>,
        pending: bool,
        now: UnixTime,
    ) -> Vec<Effect> {
        let key = alert_key(&event, &app);
        let mut out = Vec::new();
        let mut event = event;
        let pending = if pending && self.app_clients == 0 {
            // Nobody can answer: settle now, keep it for review.
            let action = if self.settings.fail_open { Action::Allow } else { Action::Deny };
            out.extend(self.settle_flow(flow_id, action, DecidedBy::Fallback, now));
            if let Some(f) = self.flows.get(&flow_id) {
                event = f.event.clone();
            }
            self.count("alerts_without_ui");
            false
        } else {
            pending
        };
        if let Some((_, entry)) = self.alerts.iter_mut().find(|(_, a)| a.key == key && a.alert.pending == pending) {
            entry.alert.attempts += 1;
            if pending {
                entry.flows.push(flow_id);
            }
            out.push(Effect::Event(Event::Alert(Box::new(entry.alert.clone()))));
            return out;
        }
        let id = self.next_alert;
        self.next_alert += 1;
        let groups = self.app_groups.iter().filter(|g| g.group.contains(&app)).map(|g| (g.group.id, g.name.clone())).collect();
        let alert = Alert { id, connection: event, attempts: 1, pending, groups };
        out.push(Effect::Event(Event::Alert(Box::new(alert.clone()))));
        self.alerts.insert(id, AlertEntry { alert, flows: if pending { vec![flow_id] } else { Vec::new() }, key, app, helper });
        // Bound the review queue.
        let reviews: Vec<u64> = self.alerts.iter().filter(|(_, a)| !a.alert.pending).map(|(id, _)| *id).collect();
        if reviews.len() > MAX_REVIEW {
            for id in &reviews[..reviews.len() - MAX_REVIEW] {
                self.alerts.remove(id);
                out.push(Effect::Event(Event::AlertClosed(*id)));
            }
        }
        out
    }

    /// Records the final verdict of a paused flow and tells the extension.
    fn settle_flow(&mut self, flow_id: u64, action: Action, by: DecidedBy, _now: UnixTime) -> Vec<Effect> {
        let mut out = vec![Effect::ToExt(DaemonToExt::Resolve { flow_id, action })];
        if let Some(f) = self.flows.get_mut(&flow_id) {
            if f.event.verdict != Verdict::Pending {
                return Vec::new();
            }
            f.event.verdict = if action == Action::Allow { Verdict::Allowed } else { Verdict::Denied };
            f.event.decided_by = by;
            let d = self.traffic.entry((f.app_id, f.remote_id)).or_default();
            if action == Action::Allow {
                d.allowed += 1
            } else {
                d.denied += 1
            }
            if let DecidedBy::Rule(r) = by {
                f.rule = Some(r);
            }
            self.dirty.insert(flow_id);
            out.push(Effect::Event(Event::Connection(Box::new(f.event.clone()))));
            let updated = f.event.clone();
            for entry in self.alerts.values_mut() {
                if entry.alert.connection.id == updated.id {
                    entry.alert.connection = updated.clone();
                }
            }
        }
        out
    }

    /// Leaving Alert mode: settles everything waiting the way the new mode
    /// would have, and keeps the alerts for review.
    fn settle_pending_for_mode(&mut self, now: UnixTime) -> Vec<Effect> {
        let action = match self.applied.0 {
            FilterMode::Alert => return Vec::new(),
            FilterMode::SilentAllow => Action::Allow,
            FilterMode::SilentDeny => Action::Deny,
        };
        let waiting: Vec<(u64, Vec<u64>)> =
            self.alerts.iter().filter(|(_, a)| a.alert.pending).map(|(id, a)| (*id, a.flows.clone())).collect();
        let mut out = Vec::new();
        for (id, flows) in waiting {
            for f in flows {
                out.extend(self.settle_flow(f, action, DecidedBy::SilentMode, now));
            }
            if let Some(entry) = self.alerts.get_mut(&id) {
                entry.alert.pending = false;
                entry.flows.clear();
                out.push(Effect::Event(Event::Alert(Box::new(entry.alert.clone()))));
            }
        }
        out
    }

    /// A flow left its alert (closed or settled without an answer).
    fn detach_flow_from_alerts(&mut self, flow_id: u64) -> Vec<Effect> {
        let mut out = Vec::new();
        for entry in self.alerts.values_mut() {
            if entry.alert.pending && entry.flows.contains(&flow_id) {
                entry.flows.retain(|f| *f != flow_id);
                if entry.flows.is_empty() {
                    // Nothing is waiting any more; keep it for review.
                    entry.alert.pending = false;
                }
                out.push(Effect::Event(Event::Alert(Box::new(entry.alert.clone()))));
            }
        }
        out
    }

    fn update_bytes(&mut self, flow_id: u64, bytes_in: u64, bytes_out: u64, _now: UnixTime) {
        let Some(f) = self.flows.get_mut(&flow_id) else { return };
        let din = bytes_in.saturating_sub(f.event.bytes_in);
        let dout = bytes_out.saturating_sub(f.event.bytes_out);
        if din == 0 && dout == 0 {
            return;
        }
        f.event.bytes_in = f.event.bytes_in.max(bytes_in);
        f.event.bytes_out = f.event.bytes_out.max(bytes_out);
        let d = self.traffic.entry((f.app_id, f.remote_id)).or_default();
        d.bytes_in += din;
        d.bytes_out += dout;
        self.dirty.insert(flow_id);
    }

    fn flow_closed(&mut self, flow_id: u64, bytes_in: u64, bytes_out: u64, now: UnixTime) -> Vec<Effect> {
        self.update_bytes(flow_id, bytes_in, bytes_out, now);
        let mut out = self.detach_flow_from_alerts(flow_id);
        let Some(mut f) = self.flows.remove(&flow_id) else { return out };
        self.dirty.remove(&flow_id);
        f.event.open = false;
        if let Err(e) = self.store.update_connection(f.row, f.event.verdict, f.event.decided_by, f.event.bytes_in, f.event.bytes_out, false)
        {
            tracing::warn!(%e, "connection update failed");
        }
        if self.settings.sounds
            && let Some(t) = f
                .rule
                .and_then(|r| self.rules.iter().find(|x| x.rule.id == r))
                .and_then(|x| x.meta.sound)
                .filter(|t| t.scales_with_volume())
        {
            out.push(Effect::Event(Event::Sound { tone: t, bytes: f.event.bytes_in + f.event.bytes_out }));
        }
        out.push(Effect::Event(Event::Connection(Box::new(f.event))));
        out
    }

    // ---------- alerts ----------

    fn rule_from_answer(&self, entry: &AlertEntry, a: &AlertAnswer, now: UnixTime) -> Result<RuleRecord, String> {
        let e = &entry.alert.connection;
        let process = match a.process {
            ProcessScope::ThisApp => ProcessMatcher::Key(key_of(&entry.app)),
            ProcessScope::Group(g) => {
                if !self.app_groups.iter().any(|x| x.group.id == g) {
                    return Err(format!("application group {} does not exist", g.0));
                }
                ProcessMatcher::Group(g)
            }
            ProcessScope::Any => ProcessMatcher::Any,
        };
        let remote = match &a.remote {
            RemoteScope::Host => match &e.hostname {
                Some(h) if e.direction == Direction::Outgoing => RemoteMatcher::Hosts(vec![h.clone()]),
                _ => RemoteMatcher::Addresses(vec![IpNet::host(e.remote_ip)]),
            },
            RemoteScope::Domain(d) => {
                let d = hush_core::name::normalize(d).map_err(|x| x.to_string())?;
                match &e.hostname {
                    Some(h) if hush_core::name::in_domain(h, &d) => RemoteMatcher::Domains(vec![d]),
                    _ => return Err(format!("{d} does not contain the connection's host")),
                }
            }
            RemoteScope::Address => RemoteMatcher::Addresses(vec![IpNet::host(e.remote_ip)]),
            RemoteScope::Any => RemoteMatcher::Any,
        };
        let port = if e.direction == Direction::Outgoing { e.remote_port } else { e.local_port };
        let (lifetime, expires_at) = match a.duration {
            Duration::Once => return Err("a one-time answer does not create a rule".into()),
            Duration::Forever => (Lifetime::Forever, None),
            Duration::UntilQuit => (Lifetime::UntilQuit { pid: e.app.pid, started: e.ts }, None),
            Duration::UntilRestart => (Lifetime::UntilRestart { boot: self.platform.boot_time }, None),
            Duration::Minutes(m) => {
                let t = now + u64::from(m.max(1)) * 60;
                (Lifetime::Until(t), Some(t))
            }
        };
        let mut rule = Rule::new(0, a.action, remote);
        rule.process = process;
        rule.direction = match e.direction {
            Direction::Outgoing => DirectionMatch::Outgoing,
            Direction::Incoming => DirectionMatch::Incoming,
        };
        if a.this_port {
            rule.ports = PortRange::single(port);
        }
        if a.this_protocol {
            rule.protocol = Some(e.protocol);
        }
        rule.expires_at = expires_at;
        rule.profile = self.settings.profile;
        let mut meta = RuleMeta::new(RuleOrigin::Alert, now);
        meta.lifetime = lifetime;
        Ok(RuleRecord { rule, meta })
    }

    fn answer_alert(&mut self, id: u64, answer: &AlertAnswer, now: UnixTime) -> (Response, Vec<Effect>) {
        let Some(entry) = self.alerts.get(&id) else { return (Response::Error("this alert is no longer open".into()), Vec::new()) };
        if matches!(answer.action, Action::Ask) {
            return (Response::Error("answer with allow or deny".into()), Vec::new());
        }
        let mut out = Vec::new();
        let mut created = None;
        if answer.duration != Duration::Once {
            let mut rec = match self.rule_from_answer(entry, answer, now) {
                Ok(r) => r,
                Err(e) => return (Response::Error(e), Vec::new()),
            };
            if let Err(e) = self.store.put_rule(&mut rec) {
                return (Response::Error(e.to_string()), Vec::new());
            }
            self.push_undo("Alert answer", vec![(rec.rule.id, None)]);
            self.rules.push(rec.clone());
            created = Some(rec);
            out.extend(self.publish());
        }
        let Some(entry) = self.alerts.remove(&id) else { return (Response::Ok, out) };
        out.push(Effect::Event(Event::AlertClosed(id)));
        let by = created.as_ref().map_or(DecidedBy::Alert, |r| DecidedBy::Rule(r.rule.id));
        for f in entry.flows {
            out.extend(self.settle_flow(f, answer.action, by, now));
        }
        if created.is_some() {
            out.extend(self.resettle_pending(now));
        }
        self.count("alerts_answered");
        (created.map_or(Response::Ok, |r| Response::Rule(Box::new(r))), out)
    }

    /// After a rule change, settles pending alerts that rules now decide.
    fn resettle_pending(&mut self, now: UnixTime) -> Vec<Effect> {
        let mut decided = Vec::new();
        for (id, entry) in &self.alerts {
            if !entry.alert.pending {
                continue;
            }
            let e = &entry.alert.connection;
            let conn = Connection {
                app: &entry.app,
                helper: entry.helper.as_ref(),
                direction: e.direction,
                protocol: e.protocol,
                remote_ip: e.remote_ip,
                port: if e.direction == Direction::Outgoing { e.remote_port } else { e.local_port },
                hostname: e.hostname.as_deref(),
            };
            if let Some(d) = self.engine.decide(&conn, now)
                && d.action != Action::Ask
            {
                decided.push((*id, d));
            }
        }
        let mut out = Vec::new();
        for (id, d) in decided {
            if let Some(entry) = self.alerts.remove(&id) {
                let by = match d.matched {
                    Matched::Rule(r) => DecidedBy::Rule(r),
                    Matched::Blocklist(l) => DecidedBy::Blocklist(l),
                };
                for f in entry.flows {
                    out.extend(self.settle_flow(f, d.action, by, now));
                }
                out.push(Effect::Event(Event::AlertClosed(id)));
            }
        }
        out
    }

    // ---------- requests ----------

    /// Current status.
    pub fn status(&self) -> Status {
        Status {
            version: hush_core::product::running_build().version.clone(),
            build: hush_core::product::running_build().build.clone(),
            extension: if self.ext_connected { ExtensionState::Connected } else { ExtensionState::Disconnected },
            mode: self.settings.mode,
            profile: self.settings.profile,
            pending_alerts: self.alerts.values().filter(|a| a.alert.pending).count(),
            active_rules: self.rules.iter().filter(|r| r.rule.enabled).count(),
            blocklist_entries: self
                .lists
                .iter()
                .filter(|l| l.enabled)
                .filter_map(|l| self.list_data.get(&l.id))
                .map(|(_, p)| p.len() as u64)
                .sum(),
            dns_enabled: self.settings.dns.enabled,
            resolvers: self.resolver_metrics.clone(),
            started: self.started,
            guard: {
                let sit = self.situation(self.last_slow_tick.max(self.started));
                hush_ipc::GuardState {
                    snooze_until: self.settings.snooze_until,
                    learning_until: self.settings.learning_until,
                    away: self.applied.1 == Some(crate::guard::Temporary::Away),
                    kill_switch_active: self.applied.2,
                    network: self.ssid.clone(),
                    untrusted_network: crate::guard::untrusted_network(&self.settings, &sit),
                    vpn: self.network.tunnel.clone(),
                    lockdown: self.settings.lockdown,
                    metered: self.metered,
                    captive: self.net_check.as_ref().is_some_and(|c| c.captive),
                    intercepted: self.net_check.as_ref().is_some_and(hush_dns::probe::NetworkCheck::intercepting),
                    schedules: self
                        .active_schedules
                        .iter()
                        .filter_map(|i| self.settings.schedules.get(*i).map(|s| s.name.clone()))
                        .collect(),
                }
            },
            undo: self.undo_label(),
        }
    }

    fn store_err(e: hush_store::StoreError) -> (Response, Vec<Effect>) {
        (Response::Error(e.to_string()), Vec::new())
    }

    /// Handles a client request.
    pub fn handle_request(&mut self, req: Request, now: UnixTime) -> (Response, Vec<Effect>) {
        macro_rules! tryr {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => return Self::store_err(e),
                }
            };
        }
        match req {
            Request::Status => (Response::Status(Box::new(self.status())), Vec::new()),
            Request::Metrics => {
                let mut m = self.counters.clone();
                m.insert("live_flows".into(), self.flows.len() as u64);
                m.insert("open_alerts".into(), self.alerts.len() as u64);
                m.insert("rule_generation".into(), self.generation);
                (Response::Metrics(m), Vec::new())
            }
            Request::Subscribe => (Response::Ok, Vec::new()),
            Request::GetSettings => (Response::Settings(Box::new(self.settings.clone())), Vec::new()),
            Request::SetSettings(s) => {
                let mut s = *s;
                s.log_retention_days = s.log_retention_days.clamp(1, 366);
                s.traffic_retention_months = s.traffic_retention_months.clamp(1, 12);
                if s.profile.is_some_and(|p| !self.profiles.iter().any(|x| x.id == p)) {
                    return (Response::Error("unknown profile".into()), Vec::new());
                }
                tryr!(self.store.put_settings(&s));
                let lists_changed = s.blocked_countries != self.settings.blocked_countries;
                self.settings = s;
                // Built-in rules depend on settings (bypass, unencrypted, kill
                // switch, quiet services, trusted apps): always republish.
                let mut out = self.reapply(now);
                out.extend(self.publish());
                if lists_changed {
                    out.extend(self.country_effects());
                }
                (Response::Ok, out)
            }
            Request::SetMode(m) => {
                self.settings.mode = m;
                tryr!(self.store.put_settings(&self.settings));
                (Response::Ok, self.reapply(now))
            }
            Request::SetLocked(locked) => {
                self.locked = locked;
                let mut out = self.refresh_guard(now);
                out.extend(self.lock_changed(locked, now));
                (Response::Ok, out)
            }
            Request::StartupItems => (Response::StartupItems(self.startup.clone().unwrap_or_default()), Vec::new()),
            Request::ListeningPorts => (Response::ListeningPorts(self.listening.clone()), Vec::new()),
            Request::Devices => (Response::Devices(self.device_list()), Vec::new()),
            Request::SensorLog(since) => match self.store.sensor_log(since, now) {
                Ok(l) => (Response::SensorLog(l), Vec::new()),
                Err(e) => Self::store_err(e),
            },
            Request::AppTrackers { app, since } => (Response::Names(self.app_trackers(&app, since)), Vec::new()),
            Request::BudgetUsage => (Response::BudgetUsage(self.budget_usage.clone()), Vec::new()),
            Request::AwaySummary => (Response::AwaySummary(self.away_summary.clone()), Vec::new()),
            Request::Undo => self.undo(now),
            Request::ListBackups => (Response::Backups(self.list_backups()), Vec::new()),
            Request::RestoreBackup(name) => {
                if name.contains('/') || !name.ends_with(".json") {
                    return (Response::Error("not a backup name".into()), Vec::new());
                }
                match std::fs::read_to_string(self.backups_dir.join(&name)) {
                    Ok(text) => self.handle_request(Request::Restore(text), now),
                    Err(e) => (Response::Error(format!("could not read {name}: {e}")), Vec::new()),
                }
            }
            Request::AppReport(since) => match self.app_report(since, now) {
                Ok(rows) => (Response::AppReport(rows), Vec::new()),
                Err(e) => Self::store_err(e),
            },
            Request::BrowserVisits(visits) => {
                for v in visits {
                    self.browser_visits.insert(v.host.to_ascii_lowercase(), (v.site, v.ts.max(now.saturating_sub(5))));
                }
                self.browser_visits.retain(|_, (_, t)| now.saturating_sub(*t) < 120);
                (Response::Ok, Vec::new())
            }
            Request::SetProfile(p) => self.set_profile(p),
            Request::ListRules => (Response::Rules(self.rules.clone()), Vec::new()),
            Request::PutRule(rec) => {
                let mut rec = *rec;
                if let Err(e) = hush_core::engine::validate_rule(&rec.rule) {
                    return (Response::Error(e.to_string()), Vec::new());
                }
                rec.meta.modified = now;
                if rec.rule.id.0 == 0 {
                    rec.meta.created = now;
                } else if let Some(old) = self.rules.iter().find(|r| r.rule.id == rec.rule.id) {
                    rec.meta.created = old.meta.created;
                    rec.meta.hit_count = old.meta.hit_count;
                    rec.meta.last_hit = old.meta.last_hit;
                }
                if let Lifetime::Until(t) = rec.meta.lifetime {
                    rec.rule.expires_at = Some(t);
                }
                let before = self.rules.iter().find(|r| r.rule.id == rec.rule.id).cloned();
                tryr!(self.store.put_rule(&mut rec));
                self.push_undo(if before.is_some() { "Change rule" } else { "New rule" }, vec![(rec.rule.id, before)]);
                match self.rules.iter_mut().find(|r| r.rule.id == rec.rule.id) {
                    Some(r) => *r = rec.clone(),
                    None => self.rules.push(rec.clone()),
                }
                let mut out = self.publish();
                out.extend(self.resettle_pending(now));
                (Response::Rule(Box::new(rec)), out)
            }
            Request::DeleteRules(ids) => {
                let before: Vec<(RuleId, Option<RuleRecord>)> =
                    self.rules.iter().filter(|r| ids.contains(&r.rule.id)).map(|r| (r.rule.id, Some(r.clone()))).collect();
                tryr!(self.store.delete_rules(&ids));
                let label = if before.len() == 1 { "Delete rule".to_owned() } else { format!("Delete {} rules", before.len()) };
                self.push_undo(&label, before);
                self.rules.retain(|r| !ids.contains(&r.rule.id));
                (Response::Ok, self.publish())
            }
            Request::ListRuleGroups => (Response::RuleGroups(self.rule_groups.clone()), Vec::new()),
            Request::PutRuleGroup(mut g) => {
                if let GroupSource::Subscription { url, .. } = &g.source
                    && !url.starts_with("https://")
                {
                    return (Response::Error("subscriptions must use https://".into()), Vec::new());
                }
                let is_new = g.id.0 == 0;
                tryr!(self.store.put_rule_group(&mut g));
                match self.rule_groups.iter_mut().find(|x| x.id == g.id) {
                    Some(x) => *x = g.clone(),
                    None => self.rule_groups.push(g.clone()),
                }
                let mut out = self.publish();
                if is_new && matches!(g.source, GroupSource::Subscription { .. }) {
                    out.push(Effect::RefreshGroup(g.clone()));
                }
                (Response::RuleGroup(g), out)
            }
            Request::DeleteRuleGroup(id) => {
                tryr!(self.store.delete_rule_group(id));
                self.rule_groups.retain(|g| g.id != id);
                self.rules.retain(|r| r.rule.group != Some(id));
                (Response::Ok, self.publish())
            }
            Request::RefreshRuleGroup(id) => match self.rule_groups.iter().find(|g| g.id == id) {
                Some(g) if matches!(g.source, GroupSource::Subscription { .. }) => (Response::Ok, vec![Effect::RefreshGroup(g.clone())]),
                _ => (Response::Error("not a subscribed group".into()), Vec::new()),
            },
            Request::ListAppGroups => (Response::AppGroups(self.app_groups.clone()), Vec::new()),
            Request::PutAppGroup(mut g) => {
                if self.app_groups.iter().any(|x| x.group.id == g.group.id && x.builtin) {
                    return (Response::Error("built-in groups cannot be changed".into()), Vec::new());
                }
                g.builtin = false;
                tryr!(self.store.put_app_group(&mut g));
                match self.app_groups.iter_mut().find(|x| x.group.id == g.group.id) {
                    Some(x) => *x = g.clone(),
                    None => self.app_groups.push(g.clone()),
                }
                (Response::AppGroup(g), self.publish())
            }
            Request::DeleteAppGroup(id) => {
                if self.app_groups.iter().any(|x| x.group.id == id && x.builtin) {
                    return (Response::Error("built-in groups cannot be deleted".into()), Vec::new());
                }
                tryr!(self.store.delete_app_group(id));
                self.app_groups.retain(|g| g.group.id != id);
                (Response::Ok, self.publish())
            }
            Request::ListProfiles => (Response::Profiles(self.profiles.clone()), Vec::new()),
            Request::PutProfile(mut p) => {
                tryr!(self.store.put_profile(&mut p));
                match self.profiles.iter_mut().find(|x| x.id == p.id) {
                    Some(x) => *x = p.clone(),
                    None => self.profiles.push(p.clone()),
                }
                (Response::Profile(p), vec![Effect::Event(Event::RulesChanged)])
            }
            Request::DeleteProfile(id) => {
                tryr!(self.store.delete_profile(id));
                self.profiles.retain(|p| p.id != id);
                self.rules.retain(|r| r.rule.profile != Some(id));
                if self.settings.profile == Some(id) {
                    self.settings.profile = None;
                    tryr!(self.store.put_settings(&self.settings));
                }
                let mut out = self.publish();
                out.push(Effect::Event(Event::Status(Box::new(self.status()))));
                (Response::Ok, out)
            }
            Request::NetworkChanged(info) => self.network_changed(&info, now),
            Request::ListBlocklists => (Response::Blocklists(self.lists.clone()), Vec::new()),
            Request::PutBlocklist(mut l) => {
                if l.url.as_ref().is_some_and(|u| !u.starts_with("https://")) {
                    return (Response::Error("blocklists must use https://".into()), Vec::new());
                }
                let old_url = self.lists.iter().find(|x| x.id == l.id).and_then(|x| x.url.clone());
                if l.id.0 != 0 && old_url != l.url {
                    l.etag = None;
                    l.last_modified = None;
                    l.last_update = None;
                }
                tryr!(self.store.put_blocklist(&mut l));
                match self.lists.iter_mut().find(|x| x.id == l.id) {
                    Some(x) => *x = l.clone(),
                    None => self.lists.push(l.clone()),
                }
                let mut out = self.publish();
                if l.enabled && l.url.is_some() && (l.last_update.is_none() || !self.list_data.contains_key(&l.id)) {
                    out.push(Effect::RefreshList(l.clone()));
                }
                (Response::Blocklist(l), out)
            }
            Request::SetBlocklistText { id, text } => {
                let Some(info) = self.lists.iter().find(|l| l.id == id).cloned() else {
                    return (Response::Error("no such blocklist".into()), Vec::new());
                };
                let parsed = hush_blocklists::parse(info.format, &text);
                if let Err(e) = hush_blocklists::save_atomically(&self.lists_dir, id, &text) {
                    return (Response::Error(e.to_string()), Vec::new());
                }
                let mut info = info;
                info.entries = parsed.len() as u64;
                info.last_update = Some(now);
                info.error = None;
                tryr!(self.store.put_blocklist(&mut info));
                if let Some(x) = self.lists.iter_mut().find(|l| l.id == id) {
                    *x = info.clone();
                }
                self.list_version_counter += 1;
                self.list_data.insert(id, (self.list_version_counter, parsed));
                (Response::Blocklist(info), self.publish())
            }
            Request::DeleteBlocklist(id) => {
                tryr!(self.store.delete_blocklist(id));
                self.lists.retain(|l| l.id != id);
                self.list_data.remove(&id);
                let _ = std::fs::remove_file(hush_blocklists::list_path(&self.lists_dir, id));
                (Response::Ok, self.publish())
            }
            Request::RefreshBlocklist(id) => match self.lists.iter().find(|l| l.id == id) {
                Some(l) if l.url.is_some() => (Response::Ok, vec![Effect::RefreshList(l.clone())]),
                _ => (Response::Error("this list has no download URL".into()), Vec::new()),
            },
            Request::ListAlerts => (Response::Alerts(self.alerts.values().map(|a| a.alert.clone()).collect()), Vec::new()),
            Request::AnswerAlert { alert, answer } => self.answer_alert(alert, &answer, now),
            Request::QueryConnections(q) => (Response::Connections(tryr!(self.store.connections(&q))), Vec::new()),
            Request::QueryTraffic(q) => (Response::Traffic(tryr!(self.store.traffic(&q, now))), Vec::new()),
            Request::QueryDns(q) => (Response::Dns(tryr!(self.store.dns(&q))), Vec::new()),
            Request::Inspect(id) => self.inspect(id, now),
            Request::TidyUp => (Response::Findings(tidy::analyze(&self.rules, now)), Vec::new()),
            Request::ExportRules(group) => {
                let (name, description) = match group.and_then(|g| self.rule_groups.iter().find(|x| x.id == g)) {
                    Some(g) => (g.name.clone(), g.description.clone()),
                    None => ("Hush rules".to_owned(), String::new()),
                };
                let rules: Vec<(Rule, String)> = self
                    .rules
                    .iter()
                    .filter(|r| group.is_none() || r.rule.group == group)
                    .map(|r| (r.rule.clone(), r.meta.notes.clone()))
                    .collect();
                let (text, warnings) = lsrules::export(&name, &description, &rules);
                for w in warnings {
                    tracing::info!("export: {w}");
                }
                (Response::Text(text), Vec::new())
            }
            Request::ImportRules { name, json } => self.import(&name, &json, None, now),
            Request::Backup => match self.store.backup() {
                Ok(b) => (Response::Text(serde_json::to_string_pretty(&b).unwrap_or_default()), Vec::new()),
                Err(e) => Self::store_err(e),
            },
            Request::Restore(text) => {
                let backup: hush_store::Backup = match serde_json::from_str(&text) {
                    Ok(b) => b,
                    Err(e) => return (Response::Error(format!("not a Hush backup: {e}")), Vec::new()),
                };
                tryr!(self.store.restore(&backup));
                self.settings = backup.settings;
                self.rules = backup.rules;
                self.rule_groups = backup.rule_groups;
                self.app_groups = backup.app_groups;
                self.profiles = backup.profiles;
                self.lists = backup.blocklists;
                tryr!(hush_store::ensure_builtin_groups(&self.store));
                self.app_groups = tryr!(self.store.app_groups());
                let mut out = self.config_effects();
                out.extend(self.publish());
                out.extend(self.lists.iter().filter(|l| l.enabled && l.url.is_some()).cloned().map(Effect::RefreshList));
                (Response::Ok, out)
            }
            Request::ClearHistory => {
                tryr!(self.store.clear_history());
                (Response::Ok, Vec::new())
            }
            Request::DnsStats(since) => (Response::DnsStats(Box::new(tryr!(self.store.dns_stats(since)))), Vec::new()),
            Request::DismissAlerts(ids) => {
                let mut out = Vec::new();
                for id in ids {
                    // Alerts holding a connection need an answer, not a dismissal.
                    if self.alerts.get(&id).is_some_and(|a| !a.alert.pending) {
                        self.alerts.remove(&id);
                        out.push(Effect::Event(Event::AlertClosed(id)));
                    }
                }
                (Response::Ok, out)
            }
            // The research assistant is deferred: only the interface exists (hush-plugin-api).
            Request::Explain(_) => (Response::Error("no research assistant is installed".into()), Vec::new()),
        }
    }

    fn set_profile(&mut self, p: Option<ProfileId>) -> (Response, Vec<Effect>) {
        if p.is_some_and(|p| !self.profiles.iter().any(|x| x.id == p)) {
            return (Response::Error("unknown profile".into()), Vec::new());
        }
        if self.settings.profile == p {
            return (Response::Ok, Vec::new());
        }
        self.settings.profile = p;
        if let Err(e) = self.store.put_settings(&self.settings) {
            return Self::store_err(e);
        }
        let mut out = self.publish();
        out.push(Effect::Event(Event::Status(Box::new(self.status()))));
        (Response::Ok, out)
    }

    fn network_changed(&mut self, info: &NetworkInfo, now: UnixTime) -> (Response, Vec<Effect>) {
        let mut out = Vec::new();
        if info.ssid != self.ssid {
            self.ssid = info.ssid.clone();
            self.net_check = None;
            self.net_check_due = Some(now + 5);
            out.extend(self.refresh_guard(now));
            let sit = self.situation(now);
            if let Some(ssid) = info.ssid.clone()
                && crate::guard::untrusted_network(&self.settings, &sit)
            {
                let kill_switch = crate::guard::kill_switch_active(&self.settings, &sit);
                out.extend(self.notice_once(&format!("net:{ssid}"), now, 1800, hush_ipc::Notice::UntrustedNetwork { ssid, kill_switch }));
            }
            out.push(Effect::Event(Event::Status(Box::new(self.status()))));
        }
        let (resp, more) = self.switch_profile_for(info);
        out.extend(more);
        (resp, out)
    }

    fn switch_profile_for(&mut self, info: &NetworkInfo) -> (Response, Vec<Effect>) {
        if !self.settings.auto_switch_profiles || self.profiles.iter().all(|p| p.triggers.is_empty()) {
            return (Response::Ok, Vec::new());
        }
        let matches = |t: &NetworkTrigger| match t {
            NetworkTrigger::WifiSsid(s) => info.ssid.as_deref() == Some(s.as_str()),
            NetworkTrigger::GatewayMac(m) => info.gateway_mac.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(m)),
            NetworkTrigger::DnsDomain(d) => info.dns_domains.iter().any(|x| x.eq_ignore_ascii_case(d)),
        };
        let target = self.profiles.iter().find(|p| p.triggers.iter().any(matches)).map(|p| p.id);
        self.set_profile(target)
    }

    fn import(&mut self, name: &str, json: &str, into: Option<RuleGroupId>, now: UnixTime) -> (Response, Vec<Effect>) {
        let file = match lsrules::parse(json) {
            Ok(f) => f,
            Err(e) => return (Response::Error(e.to_string()), Vec::new()),
        };
        let mut group = match into.and_then(|g| self.rule_groups.iter().find(|x| x.id == g)).cloned() {
            Some(g) => g,
            None => {
                let mut g = RuleGroupInfo {
                    id: RuleGroupId(0),
                    name: if name.is_empty() { file.name.clone() } else { name.to_owned() },
                    description: file.description.clone(),
                    enabled: true,
                    source: GroupSource::Local,
                };
                if let Err(e) = self.store.put_rule_group(&mut g) {
                    return Self::store_err(e);
                }
                self.rule_groups.push(g.clone());
                g
            }
        };
        let subscription = matches!(group.source, GroupSource::Subscription { .. });
        let origin = if subscription { RuleOrigin::Subscription } else { RuleOrigin::Import };
        let mut new_rules: Vec<(Rule, String)> = file.rules;
        let deny = |remote| {
            let mut r = Rule::new(0, Action::Deny, remote);
            r.direction = DirectionMatch::Outgoing;
            (r, "From the group's block list".to_owned())
        };
        if !file.denied_domains.is_empty() {
            new_rules.push(deny(RemoteMatcher::Domains(file.denied_domains)));
        }
        if !file.denied_hosts.is_empty() {
            new_rules.push(deny(RemoteMatcher::Hosts(file.denied_hosts)));
        }
        if !file.denied_networks.is_empty() {
            new_rules.push(deny(RemoteMatcher::Addresses(file.denied_networks)));
        }
        if subscription {
            let old: Vec<RuleId> = self.rules.iter().filter(|r| r.rule.group == Some(group.id)).map(|r| r.rule.id).collect();
            if let Err(e) = self.store.delete_rules(&old) {
                return Self::store_err(e);
            }
            self.rules.retain(|r| r.rule.group != Some(group.id));
        }
        for (mut rule, notes) in new_rules {
            rule.id = RuleId(0);
            rule.group = Some(group.id);
            let mut meta = RuleMeta::new(origin, now);
            meta.notes = notes;
            // Allow rules from someone else's subscription can open holes: hold them until approved.
            if subscription && self.settings.approve_subscription_allows && rule.action == Action::Allow {
                rule.enabled = false;
                meta.notes = format!("[needs approval] {}", meta.notes);
            }
            let mut rec = RuleRecord { rule, meta };
            if let Err(e) = self.store.put_rule(&mut rec) {
                return Self::store_err(e);
            }
            self.rules.push(rec);
        }
        for w in &file.warnings {
            tracing::warn!("import {}: {w}", group.name);
        }
        if let GroupSource::Subscription { last_update, error, .. } = &mut group.source {
            *last_update = Some(now);
            *error = None;
        }
        let _ = self.store.put_rule_group(&mut group);
        if let Some(x) = self.rule_groups.iter_mut().find(|x| x.id == group.id) {
            *x = group.clone();
        }
        (Response::RuleGroup(group), self.publish())
    }

    fn inspect(&self, id: u64, now: UnixTime) -> (Response, Vec<Effect>) {
        let live = self.flows.values().find(|f| f.event.id == id);
        let (event, app, helper) = match live {
            Some(f) => (f.event.clone(), f.info.app.identity.clone(), f.info.helper.as_ref().map(|h| h.identity.clone())),
            None => {
                let q = ConnectionQuery { limit: 100_000, ..ConnectionQuery::default() };
                let found = match self.store.connections(&q) {
                    Ok(v) => v.into_iter().find(|c| c.id == id),
                    Err(e) => return Self::store_err(e),
                };
                let Some(e) = found else { return (Response::Error("connection not found".into()), Vec::new()) };
                let app = identity_of(&e.app);
                let helper = e.helper.as_ref().map(identity_of);
                (e, app, helper)
            }
        };
        let set = self.full_rule_set();
        let conn = Connection {
            app: &app,
            helper: helper.as_ref(),
            direction: event.direction,
            protocol: event.protocol,
            remote_ip: event.remote_ip,
            port: if event.direction == Direction::Outgoing { event.remote_port } else { event.local_port },
            hostname: event.hostname.as_deref(),
        };
        let all = reference::all_matches(&set, &conn, now);
        let out = all
            .iter()
            .enumerate()
            .map(|(i, d)| RuleMatch {
                rule: match d.matched {
                    Matched::Rule(r) => self.rules.iter().find(|x| x.rule.id == r).cloned(),
                    Matched::Blocklist(_) => None,
                },
                blocklist: match d.matched {
                    Matched::Blocklist(l) => Some(l),
                    Matched::Rule(_) => None,
                },
                action: d.action,
                specificity: d.specificity,
                decides: i == 0,
            })
            .collect();
        (Response::Inspection(out), Vec::new())
    }

    // ---------- background results ----------

    /// A blocklist download finished.
    pub fn list_refreshed(&mut self, mut info: BlocklistInfo, result: Result<Option<Parsed>, String>) -> Vec<Effect> {
        self.refreshing.remove(&format!("list{}", info.id.0));
        let changed = match result {
            Ok(Some(parsed)) => {
                self.list_version_counter += 1;
                self.list_data.insert(info.id, (self.list_version_counter, parsed));
                true
            }
            Ok(None) => false,
            Err(e) => {
                info.error = Some(e);
                false
            }
        };
        // The list may have been deleted meanwhile.
        if !self.lists.iter().any(|l| l.id == info.id) {
            return Vec::new();
        }
        if let Some(x) = self.lists.iter_mut().find(|l| l.id == info.id) {
            // Keep the user's latest settings (they may have changed during the
            // download); take only the download state, and save that merge.
            x.etag = info.etag;
            x.last_modified = info.last_modified;
            x.last_update = info.last_update;
            x.entries = info.entries;
            x.error = info.error;
            let mut merged = x.clone();
            if let Err(e) = self.store.put_blocklist(&mut merged) {
                tracing::error!(%e, "could not save blocklist state");
            }
        }
        if changed { self.publish() } else { vec![Effect::Event(Event::RulesChanged)] }
    }

    /// A subscribed rule group download finished.
    pub fn group_refreshed(
        &mut self,
        id: RuleGroupId,
        result: Result<Option<(String, Option<String>)>, String>,
        now: UnixTime,
    ) -> Vec<Effect> {
        self.refreshing.remove(&format!("group{}", id.0));
        let Some(mut g) = self.rule_groups.iter().find(|g| g.id == id).cloned() else { return Vec::new() };
        match result {
            Ok(Some((text, etag))) => {
                if let GroupSource::Subscription { etag: e, .. } = &mut g.source {
                    *e = etag;
                }
                if let Some(x) = self.rule_groups.iter_mut().find(|x| x.id == id) {
                    *x = g.clone();
                }
                let (resp, out) = self.import("", &text, Some(id), now);
                if let Response::Error(e) = resp {
                    self.group_error(id, e);
                }
                out
            }
            Ok(None) => {
                if let GroupSource::Subscription { last_update, error, .. } = &mut g.source {
                    *last_update = Some(now);
                    *error = None;
                }
                let _ = self.store.put_rule_group(&mut g);
                if let Some(x) = self.rule_groups.iter_mut().find(|x| x.id == id) {
                    *x = g;
                }
                vec![Effect::Event(Event::RulesChanged)]
            }
            Err(e) => {
                self.group_error(id, e);
                vec![Effect::Event(Event::RulesChanged)]
            }
        }
    }

    fn group_error(&mut self, id: RuleGroupId, message: String) {
        if let Some(g) = self.rule_groups.iter_mut().find(|g| g.id == id) {
            if let GroupSource::Subscription { error, .. } = &mut g.source {
                *error = Some(message);
            }
            let mut g = g.clone();
            let _ = self.store.put_rule_group(&mut g);
        }
    }

    // ---------- timers ----------

    /// Periodic work; call about once per second.
    pub fn tick(&mut self, now: UnixTime) -> Vec<Effect> {
        let mut out = Vec::new();
        // Traffic and hits.
        for ((app, remote), d) in self.traffic.drain() {
            if let Err(e) = self.store.add_traffic(now, app, remote, d) {
                tracing::warn!(%e, "traffic write failed");
            }
        }
        if !self.hits.is_empty() {
            let hits: Vec<(RuleId, u64, u64)> = self.hits.drain().map(|(r, (n, t))| (r, n, t)).collect();
            if let Err(e) = self.store.record_hits(&hits) {
                tracing::warn!(%e, "hit write failed");
            }
            for (r, n, t) in hits {
                if let Some(x) = self.rules.iter_mut().find(|x| x.rule.id == r) {
                    x.meta.hit_count += n;
                    x.meta.last_hit = Some(x.meta.last_hit.unwrap_or(0).max(t));
                }
            }
        }
        for flow_id in std::mem::take(&mut self.dirty) {
            if let Some(f) = self.flows.get(&flow_id) {
                let e = &f.event;
                if let Err(err) = self.store.update_connection(f.row, e.verdict, e.decided_by, e.bytes_in, e.bytes_out, e.open) {
                    tracing::warn!(%err, "connection update failed");
                }
                out.push(Effect::Event(Event::Connection(Box::new(e.clone()))));
            }
        }
        if now.saturating_sub(self.last_rollup) >= 60 {
            if let Err(e) = self.store.rollup(self.last_rollup.saturating_sub(3600), now) {
                tracing::warn!(%e, "rollup failed");
            }
            self.last_rollup = now;
        }
        if now.saturating_sub(self.last_retention) >= 3600 {
            if let Err(e) = self.store.apply_retention(now, &self.settings) {
                tracing::warn!(%e, "retention failed");
            }
            self.last_retention = now;
        }
        if now.saturating_sub(self.last_slow_tick) >= 10 {
            self.last_slow_tick = now;
            out.extend(self.slow_tick(now));
        }
        out
    }

    fn slow_tick(&mut self, now: UnixTime) -> Vec<Effect> {
        let mut out = Vec::new();
        let mut republish = self.expire_rules(now);
        let network = (self.platform.network)();
        if network != self.network {
            if network.local_networks != self.network.local_networks {
                self.net_check = None;
                self.net_check_due = Some(now + 5);
            }
            let tunnel_changed = network.tunnel != self.network.tunnel;
            self.network = network;
            republish = true;
            if tunnel_changed {
                out.push(Effect::Event(Event::Status(Box::new(self.status()))));
            }
        }
        // Temporary modes ending, the kill switch following the VPN.
        let guard = self.refresh_guard(now);
        if guard.iter().any(|e| matches!(e, Effect::ToExt(DaemonToExt::Chunk { .. }))) {
            republish = false;
        }
        out.extend(guard);
        if republish {
            out.extend(self.publish());
        }
        out.extend(self.check_usage(now));
        out.extend(self.daily_backup(now));
        if self.settings.check_networks && self.net_check_due.is_some_and(|t| now >= t) {
            self.net_check_due = None;
            out.push(Effect::CheckNetwork);
        }
        let (startup, ports, devices) = self.last_scans;
        if now.saturating_sub(startup) >= 60 {
            self.last_scans.0 = now;
            out.push(Effect::ScanStartup);
        }
        if now.saturating_sub(ports) >= 60 {
            self.last_scans.1 = now;
            out.push(Effect::ScanPorts);
        }
        if self.settings.scan_devices && now.saturating_sub(devices) >= 600 {
            self.last_scans.2 = now;
            out.push(Effect::SweepDevices(self.network.local_networks.clone()));
        }
        for l in self.lists.clone() {
            let key = format!("list{}", l.id.0);
            if l.enabled && hush_blocklists::is_due(&l, now) && !self.refreshing.contains(&key) {
                self.refreshing.insert(key);
                out.push(Effect::RefreshList(l));
            }
        }
        for g in self.rule_groups.clone() {
            if let GroupSource::Subscription { interval, last_update, .. } = &g.source {
                let due = match (interval.seconds(), last_update) {
                    (None, _) => false,
                    (Some(_), None) => true,
                    (Some(every), Some(t)) => now.saturating_sub(*t) >= every,
                };
                let key = format!("group{}", g.id.0);
                if g.enabled && due && !self.refreshing.contains(&key) {
                    self.refreshing.insert(key);
                    out.push(Effect::RefreshGroup(g));
                }
            }
        }
        out
    }

    /// Replaces the location database (after a download).
    pub fn set_geo(&mut self, geo: Box<dyn GeoLookup>) {
        self.geo = geo;
    }

    /// Flushes pending writes (on shutdown).
    pub fn flush(&mut self, now: UnixTime) {
        let _ = self.tick(now);
        if let Err(e) = self.store.rollup(now.saturating_sub(3600), now) {
            tracing::warn!(%e, "final rollup failed");
        }
    }

    /// Settings, for the runtime.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Whether a mode is Silent.
    pub fn is_silent(&self) -> bool {
        self.settings.mode != FilterMode::Alert
    }

    /// App group by ID, for tests.
    pub fn app_group(&self, id: hush_core::GroupId) -> Option<&AppGroup> {
        self.app_groups.iter().find(|g| g.group.id == id).map(|g| &g.group)
    }
}

mod extra;
mod watched;
pub use extra::{COUNTRY_CATEGORY, DATA_LIMIT_NOTE, local_midnight};
pub use watched::SCANNER_NOTE;

#[cfg(test)]
mod tests;
