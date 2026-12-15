//! What the system extension does with each flow, independent of the OS API.
//!
//! The Swift shim reports flows and data; this module answers allow, deny,
//! pause or "show me the first bytes", talks to the daemon through messages,
//! and keeps an address-to-name cache from observed DNS answers.

use std::collections::HashMap;
use std::net::IpAddr;

use hush_core::{Action, Connection, Direction, Engine, FilterMode, Matched, UnixTime, protocol};
use hush_core::{Blocklist, ListId, RuleSet};
use hush_ipc::ext::{Assembler, BlobKind, DaemonToExt, ExtToDaemon, FlowInfo, FlowOutcome, HostnameSource, decode_blob};

/// UDP flows are dropped by the OS 10 s after a pause; we settle them first.
pub const UDP_PAUSE_LIMIT_SECS: u64 = 9;
/// Paused flows are settled by the fallback policy if the daemon stays away this long.
pub const DAEMON_GRACE_SECS: u64 = 30;
/// Most cached DNS answers.
pub const DNS_CACHE_MAX: usize = 50_000;

/// The extension's answer for a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let it through.
    Allow,
    /// Block it.
    Deny,
    /// Hold it until the user answers.
    Pause,
    /// Wait for the first outbound bytes (to read the TLS server name), then ask again.
    PeekOutbound,
}

/// A paused flow to resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resume {
    /// Flow.
    pub flow_id: u64,
    /// Allow (true) or deny.
    pub allow: bool,
}

#[derive(Debug)]
struct Paused {
    udp: bool,
    since: UnixTime,
}

/// Data plane state.
#[derive(Debug)]
pub struct DataPlane {
    engine: Option<Engine>,
    mode: FilterMode,
    fail_open: bool,
    daemon_up: bool,
    daemon_lost_at: Option<UnixTime>,
    assembler: Assembler,
    rule_set: Option<RuleSet>,
    lists: HashMap<ListId, Blocklist>,
    paused: HashMap<u64, Paused>,
    dns: HashMap<IpAddr, (String, UnixTime)>,
    dns_settings: Option<hush_core::DnsSettings>,
    /// Messages for the daemon, drained by the transport.
    pub outbox: Vec<ExtToDaemon>,
}

impl Default for DataPlane {
    fn default() -> Self {
        Self::new(true)
    }
}

fn to_action(allow: bool) -> Action {
    if allow { Action::Allow } else { Action::Deny }
}

impl DataPlane {
    /// A data plane with no rules yet; `fail_open` applies until the daemon says otherwise.
    pub fn new(fail_open: bool) -> Self {
        DataPlane {
            engine: None,
            mode: FilterMode::Alert,
            fail_open,
            daemon_up: false,
            daemon_lost_at: None,
            assembler: Assembler::default(),
            rule_set: None,
            lists: HashMap::new(),
            paused: HashMap::new(),
            dns: HashMap::new(),
            dns_settings: None,
            outbox: Vec::new(),
        }
    }

    /// Builds the engine from the latest rule set plus cached list entries.
    fn rebuild(&mut self) {
        let Some(set) = &self.rule_set else { return };
        let mut full = set.clone();
        self.lists.retain(|id, _| set.blocklists.iter().any(|b| b.id == *id));
        for b in &mut full.blocklists {
            if let Some(cached) = self.lists.get(&b.id) {
                b.hosts.clone_from(&cached.hosts);
                b.domains.clone_from(&cached.domains);
                b.networks.clone_from(&cached.networks);
            }
        }
        match Engine::build(&full) {
            Ok((engine, report)) => {
                if !report.invalid_rules.is_empty() {
                    tracing::warn!(count = report.invalid_rules.len(), "skipped invalid rules");
                }
                self.engine = Some(engine);
            }
            Err(e) => tracing::error!(%e, "rule set rejected; keeping the previous one"),
        }
    }

    /// Whether rules have been received.
    pub fn ready(&self) -> bool {
        self.engine.is_some()
    }

    /// Current encrypted DNS settings, if the daemon sent any.
    pub fn dns_settings(&self) -> Option<&hush_core::DnsSettings> {
        self.dns_settings.as_ref()
    }

    /// Number of flows waiting for an answer.
    pub fn paused_count(&self) -> usize {
        self.paused.len()
    }

    /// The daemon connection came up.
    pub fn daemon_connected(&mut self) {
        self.daemon_up = true;
        self.daemon_lost_at = None;
    }

    /// The daemon connection went away.
    pub fn daemon_disconnected(&mut self, now: UnixTime) {
        self.daemon_up = false;
        self.daemon_lost_at = Some(now);
    }

    fn fallback(&self) -> Action {
        to_action(self.fail_open)
    }

    /// Fills in a host name from the DNS cache if the OS did not provide one.
    pub fn attribute_hostname(&self, info: &mut FlowInfo, now: UnixTime) {
        if info.hostname.is_none()
            && info.direction == Direction::Outgoing
            && let Some((name, expires)) = self.dns.get(&hush_core::net::canonical(info.remote.ip()))
            && *expires > now
        {
            info.hostname = Some(name.clone());
            info.hostname_source = Some(HostnameSource::Dns);
        }
    }

    /// Decides a new flow. `PeekOutbound` is only returned when `may_peek` is
    /// set and the flow looks like TLS without a known name.
    pub fn new_flow(&mut self, info: &mut FlowInfo, may_peek: bool, now: UnixTime) -> Verdict {
        self.attribute_hostname(info, now);
        if may_peek
            && info.hostname.is_none()
            && info.direction == Direction::Outgoing
            && info.protocol == protocol::TCP
            && info.remote.port() == 443
            && self.engine.is_some()
        {
            return Verdict::PeekOutbound;
        }
        self.decide(info, now)
    }

    /// Decides a flow after its first outbound bytes were seen.
    pub fn first_outbound_data(&mut self, info: &mut FlowInfo, bytes: &[u8], now: UnixTime) -> Verdict {
        if info.hostname.is_none()
            && let Some(name) = crate::sni::server_name(bytes)
        {
            info.hostname = Some(name);
            info.hostname_source = Some(HostnameSource::Tls);
        }
        self.decide(info, now)
    }

    /// Whether a rule or blocklist denies `name` for `app` at the DNS level.
    /// Only name-based rules (hosts, domains) that apply to every port and
    /// protocol count, so a rule like "deny app → example.com port 443" does
    /// not stop the lookup itself. Returns the reason for the DNS log.
    pub fn dns_block(&self, app: &hush_core::ProcessIdentity, name: &str, now: UnixTime) -> Option<String> {
        let engine = self.engine.as_ref()?;
        let conn = Connection {
            app,
            helper: None,
            direction: Direction::Outgoing,
            protocol: 0,
            remote_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            port: 0,
            hostname: Some(name),
        };
        let d = engine.decide(&conn, now);
        let by_name = d.filter(|d| matches!(d.specificity.remote_rank, 6 | 7));
        match by_name {
            Some(d) if d.action == Action::Deny => Some(match d.matched {
                Matched::Rule(r) => format!("rule:{}", r.0),
                Matched::Blocklist(l) => format!("list:{}", l.0),
            }),
            // Your "always allow" for the name beats lookalike detection.
            Some(d) if d.action == Action::Allow => None,
            _ if self.dns_settings.as_ref().is_some_and(|s| s.block_lookalikes) => {
                hush_core::lookalike::imitates(name).map(|brand| format!("lookalike:{brand}"))
            }
            _ => None,
        }
    }

    fn is_own_extension(info: &FlowInfo) -> bool {
        info.app.identity.code_id.as_ref().is_some_and(|c| {
            c.team.as_deref() == Some(hush_core::product::TEAM_ID) && matches!(&*c.signing_id, hush_core::product::EXTENSION_ID | "hushd")
        })
    }

    fn decide(&mut self, info: &FlowInfo, now: UnixTime) -> Verdict {
        // Hush's own upstream connections (encrypted DNS) are never filtered.
        if Self::is_own_extension(info) {
            return Verdict::Allow;
        }
        let (verdict, outcome) = match &self.engine {
            None => {
                let a = self.fallback();
                (if a == Action::Allow { Verdict::Allow } else { Verdict::Deny }, FlowOutcome::Fallback(a))
            }
            Some(engine) => {
                let conn = Connection {
                    app: &info.app.identity,
                    helper: info.helper.as_ref().map(|h| &h.identity),
                    direction: info.direction,
                    protocol: info.protocol,
                    remote_ip: info.remote.ip(),
                    port: match info.direction {
                        Direction::Outgoing => info.remote.port(),
                        Direction::Incoming => info.local.map_or(0, |l| l.port()),
                    },
                    hostname: info.hostname.as_deref(),
                };
                match engine.decide(&conn, now) {
                    Some(d) if d.action == Action::Allow => (Verdict::Allow, FlowOutcome::Allowed(d.matched)),
                    Some(d) if d.action == Action::Deny => (Verdict::Deny, FlowOutcome::Denied(d.matched)),
                    Some(_) /* ask */ | None => self.unmatched(),
                }
            }
        };
        if verdict == Verdict::Pause {
            self.paused.insert(info.flow_id, Paused { udp: info.protocol != protocol::TCP, since: now });
        }
        self.outbox.push(ExtToDaemon::Flow { info: info.clone(), outcome });
        verdict
    }

    fn unmatched(&self) -> (Verdict, FlowOutcome) {
        match self.mode {
            FilterMode::SilentAllow => (Verdict::Allow, FlowOutcome::Silent(Action::Allow)),
            FilterMode::SilentDeny => (Verdict::Deny, FlowOutcome::Silent(Action::Deny)),
            FilterMode::Alert if self.daemon_up => (Verdict::Pause, FlowOutcome::Paused),
            FilterMode::Alert => {
                let a = self.fallback();
                (if a == Action::Allow { Verdict::Allow } else { Verdict::Deny }, FlowOutcome::Fallback(a))
            }
        }
    }

    /// A paused flow ended before an answer (the app gave up).
    pub fn flow_closed(&mut self, flow_id: u64, bytes_in: u64, bytes_out: u64) {
        self.paused.remove(&flow_id);
        self.outbox.push(ExtToDaemon::Closed { flow_id, bytes_in, bytes_out });
    }

    /// Byte counts of a live flow.
    pub fn flow_stats(&mut self, flow_id: u64, bytes_in: u64, bytes_out: u64) {
        self.outbox.push(ExtToDaemon::Stats { flow_id, bytes_in, bytes_out });
    }

    /// Learns names from a DNS response seen on the wire or produced by the DNS proxy.
    pub fn observe_dns_response(&mut self, bytes: &[u8], now: UnixTime) -> Option<crate::dnsparse::Answers> {
        let answers = crate::dnsparse::parse_response(bytes)?;
        if self.dns.len() >= DNS_CACHE_MAX {
            self.dns.retain(|_, (_, exp)| *exp > now);
            if self.dns.len() >= DNS_CACHE_MAX {
                self.dns.clear();
            }
        }
        for (ip, ttl) in &answers.addresses {
            // Keep names a little past their TTL: apps reuse addresses beyond it.
            let keep = u64::from(*ttl).clamp(300, 3600) + 600;
            self.dns.insert(*ip, (answers.name.clone(), now + keep));
        }
        Some(answers)
    }

    /// Applies a message from the daemon; returns flows to resume.
    pub fn handle(&mut self, msg: DaemonToExt) -> Vec<Resume> {
        match msg {
            DaemonToExt::Config { mode, fail_open } => {
                self.mode = mode;
                self.fail_open = fail_open;
                Vec::new()
            }
            DaemonToExt::Chunk { kind, bytes, last } => {
                let Some(blob) = self.assembler.push(kind, &bytes, last) else { return Vec::new() };
                match kind {
                    BlobKind::RuleSet { .. } => match decode_blob::<RuleSet>(&blob) {
                        Ok(set) => {
                            self.rule_set = Some(set);
                            self.rebuild();
                        }
                        Err(e) => tracing::error!(%e, "rule set could not be decoded"),
                    },
                    BlobKind::List { id, .. } => match decode_blob::<Blocklist>(&blob) {
                        Ok(list) => {
                            self.lists.insert(id, list);
                            if self.rule_set.as_ref().is_some_and(|s| s.blocklists.iter().any(|b| b.id == id)) {
                                self.rebuild();
                            }
                        }
                        Err(e) => tracing::error!(%e, "blocklist could not be decoded"),
                    },
                }
                Vec::new()
            }
            DaemonToExt::Resolve { flow_id, action } => match self.paused.remove(&flow_id) {
                Some(_) => vec![Resume { flow_id, allow: action == Action::Allow }],
                None => Vec::new(),
            },
            DaemonToExt::Dns(settings) => {
                self.dns_settings = Some(settings);
                Vec::new()
            }
        }
    }

    /// Periodic work: settle UDP flows near the OS limit, and everything if the daemon is gone.
    pub fn tick(&mut self, now: UnixTime) -> Vec<Resume> {
        let daemon_gone = self.daemon_lost_at.is_some_and(|t| now.saturating_sub(t) >= DAEMON_GRACE_SECS);
        let fallback = self.fallback();
        let mut out = Vec::new();
        self.paused.retain(|flow_id, p| {
            let settle = if daemon_gone {
                Some(fallback)
            } else if p.udp && now.saturating_sub(p.since) >= UDP_PAUSE_LIMIT_SECS {
                Some(Action::Deny)
            } else {
                None
            };
            match settle {
                Some(action) => {
                    out.push(Resume { flow_id: *flow_id, allow: action == Action::Allow });
                    false
                }
                None => true,
            }
        });
        for r in &out {
            self.outbox.push(ExtToDaemon::PauseEnded { flow_id: r.flow_id, action: to_action(r.allow) });
        }
        out
    }

    /// The rule or list that decided, for logging.
    pub fn describe(outcome: &FlowOutcome) -> String {
        match outcome {
            FlowOutcome::Allowed(Matched::Rule(r)) | FlowOutcome::Denied(Matched::Rule(r)) => {
                format!("rule {}", r.0)
            }
            FlowOutcome::Allowed(Matched::Blocklist(l)) | FlowOutcome::Denied(Matched::Blocklist(l)) => format!("blocklist {}", l.0),
            FlowOutcome::Silent(a) => format!("silent {a:?}"),
            FlowOutcome::Paused => "paused".into(),
            FlowOutcome::Fallback(a) => format!("fallback {a:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::{ProcessIdentity, RemoteMatcher, Rule, RuleSet};
    use hush_ipc::ext::{FlowProcess, chunks};

    fn flow(id: u64, proto: u8, remote: &str, host: Option<&str>) -> FlowInfo {
        FlowInfo {
            flow_id: id,
            ts: 0,
            app: FlowProcess {
                identity: ProcessIdentity { path: "/usr/bin/curl".into(), code_id: None, uid: 501, is_system: false },
                pid: 9,
            },
            helper: None,
            direction: Direction::Outgoing,
            protocol: proto,
            local: None,
            remote: remote.parse().unwrap(),
            hostname: host.map(str::to_owned),
            hostname_source: host.map(|_| HostnameSource::System),
        }
    }

    fn load(dp: &mut DataPlane, rules: Vec<Rule>) {
        for c in chunks(&RuleSet { rules, ..RuleSet::default() }, BlobKind::RuleSet { generation: 1 }).unwrap() {
            dp.handle(c);
        }
    }

    #[test]
    fn dns_blocks_only_name_rules_for_any_port() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        let mut port_only = Rule::new(2, Action::Deny, RemoteMatcher::Hosts(vec!["web.test".into()]));
        port_only.ports = hush_core::PortRange::single(443);
        load(
            &mut dp,
            vec![
                Rule::new(1, Action::Deny, RemoteMatcher::Domains(vec!["adult.test".into()])),
                port_only,
                Rule::new(3, Action::Deny, RemoteMatcher::Any),
            ],
        );
        let app = flow(1, 6, "1.2.3.4:443", None).app.identity;
        assert_eq!(dp.dns_block(&app, "www.adult.test", 0).as_deref(), Some("rule:1"));
        assert_eq!(dp.dns_block(&app, "web.test", 0), None, "port-specific rules do not block lookups");
        assert_eq!(dp.dns_block(&app, "other.test", 0), None, "deny-anywhere rules do not block lookups");
    }

    #[test]
    fn lookalikes_are_blocked_unless_you_allow_them() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        load(&mut dp, vec![Rule::new(1, Action::Allow, RemoteMatcher::Domains(vec!["paypa1.com".into()]))]);
        let app = flow(1, 6, "1.2.3.4:443", None).app.identity;
        assert_eq!(dp.dns_block(&app, "rnicrosoft.com", 0), None, "only once DNS settings arrive");
        let mut st = hush_core::Settings::default().dns;
        st.block_lookalikes = true;
        dp.handle(DaemonToExt::Dns(st.clone()));
        assert_eq!(dp.dns_block(&app, "login.rnicrosoft.com", 0).as_deref(), Some("lookalike:microsoft.com"));
        assert_eq!(dp.dns_block(&app, "paypa1.com", 0), None, "your allow rule wins");
        assert_eq!(dp.dns_block(&app, "www.microsoft.com", 0), None);
        st.block_lookalikes = false;
        dp.handle(DaemonToExt::Dns(st));
        assert_eq!(dp.dns_block(&app, "rnicrosoft.com", 0), None, "can be switched off");
    }

    #[test]
    fn own_extension_is_never_filtered() {
        let mut dp = DataPlane::new(false);
        let mut f = flow(1, 6, "9.9.9.9:443", None);
        f.app.identity.code_id =
            Some(hush_core::CodeId { team: Some(hush_core::product::TEAM_ID.into()), signing_id: hush_core::product::EXTENSION_ID.into() });
        assert_eq!(dp.new_flow(&mut f, true, 0), Verdict::Allow, "even fail-closed with no rules");
        assert!(dp.outbox.is_empty(), "not logged");
        let mut svc = flow(2, 6, "185.199.108.133:443", None);
        svc.app.identity.code_id = Some(hush_core::CodeId { team: Some(hush_core::product::TEAM_ID.into()), signing_id: "hushd".into() });
        assert_eq!(dp.new_flow(&mut svc, true, 0), Verdict::Allow, "Hush's own service too");
        let mut other = flow(3, 6, "185.199.108.133:443", None);
        other.app.identity.code_id = Some(hush_core::CodeId { team: Some("ABCDE12345".into()), signing_id: "hushd".into() });
        assert_ne!(dp.new_flow(&mut other, true, 0), Verdict::Allow, "the name alone is not enough");
    }

    #[test]
    fn lists_arrive_separately_and_are_cached() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        let stub = Blocklist { id: ListId(5), enabled: true, ..Blocklist::default() };
        let set = RuleSet { blocklists: vec![stub], ..RuleSet::default() };
        for c in chunks(&set, BlobKind::RuleSet { generation: 1 }).unwrap() {
            dp.handle(c);
        }
        assert_eq!(dp.new_flow(&mut flow(1, 6, "1.2.3.4:443", Some("ads.test")), false, 0), Verdict::Pause);
        let full = Blocklist { id: ListId(5), enabled: true, domains: vec!["ads.test".into()], ..Blocklist::default() };
        for c in chunks(&full, BlobKind::List { id: ListId(5), version: 1 }).unwrap() {
            dp.handle(c);
        }
        assert_eq!(dp.new_flow(&mut flow(2, 6, "1.2.3.4:443", Some("ads.test")), false, 0), Verdict::Deny);
        // A new rule set reuses the cached entries.
        for c in chunks(&set, BlobKind::RuleSet { generation: 2 }).unwrap() {
            dp.handle(c);
        }
        assert_eq!(dp.new_flow(&mut flow(3, 6, "1.2.3.4:443", Some("ads.test")), false, 0), Verdict::Deny);
    }

    #[test]
    fn falls_back_until_rules_arrive() {
        let mut open = DataPlane::new(true);
        assert_eq!(open.new_flow(&mut flow(1, 6, "1.2.3.4:443", None), true, 0), Verdict::Allow);
        let mut closed = DataPlane::new(false);
        assert_eq!(closed.new_flow(&mut flow(1, 6, "1.2.3.4:443", None), true, 0), Verdict::Deny);
        assert!(matches!(closed.outbox[0], ExtToDaemon::Flow { outcome: FlowOutcome::Fallback(Action::Deny), .. }));
    }

    #[test]
    fn rules_modes_and_pausing() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        load(&mut dp, vec![Rule::new(1, Action::Deny, RemoteMatcher::Hosts(vec!["bad.test".into()]))]);
        assert_eq!(dp.new_flow(&mut flow(1, 6, "1.2.3.4:443", Some("bad.test")), true, 0), Verdict::Deny);
        assert_eq!(dp.new_flow(&mut flow(2, 6, "1.2.3.4:443", Some("good.test")), true, 0), Verdict::Pause);
        assert_eq!(dp.paused_count(), 1);
        assert_eq!(dp.handle(DaemonToExt::Resolve { flow_id: 2, action: Action::Allow }), vec![Resume { flow_id: 2, allow: true }]);
        assert!(dp.handle(DaemonToExt::Resolve { flow_id: 2, action: Action::Allow }).is_empty(), "only once");
        dp.handle(DaemonToExt::Config { mode: FilterMode::SilentDeny, fail_open: true });
        assert_eq!(dp.new_flow(&mut flow(3, 6, "1.2.3.4:443", Some("good.test")), true, 0), Verdict::Deny);
    }

    #[test]
    fn udp_pauses_are_settled_before_the_os_drops_them() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        load(&mut dp, vec![]);
        assert_eq!(dp.new_flow(&mut flow(1, 17, "1.2.3.4:443", Some("x.test")), true, 100), Verdict::Pause);
        assert_eq!(dp.new_flow(&mut flow(2, 6, "1.2.3.4:443", Some("x.test")), true, 100), Verdict::Pause);
        assert!(dp.tick(108).is_empty());
        assert_eq!(dp.tick(109), vec![Resume { flow_id: 1, allow: false }]);
        assert_eq!(dp.paused_count(), 1, "TCP keeps waiting");
        dp.daemon_disconnected(110);
        assert!(dp.tick(120).is_empty());
        assert_eq!(dp.tick(140), vec![Resume { flow_id: 2, allow: true }], "fail-open after the grace period");
    }

    #[test]
    fn peeks_for_tls_names_then_decides() {
        let mut dp = DataPlane::new(true);
        dp.daemon_connected();
        load(&mut dp, vec![Rule::new(1, Action::Deny, RemoteMatcher::Domains(vec!["tracker.test".into()]))]);
        let mut f = flow(1, 6, "1.2.3.4:443", None);
        assert_eq!(dp.new_flow(&mut f, true, 0), Verdict::PeekOutbound);
        let hello = crate::sni::tests::client_hello("cdn.tracker.test");
        assert_eq!(dp.first_outbound_data(&mut f, &hello, 0), Verdict::Deny);
        assert_eq!(f.hostname_source, Some(HostnameSource::Tls));
    }

    #[test]
    fn dns_answers_name_later_flows() {
        use hickory_proto::op::{Message, MessageType, Query};
        use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
        let mut m = Message::query();
        m.metadata.message_type = MessageType::Response;
        let name = Name::from_ascii("Ads.Example.com.").unwrap();
        m.add_query(Query::query(name.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(name, 60, RData::A(A::new(5, 6, 7, 8))));
        let bytes = m.to_vec().unwrap();
        let mut dp = DataPlane::new(true);
        let answers = dp.observe_dns_response(&bytes, 0).unwrap();
        assert_eq!((answers.name.as_str(), answers.addresses.len()), ("ads.example.com", 1));
        let mut f = flow(1, 6, "5.6.7.8:80", None);
        dp.attribute_hostname(&mut f, 10);
        assert_eq!((f.hostname.as_deref(), f.hostname_source), (Some("ads.example.com"), Some(HostnameSource::Dns)));
        let mut late = flow(2, 6, "5.6.7.8:80", None);
        dp.attribute_hostname(&mut late, 100_000);
        assert_eq!(late.hostname, None, "expired");
    }
}
