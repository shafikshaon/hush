//! Indexed rule matching.
//!
//! Rules and blocklist entries are indexed by (remote slot, process selector).
//! A decision walks the remote slots that apply to the connection from most
//! to least specific and stops at the first slot with a match: since the
//! remote kind and precision come right after priority in the precedence
//! order, nothing in a later slot can win. High-priority rules live in a
//! separate index that is searched first.
//!
//! [`Engine::decide`] does not allocate.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::model::{
    Action, AppGroup, CodeId, Connection, Decision, Direction, GroupId, GroupMembers, ListId,
    Matched, OwnerMatch, PortRange, Priority, ProcessIdentity, ProcessKey, ProcessMatcher,
    RemoteMatcher, Rule, RuleId, RuleSet, UnixTime,
};
use crate::name::{self, NameError};
use crate::net::{IpNet, NetworkContext, canonical, mask4, mask6};
use crate::precedence::{RuleTraits, Specificity, list_traits, rule_traits};

type Map<K, V> = HashMap<K, V, foldhash::fast::RandomState>;

fn new_map<K, V>() -> Map<K, V> {
    HashMap::with_hasher(foldhash::fast::RandomState::default())
}

/// Most blocklists that can be enabled at once.
pub const MAX_ENABLED_BLOCKLISTS: usize = 64;

/// Why a rule was left out of the engine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// A host or domain is not a valid name.
    #[error(transparent)]
    InvalidName(#[from] NameError),
    /// The remote list is empty, so the rule can never match.
    #[error("remote list is empty")]
    EmptyRemote,
    /// The port range ends before it starts.
    #[error("port range {0}-{1} is reversed")]
    ReversedPorts(u16, u16),
}

/// Why no engine could be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// Too many enabled blocklists.
    #[error("{0} blocklists enabled; the limit is {MAX_ENABLED_BLOCKLISTS}")]
    TooManyBlocklists(usize),
}

/// Problems found while building that did not stop the build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildReport {
    /// Rules that were left out, with the reason.
    pub invalid_rules: Vec<(RuleId, RuleError)>,
    /// Blocklist entries that were not valid names.
    pub invalid_list_entries: usize,
}

/// Checks a rule the way the engine does before indexing it.
pub fn validate_rule(rule: &Rule) -> Result<(), RuleError> {
    if rule.ports.first > rule.ports.last {
        return Err(RuleError::ReversedPorts(rule.ports.first, rule.ports.last));
    }
    match &rule.remote {
        RemoteMatcher::Domains(v) | RemoteMatcher::Hosts(v) => {
            if v.is_empty() {
                return Err(RuleError::EmptyRemote);
            }
            for n in v {
                name::normalize(n)?;
            }
        }
        RemoteMatcher::Addresses(v) if v.is_empty() => return Err(RuleError::EmptyRemote),
        _ => {}
    }
    Ok(())
}

/// Whether a rule takes part at all: enabled, in an enabled group, in the active profile.
pub(crate) fn rule_is_active(set: &RuleSet, rule: &Rule) -> bool {
    rule.enabled
        && rule.profile.is_none_or(|p| set.profile == Some(p))
        && rule.group.is_none_or(|g| {
            set.rule_groups
                .iter()
                .find(|x| x.id == g)
                .is_none_or(|x| x.enabled)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Special {
    DnsServers,
    Broadcast,
    Multicast,
    Bonjour,
    LocalNetwork,
}

/// Remote slots in precedence order (most specific first) for special kinds.
const SPECIALS: [(Special, u8); 5] = [
    (Special::DnsServers, 5),
    (Special::Broadcast, 4),
    (Special::Multicast, 3),
    (Special::Bonjour, 2),
    (Special::LocalNetwork, 1),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Slot {
    Any,
    Special(Special),
    Host(u32),
    Domain(u32),
    V4(u32, u8),
    V6(u128, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ProcSel {
    Any,
    Group(GroupId),
    Key(u32),
}

#[derive(Debug)]
struct CompiledRule {
    id: RuleId,
    action: Action,
    traits: RuleTraits,
    process: ProcessMatcher,
    via: Option<ProcessKey>,
    owner: OwnerMatch,
    direction: crate::model::DirectionMatch,
    ports: PortRange,
    protocol: Option<u8>,
    expires_at: Option<UnixTime>,
}

#[derive(Debug, Default)]
struct Lists {
    hosts: Map<Box<str>, u64>,
    domains: Map<Box<str>, u64>,
    v4: Vec<Map<u32, u64>>,
    v6: Vec<Map<u128, u64>>,
    ids: Vec<ListId>,
}

/// A compiled, immutable rule set. Build a new one to change anything.
#[derive(Debug)]
pub struct Engine {
    rules: Vec<CompiledRule>,
    high: Map<(Slot, ProcSel), Vec<u32>>,
    regular: Map<(Slot, ProcSel), Vec<u32>>,
    names: Map<Box<str>, u32>,
    path_ids: Map<Box<str>, u32>,
    code_ids: Map<CodeId, u32>,
    key_groups: Vec<Vec<GroupId>>,
    groups: Map<GroupId, AppGroup>,
    system_groups: Vec<GroupId>,
    prefix_groups: Vec<(Box<str>, GroupId)>,
    lists: Lists,
    v4_lens: Vec<u8>,
    v6_lens: Vec<u8>,
    network: NetworkContext,
}

type Best = Option<(Specificity, Action, Matched)>;

fn offer(best: &mut Best, spec: Specificity, action: Action, matched: Matched) {
    if best.as_ref().is_none_or(|(s, _, _)| spec > *s) {
        *best = Some((spec, action, matched));
    }
}

impl Engine {
    /// Compiles a rule set. Invalid rules and list entries are skipped and reported.
    pub fn build(set: &RuleSet) -> Result<(Engine, BuildReport), BuildError> {
        let enabled_lists: Vec<_> = set.blocklists.iter().filter(|l| l.enabled).collect();
        if enabled_lists.len() > MAX_ENABLED_BLOCKLISTS {
            return Err(BuildError::TooManyBlocklists(enabled_lists.len()));
        }
        let mut e = Engine {
            rules: Vec::new(),
            high: new_map(),
            regular: new_map(),
            names: new_map(),
            path_ids: new_map(),
            code_ids: new_map(),
            key_groups: Vec::new(),
            groups: new_map(),
            system_groups: Vec::new(),
            prefix_groups: Vec::new(),
            lists: Lists {
                v4: (0..=32).map(|_| new_map()).collect(),
                v6: (0..=128).map(|_| new_map()).collect(),
                ..Lists::default()
            },
            v4_lens: Vec::new(),
            v6_lens: Vec::new(),
            network: set.network.clone(),
        };
        let mut report = BuildReport::default();

        for g in &set.app_groups {
            e.groups.insert(g.id, g.clone());
            match &g.members {
                GroupMembers::System => e.system_groups.push(g.id),
                GroupMembers::PathPrefix(p) => e.prefix_groups.push((p.clone(), g.id)),
                GroupMembers::Keys(keys) => {
                    for k in keys {
                        let id = e.intern_key(k);
                        e.key_groups[id as usize].push(g.id);
                    }
                }
            }
        }

        let mut v4_lens = [false; 33];
        let mut v6_lens = [false; 129];
        for rule in set.rules.iter().filter(|r| rule_is_active(set, r)) {
            if let Err(err) = validate_rule(rule) {
                report.invalid_rules.push((rule.id, err));
                continue;
            }
            let index = u32::try_from(e.rules.len()).unwrap_or(u32::MAX);
            let sel = match &rule.process {
                ProcessMatcher::Any => ProcSel::Any,
                ProcessMatcher::Group(g) => ProcSel::Group(*g),
                ProcessMatcher::Key(k) => ProcSel::Key(e.intern_key(k)),
            };
            let mut slots = Vec::new();
            match &rule.remote {
                RemoteMatcher::Any => slots.push(Slot::Any),
                RemoteMatcher::LocalNetwork => slots.push(Slot::Special(Special::LocalNetwork)),
                RemoteMatcher::Bonjour => slots.push(Slot::Special(Special::Bonjour)),
                RemoteMatcher::Multicast => slots.push(Slot::Special(Special::Multicast)),
                RemoteMatcher::Broadcast => slots.push(Slot::Special(Special::Broadcast)),
                RemoteMatcher::DnsServers => slots.push(Slot::Special(Special::DnsServers)),
                RemoteMatcher::Hosts(v) => {
                    for n in v.iter().filter_map(|n| name::normalize(n).ok()) {
                        slots.push(Slot::Host(e.intern_name(n)));
                    }
                }
                RemoteMatcher::Domains(v) => {
                    for n in v.iter().filter_map(|n| name::normalize(n).ok()) {
                        slots.push(Slot::Domain(e.intern_name(n)));
                    }
                }
                RemoteMatcher::Addresses(v) => {
                    for net in v {
                        // A /0 network ranks as "any" but only covers its own family; it is probed with Slot::Any.
                        slots.push(match *net {
                            IpNet::V4 { len: 0, .. } => Slot::V4(0, 0),
                            IpNet::V6 { len: 0, .. } => Slot::V6(0, 0),
                            IpNet::V4 { addr, len } => {
                                v4_lens[usize::from(len)] = true;
                                Slot::V4(addr, len)
                            }
                            IpNet::V6 { addr, len } => {
                                v6_lens[usize::from(len)] = true;
                                Slot::V6(addr, len)
                            }
                        });
                    }
                }
            }
            slots.sort_unstable();
            slots.dedup();
            let target = if rule.priority == Priority::High {
                &mut e.high
            } else {
                &mut e.regular
            };
            for slot in slots {
                target.entry((slot, sel)).or_default().push(index);
            }
            e.rules.push(CompiledRule {
                id: rule.id,
                action: rule.action,
                traits: rule_traits(rule),
                process: rule.process.clone(),
                via: rule.via.clone(),
                owner: rule.owner,
                direction: rule.direction,
                ports: rule.ports,
                protocol: rule.protocol,
                expires_at: rule.expires_at,
            });
        }

        for (pos, list) in enabled_lists.iter().enumerate() {
            let bit = 1u64 << pos;
            e.lists.ids.push(list.id);
            for (src, dst) in [
                (&list.hosts, &mut e.lists.hosts),
                (&list.domains, &mut e.lists.domains),
            ] {
                for n in src {
                    match name::normalize(n) {
                        Ok(n) => *dst.entry(n.into_boxed_str()).or_default() |= bit,
                        Err(_) => report.invalid_list_entries += 1,
                    }
                }
            }
            for net in &list.networks {
                match *net {
                    IpNet::V4 { addr, len } => {
                        v4_lens[usize::from(len)] = true;
                        *e.lists.v4[usize::from(len)].entry(addr).or_default() |= bit;
                    }
                    IpNet::V6 { addr, len } => {
                        v6_lens[usize::from(len)] = true;
                        *e.lists.v6[usize::from(len)].entry(addr).or_default() |= bit;
                    }
                }
            }
        }
        e.v4_lens = (0..=32u8)
            .rev()
            .filter(|l| v4_lens[usize::from(*l)])
            .collect();
        e.v6_lens = (0..=128u8)
            .rev()
            .filter(|l| v6_lens[usize::from(*l)])
            .collect();
        Ok((e, report))
    }

    fn intern_key(&mut self, k: &ProcessKey) -> u32 {
        let next = u32::try_from(self.key_groups.len()).unwrap_or(u32::MAX);
        let id = match k {
            ProcessKey::Path(p) => *self.path_ids.entry(p.clone()).or_insert(next),
            ProcessKey::Code(c) => *self.code_ids.entry(c.clone()).or_insert(next),
        };
        if id == next {
            self.key_groups.push(Vec::new());
        }
        id
    }

    fn intern_name(&mut self, n: String) -> u32 {
        let next = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
        *self.names.entry(n.into_boxed_str()).or_insert(next)
    }

    /// Number of compiled user rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Decides a connection. `None` means nothing matched; the caller applies
    /// the alert or Silent Mode policy.
    pub fn decide(&self, c: &Connection<'_>, now: UnixTime) -> Option<Decision> {
        let to_decision =
            |(specificity, action, matched): (Specificity, Action, Matched)| Decision {
                action,
                matched,
                specificity,
            };
        if !self.high.is_empty()
            && let Some(best) = self.scan(&self.high, false, c, now)
        {
            return Some(to_decision(best));
        }
        self.scan(&self.regular, true, c, now).map(to_decision)
    }

    fn scan(
        &self,
        index: &Map<(Slot, ProcSel), Vec<u32>>,
        with_lists: bool,
        c: &Connection<'_>,
        now: UnixTime,
    ) -> Best {
        let with_lists = with_lists && c.direction == Direction::Outgoing;
        let mut best: Best = None;
        let ip = canonical(c.remote_ip);

        // Addresses: longest prefix first.
        match ip {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                // Length 0 means "any" and is handled last.
                for &len in self.v4_lens.iter().filter(|l| **l > 0) {
                    let net = a & mask4(len);
                    let precision = u16::from(len) + 96;
                    self.probe(index, Slot::V4(net, len), 8, precision, c, now, &mut best);
                    if with_lists && let Some(m) = self.lists.v4[usize::from(len)].get(&net) {
                        self.offer_lists(*m, 8, precision, &mut best);
                    }
                    if best.is_some() {
                        return best;
                    }
                }
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                for &len in self.v6_lens.iter().filter(|l| **l > 0) {
                    let net = a & mask6(len);
                    let precision = u16::from(len);
                    self.probe(index, Slot::V6(net, len), 8, precision, c, now, &mut best);
                    if with_lists && let Some(m) = self.lists.v6[usize::from(len)].get(&net) {
                        self.offer_lists(*m, 8, precision, &mut best);
                    }
                    if best.is_some() {
                        return best;
                    }
                }
            }
        }

        // Names are only known, and only trusted, for outgoing connections.
        if let (Some(host), Direction::Outgoing) = (c.hostname, c.direction) {
            debug_assert!(
                name::is_normalized(host),
                "hostname must be normalized: {host:?}"
            );
            if let Some(id) = self.names.get(host) {
                self.probe(index, Slot::Host(*id), 7, 0, c, now, &mut best);
            }
            if with_lists && let Some(m) = self.lists.hosts.get(host) {
                self.offer_lists(*m, 7, 0, &mut best);
            }
            if best.is_some() {
                return best;
            }
            for suffix in name::suffixes(host) {
                let depth = name::label_count(suffix);
                if let Some(id) = self.names.get(suffix) {
                    self.probe(index, Slot::Domain(*id), 6, depth, c, now, &mut best);
                }
                if with_lists && let Some(m) = self.lists.domains.get(suffix) {
                    self.offer_lists(*m, 6, depth, &mut best);
                }
                if best.is_some() {
                    return best;
                }
            }
        }

        for (special, rank) in SPECIALS {
            let applies = match special {
                Special::DnsServers => self.network.is_dns_server(ip),
                Special::Broadcast => self.network.is_broadcast(ip),
                Special::Multicast => NetworkContext::is_multicast(ip),
                Special::Bonjour => NetworkContext::is_bonjour(ip),
                Special::LocalNetwork => self.network.is_local_network(ip),
            };
            if applies {
                self.probe(index, Slot::Special(special), rank, 0, c, now, &mut best);
                if best.is_some() {
                    return best;
                }
            }
        }

        self.probe(index, Slot::Any, 0, 0, c, now, &mut best);
        let family_any = match ip {
            IpAddr::V4(_) => Slot::V4(0, 0),
            IpAddr::V6(_) => Slot::V6(0, 0),
        };
        self.probe(index, family_any, 0, 0, c, now, &mut best);
        if with_lists {
            let any = match ip {
                IpAddr::V4(_) => self.lists.v4[0].get(&0),
                IpAddr::V6(_) => self.lists.v6[0].get(&0),
            };
            if let Some(m) = any {
                self.offer_lists(*m, 0, 0, &mut best);
            }
        }
        best
    }

    fn offer_lists(&self, mask: u64, rank: u8, precision: u16, best: &mut Best) {
        let pos = mask.trailing_zeros() as usize;
        if let Some(id) = self.lists.ids.get(pos) {
            offer(
                best,
                list_traits(pos).with_remote(rank, precision),
                Action::Deny,
                Matched::Blocklist(*id),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn probe(
        &self,
        index: &Map<(Slot, ProcSel), Vec<u32>>,
        slot: Slot,
        rank: u8,
        precision: u16,
        c: &Connection<'_>,
        now: UnixTime,
        best: &mut Best,
    ) {
        let mut visit = |sel: ProcSel| {
            let Some(found) = index.get(&(slot, sel)) else {
                return;
            };
            for &i in found {
                let Some(r) = self.rules.get(i as usize) else {
                    continue;
                };
                if self.passes(r, c, now) {
                    offer(
                        best,
                        r.traits.with_remote(rank, precision),
                        r.action,
                        Matched::Rule(r.id),
                    );
                }
            }
        };
        visit(ProcSel::Any);
        self.for_each_sel(c.app, &mut visit);
        if let Some(h) = c.helper {
            self.for_each_sel(h, &mut visit);
        }
    }

    fn for_each_sel(&self, p: &ProcessIdentity, f: &mut impl FnMut(ProcSel)) {
        let path_id = self.path_ids.get(&*p.path).copied();
        let code_id = p
            .code_id
            .as_ref()
            .and_then(|c| self.code_ids.get(c))
            .copied();
        for id in [path_id, code_id].into_iter().flatten() {
            f(ProcSel::Key(id));
            for g in &self.key_groups[id as usize] {
                f(ProcSel::Group(*g));
            }
        }
        if p.is_system {
            for g in &self.system_groups {
                f(ProcSel::Group(*g));
            }
        }
        for (prefix, g) in &self.prefix_groups {
            if p.path.starts_with(&**prefix) {
                f(ProcSel::Group(*g));
            }
        }
    }

    fn matches_process(&self, m: &ProcessMatcher, p: &ProcessIdentity) -> bool {
        match m {
            ProcessMatcher::Any => true,
            ProcessMatcher::Key(k) => p.has_key(k),
            ProcessMatcher::Group(g) => self.groups.get(g).is_some_and(|grp| grp.contains(p)),
        }
    }

    fn passes(&self, r: &CompiledRule, c: &Connection<'_>, now: UnixTime) -> bool {
        r.expires_at.is_none_or(|t| now < t)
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
                    self.matches_process(&r.process, c.app)
                        && c.helper.is_some_and(|h| h.has_key(v))
                }
                None => {
                    self.matches_process(&r.process, c.app)
                        || c.helper
                            .is_some_and(|h| self.matches_process(&r.process, h))
                }
            }
    }
}
