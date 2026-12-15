//! Domain types shared by the engine, storage and UI.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::net::IpNet;

/// Stable identifier of a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleId(pub u64);

/// Identifier of an application group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupId(pub u32);

/// Identifier of a rule group (a set of rules toggled together).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleGroupId(pub u32);

/// Identifier of a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProfileId(pub u32);

/// Identifier of a blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct ListId(pub u32);

/// Seconds since the Unix epoch.
pub type UnixTime = u64;

/// What to do with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    /// Let it through.
    Allow,
    /// Block it; the app sees a network error.
    Deny,
    /// Hold it and ask the user.
    Ask,
}

/// Who opened the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    /// This machine connected out.
    Outgoing,
    /// A remote machine connected in.
    Incoming,
}

/// Which directions a rule covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirectionMatch {
    /// Outgoing only.
    Outgoing,
    /// Incoming only.
    Incoming,
    /// Both.
    Both,
}

impl DirectionMatch {
    /// Whether a connection in direction `d` is covered.
    pub fn matches(self, d: Direction) -> bool {
        matches!(
            (self, d),
            (DirectionMatch::Both, _) | (DirectionMatch::Outgoing, Direction::Outgoing) | (DirectionMatch::Incoming, Direction::Incoming)
        )
    }
}

/// Rule priority. High-priority rules beat every regular rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Priority {
    /// Default.
    Regular,
    /// Overrides precedence; use sparingly.
    High,
}

/// Inclusive port range. `0..=65535` means any port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    /// First port.
    pub first: u16,
    /// Last port, `>= first`.
    pub last: u16,
}

impl PortRange {
    /// Every port.
    pub const ANY: PortRange = PortRange { first: 0, last: u16::MAX };

    /// A single port.
    pub fn single(port: u16) -> Self {
        PortRange { first: port, last: port }
    }

    /// Whether `port` is inside.
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    /// Number of ports covered.
    pub fn width(&self) -> u32 {
        u32::from(self.last).saturating_sub(u32::from(self.first)) + 1
    }
}

/// IANA protocol numbers used in rules.
pub mod protocol {
    /// ICMP.
    pub const ICMP: u8 = 1;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// ICMPv6.
    pub const ICMPV6: u8 = 58;
}

/// A code-signing identity on macOS.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CodeId {
    /// Developer team ID; `None` for Apple platform binaries.
    pub team: Option<Box<str>>,
    /// Signing identifier, usually the bundle ID.
    pub signing_id: Box<str>,
}

/// How a rule names one program.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProcessKey {
    /// By code signature; survives moves, renames and updates.
    Code(CodeId),
    /// By executable path.
    Path(Box<str>),
}

/// A running program, as identified by the platform layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// Executable path.
    pub path: Box<str>,
    /// Valid code signature, if any.
    pub code_id: Option<CodeId>,
    /// Owning user ID.
    pub uid: u32,
    /// Whether the platform treats this as a system process.
    pub is_system: bool,
}

impl ProcessIdentity {
    /// Whether `key` names this program.
    pub fn has_key(&self, key: &ProcessKey) -> bool {
        match key {
            ProcessKey::Code(c) => self.code_id.as_ref() == Some(c),
            ProcessKey::Path(p) => *self.path == **p,
        }
    }
}

/// Who belongs to an application group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupMembers {
    /// Every process the platform marks as a system process.
    System,
    /// Explicitly listed programs.
    Keys(Vec<ProcessKey>),
    /// Every executable under a path prefix.
    PathPrefix(Box<str>),
    /// Every executable whose path contains this text (for example the
    /// simulator, whose apps live in each user's and the system's CoreSimulator folders).
    PathContains(Box<str>),
    /// macOS's own background services: Apple-signed programs in folders
    /// System Integrity Protection makes read-only. Unlike [`GroupMembers::System`]
    /// (anything running as a system user), this leaves out third-party daemons
    /// and command-line tools such as curl or ssh.
    AppleServices,
    /// Every executable whose path contains any of these.
    PathsContaining(Vec<Box<str>>),
}

/// Folders of macOS's own background services (all protected by SIP).
pub const APPLE_SERVICE_DIRS: [&str; 4] = ["/System/", "/usr/libexec/", "/usr/sbin/", "/Library/Apple/"];

impl ProcessIdentity {
    /// Whether this is one of macOS's own background services.
    pub fn is_apple_service(&self) -> bool {
        self.code_id.as_ref().is_some_and(|c| c.team.is_none()) && APPLE_SERVICE_DIRS.iter().any(|d| self.path.starts_with(d))
    }
}

/// A named set of programs that rules can target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroup {
    /// Identifier.
    pub id: GroupId,
    /// Membership.
    pub members: GroupMembers,
}

impl AppGroup {
    /// Whether `p` belongs to this group.
    pub fn contains(&self, p: &ProcessIdentity) -> bool {
        match &self.members {
            GroupMembers::System => p.is_system,
            GroupMembers::Keys(keys) => keys.iter().any(|k| p.has_key(k)),
            GroupMembers::PathPrefix(prefix) => p.path.starts_with(&**prefix),
            GroupMembers::PathContains(part) => p.path.contains(&**part),
            GroupMembers::AppleServices => p.is_apple_service(),
            GroupMembers::PathsContaining(parts) => parts.iter().any(|x| p.path.contains(&**x)),
        }
    }
}

/// Which programs a rule applies to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessMatcher {
    /// Every program.
    Any,
    /// Members of an application group.
    Group(GroupId),
    /// One program.
    Key(ProcessKey),
}

/// Which process owners a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OwnerMatch {
    /// Any owner.
    Any,
    /// System processes.
    System,
    /// Processes of one user.
    User(u32),
}

/// Which remote end a rule applies to. Listed from least to most specific.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteMatcher {
    /// Anything.
    Any,
    /// Private, link-local and attached networks, Bonjour and broadcast.
    LocalNetwork,
    /// mDNS group addresses.
    Bonjour,
    /// Multicast addresses.
    Multicast,
    /// Broadcast addresses.
    Broadcast,
    /// The configured resolvers.
    DnsServers,
    /// These domains and all their subdomains.
    Domains(Vec<String>),
    /// Exactly these host names.
    Hosts(Vec<String>),
    /// These addresses or networks.
    Addresses(Vec<IpNet>),
}

impl RemoteMatcher {
    /// Rank for precedence: higher is more specific.
    pub fn rank(&self) -> u8 {
        match self {
            RemoteMatcher::Any => 0,
            RemoteMatcher::LocalNetwork => 1,
            RemoteMatcher::Bonjour => 2,
            RemoteMatcher::Multicast => 3,
            RemoteMatcher::Broadcast => 4,
            RemoteMatcher::DnsServers => 5,
            RemoteMatcher::Domains(_) => 6,
            RemoteMatcher::Hosts(_) => 7,
            RemoteMatcher::Addresses(_) => 8,
        }
    }
}

/// A user rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Identifier; also the final tie-breaker (lower wins).
    pub id: RuleId,
    /// Disabled rules behave as if deleted.
    pub enabled: bool,
    /// Rule group, if any. A disabled group disables its rules.
    pub group: Option<RuleGroupId>,
    /// Only active in this profile; `None` means every profile.
    pub profile: Option<ProfileId>,
    /// Program the rule applies to.
    pub process: ProcessMatcher,
    /// If set, the connection must also go through this helper ("Terminal via ping").
    pub via: Option<ProcessKey>,
    /// Process owner.
    pub owner: OwnerMatch,
    /// Directions covered.
    pub direction: DirectionMatch,
    /// Remote end.
    pub remote: RemoteMatcher,
    /// Remote port for outgoing connections, local port for incoming ones.
    pub ports: PortRange,
    /// IANA protocol number; `None` means any.
    pub protocol: Option<u8>,
    /// Action.
    pub action: Action,
    /// Priority.
    pub priority: Priority,
    /// The rule stops matching at this time.
    pub expires_at: Option<UnixTime>,
}

impl Rule {
    /// An enabled rule for any program, any direction, port and protocol.
    /// Tests and imports start from this and change what they need.
    pub fn new(id: u64, action: Action, remote: RemoteMatcher) -> Self {
        Rule {
            id: RuleId(id),
            enabled: true,
            group: None,
            profile: None,
            process: ProcessMatcher::Any,
            via: None,
            owner: OwnerMatch::Any,
            direction: DirectionMatch::Outgoing,
            remote,
            ports: PortRange::ANY,
            protocol: None,
            action,
            priority: Priority::Regular,
            expires_at: None,
        }
    }
}

/// A rule group's switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGroup {
    /// Identifier.
    pub id: RuleGroupId,
    /// Off means all its rules are ignored.
    pub enabled: bool,
}

/// Parsed blocklist contents. Every entry denies outgoing connections from any program.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocklist {
    /// Identifier.
    pub id: ListId,
    /// Off means ignored.
    pub enabled: bool,
    /// Exact host names.
    pub hosts: Vec<String>,
    /// Domains including subdomains.
    pub domains: Vec<String>,
    /// Addresses and networks.
    pub networks: Vec<IpNet>,
}

/// Everything the engine is built from.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RuleSet {
    /// User rules.
    pub rules: Vec<Rule>,
    /// Rule group switches. Rules naming an unknown group are treated as enabled.
    pub rule_groups: Vec<RuleGroup>,
    /// Application groups.
    pub app_groups: Vec<AppGroup>,
    /// Blocklists. At most 64 may be enabled at once.
    pub blocklists: Vec<Blocklist>,
    /// Current network facts.
    pub network: crate::net::NetworkContext,
    /// Active profile.
    pub profile: Option<ProfileId>,
}

/// One connection to decide on.
#[derive(Clone, Copy, Debug)]
pub struct Connection<'a> {
    /// The app responsible.
    pub app: &'a ProcessIdentity,
    /// The process that actually opened the socket, when different from `app`.
    pub helper: Option<&'a ProcessIdentity>,
    /// Direction.
    pub direction: Direction,
    /// IANA protocol number.
    pub protocol: u8,
    /// Remote address.
    pub remote_ip: IpAddr,
    /// Remote port for outgoing connections, local port for incoming ones; 0 if the protocol has none.
    pub port: u16,
    /// Remote host name, normalized with [`crate::name::normalize`]. Ignored for incoming connections.
    pub hostname: Option<&'a str>,
}

/// What decided a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Matched {
    /// A user rule.
    Rule(RuleId),
    /// A blocklist entry.
    Blocklist(ListId),
}

/// The engine's answer for a connection that some rule matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// What to do.
    pub action: Action,
    /// Which rule or list decided.
    pub matched: Matched,
    /// Why it won; shown by the inspector.
    pub specificity: crate::precedence::Specificity,
}
