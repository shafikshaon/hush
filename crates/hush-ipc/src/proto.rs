//! Messages between the daemon and the app or CLI.

use std::collections::BTreeMap;
use std::net::IpAddr;

use hush_core::{
    Action, BlocklistInfo, CodeId, Direction, FilterMode, GroupId, ListId, Profile, ProfileId, RuleGroupId, RuleGroupInfo, RuleId,
    RuleRecord, Settings, Specificity, UnixTime,
};
use serde::{Deserialize, Serialize};

use crate::ext::HostnameSource;

/// A request frame: the body is decoded separately so unknown kinds can be answered.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestFrame {
    /// Echoed in the response.
    pub id: u64,
    /// CBOR of a [`Request`].
    pub body: ciborium::Value,
}

/// Frames the daemon sends to the app or CLI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ServerFrame {
    /// Answer to a request.
    Response {
        /// Request ID.
        id: u64,
        /// Answer (boxed: responses are much larger than events).
        body: Box<Response>,
    },
    /// Pushed to subscribers.
    Event(Event),
}

/// What a client can ask for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Daemon and extension state.
    Status,
    /// Internal counters.
    Metrics,
    /// Start receiving [`Event`]s.
    Subscribe,
    /// Current settings.
    GetSettings,
    /// Replace settings.
    SetSettings(Box<Settings>),
    /// Switch filter mode.
    SetMode(FilterMode),
    /// Switch profile.
    SetProfile(Option<ProfileId>),
    /// All rules.
    ListRules,
    /// Create or replace a rule; ID 0 assigns a new one. Returns the stored rule.
    PutRule(Box<RuleRecord>),
    /// Delete rules.
    DeleteRules(Vec<RuleId>),
    /// Rule groups.
    ListRuleGroups,
    /// Create or replace a rule group; ID 0 assigns a new one.
    PutRuleGroup(RuleGroupInfo),
    /// Delete a rule group and its rules.
    DeleteRuleGroup(RuleGroupId),
    /// Download a subscribed group now.
    RefreshRuleGroup(RuleGroupId),
    /// Application groups.
    ListAppGroups,
    /// Create or replace an application group; ID 0 assigns a new one.
    PutAppGroup(AppGroupInfo),
    /// Delete an application group.
    DeleteAppGroup(GroupId),
    /// Profiles.
    ListProfiles,
    /// Create or replace a profile; ID 0 assigns a new one.
    PutProfile(Profile),
    /// Delete a profile and its rules.
    DeleteProfile(ProfileId),
    /// Report the current network so profiles can switch.
    NetworkChanged(NetworkInfo),
    /// Blocklists.
    ListBlocklists,
    /// Create or replace a blocklist; ID 0 assigns a new one.
    PutBlocklist(BlocklistInfo),
    /// Replace a local list's entries with text in its format.
    SetBlocklistText {
        /// List.
        id: ListId,
        /// Contents.
        text: String,
    },
    /// Delete a blocklist.
    DeleteBlocklist(ListId),
    /// Download a blocklist now.
    RefreshBlocklist(ListId),
    /// Pending alerts.
    ListAlerts,
    /// Answer an alert.
    AnswerAlert {
        /// Alert.
        alert: u64,
        /// Answer.
        answer: AlertAnswer,
    },
    /// Connections from the log.
    QueryConnections(ConnectionQuery),
    /// Traffic statistics.
    QueryTraffic(TrafficQuery),
    /// DNS lookups from the log.
    QueryDns(DnsQuery),
    /// Rules that apply to a connection, in precedence order.
    Inspect(u64),
    /// Analyse rules for problems.
    TidyUp,
    /// Export rules (all, or one group) as `.lsrules` JSON.
    ExportRules(Option<RuleGroupId>),
    /// Import `.lsrules` JSON into a new local group.
    ImportRules {
        /// Group name.
        name: String,
        /// JSON text.
        json: String,
    },
    /// Everything needed to restore this setup, as JSON.
    Backup,
    /// Replace everything with a backup.
    Restore(String),
    /// Erase connection, DNS and traffic history.
    ClearHistory,
    /// Ask the research assistant plugin (if any) about a connection.
    Explain(u64),
    /// DNS protection statistics since a time.
    DnsStats(UnixTime),
    /// Remove review items (alerts that are not holding a connection).
    DismissAlerts(Vec<u64>),
}

/// Daemon answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Response {
    /// Done, nothing to return.
    Ok,
    /// Something went wrong.
    Error(String),
    /// This daemon does not know the request kind.
    Unsupported,
    /// See [`Request::Status`].
    Status(Box<Status>),
    /// See [`Request::Metrics`].
    Metrics(BTreeMap<String, u64>),
    /// See [`Request::GetSettings`].
    Settings(Box<Settings>),
    /// See [`Request::ListRules`].
    Rules(Vec<RuleRecord>),
    /// A stored rule.
    Rule(Box<RuleRecord>),
    /// See [`Request::ListRuleGroups`].
    RuleGroups(Vec<RuleGroupInfo>),
    /// A stored rule group.
    RuleGroup(RuleGroupInfo),
    /// See [`Request::ListAppGroups`].
    AppGroups(Vec<AppGroupInfo>),
    /// A stored application group.
    AppGroup(AppGroupInfo),
    /// See [`Request::ListProfiles`].
    Profiles(Vec<Profile>),
    /// A stored profile.
    Profile(Profile),
    /// See [`Request::ListBlocklists`].
    Blocklists(Vec<BlocklistInfo>),
    /// A stored blocklist.
    Blocklist(BlocklistInfo),
    /// See [`Request::ListAlerts`].
    Alerts(Vec<Alert>),
    /// See [`Request::QueryConnections`].
    Connections(Vec<ConnectionEvent>),
    /// See [`Request::QueryTraffic`].
    Traffic(Vec<TrafficPoint>),
    /// See [`Request::QueryDns`].
    Dns(Vec<DnsRecord>),
    /// See [`Request::Inspect`].
    Inspection(Vec<RuleMatch>),
    /// See [`Request::TidyUp`].
    Findings(Vec<hush_core::tidy::Finding>),
    /// Text: exported rules, a backup, or an explanation.
    Text(String),
    /// See [`Request::DnsStats`].
    DnsStats(Box<DnsStats>),
}

/// A named application group as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroupInfo {
    /// Group.
    pub group: hush_core::AppGroup,
    /// Name.
    pub name: String,
    /// Built-in groups cannot be edited.
    pub builtin: bool,
}

/// The network the Mac is on, as seen by the app.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// Wi-Fi network name, if known.
    pub ssid: Option<String>,
    /// Default gateway hardware address.
    pub gateway_mac: Option<String>,
    /// DNS search domains.
    pub dns_domains: Vec<String>,
}

/// State of the system extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtensionState {
    /// Connected and filtering.
    Connected,
    /// Not connected; not installed, not approved, or not running.
    Disconnected,
}

/// Daemon status.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// Daemon version.
    pub version: String,
    /// Daemon build number (empty from daemons older than 0.3).
    #[serde(default)]
    pub build: String,
    /// Extension.
    pub extension: ExtensionState,
    /// Filter mode.
    pub mode: FilterMode,
    /// Active profile.
    pub profile: Option<ProfileId>,
    /// Pending alerts.
    pub pending_alerts: usize,
    /// Rules in effect.
    pub active_rules: usize,
    /// Blocklist entries in effect.
    pub blocklist_entries: u64,
    /// Encrypted DNS on.
    pub dns_enabled: bool,
    /// Per-resolver health.
    pub resolvers: Vec<ResolverMetrics>,
    /// Daemon start time.
    pub started: UnixTime,
}

/// How a connection was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecidedBy {
    /// A rule.
    Rule(RuleId),
    /// A blocklist.
    Blocklist(ListId),
    /// Silent Mode.
    SilentMode,
    /// The user answered an alert (once).
    Alert,
    /// Pending.
    Pending,
    /// Hush was not ready; fail-open or fail-closed applied.
    Fallback,
}

/// Verdict shown in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// Let through.
    Allowed,
    /// Blocked.
    Denied,
    /// Waiting for an answer.
    Pending,
}

/// A process as shown to the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInfo {
    /// Display name.
    pub name: String,
    /// Executable path.
    pub path: String,
    /// Code signature.
    pub code_id: Option<CodeId>,
    /// Process ID.
    pub pid: u32,
    /// Owner.
    pub uid: u32,
    /// System process.
    pub is_system: bool,
}

/// Approximate location of an address.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// ISO country code.
    pub country: Option<String>,
    /// City.
    pub city: Option<String>,
    /// Latitude.
    pub lat: Option<f32>,
    /// Longitude.
    pub lon: Option<f32>,
}

/// One connection, live or from the log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionEvent {
    /// Flow ID.
    pub id: u64,
    /// First seen.
    pub ts: UnixTime,
    /// Responsible app.
    pub app: AppInfo,
    /// Helper process.
    pub helper: Option<AppInfo>,
    /// Direction.
    pub direction: Direction,
    /// Protocol number.
    pub protocol: u8,
    /// Remote address.
    pub remote_ip: IpAddr,
    /// Remote port.
    pub remote_port: u16,
    /// Local port.
    pub local_port: u16,
    /// Remote host name.
    pub hostname: Option<String>,
    /// Name source.
    pub hostname_source: Option<HostnameSource>,
    /// Verdict.
    pub verdict: Verdict,
    /// Decider.
    pub decided_by: DecidedBy,
    /// Received bytes.
    pub bytes_in: u64,
    /// Sent bytes.
    pub bytes_out: u64,
    /// Still open.
    pub open: bool,
    /// Location of the remote address.
    pub location: Location,
}

/// A connection waiting for the user.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Alert ID.
    pub id: u64,
    /// The first connection.
    pub connection: ConnectionEvent,
    /// Attempts merged into this alert.
    pub attempts: u32,
    /// The connection is on hold waiting for this answer. False for review
    /// items (connections Silent Mode or the fallback already decided).
    pub pending: bool,
    /// Application groups the app belongs to, for the scope menu.
    pub groups: Vec<(GroupId, String)>,
}

/// Which programs an answer covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessScope {
    /// The app in the alert.
    ThisApp,
    /// One of its groups.
    Group(GroupId),
    /// Every program.
    Any,
}

/// Which remote end an answer covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteScope {
    /// The exact host name (or address when no name is known).
    Host,
    /// A domain and its subdomains.
    Domain(String),
    /// The address.
    Address,
    /// Anywhere.
    Any,
}

/// How long an answer lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Duration {
    /// This connection only; no rule.
    Once,
    /// Until the app quits.
    UntilQuit,
    /// Until the Mac restarts.
    UntilRestart,
    /// For a number of minutes.
    Minutes(u32),
    /// Permanently.
    Forever,
}

/// The user's answer to an alert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertAnswer {
    /// Allow or deny.
    pub action: Action,
    /// Programs.
    pub process: ProcessScope,
    /// Remote.
    pub remote: RemoteScope,
    /// Limit to this port.
    pub this_port: bool,
    /// Limit to this protocol.
    pub this_protocol: bool,
    /// Lifetime.
    pub duration: Duration,
}

/// Filters for the connection log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionQuery {
    /// From (inclusive).
    pub since: Option<UnixTime>,
    /// Until (exclusive).
    pub until: Option<UnixTime>,
    /// Substring of the app name or path.
    pub app: Option<String>,
    /// Substring of the host name or address.
    pub host: Option<String>,
    /// Country code.
    pub country: Option<String>,
    /// City substring.
    pub city: Option<String>,
    /// Only denied.
    pub denied_only: bool,
    /// Only incoming.
    pub incoming_only: bool,
    /// Most rows.
    pub limit: u32,
}

/// Resolution of traffic statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    /// One point per minute (last 48 hours).
    Minute,
    /// Per hour (last 30 days).
    Hour,
    /// Per day (last 12 months).
    Day,
}

/// A traffic statistics query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQuery {
    /// From.
    pub from: UnixTime,
    /// To.
    pub to: UnixTime,
    /// Resolution; `None` picks the finest one available for the range.
    pub resolution: Option<Resolution>,
    /// Limit to one app (path).
    pub app: Option<String>,
}

/// One point of traffic statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficPoint {
    /// Bucket start.
    pub ts: UnixTime,
    /// Received.
    pub bytes_in: u64,
    /// Sent.
    pub bytes_out: u64,
    /// Allowed connections.
    pub allowed: u64,
    /// Denied connections.
    pub denied: u64,
}

/// A DNS log query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuery {
    /// From.
    pub since: Option<UnixTime>,
    /// Name or app substring.
    pub search: Option<String>,
    /// Most rows.
    pub limit: u32,
    /// Only blocked or rewritten lookups.
    #[serde(default)]
    pub blocked_only: bool,
}

/// One DNS lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// When.
    pub ts: UnixTime,
    /// Asking app, when the OS reports it.
    pub app: Option<String>,
    /// Name.
    pub name: String,
    /// Record type, e.g. "A".
    pub qtype: String,
    /// Response code, e.g. "NOERROR".
    pub rcode: String,
    /// Addresses in the answer.
    pub answers: Vec<IpAddr>,
    /// Resolver used.
    pub resolver: String,
    /// Round trip.
    pub millis: u32,
    /// Why the lookup was blocked or rewritten, if it was ("Adult", "SafeSearch", "rule 12"…).
    #[serde(default)]
    pub blocked: Option<String>,
}

/// DNS protection statistics for a period.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStats {
    /// Lookups.
    pub total: u64,
    /// Lookups blocked or rewritten.
    pub blocked: u64,
    /// Counts by reason.
    pub by_reason: Vec<(String, u64)>,
    /// Most blocked names.
    pub top_blocked: Vec<(String, u64)>,
    /// Most looked-up names.
    pub top_names: Vec<(String, u64)>,
    /// Apps with the most lookups.
    pub top_apps: Vec<(String, u64)>,
}

/// Health of one resolver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverMetrics {
    /// Resolver name.
    pub name: String,
    /// Successful queries.
    pub ok: u64,
    /// Failed queries.
    pub failed: u64,
    /// Average response time.
    pub avg_millis: u32,
}

/// One rule that applies to a connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// The rule, or `None` for a blocklist.
    pub rule: Option<RuleRecord>,
    /// The blocklist, if that is what matched.
    pub blocklist: Option<ListId>,
    /// Its action.
    pub action: Action,
    /// Precedence key.
    pub specificity: Specificity,
    /// Whether it is the one that decides.
    pub decides: bool,
}

/// Pushed to subscribed clients.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Event {
    /// A new or updated connection.
    Connection(Box<ConnectionEvent>),
    /// A new or updated alert.
    Alert(Box<Alert>),
    /// An alert was answered or expired.
    AlertClosed(u64),
    /// A DNS lookup.
    Dns(Box<DnsRecord>),
    /// Status changed.
    Status(Box<Status>),
    /// Rules, groups or lists changed.
    RulesChanged,
    /// Play a sound.
    Sound {
        /// Tone.
        tone: hush_core::Tone,
        /// Bytes involved, for tones that scale.
        bytes: u64,
    },
    /// The client fell behind and events were dropped.
    Gap,
}

impl Request {
    /// Wraps the request in a frame.
    pub fn frame(&self, id: u64) -> Result<RequestFrame, crate::IpcError> {
        let body = ciborium::Value::serialized(self).map_err(|e| crate::IpcError::Encode(e.to_string()))?;
        Ok(RequestFrame { id, body })
    }
}

impl RequestFrame {
    /// Decodes the body; `None` means a request kind this build does not know.
    pub fn request(&self) -> Option<Request> {
        self.body.deserialized().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_request_kinds_are_detected() {
        let frame = Request::Status.frame(7).unwrap();
        assert_eq!(frame.request(), Some(Request::Status));
        let unknown = RequestFrame { id: 8, body: ciborium::Value::Text("FutureRequest".into()) };
        assert_eq!(unknown.request(), None);
        // Round-trip through the wire format.
        let bytes = crate::codec::encode(&frame).unwrap();
        let back: RequestFrame = crate::codec::decode(&bytes[4..]).unwrap();
        assert_eq!(back.request(), Some(Request::Status));
    }
}
