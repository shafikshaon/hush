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
    /// The screen was locked or unlocked (for Away mode).
    SetLocked(bool),
    /// Reverts the last rule change.
    Undo,
    /// Lists the automatic daily backups.
    ListBackups,
    /// Restores an automatic backup by name.
    RestoreBackup(String),
    /// Per-app traffic and tracker counts since a time (for reports and limits).
    AppReport(UnixTime),
    /// Pages open in a browser tab and the servers they loaded (from the browser helper).
    BrowserVisits(Vec<BrowserVisit>),
    /// Programs set to run at startup, as last scanned.
    StartupItems,
    /// Programs accepting connections from the network.
    ListeningPorts,
    /// Devices seen on the current network.
    Devices,
    /// Camera, microphone and screen recording use since a time.
    SensorLog(UnixTime),
    /// Advertising and tracking names an app (by name) looked up since a time.
    AppTrackers {
        /// App name, as in the DNS log.
        app: String,
        /// Since.
        since: UnixTime,
    },
    /// Time used today against each budget.
    BudgetUsage,
    /// What connected during the last time the screen was locked.
    AwaySummary,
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
    /// See [`Request::ListBackups`].
    Backups(Vec<BackupInfo>),
    /// See [`Request::AppReport`].
    AppReport(Vec<AppReportRow>),
    /// See [`Request::StartupItems`].
    StartupItems(Vec<StartupItem>),
    /// See [`Request::ListeningPorts`].
    ListeningPorts(Vec<ListeningPort>),
    /// See [`Request::Devices`].
    Devices(Vec<Device>),
    /// See [`Request::SensorLog`].
    SensorLog(Vec<SensorUse>),
    /// See [`Request::AppTrackers`] (names).
    Names(Vec<String>),
    /// See [`Request::BudgetUsage`]: (budget name, minutes used today, minutes allowed).
    BudgetUsage(Vec<(String, u32, u32)>),
    /// See [`Request::AwaySummary`].
    AwaySummary(Option<AwaySummary>),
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
    /// Temporary modes and network protection in effect.
    #[serde(default)]
    pub guard: GuardState,
    /// What [`Request::Undo`] would revert, if anything.
    #[serde(default)]
    pub undo: Option<String>,
}

/// Temporary modes and network protection, as they apply right now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardState {
    /// Snoozed (everything allowed) until then.
    pub snooze_until: Option<UnixTime>,
    /// Learning until then.
    pub learning_until: Option<UnixTime>,
    /// The screen is locked and Away mode applies.
    pub away: bool,
    /// The kill switch is blocking the internet.
    pub kill_switch_active: bool,
    /// Current Wi-Fi network, if known.
    pub network: Option<String>,
    /// The current network is not in the trusted list.
    pub untrusted_network: bool,
    /// VPN tunnel interface carrying traffic, if any.
    pub vpn: Option<String>,
    /// Lockdown is on.
    #[serde(default)]
    pub lockdown: bool,
    /// Names of schedules blocking now.
    #[serde(default)]
    pub schedules: Vec<String>,
    /// The network is metered and background downloads are paused.
    #[serde(default)]
    pub metered: bool,
    /// A Wi-Fi sign-in page answers instead of the internet.
    #[serde(default)]
    pub captive: bool,
    /// The network intercepts HTTPS.
    #[serde(default)]
    pub intercepted: bool,
}

/// A program set to run at startup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupItem {
    /// What kind ("Launch daemon", "Launch agent for all users", "Launch agent for shafik", "System extension").
    pub kind: String,
    /// The file that registers it (or the extension's identifier).
    pub path: String,
    /// The program it runs.
    pub program: String,
    /// Developer team, when known.
    pub team: Option<String>,
    /// Last change of the registering file.
    pub modified: UnixTime,
}

/// A program accepting connections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    /// Process name.
    pub command: String,
    /// Process ID.
    pub pid: u32,
    /// Owner.
    pub user: String,
    /// "TCP" or "UDP".
    pub protocol: String,
    /// Local address ("*", "127.0.0.1", "192.168.1.5").
    pub address: String,
    /// Port.
    pub port: u16,
    /// Reachable from other devices (not only this Mac).
    pub exposed: bool,
}

/// A device seen on a local network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Network it was seen on (Wi-Fi name or router address).
    pub network: String,
    /// Hardware address.
    pub mac: String,
    /// Last address.
    pub ip: String,
    /// Name from the network, if any.
    pub name: Option<String>,
    /// Maker, from the hardware address.
    pub vendor: Option<String>,
    /// First seen.
    pub first_seen: UnixTime,
    /// Last seen.
    pub last_seen: UnixTime,
}

/// One use of the camera, microphone or screen recording.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorUse {
    /// "Camera", "Microphone" or "Screen recording".
    pub sensor: String,
    /// The app's bundle identifier.
    pub app: String,
    /// Start.
    pub start: UnixTime,
    /// End (None while in use).
    pub end: Option<UnixTime>,
    /// Bytes the app sent while using it.
    pub bytes_out: u64,
}

/// What connected while the screen was locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwaySummary {
    /// Locked at.
    pub from: UnixTime,
    /// Unlocked at.
    pub to: UnixTime,
    /// Apps: name, connections, bytes sent, bytes received (most data first).
    pub apps: Vec<(String, u64, u64, u64)>,
}

/// One automatic backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    /// File name.
    pub name: String,
    /// When it was made.
    pub ts: UnixTime,
    /// Rules in it.
    pub rules: usize,
}

/// Traffic and tracker counts for one app over a period.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AppReportRow {
    /// The app.
    pub app: AppInfo,
    /// Connections.
    pub connections: u64,
    /// Denied connections.
    pub denied: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// DNS lookups.
    pub lookups: u64,
    /// Lookups of advertising and tracking names.
    pub tracker_lookups: u64,
    /// First time the app was seen online.
    pub first_seen: UnixTime,
}

/// A page open in a browser tab, and a server it loaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserVisit {
    /// Browser ("chrome").
    pub browser: String,
    /// The tab's site, e.g. "youtube.com".
    pub site: String,
    /// The server the page loaded, e.g. "i.ytimg.com".
    pub host: String,
    /// When.
    pub ts: UnixTime,
}

/// Something worth telling the user about (the app shows a notification).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Notice {
    /// An app connected to the internet for the first time.
    FirstConnection {
        /// The app.
        app: AppInfo,
        /// Server.
        server: String,
    },
    /// An app uploaded unusually much.
    Upload {
        /// The app.
        app: AppInfo,
        /// Megabytes in the last 10 minutes.
        megabytes: u64,
    },
    /// An app reached its daily data limit.
    DataLimit {
        /// The app.
        app: AppInfo,
        /// Megabytes today.
        megabytes: u64,
        /// It is now blocked until midnight.
        blocked: bool,
    },
    /// A site was blocked.
    Blocked {
        /// App that asked, if known.
        app: Option<String>,
        /// Name.
        name: String,
        /// Why (category or rule).
        reason: String,
    },
    /// Joined a Wi-Fi network not in the trusted list.
    UntrustedNetwork {
        /// Network name.
        ssid: String,
        /// The kill switch now blocks the internet until a VPN is up.
        kill_switch: bool,
    },
    /// The kill switch started or stopped blocking.
    KillSwitch {
        /// Blocking now.
        active: bool,
    },
    /// Snooze or learning ended.
    TemporaryModeEnded {
        /// "Snooze" or "Learning".
        mode: String,
        /// Connections recorded while learning.
        recorded: usize,
    },
    /// The daily automatic backup could not be written.
    BackupFailed(String),
    /// A name made to pass for a well-known site was looked up.
    Lookalike {
        /// The name.
        name: String,
        /// The site it imitates.
        imitates: String,
        /// App that asked, if known.
        app: Option<String>,
        /// It was blocked.
        blocked: bool,
    },
    /// Something new was set to run at startup.
    StartupItem(StartupItem),
    /// An address made many connection attempts to this Mac.
    Scan {
        /// The address.
        address: String,
        /// Its country, if known.
        country: Option<String>,
        /// Attempts within a minute.
        attempts: u32,
        /// It is now blocked for a day.
        blocked: bool,
    },
    /// The camera, microphone or screen was used while the screen was locked.
    SensorWhileLocked {
        /// "Camera", "Microphone" or "Screen recording".
        sensor: String,
        /// The app's bundle identifier.
        app: String,
    },
    /// A new device joined a network.
    NewDevice(Device),
    /// A time budget is nearly or fully used.
    Budget {
        /// Budget name.
        name: String,
        /// Minutes used today.
        used: u32,
        /// Minutes allowed.
        limit: u32,
    },
    /// A schedule started blocking.
    ScheduleStarted(String),
    /// Summary of what connected while the screen was locked.
    WhileAway(AwaySummary),
    /// The network intercepts encrypted (HTTPS) connections.
    Interception {
        /// Network name.
        network: String,
        /// Sites that failed, with why.
        failures: Vec<(String, String)>,
    },
    /// A Wi-Fi sign-in page was found.
    CaptivePortal {
        /// Network name.
        network: String,
        /// The kill switch was paused so you can sign in.
        paused_kill_switch: bool,
    },
    /// Background downloads paused or resumed for a metered network.
    Metered {
        /// Paused (true) or resumed.
        active: bool,
        /// Network name.
        network: String,
    },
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
    /// Allowed as part of a site the app is already allowed to use (smart alerts).
    Smart,
    /// Allowed while snoozed.
    Snooze,
    /// Allowed and recorded in learning mode.
    Learning,
    /// Denied while the screen was locked (Away mode).
    Away,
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
    /// The page (tab site) a browser loaded this for, from the browser helper.
    #[serde(default)]
    pub site: Option<String>,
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
    /// Something the app should notify about.
    Notice(Box<Notice>),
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
