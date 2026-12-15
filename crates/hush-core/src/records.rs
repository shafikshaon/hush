//! Records that are stored and exchanged but not needed to match connections:
//! rule metadata, groups, profiles, blocklist sources and settings.

use serde::{Deserialize, Serialize};

use crate::model::{ListId, ProfileId, Rule, RuleGroupId, UnixTime};

/// How long a rule lives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lifetime {
    /// Until deleted.
    Forever,
    /// Until the process that triggered it exits.
    UntilQuit {
        /// Process ID.
        pid: u32,
        /// Process start time, to tell reused PIDs apart.
        started: UnixTime,
    },
    /// Until the Mac restarts.
    UntilRestart {
        /// Boot time when the rule was made; a different boot time means it has expired.
        boot: UnixTime,
    },
    /// Until this time; stored in [`Rule::expires_at`] too.
    Until(UnixTime),
}

/// Where a rule came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleOrigin {
    /// Created in the rules editor or CLI.
    User,
    /// Created by answering a connection alert.
    Alert,
    /// Imported from a file.
    Import,
    /// Downloaded with a subscribed rule group.
    Subscription,
}

/// A built-in tone. Tones marked as scaling get longer and higher with more data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tone {
    /// Short soft click.
    Tick,
    /// Two-note chime.
    Chime,
    /// Low buzz for denials.
    Buzz,
    /// Rising tone; pitch scales with data volume.
    Rise,
    /// Geiger-style clicks; count scales with data volume.
    Geiger,
}

impl Tone {
    /// Every tone, in menu order.
    pub const ALL: [Tone; 5] = [Tone::Tick, Tone::Chime, Tone::Buzz, Tone::Rise, Tone::Geiger];

    /// Whether the sound depends on the amount of data transferred.
    pub fn scales_with_volume(self) -> bool {
        matches!(self, Tone::Rise | Tone::Geiger)
    }
}

/// Everything about a rule that matching does not need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMeta {
    /// Free text.
    pub notes: String,
    /// Created.
    pub created: UnixTime,
    /// Last edited.
    pub modified: UnixTime,
    /// Lifetime.
    pub lifetime: Lifetime,
    /// Sound to play when this rule decides a connection.
    pub sound: Option<Tone>,
    /// Where it came from.
    pub origin: RuleOrigin,
    /// How often it decided a connection.
    pub hit_count: u64,
    /// When it last decided a connection.
    pub last_hit: Option<UnixTime>,
}

impl RuleMeta {
    /// Metadata for a rule created now.
    pub fn new(origin: RuleOrigin, now: UnixTime) -> Self {
        RuleMeta {
            notes: String::new(),
            created: now,
            modified: now,
            lifetime: Lifetime::Forever,
            sound: None,
            origin,
            hit_count: 0,
            last_hit: None,
        }
    }
}

/// A rule with its metadata, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRecord {
    /// The matching part.
    pub rule: Rule,
    /// Everything else.
    pub meta: RuleMeta,
}

/// Where a rule group's rules come from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupSource {
    /// Maintained here.
    Local,
    /// Downloaded from an HTTPS URL in `.lsrules` format.
    Subscription {
        /// HTTPS URL.
        url: String,
        /// Refresh interval.
        interval: UpdateInterval,
        /// Last successful download.
        last_update: Option<UnixTime>,
        /// HTTP validator.
        etag: Option<String>,
        /// Last error, if the last refresh failed.
        error: Option<String>,
    },
}

/// A named set of rules that can be switched on and off together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGroupInfo {
    /// Identifier.
    pub id: RuleGroupId,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// On or off.
    pub enabled: bool,
    /// Origin.
    pub source: GroupSource,
}

/// How often a remote source is refreshed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateInterval {
    /// Every hour.
    Hourly,
    /// Every day.
    Daily,
    /// Every week.
    Weekly,
    /// Only by hand.
    Manual,
}

impl UpdateInterval {
    /// Interval in seconds, or `None` for manual.
    pub fn seconds(self) -> Option<u64> {
        match self {
            UpdateInterval::Hourly => Some(3600),
            UpdateInterval::Daily => Some(86_400),
            UpdateInterval::Weekly => Some(604_800),
            UpdateInterval::Manual => None,
        }
    }
}

/// Text format of a blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListFormat {
    /// `/etc/hosts` style: `0.0.0.0 name`. Entries block exact hosts.
    Hosts,
    /// One domain per line; blocks the domain and its subdomains.
    Domains,
    /// One address or CIDR network per line.
    Addresses,
    /// `.lsrules` JSON with `denied-remote-*` keys.
    Lsrules,
    /// Adblock/AdGuard DNS syntax: `||domain^` blocks, `@@||domain^` exceptions, `!` comments.
    Adblock,
}

/// A blocklist source and its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistInfo {
    /// Identifier.
    pub id: ListId,
    /// Name.
    pub name: String,
    /// What it blocks.
    pub description: String,
    /// Download URL; `None` for a list kept locally.
    pub url: Option<String>,
    /// Format.
    pub format: ListFormat,
    /// Refresh interval.
    pub interval: UpdateInterval,
    /// On or off.
    pub enabled: bool,
    /// License, shown to the user.
    pub license: String,
    /// HTTP `ETag` of the stored copy.
    pub etag: Option<String>,
    /// HTTP `Last-Modified` of the stored copy.
    pub last_modified: Option<String>,
    /// Last successful refresh.
    pub last_update: Option<UnixTime>,
    /// Number of usable entries.
    pub entries: u64,
    /// Last error, if the last refresh failed.
    pub error: Option<String>,
    /// Category shown in the DNS protection page, e.g. "Adult".
    #[serde(default)]
    pub category: String,
}

/// What switches a profile on automatically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkTrigger {
    /// Joined this Wi-Fi network. Needs Location permission for the app.
    WifiSsid(String),
    /// The default gateway has this hardware address; works without Location permission.
    GatewayMac(String),
    /// The network's DNS search domain.
    DnsDomain(String),
}

/// A named set of rules that applies only while it is active.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Identifier.
    pub id: ProfileId,
    /// Name.
    pub name: String,
    /// Automatic triggers; first match wins.
    pub triggers: Vec<NetworkTrigger>,
}

/// What happens to connections no rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterMode {
    /// Ask the user.
    Alert,
    /// Allow and queue for review.
    SilentAllow,
    /// Deny and queue for review.
    SilentDeny,
}

/// A DNS-over-encryption protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsProtocol {
    /// DNS over HTTPS.
    Https,
    /// DNS over TLS.
    Tls,
    /// DNS over QUIC.
    Quic,
}

/// An upstream encrypted resolver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolver {
    /// Display name.
    pub name: String,
    /// Protocol.
    pub protocol: DnsProtocol,
    /// Server addresses to connect to (no bootstrap lookup needed).
    pub addresses: Vec<std::net::IpAddr>,
    /// TLS server name.
    pub server_name: String,
    /// Port.
    pub port: u16,
    /// URL path for DNS over HTTPS.
    pub path: String,
}

impl Resolver {
    /// Built-in presets.
    pub fn presets() -> Vec<Resolver> {
        let ips = |v: &[&str]| v.iter().filter_map(|s| s.parse().ok()).collect::<Vec<_>>();
        let quad9 = ips(&["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]);
        let cloudflare = ips(&["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]);
        let mullvad = ips(&["194.242.2.2", "2a07:e340::2"]);
        // https://adguard-dns.io/en/public-dns.html
        let adguard = ips(&["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]);
        let adguard_family = ips(&["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"]);
        let each = |name: &str, addresses: &Vec<std::net::IpAddr>, host: &str| {
            vec![
                Resolver {
                    name: format!("{name} (DoH)"),
                    protocol: DnsProtocol::Https,
                    addresses: addresses.clone(),
                    server_name: host.into(),
                    port: 443,
                    path: "/dns-query".into(),
                },
                Resolver {
                    name: format!("{name} (DoT)"),
                    protocol: DnsProtocol::Tls,
                    addresses: addresses.clone(),
                    server_name: host.into(),
                    port: 853,
                    path: String::new(),
                },
                Resolver {
                    name: format!("{name} (DoQ)"),
                    protocol: DnsProtocol::Quic,
                    addresses: addresses.clone(),
                    server_name: host.into(),
                    port: 853,
                    path: String::new(),
                },
            ]
        };
        vec![
            Resolver {
                name: "Quad9 (DoH)".into(),
                protocol: DnsProtocol::Https,
                addresses: quad9.clone(),
                server_name: "dns.quad9.net".into(),
                port: 443,
                path: "/dns-query".into(),
            },
            Resolver {
                name: "Quad9 (DoT)".into(),
                protocol: DnsProtocol::Tls,
                addresses: quad9.clone(),
                server_name: "dns.quad9.net".into(),
                port: 853,
                path: String::new(),
            },
            Resolver {
                name: "Quad9 (DoQ)".into(),
                protocol: DnsProtocol::Quic,
                addresses: quad9,
                server_name: "dns.quad9.net".into(),
                port: 853,
                path: String::new(),
            },
            Resolver {
                name: "Cloudflare (DoH)".into(),
                protocol: DnsProtocol::Https,
                addresses: cloudflare.clone(),
                server_name: "cloudflare-dns.com".into(),
                port: 443,
                path: "/dns-query".into(),
            },
            Resolver {
                name: "Cloudflare (DoT)".into(),
                protocol: DnsProtocol::Tls,
                addresses: cloudflare,
                server_name: "cloudflare-dns.com".into(),
                port: 853,
                path: String::new(),
            },
            Resolver {
                name: "Mullvad (DoH)".into(),
                protocol: DnsProtocol::Https,
                addresses: mullvad,
                server_name: "dns.mullvad.net".into(),
                port: 443,
                path: "/dns-query".into(),
            },
        ]
        .into_iter()
        .chain(each("AdGuard: blocks ads", &adguard, "dns.adguard-dns.com"))
        .chain(each("AdGuard Family: blocks ads and adult content", &adguard_family, "family.adguard-dns.com"))
        .collect()
    }
}

/// YouTube Restricted Mode enforced through DNS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum YoutubeMode {
    /// Not enforced.
    #[default]
    Off,
    /// `restrictmoderate.youtube.com`.
    Moderate,
    /// `restrict.youtube.com`.
    Strict,
}

/// DNS protection settings: encryption plus filtering policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    /// Encrypt lookups to the chosen resolver. Off by default (ADR 008).
    pub enabled: bool,
    /// Apply rules and blocklists to DNS lookups (blocked names answer 0.0.0.0 / ::).
    #[serde(default)]
    pub filtering: bool,
    /// Force SafeSearch on Google and Bing.
    #[serde(default)]
    pub safe_search: bool,
    /// Force YouTube Restricted Mode.
    #[serde(default)]
    pub youtube: YoutubeMode,
    /// Stop apps from using their own resolvers (DoH/DoT/DoQ, iCloud Private
    /// Relay, Firefox's automatic DoH).
    #[serde(default)]
    pub block_bypass: bool,
    /// Drop answers that point public names at private addresses.
    #[serde(default)]
    pub rebinding_protection: bool,
    /// Network apps (VPN clients) allowed to keep their own DNS and connections
    /// despite bypass protection and the unencrypted-traffic block.
    #[serde(default)]
    pub trusted_apps: Vec<crate::model::ProcessKey>,
    /// Block names made to pass for well-known sites (paypa1.com).
    #[serde(default = "yes")]
    pub block_lookalikes: bool,
    /// Primary resolver.
    pub primary: Resolver,
    /// Used when the primary fails.
    pub fallback: Option<Resolver>,
    /// Use the network's own resolver when both fail (captive portals).
    pub use_system_when_unavailable: bool,
}

/// Daemon settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Unmatched connections.
    pub mode: FilterMode,
    /// When Hush itself fails: allow (true) or deny unmatched connections.
    pub fail_open: bool,
    /// Active profile; `None` means rules without a profile only.
    pub profile: Option<ProfileId>,
    /// Switch profiles from network triggers.
    pub auto_switch_profiles: bool,
    /// Days of connection and DNS log to keep.
    pub log_retention_days: u32,
    /// Months of traffic statistics to keep (at most 12).
    pub traffic_retention_months: u32,
    /// Play rule sounds.
    pub sounds: bool,
    /// Tone for denied connections, if any.
    pub deny_tone: Option<Tone>,
    /// Encrypted DNS.
    pub dns: DnsSettings,
    /// Approve new allow rules from subscriptions before they apply.
    pub approve_subscription_allows: bool,
    /// Block plain-text protocols (HTTP, FTP, Telnet, POP3, IMAP) to the internet.
    #[serde(default)]
    pub block_unencrypted: bool,
    /// Allow servers of a site the app is already allowed to use (i.ytimg.com
    /// after youtube.com) instead of holding them for an answer.
    #[serde(default = "yes")]
    pub smart_alerts: bool,
    /// macOS's own background services never ask (a built-in allow rule your rules override).
    #[serde(default = "yes")]
    pub quiet_system: bool,
    /// Allow everything not denied by a rule or list until then (snooze).
    #[serde(default)]
    pub snooze_until: Option<UnixTime>,
    /// Learning mode: allow and record everything until then.
    #[serde(default)]
    pub learning_until: Option<UnixTime>,
    /// While the screen is locked, new connections not allowed by a rule are denied.
    #[serde(default)]
    pub away_mode: bool,
    /// Block the internet when no VPN tunnel is up.
    #[serde(default)]
    pub kill_switch: KillSwitch,
    /// The kill switch is paused until then (for a Wi-Fi sign-in page).
    #[serde(default)]
    pub kill_switch_paused_until: Option<UnixTime>,
    /// Wi-Fi networks you trust (home, office). Any other network is untrusted.
    #[serde(default)]
    pub trusted_networks: Vec<String>,
    /// Countries (ISO codes) no app may connect to.
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    /// Daily data limits per app.
    #[serde(default)]
    pub data_limits: Vec<DataLimit>,
    /// Warn when an app uploads more than this many MB within 10 minutes (0 = off).
    #[serde(default = "upload_default")]
    pub upload_alert_mb: u32,
    /// Which notifications to show.
    #[serde(default)]
    pub notifications: Notifications,
    /// Lockdown: only the local network, trusted network apps and macOS's own services may connect.
    #[serde(default)]
    pub lockdown: bool,
    /// Recurring blocks.
    #[serde(default)]
    pub schedules: Vec<crate::schedule::Schedule>,
    /// Daily time allowances.
    #[serde(default)]
    pub budgets: Vec<crate::schedule::Budget>,
    /// Watch for programs added to run at startup.
    #[serde(default = "yes")]
    pub watch_startup_items: bool,
    /// Block addresses that hammer this Mac's open ports, for a day.
    #[serde(default = "yes")]
    pub block_scanners: bool,
    /// Keep a log of camera, microphone and screen recording use.
    #[serde(default = "yes")]
    pub record_sensors: bool,
    /// Keep a list of devices on your networks.
    #[serde(default = "yes")]
    pub scan_devices: bool,
    /// Pause big background traffic (updates, cloud sync, backups) on metered networks.
    #[serde(default = "yes")]
    pub pause_on_metered: bool,
    /// Wi-Fi networks to treat as metered (iPhone hotspots are detected without this).
    #[serde(default)]
    pub metered_networks: Vec<String>,
    /// On joining a network, check for sign-in pages and HTTPS interception.
    #[serde(default = "yes")]
    pub check_networks: bool,
    /// Pause the kill switch by itself while a Wi-Fi sign-in page is open.
    #[serde(default = "yes")]
    pub captive_helper: bool,
}

fn yes() -> bool {
    true
}

fn upload_default() -> u32 {
    250
}

/// When the kill switch blocks the internet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum KillSwitch {
    /// Never.
    #[default]
    Off,
    /// Whenever no VPN tunnel is up.
    Always,
    /// On untrusted Wi-Fi when no VPN tunnel is up.
    UntrustedNetworks,
}

/// A daily data limit for one app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataLimit {
    /// The app.
    pub app: crate::model::ProcessKey,
    /// Its name, for display.
    pub name: String,
    /// Megabytes per day (download plus upload).
    pub daily_mb: u32,
    /// Block the app for the rest of the day once reached (otherwise warn only).
    pub block: bool,
}

/// Notification choices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Notifications {
    /// An app goes online for the first time.
    pub first_connection: bool,
    /// An app uploads unusually much, or reaches its data limit.
    pub uploads: bool,
    /// A site was blocked (adult, malware, phishing, your rules).
    pub blocked_sites: bool,
    /// Protection was switched off (firewall, DNS proxy, service).
    pub tamper: bool,
    /// You joined an untrusted network, or the kill switch changed.
    pub networks: bool,
    /// Weekly privacy report.
    pub weekly_report: bool,
    /// Lookalike sites, new startup items, port scans.
    pub threats: bool,
    /// A new device joined your network.
    pub devices: bool,
    /// Time budgets running out; schedules starting.
    pub time: bool,
    /// Summary of what connected while you were away.
    pub away_summary: bool,
    /// Camera or microphone used while the screen was locked.
    pub sensors: bool,
}

impl Default for Notifications {
    fn default() -> Self {
        Notifications {
            first_connection: true,
            uploads: true,
            blocked_sites: true,
            tamper: true,
            networks: true,
            weekly_report: true,
            threats: true,
            devices: true,
            time: true,
            away_summary: true,
            sensors: true,
        }
    }
}

impl DnsSettings {
    /// Whether the system DNS proxy is needed at all.
    pub fn needs_proxy(&self) -> bool {
        self.enabled
            || self.filtering
            || self.safe_search
            || self.youtube != YoutubeMode::Off
            || self.block_bypass
            || self.rebinding_protection
    }
}

impl Default for Settings {
    fn default() -> Self {
        let primary = Resolver::presets().into_iter().next().unwrap_or(Resolver {
            name: "Quad9 (DoH)".into(),
            protocol: DnsProtocol::Https,
            addresses: Vec::new(),
            server_name: "dns.quad9.net".into(),
            port: 443,
            path: "/dns-query".into(),
        });
        Settings {
            mode: FilterMode::Alert,
            fail_open: true,
            profile: None,
            auto_switch_profiles: true,
            log_retention_days: 30,
            traffic_retention_months: 12,
            sounds: true,
            deny_tone: None,
            dns: DnsSettings {
                enabled: false,
                filtering: false,
                safe_search: false,
                youtube: YoutubeMode::Off,
                block_bypass: false,
                rebinding_protection: false,
                trusted_apps: Vec::new(),
                block_lookalikes: true,
                primary,
                fallback: None,
                use_system_when_unavailable: true,
            },
            approve_subscription_allows: true,
            block_unencrypted: false,
            smart_alerts: true,
            quiet_system: true,
            snooze_until: None,
            learning_until: None,
            away_mode: false,
            kill_switch: KillSwitch::Off,
            kill_switch_paused_until: None,
            trusted_networks: Vec::new(),
            blocked_countries: Vec::new(),
            data_limits: Vec::new(),
            upload_alert_mb: 250,
            notifications: Notifications::default(),
            lockdown: false,
            schedules: Vec::new(),
            budgets: Vec::new(),
            watch_startup_items: true,
            block_scanners: true,
            record_sensors: true,
            scan_devices: true,
            pause_on_metered: true,
            metered_networks: Vec::new(),
            check_networks: true,
            captive_helper: true,
        }
    }
}
