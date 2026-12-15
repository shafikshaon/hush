//! Protection that depends on the moment: temporary modes (snooze, learning,
//! Away), the VPN kill switch, quiet macOS services and smart alerts.
//!
//! Pure functions of settings and the current situation, so they are tested
//! without a network or a screen.

use hush_core::{
    Action, FilterMode, GroupId, PortRange, Priority, ProcessIdentity, ProcessMatcher, RemoteMatcher, Rule, RuleId, RuleRecord, Settings,
    UnixTime,
};

/// What the daemon knows about the moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Situation {
    /// Now.
    pub now: UnixTime,
    /// The screen is locked.
    pub locked: bool,
    /// Wi-Fi network, when the app could read it.
    pub ssid: Option<String>,
    /// VPN tunnel carrying the default route.
    pub tunnel: Option<String>,
}

/// Why the effective mode differs from the chosen one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Temporary {
    /// Snoozed: allow everything not denied by a rule.
    Snooze,
    /// Learning: allow and record.
    Learning,
    /// Screen locked: deny anything not allowed by a rule.
    Away,
}

/// The filter mode in effect, and the temporary reason if it differs.
pub fn effective_mode(s: &Settings, sit: &Situation) -> (FilterMode, Option<Temporary>) {
    if s.away_mode && sit.locked {
        return (FilterMode::SilentDeny, Some(Temporary::Away));
    }
    if s.snooze_until.is_some_and(|t| t > sit.now) {
        return (FilterMode::SilentAllow, Some(Temporary::Snooze));
    }
    if s.learning_until.is_some_and(|t| t > sit.now) {
        return (FilterMode::SilentAllow, Some(Temporary::Learning));
    }
    (s.mode, None)
}

/// Whether the current Wi-Fi network is not in the trusted list. Unknown
/// networks (wired, or no Location permission) count as trusted: Hush cannot
/// tell, and blocking on a guess would cut off a home Ethernet connection.
pub fn untrusted_network(s: &Settings, sit: &Situation) -> bool {
    sit.ssid.as_ref().is_some_and(|n| !s.trusted_networks.iter().any(|t| t == n))
}

/// Whether the kill switch blocks the internet right now.
pub fn kill_switch_active(s: &Settings, sit: &Situation) -> bool {
    if sit.tunnel.is_some() || s.kill_switch_paused_until.is_some_and(|t| t > sit.now) {
        return false;
    }
    match s.kill_switch {
        hush_core::KillSwitch::Off => false,
        hush_core::KillSwitch::Always => true,
        hush_core::KillSwitch::UntrustedNetworks => untrusted_network(s, sit),
    }
}

pub use hush_core::builtin::{builtin_name, ids};

/// The built-in app group of macOS's own background services.
pub const MACOS_SERVICES_GROUP: GroupId = GroupId(3);

/// Kill switch rules: high priority, so they override your allow rules. The
/// local network and trusted apps (the VPN client itself) stay reachable.
pub fn kill_switch_rules(s: &Settings, active: bool) -> Vec<Rule> {
    if !active {
        return Vec::new();
    }
    let high = |id, action, remote| {
        let mut r = Rule::new(id, action, remote);
        r.priority = Priority::High;
        r
    };
    let mut out =
        vec![high(ids::KILL_DENY, Action::Deny, RemoteMatcher::Any), high(ids::KILL_LOCAL, Action::Allow, RemoteMatcher::LocalNetwork)];
    for (i, app) in s.dns.trusted_apps.iter().enumerate().take(90) {
        let mut r = high(ids::KILL_TRUSTED - i as u64, Action::Allow, RemoteMatcher::Any);
        r.process = ProcessMatcher::Key(app.clone());
        out.push(r);
    }
    out
}

/// Quiet macOS services: allow them, below every rule of yours (Any server,
/// any port, a group rather than one program).
pub fn quiet_rules(s: &Settings) -> Vec<Rule> {
    if !s.quiet_system {
        return Vec::new();
    }
    let mut r = Rule::new(ids::QUIET, Action::Allow, RemoteMatcher::Any);
    r.process = ProcessMatcher::Group(MACOS_SERVICES_GROUP);
    r.ports = PortRange::ANY;
    vec![r]
}

/// Domains that belong to the same site. Sources: the sites' own
/// documentation of the domains they serve from (facts, not a copied list).
pub const SITE_FAMILIES: &[&[&str]] = &[
    &["youtube.com", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com", "youtu.be", "youtubei.googleapis.com"],
    &["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "google.co.uk", "withgoogle.com"],
    &["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com", "messenger.com"],
    &["instagram.com", "cdninstagram.com"],
    &["whatsapp.com", "whatsapp.net"],
    &["twitter.com", "x.com", "twimg.com", "t.co"],
    &[
        "apple.com",
        "icloud.com",
        "icloud-content.com",
        "apple-cloudkit.com",
        "mzstatic.com",
        "cdn-apple.com",
        "aaplimg.com",
        "apple-dns.net",
    ],
    &[
        "microsoft.com",
        "live.com",
        "microsoftonline.com",
        "office.com",
        "office.net",
        "msftauth.net",
        "msauth.net",
        "sharepoint.com",
        "onedrive.com",
    ],
    &["amazon.com", "media-amazon.com", "ssl-images-amazon.com", "amazon.co.uk"],
    &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
    &["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
    &["linkedin.com", "licdn.com"],
    &["reddit.com", "redditmedia.com", "redd.it", "redditstatic.com"],
    &["wikipedia.org", "wikimedia.org"],
    &["spotify.com", "scdn.co", "spotifycdn.com"],
    &["slack.com", "slack-edge.com", "slack-msgs.com"],
    &["zoom.us", "zoom.com"],
    &["dropbox.com", "dropboxusercontent.com", "dropboxstatic.com"],
    &["tiktok.com", "tiktokcdn.com", "tiktokv.com"],
    &["twitch.tv", "jtvnw.net", "ttvnw.net"],
    &["discord.com", "discord.gg", "discordapp.com", "discordapp.net"],
    &["anthropic.com", "claude.ai"],
];

/// A site's family key: the first domain of its family, or the domain itself.
pub fn family(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for fam in SITE_FAMILIES {
        if fam.iter().any(|d| host == *d || host.ends_with(&format!(".{d}"))) {
            return fam[0].to_owned();
        }
    }
    hush_core::name::registrable_domain(&host)
}

/// Smart alerts: an enabled, unexpired allow rule for this program whose
/// server belongs to the same site as `host`.
pub fn smart_match(rules: &[RuleRecord], app: &ProcessIdentity, host: &str, now: UnixTime) -> Option<RuleId> {
    let fam = family(host);
    rules
        .iter()
        .filter(|r| r.rule.enabled && r.rule.action == Action::Allow && r.rule.expires_at.is_none_or(|t| t > now))
        .filter(|r| matches!(&r.rule.process, ProcessMatcher::Key(k) if app.has_key(k)))
        .find(|r| match &r.rule.remote {
            RemoteMatcher::Hosts(hs) => hs.iter().any(|h| family(h) == fam),
            RemoteMatcher::Domains(ds) => ds.iter().any(|d| family(d) == fam),
            _ => false,
        })
        .map(|r| r.rule.id)
}

#[cfg(test)]
mod tests {
    use hush_core::{CodeId, Connection, Direction, Engine, KillSwitch, ProcessKey, RuleMeta, RuleOrigin, RuleSet};

    use super::*;

    fn sit(now: u64) -> Situation {
        Situation { now, ..Situation::default() }
    }

    #[test]
    fn temporary_modes() {
        let mut s = Settings { mode: FilterMode::Alert, ..Settings::default() };
        assert_eq!(effective_mode(&s, &sit(100)), (FilterMode::Alert, None));
        s.snooze_until = Some(200);
        assert_eq!(effective_mode(&s, &sit(100)), (FilterMode::SilentAllow, Some(Temporary::Snooze)));
        assert_eq!(effective_mode(&s, &sit(200)), (FilterMode::Alert, None), "snooze ends");
        s.learning_until = Some(300);
        assert_eq!(effective_mode(&s, &sit(250)).1, Some(Temporary::Learning));
        s.away_mode = true;
        let locked = Situation { locked: true, ..sit(100) };
        assert_eq!(effective_mode(&s, &locked), (FilterMode::SilentDeny, Some(Temporary::Away)), "locking beats snooze");
    }

    #[test]
    fn kill_switch_follows_vpn_and_network() {
        let mut s = Settings { trusted_networks: vec!["Home".into()], ..Settings::default() };
        let home = Situation { ssid: Some("Home".into()), ..sit(0) };
        let cafe = Situation { ssid: Some("Cafe".into()), ..sit(0) };
        let wired = sit(0);
        assert!(!kill_switch_active(&s, &cafe), "off by default");
        s.kill_switch = KillSwitch::UntrustedNetworks;
        assert!(kill_switch_active(&s, &cafe));
        assert!(!kill_switch_active(&s, &home));
        assert!(!kill_switch_active(&s, &wired), "unknown network is not judged");
        assert!(!kill_switch_active(&s, &Situation { tunnel: Some("utun4".into()), ..cafe.clone() }), "VPN up");
        s.kill_switch = KillSwitch::Always;
        assert!(kill_switch_active(&s, &home));
        s.kill_switch_paused_until = Some(10);
        assert!(!kill_switch_active(&s, &home), "paused for a sign-in page");
    }

    #[test]
    fn kill_switch_rules_override_allow_rules_but_spare_local_and_vpn() {
        let warp = ProcessKey::Code(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() });
        let mut s = Settings::default();
        s.dns.trusted_apps = vec![warp];
        let safari = ProcessIdentity {
            path: "/Applications/Safari.app/Contents/MacOS/Safari".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.Safari".into() }),
            uid: 501,
            is_system: false,
        };
        let mut allow = Rule::new(1, Action::Allow, RemoteMatcher::Any);
        allow.process = ProcessMatcher::Key(ProcessKey::Path(safari.path.clone()));
        let mut rules = vec![allow];
        rules.extend(kill_switch_rules(&s, true));
        let set = RuleSet {
            rules,
            network: hush_core::net::NetworkContext { local_networks: vec!["192.168.1.0/24".parse().unwrap()], ..Default::default() },
            ..RuleSet::default()
        };
        let engine = Engine::build(&set).unwrap().0;
        let warp_app = ProcessIdentity {
            path: "/x/CloudflareWARP".into(),
            code_id: Some(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() }),
            uid: 0,
            is_system: true,
        };
        let c = |app: &ProcessIdentity, ip: &str| {
            engine
                .decide(
                    &Connection {
                        app,
                        helper: None,
                        direction: Direction::Outgoing,
                        protocol: 6,
                        remote_ip: ip.parse().unwrap(),
                        port: 443,
                        hostname: None,
                    },
                    0,
                )
                .map(|d| d.action)
        };
        assert_eq!(c(&safari, "93.184.215.14"), Some(Action::Deny), "your allow rule does not get past the kill switch");
        assert_eq!(c(&safari, "192.168.1.1"), Some(Action::Allow), "local network");
        assert_eq!(c(&warp_app, "162.159.1.1"), Some(Action::Allow), "the VPN client can connect");
    }

    #[test]
    fn quiet_services_cover_only_apple_services_and_yield_to_your_rules() {
        let apple = ProcessIdentity {
            path: "/usr/libexec/nsurlsessiond".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.nsurlsessiond".into() }),
            uid: 501,
            is_system: false,
        };
        let curl = ProcessIdentity {
            path: "/usr/bin/curl".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.curl".into() }),
            uid: 501,
            is_system: false,
        };
        let fake = ProcessIdentity {
            path: "/usr/libexec/evil".into(),
            code_id: Some(CodeId { team: Some("ABCDE12345".into()), signing_id: "evil".into() }),
            uid: 0,
            is_system: true,
        };
        assert!(apple.is_apple_service() && !curl.is_apple_service() && !fake.is_apple_service());
        let s = Settings::default();
        let mut deny = Rule::new(1, Action::Deny, RemoteMatcher::Hosts(vec!["metrics.icloud.com".into()]));
        deny.process = ProcessMatcher::Any;
        let mut rules = vec![deny];
        rules.extend(quiet_rules(&s));
        let set = RuleSet {
            rules,
            app_groups: vec![hush_core::AppGroup { id: MACOS_SERVICES_GROUP, members: hush_core::GroupMembers::AppleServices }],
            ..RuleSet::default()
        };
        let engine = Engine::build(&set).unwrap().0;
        let c = |app: &ProcessIdentity, host: &'static str| {
            engine
                .decide(
                    &Connection {
                        app,
                        helper: None,
                        direction: Direction::Outgoing,
                        protocol: 6,
                        remote_ip: "17.1.1.1".parse().unwrap(),
                        port: 443,
                        hostname: Some(host),
                    },
                    0,
                )
                .map(|d| d.action)
        };
        assert_eq!(c(&apple, "gateway.icloud.com"), Some(Action::Allow));
        assert_eq!(c(&apple, "metrics.icloud.com"), Some(Action::Deny), "your rule wins");
        assert_eq!(c(&curl, "gateway.icloud.com"), None, "command-line tools still ask");
        assert_eq!(c(&fake, "gateway.icloud.com"), None, "third-party code in a system folder still asks");
    }

    #[test]
    fn smart_alerts_match_the_same_site() {
        let chrome = ProcessIdentity {
            path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
            code_id: Some(CodeId { team: Some("EQHXZ8M8AV".into()), signing_id: "com.google.Chrome".into() }),
            uid: 501,
            is_system: false,
        };
        let mut r = Rule::new(7, Action::Allow, RemoteMatcher::Hosts(vec!["www.youtube.com".into()]));
        r.process = ProcessMatcher::Key(ProcessKey::Code(chrome.code_id.clone().unwrap()));
        let rules = vec![RuleRecord { rule: r, meta: RuleMeta::new(RuleOrigin::Alert, 0) }];
        assert_eq!(smart_match(&rules, &chrome, "i.ytimg.com", 0), Some(RuleId(7)));
        assert_eq!(smart_match(&rules, &chrome, "rr3---sn-abc.googlevideo.com", 0), Some(RuleId(7)));
        assert_eq!(smart_match(&rules, &chrome, "m.youtube.com", 0), Some(RuleId(7)));
        assert_eq!(smart_match(&rules, &chrome, "doubleclick.net", 0), None, "other sites still ask");
        let other = ProcessIdentity { path: "/usr/bin/curl".into(), code_id: None, uid: 501, is_system: false };
        assert_eq!(smart_match(&rules, &other, "i.ytimg.com", 0), None, "only for the same app");
        assert_eq!(family("cdn.example.co.uk"), "example.co.uk");
    }

    #[test]
    fn builtin_names_cover_every_range() {
        assert!(builtin_name(ids::KILL_DENY).unwrap().contains("kill switch"));
        assert!(builtin_name(ids::PLAINTEXT_FIRST - 3).unwrap().contains("unencrypted"));
        assert!(builtin_name(ids::TRUSTED_FIRST - 5).unwrap().contains("Trusted"));
        assert_eq!(builtin_name(5), None);
    }
}
