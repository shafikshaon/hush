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

pub use hush_core::name::{SITE_FAMILIES, family};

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

/// Exemptions every "block everything" rule keeps: the local network,
/// trusted network apps (the VPN) and macOS's own services; all high priority.
fn essential_allows(s: &Settings, mut next: impl FnMut() -> u64) -> Vec<Rule> {
    let high = |id, remote| {
        let mut r = Rule::new(id, Action::Allow, remote);
        r.priority = Priority::High;
        r
    };
    let mut out = vec![high(next(), RemoteMatcher::LocalNetwork)];
    let mut services = high(next(), RemoteMatcher::Any);
    services.process = ProcessMatcher::Group(MACOS_SERVICES_GROUP);
    out.push(services);
    for app in s.dns.trusted_apps.iter().take(40) {
        let mut r = high(next(), RemoteMatcher::Any);
        r.process = ProcessMatcher::Key(app.clone());
        out.push(r);
    }
    out
}

/// Lockdown: everything denied except the essentials.
pub fn lockdown_rules(s: &Settings) -> Vec<Rule> {
    if !s.lockdown {
        return Vec::new();
    }
    let mut deny = Rule::new(ids::LOCK_DENY, Action::Deny, RemoteMatcher::Any);
    deny.priority = Priority::High;
    let mut id = ids::LOCK_DENY;
    let mut out = vec![deny];
    out.extend(essential_allows(s, || {
        id -= 1;
        id
    }));
    out
}

/// Sites with their same-site domains (youtube.com brings ytimg.com, googlevideo.com…).
pub fn expand_domains(domains: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in domains {
        let Ok(d) = hush_core::name::normalize(d) else { continue };
        let fam = family(&d);
        let members: Vec<String> = hush_core::name::SITE_FAMILIES
            .iter()
            .find(|f| f[0] == fam)
            .map(|f| f.iter().map(|x| (*x).to_owned()).collect())
            .unwrap_or_default();
        for x in std::iter::once(d).chain(members) {
            if !out.contains(&x) {
                out.push(x);
            }
        }
    }
    out
}

/// Indexes of the schedules blocking now.
pub fn active_schedules(s: &Settings, now: UnixTime, utc_offset: i64) -> Vec<usize> {
    s.schedules.iter().enumerate().filter(|(_, x)| x.active_at(now, utc_offset)).map(|(i, _)| i).collect()
}

/// Blocklist categories switched on by active schedules.
pub fn schedule_categories(s: &Settings, active: &[usize]) -> Vec<String> {
    active
        .iter()
        .filter_map(|i| match &s.schedules.get(*i)?.block {
            hush_core::schedule::BlockTarget::Category(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

/// Rules of active schedules: high priority, so an allow rule does not undo them.
pub fn schedule_rules(s: &Settings, active: &[usize]) -> Vec<Rule> {
    use hush_core::schedule::BlockTarget;
    let mut id = ids::SCHEDULE_FIRST + 1;
    let mut next = || {
        id -= 1;
        id
    };
    let mut out = Vec::new();
    for i in active.iter().take(10) {
        let Some(sch) = s.schedules.get(*i) else { continue };
        match &sch.block {
            BlockTarget::Category(_) => {}
            BlockTarget::Domains(d) => {
                let mut r = Rule::new(next(), Action::Deny, RemoteMatcher::Domains(expand_domains(d)));
                r.priority = Priority::High;
                out.push(r);
            }
            BlockTarget::EverythingExcept(apps) => {
                let mut deny = Rule::new(next(), Action::Deny, RemoteMatcher::Any);
                deny.priority = Priority::High;
                out.push(deny);
                for app in apps {
                    let mut r = Rule::new(next(), Action::Allow, RemoteMatcher::Any);
                    r.priority = Priority::High;
                    r.process = ProcessMatcher::Key(app.clone());
                    out.push(r);
                }
                out.extend(essential_allows(s, &mut next));
            }
        }
    }
    out
}

/// Rules for budgets used up today.
pub fn budget_rules(s: &Settings, exhausted: &[usize]) -> Vec<Rule> {
    exhausted
        .iter()
        .filter_map(|i| {
            let b = s.budgets.get(*i)?;
            let mut r = Rule::new(ids::BUDGET_FIRST - *i as u64, Action::Deny, RemoteMatcher::Domains(expand_domains(&b.domains)));
            r.priority = Priority::High;
            Some(r)
        })
        .take(90)
        .collect()
}

/// macOS's background downloads (updates, iCloud sync, Time Machine).
pub const BACKGROUND_APPLE_GROUP: GroupId = GroupId(4);
/// Other apps' background sync and updaters.
pub const BACKGROUND_APPS_GROUP: GroupId = GroupId(5);
/// The address every iPhone Personal Hotspot gives itself.
pub const IPHONE_HOTSPOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(172, 20, 10, 1);

/// Whether the current network is metered: listed by you, or an iPhone hotspot.
pub fn metered_network(s: &Settings, sit: &Situation, local: &[hush_core::net::IpNet]) -> bool {
    s.pause_on_metered
        && (sit.ssid.as_ref().is_some_and(|n| s.metered_networks.contains(n))
            || local.iter().any(|n| n.contains(std::net::IpAddr::V4(IPHONE_HOTSPOT))))
}

/// Rules that pause background downloads while metered (high priority).
pub fn metered_rules(active: bool) -> Vec<Rule> {
    if !active {
        return Vec::new();
    }
    [(ids::METERED_APPLE, BACKGROUND_APPLE_GROUP), (ids::METERED_APPS, BACKGROUND_APPS_GROUP)]
        .into_iter()
        .map(|(id, g)| {
            let mut r = Rule::new(id, Action::Deny, RemoteMatcher::Any);
            r.priority = Priority::High;
            r.process = ProcessMatcher::Group(g);
            r
        })
        .collect()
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
    fn lockdown_schedules_and_budgets() {
        use hush_core::schedule::{BlockTarget, Budget, Schedule};
        let warp = ProcessKey::Code(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() });
        let mut s = Settings { lockdown: true, ..Settings::default() };
        s.dns.trusted_apps = vec![warp];
        let chrome = ProcessIdentity {
            path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
            code_id: Some(CodeId { team: Some("EQHXZ8M8AV".into()), signing_id: "com.google.Chrome".into() }),
            uid: 501,
            is_system: false,
        };
        let nsurl = ProcessIdentity {
            path: "/usr/libexec/nsurlsessiond".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.nsurlsessiond".into() }),
            uid: 501,
            is_system: false,
        };
        let warp_app = ProcessIdentity {
            path: "/x/CloudflareWARP".into(),
            code_id: Some(CodeId { team: Some("68WVV388M8".into()), signing_id: "CloudflareWARP".into() }),
            uid: 0,
            is_system: true,
        };
        let mut allow_chrome = Rule::new(1, Action::Allow, RemoteMatcher::Any);
        allow_chrome.process = ProcessMatcher::Key(ProcessKey::Code(chrome.code_id.clone().unwrap()));
        let build = |rules: Vec<Rule>| {
            let mut all = vec![allow_chrome.clone()];
            all.extend(rules);
            Engine::build(&RuleSet {
                rules: all,
                app_groups: vec![hush_core::AppGroup { id: MACOS_SERVICES_GROUP, members: hush_core::GroupMembers::AppleServices }],
                network: hush_core::net::NetworkContext { local_networks: vec!["192.168.1.0/24".parse().unwrap()], ..Default::default() },
                ..RuleSet::default()
            })
            .unwrap()
            .0
        };
        let decide = |e: &Engine, app: &ProcessIdentity, ip: &str, host: Option<&'static str>| {
            e.decide(
                &Connection {
                    app,
                    helper: None,
                    direction: Direction::Outgoing,
                    protocol: 6,
                    remote_ip: ip.parse().unwrap(),
                    port: 443,
                    hostname: host,
                },
                0,
            )
            .map(|d| d.action)
        };
        let e = build(lockdown_rules(&s));
        assert_eq!(decide(&e, &chrome, "93.184.215.14", None), Some(Action::Deny), "lockdown beats your allow rule");
        assert_eq!(decide(&e, &chrome, "192.168.1.1", None), Some(Action::Allow), "local network");
        assert_eq!(decide(&e, &nsurl, "17.1.1.1", None), Some(Action::Allow), "macOS services");
        assert_eq!(decide(&e, &warp_app, "162.159.1.1", None), Some(Action::Allow), "the VPN");

        s.lockdown = false;
        let monday_9am_utc = 1_797_206_400 + 9 * 3600;
        s.schedules = vec![
            Schedule {
                name: "Work".into(),
                enabled: true,
                days: [true, true, true, true, true, false, false],
                start: 9 * 60,
                end: 17 * 60,
                block: BlockTarget::Domains(vec!["youtube.com".into()]),
            },
            Schedule {
                name: "Social".into(),
                enabled: true,
                days: [true; 7],
                start: 9 * 60,
                end: 10 * 60,
                block: BlockTarget::Category("Social media".into()),
            },
            Schedule {
                name: "Night".into(),
                enabled: true,
                days: [true; 7],
                start: 23 * 60,
                end: 6 * 60,
                block: BlockTarget::EverythingExcept(vec![]),
            },
        ];
        let active = active_schedules(&s, monday_9am_utc, 0);
        assert_eq!(active, vec![0, 1]);
        assert_eq!(schedule_categories(&s, &active), vec!["Social media".to_owned()]);
        let e = build(schedule_rules(&s, &active));
        assert_eq!(
            decide(&e, &chrome, "1.2.3.4", Some("rr3.googlevideo.com")),
            Some(Action::Deny),
            "the whole site, despite the allow rule"
        );
        assert_eq!(decide(&e, &chrome, "1.2.3.4", Some("www.bbc.co.uk")), Some(Action::Allow));
        let night = active_schedules(&s, monday_9am_utc + 14 * 3600, 0);
        assert_eq!(night, vec![2]);
        let e = build(schedule_rules(&s, &night));
        assert_eq!(decide(&e, &chrome, "93.184.215.14", None), Some(Action::Deny), "night: everything blocked");
        assert_eq!(decide(&e, &nsurl, "17.1.1.1", None), Some(Action::Allow), "macOS still works");

        s.budgets = vec![Budget { name: "YouTube".into(), domains: vec!["youtube.com".into()], minutes: 60 }];
        let e = build(budget_rules(&s, &[0]));
        assert_eq!(decide(&e, &chrome, "1.2.3.4", Some("i.ytimg.com")), Some(Action::Deny));
        assert!(expand_domains(&["YouTube.com".into(), "example.org".into()]).contains(&"googlevideo.com".to_owned()));
    }

    #[test]
    fn metered_networks_pause_background_downloads() {
        let mut s = Settings { metered_networks: vec!["Phone".into()], ..Settings::default() };
        let hotspot: hush_core::net::IpNet = "172.20.10.0/28".parse().unwrap();
        let home: hush_core::net::IpNet = "192.168.1.0/24".parse().unwrap();
        let at = |ssid: &str| Situation { ssid: Some(ssid.into()), ..sit(0) };
        assert!(metered_network(&s, &at("Phone"), &[home]), "listed by name");
        assert!(metered_network(&s, &at("Anything"), &[hotspot]), "iPhone hotspot by its address");
        assert!(!metered_network(&s, &at("Home"), &[home]));
        s.pause_on_metered = false;
        assert!(!metered_network(&s, &at("Phone"), &[hotspot]), "can be switched off");
        let bird = ProcessIdentity {
            path: "/System/Library/PrivateFrameworks/iCloudDriveCore.framework/Versions/A/Support/bird".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.bird".into() }),
            uid: 501,
            is_system: false,
        };
        let dropbox = ProcessIdentity {
            path: "/Applications/Dropbox.app/Contents/MacOS/Dropbox".into(),
            code_id: Some(CodeId { team: Some("G7HH3F8CAK".into()), signing_id: "com.getdropbox.dropbox".into() }),
            uid: 501,
            is_system: false,
        };
        let safari = ProcessIdentity {
            path: "/Applications/Safari.app/Contents/MacOS/Safari".into(),
            code_id: Some(CodeId { team: None, signing_id: "com.apple.Safari".into() }),
            uid: 501,
            is_system: false,
        };
        let mut allow_bird = Rule::new(1, Action::Allow, RemoteMatcher::Any);
        allow_bird.process = ProcessMatcher::Key(ProcessKey::Code(bird.code_id.clone().unwrap()));
        let mut rules = vec![allow_bird];
        rules.extend(metered_rules(true));
        let set = RuleSet {
            rules,
            app_groups: vec![
                hush_core::AppGroup {
                    id: BACKGROUND_APPLE_GROUP,
                    members: hush_core::GroupMembers::Keys(vec![ProcessKey::Code(bird.code_id.clone().unwrap())]),
                },
                hush_core::AppGroup {
                    id: BACKGROUND_APPS_GROUP,
                    members: hush_core::GroupMembers::PathsContaining(vec!["/Dropbox.app/".into(), "/OneDrive.app/".into()]),
                },
            ],
            ..RuleSet::default()
        };
        let e = Engine::build(&set).unwrap().0;
        let d = |app: &ProcessIdentity| {
            e.decide(
                &Connection {
                    app,
                    helper: None,
                    direction: Direction::Outgoing,
                    protocol: 6,
                    remote_ip: "17.1.1.1".parse().unwrap(),
                    port: 443,
                    hostname: None,
                },
                0,
            )
            .map(|x| x.action)
        };
        assert_eq!(d(&bird), Some(Action::Deny), "iCloud Drive paused, even with an allow rule");
        assert_eq!(d(&dropbox), Some(Action::Deny));
        assert_eq!(d(&safari), None, "browsing is not touched");
    }

    #[test]
    fn builtin_names_cover_every_range() {
        assert_eq!(builtin_name(ids::LOCK_DENY), Some("Lockdown (only essential connections)"));
        assert_eq!(builtin_name(ids::SCHEDULE_FIRST - 3), Some("Schedule"));
        assert_eq!(builtin_name(ids::BUDGET_FIRST), Some("Daily time budget used up"));
        assert!(builtin_name(ids::KILL_DENY).unwrap().contains("kill switch"));
        assert!(builtin_name(ids::PLAINTEXT_FIRST - 3).unwrap().contains("unencrypted"));
        assert!(builtin_name(ids::TRUSTED_FIRST - 5).unwrap().contains("Trusted"));
        assert_eq!(builtin_name(5), None);
    }
}
