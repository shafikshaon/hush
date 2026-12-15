//! Security Checkup: one place that shows how protected this Mac's network
//! and data are, with a fix for each item Hush can fix.

use dioxus::prelude::*;
use hush_core::{CodeId, FilterMode, ProcessKey, Settings};
use hush_ipc::{ExtensionState, Request, Response};

use super::use_store;

/// Result of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Protected.
    Good,
    /// Works, but could be stronger.
    Warn,
    /// Not protected.
    Bad,
}

/// Facts read from macOS (not from Hush).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemFacts {
    /// FileVault disk encryption on.
    pub filevault: Option<bool>,
    /// macOS application firewall (incoming connections) on.
    pub macos_firewall: Option<bool>,
    /// The default route goes through a tunnel interface (a VPN is carrying traffic).
    pub tunnel: Option<String>,
    /// Cloudflare WARP is installed.
    pub warp_installed: bool,
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

/// Parses `fdesetup status`.
pub fn parse_filevault(text: &str) -> Option<bool> {
    if text.contains("FileVault is On") {
        Some(true)
    } else if text.contains("FileVault is Off") {
        Some(false)
    } else {
        None
    }
}

/// Parses `socketfilterfw --getglobalstate`.
pub fn parse_firewall(text: &str) -> Option<bool> {
    if text.contains("enabled") {
        Some(true)
    } else if text.contains("disabled") {
        Some(false)
    } else {
        None
    }
}

/// The tunnel interface carrying the default route, if any.
pub fn parse_tunnel(route: &str) -> Option<String> {
    let iface = route.lines().find_map(|l| l.trim().strip_prefix("interface:"))?.trim().to_owned();
    ["utun", "ipsec", "ppp", "tun"].iter().any(|p| iface.starts_with(p)).then_some(iface)
}

/// Reads the system facts (blocking; run off the UI thread).
pub fn read_facts() -> SystemFacts {
    SystemFacts {
        filevault: run("/usr/bin/fdesetup", &["status"]).as_deref().and_then(parse_filevault),
        macos_firewall: run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]).as_deref().and_then(parse_firewall),
        tunnel: run("/sbin/route", &["-n", "get", "default"]).as_deref().and_then(parse_tunnel),
        warp_installed: std::path::Path::new("/Applications/Cloudflare WARP.app").exists(),
    }
}

/// Cloudflare WARP's background service and app, as they identify on this Mac.
pub fn warp_keys() -> Vec<ProcessKey> {
    ["CloudflareWARP", "com.cloudflare.1dot1dot1dot1.macos"]
        .iter()
        .map(|id| ProcessKey::Code(CodeId { team: Some("68WVV388M8".into()), signing_id: (*id).into() }))
        .collect()
}

/// One row of the checkup.
#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    /// Level.
    pub level: Level,
    /// Title.
    pub title: &'static str,
    /// What it means.
    pub detail: String,
    /// What the fix button does, if Hush can fix it.
    pub fix: Option<Fix>,
}

/// Fixes the checkup can apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Turn on encrypted DNS.
    EncryptDns,
    /// Turn on DNS filtering.
    DnsFiltering,
    /// Turn on bypass protection.
    BypassProtection,
    /// Turn on the unencrypted-traffic block.
    BlockUnencrypted,
    /// Turn on rebinding protection.
    Rebinding,
    /// Trust Cloudflare WARP.
    TrustWarp,
    /// Open FileVault settings.
    OpenFileVault,
    /// Open firewall settings.
    OpenFirewall,
    /// Open the WARP app.
    OpenWarp,
    /// Go to Setup.
    Setup,
    /// Switch to Alert mode (only on request: it is the user's choice).
    AlertMode,
    /// Switch the content filter back on.
    EnableFilter,
}

fn open_url(url: &str) {
    let _ = std::process::Command::new("/usr/bin/open").arg(url).status();
}

/// Applies the settings part of `fixes` in one read-modify-write, then turns
/// on the malware and phishing lists if filtering was requested and none is on.
pub async fn apply_fixes(s: &crate::store::Store, fixes: &[Fix]) -> Result<(), String> {
    if fixes.contains(&Fix::AlertMode)
        && let Response::Error(e) = s.call(Request::SetMode(FilterMode::Alert)).await
    {
        return Err(e);
    }
    let settings_fixes = [Fix::EncryptDns, Fix::DnsFiltering, Fix::BypassProtection, Fix::BlockUnencrypted, Fix::Rebinding, Fix::TrustWarp];
    if !fixes.iter().any(|f| settings_fixes.contains(f)) {
        return Ok(());
    }
    let Response::Settings(mut st) = s.call(Request::GetSettings).await else { return Err("could not read settings".into()) };
    apply_to_settings(&mut st, fixes);
    let dns = st.dns.clone();
    if let Response::Error(e) = s.call(Request::SetSettings(st)).await {
        return Err(e);
    }
    #[cfg(target_os = "macos")]
    if dns.needs_proxy() {
        let (tx, _rx) = std::sync::mpsc::channel();
        crate::setup::set_dns_proxy_enabled(true, tx);
    }
    if fixes.contains(&Fix::DnsFiltering)
        && let Response::Blocklists(lists) = s.call(Request::ListBlocklists).await
    {
        for mut l in lists.into_iter().filter(|l| SAFETY_CATEGORIES.contains(&l.category.as_str()) && !l.enabled) {
            l.enabled = true;
            if let Response::Error(e) = s.call(Request::PutBlocklist(l)).await {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// List categories that protect against attacks (as opposed to content choices).
pub const SAFETY_CATEGORIES: [&str; 2] = ["Malware", "Phishing"];

/// The settings changes for `fixes`.
pub fn apply_to_settings(st: &mut Settings, fixes: &[Fix]) {
    for f in fixes {
        match f {
            Fix::EncryptDns => st.dns.enabled = true,
            Fix::DnsFiltering => st.dns.filtering = true,
            Fix::BypassProtection => st.dns.block_bypass = true,
            Fix::BlockUnencrypted => st.block_unencrypted = true,
            Fix::Rebinding => st.dns.rebinding_protection = true,
            Fix::TrustWarp => {
                for k in warp_keys() {
                    if !st.dns.trusted_apps.contains(&k) {
                        st.dns.trusted_apps.push(k);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Builds the checkup from Hush's state and the system facts.
pub fn checks(
    st: &Settings,
    connected: bool,
    extension: Option<ExtensionState>,
    filter_on: Option<bool>,
    proxy_on: Option<bool>,
    malware_lists_on: bool,
    facts: &SystemFacts,
) -> Vec<Check> {
    let mut out = Vec::new();
    let mut push = |level, title, detail: String, fix| out.push(Check { level, title, detail, fix });
    let running = connected && extension == Some(ExtensionState::Connected);
    let (level, detail, fix) = match (running, filter_on) {
        (true, Some(true)) => (Level::Good, "Every connection on this Mac is checked against your rules.", None),
        (_, Some(false)) => (
            Level::Bad,
            "The content filter is switched off in macOS: connections are not checked against your rules.",
            Some(Fix::EnableFilter),
        ),
        (false, _) => (Level::Bad, "Hush is not filtering: the service or the network extension is not running.", Some(Fix::Setup)),
        (true, None) => (Level::Warn, "Checking whether macOS has the content filter on…", None),
    };
    push(level, "Firewall", detail.into(), fix);
    let (lvl, text) = match st.mode {
        FilterMode::Alert => (Level::Good, "New connections wait for your answer."),
        FilterMode::SilentDeny => (Level::Good, "New connections are blocked and listed for review."),
        FilterMode::SilentAllow => {
            (Level::Warn, "New connections are allowed without asking. Alert mode asks you about each new app and server.")
        }
    };
    push(lvl, "New connections", text.into(), (st.mode == FilterMode::SilentAllow).then_some(Fix::AlertMode));
    let dns_active = st.dns.enabled && proxy_on == Some(true);
    push(
        if dns_active { Level::Good } else { Level::Bad },
        "Encrypted DNS",
        if dns_active {
            format!("Every lookup goes to {} encrypted; your network cannot read or change it.", st.dns.primary.name)
        } else {
            "Lookups go to your network's resolver in plain text: the network can see every site name and alter answers.".into()
        },
        (!dns_active).then_some(Fix::EncryptDns),
    );
    push(
        if st.dns.filtering && malware_lists_on {
            Level::Good
        } else if st.dns.filtering {
            Level::Warn
        } else {
            Level::Bad
        },
        "Malicious and unwanted sites",
        match (st.dns.filtering, malware_lists_on) {
            (true, true) => "Known malware, phishing and your blocked categories are stopped before any connection is made.".into(),
            (true, false) => "DNS filtering is on, but no malware or phishing list is enabled (DNS Protection → Filtering).".into(),
            _ => "Lookups are not filtered: blocked categories only apply once a connection starts.".into(),
        },
        (!(st.dns.filtering && malware_lists_on)).then_some(Fix::DnsFiltering),
    );
    push(
        if st.dns.block_bypass { Level::Good } else { Level::Warn },
        "Bypass protection",
        if st.dns.block_bypass {
            "Apps cannot route around Hush with their own DNS (DoH/DoT/DoQ, iCloud Private Relay, Firefox DoH).".into()
        } else {
            "Browsers and apps can use their own DNS and skip your filters.".into()
        },
        (!st.dns.block_bypass).then_some(Fix::BypassProtection),
    );
    push(
        if st.block_unencrypted { Level::Good } else { Level::Warn },
        "Unencrypted traffic",
        if st.block_unencrypted {
            "Plain HTTP, FTP, Telnet, POP3 and IMAP to the internet are blocked; what leaves this Mac is encrypted.".into()
        } else {
            "Apps may still use plain-text protocols (HTTP, FTP, POP3, IMAP) that anyone on the network can read.".into()
        },
        (!st.block_unencrypted).then_some(Fix::BlockUnencrypted),
    );
    push(
        if st.dns.rebinding_protection { Level::Good } else { Level::Warn },
        "Rebinding protection",
        if st.dns.rebinding_protection {
            "Websites cannot use DNS to reach devices on your local network.".into()
        } else {
            "A malicious website could use DNS tricks to reach your router or other local devices.".into()
        },
        (!st.dns.rebinding_protection).then_some(Fix::Rebinding),
    );
    match (&facts.tunnel, facts.warp_installed) {
        (Some(iface), _) => push(Level::Good, "Traffic tunnel (VPN)", format!("Traffic leaves through a VPN tunnel ({iface}): your Wi-Fi and internet provider see only encrypted tunnel traffic."), None),
        (None, true) => push(Level::Warn, "Traffic tunnel (VPN)", "Cloudflare WARP is installed but not connected: your Wi-Fi and provider can see which servers you connect to (not the contents of encrypted traffic).".into(), Some(Fix::OpenWarp)),
        (None, false) => push(Level::Warn, "Traffic tunnel (VPN)", "No VPN: your Wi-Fi and provider can see which servers you connect to. Hush encrypts DNS and blocks plain-text traffic, but hiding destinations needs a VPN service.".into(), None),
    }
    if facts.warp_installed && (st.dns.block_bypass || st.block_unencrypted) {
        let trusted = warp_keys().iter().all(|k| st.dns.trusted_apps.contains(k));
        push(
            if trusted { Level::Good } else { Level::Bad },
            "Cloudflare WARP compatibility",
            if trusted {
                "WARP is a trusted network app: it keeps its own DNS and connections.".into()
            } else {
                "Bypass protection or the unencrypted block will stop WARP from working until you trust it.".into()
            },
            (!trusted).then_some(Fix::TrustWarp),
        );
    }
    match facts.filevault {
        Some(true) => push(
            Level::Good,
            "Disk encryption (FileVault)",
            "Everything on this Mac's disk, including Hush's logs, is encrypted.".into(),
            None,
        ),
        Some(false) => push(
            Level::Bad,
            "Disk encryption (FileVault)",
            "Your disk is not encrypted: anyone with the Mac can read your files and Hush's history.".into(),
            Some(Fix::OpenFileVault),
        ),
        None => push(Level::Warn, "Disk encryption (FileVault)", "Could not read FileVault status.".into(), Some(Fix::OpenFileVault)),
    }
    match facts.macos_firewall {
        Some(true) => push(Level::Good, "Incoming connections", "The macOS firewall blocks unwanted incoming connections.".into(), None),
        _ => push(Level::Warn, "Incoming connections", "The macOS firewall is off. Hush can also block incoming connections with rules, but turning on the macOS firewall adds a second layer.".into(), Some(Fix::OpenFirewall)),
    }
    out
}

#[component]
pub fn Security() -> Element {
    let s = use_store();
    let mut facts = use_signal(SystemFacts::default);
    let mut proxy_on = use_signal(|| None::<bool>);
    let filter = use_context::<super::FilterState>();
    let menu = super::menu::use_menu();
    let mut note = use_signal(|| None::<String>);
    use_future(move || async move {
        loop {
            if let Ok(f) = tokio::task::spawn_blocking(read_facts).await {
                facts.set(f);
            }
            #[cfg(target_os = "macos")]
            {
                let (tx, rx) = std::sync::mpsc::channel();
                crate::setup::dns_proxy_enabled(tx);
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                if let Ok(crate::setup::SetupEvent::DnsProxy(on)) = rx.try_recv() {
                    proxy_on.set(Some(on));
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });
    let version = s.data().rules_version;
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let st = match s.call(Request::GetSettings).await {
                    Response::Settings(st) => Some(*st),
                    _ => None,
                };
                let lists = match s.call(Request::ListBlocklists).await {
                    Response::Blocklists(l) => l,
                    _ => Vec::new(),
                };
                (st, lists)
            }
        })
    };
    // Applies fixes. Every settings change goes through one read-modify-write,
    // so applying several at once cannot overwrite each other.
    let apply = {
        let s = s.clone();
        move |fixes: Vec<Fix>| {
            for fix in &fixes {
                match fix {
                    Fix::OpenFileVault => open_url("x-apple.systempreferences:com.apple.preference.security?FileVault"),
                    Fix::OpenFirewall => open_url("x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"),
                    Fix::OpenWarp => {
                        let _ = std::process::Command::new("/usr/bin/open").args(["-a", "Cloudflare WARP"]).status();
                    }
                    Fix::Setup => note.set(Some("Open Setup in the sidebar to install or restart Hush's components.".into())),
                    Fix::EnableFilter => super::turn_filter_on(filter, menu),
                    _ => {}
                }
            }
            let s = s.clone();
            spawn(async move {
                if let Err(e) = apply_fixes(&s, &fixes).await {
                    note.set(Some(e));
                }
            });
        }
    };
    let Some((Some(st), lists)) = data.read().clone() else {
        return rsx! { h1 { "Security Checkup" } p { class: "muted", "Connecting…" } };
    };
    let (connected, ext) = {
        let d = s.data();
        (d.connected, d.status.as_ref().map(|x| x.extension))
    };
    let malware_on = lists.iter().any(|l| l.enabled && matches!(l.category.as_str(), "Malware" | "Phishing"));
    let list = checks(&st, connected, ext, (filter.0)(), proxy_on(), malware_on, &facts());
    let good = list.iter().filter(|c| c.level == Level::Good).count();
    let fixable: Vec<Fix> = list
        .iter()
        .filter(|c| c.level != Level::Good)
        .filter_map(|c| c.fix)
        .filter(|f| !matches!(f, Fix::OpenFileVault | Fix::OpenFirewall | Fix::OpenWarp | Fix::Setup | Fix::AlertMode))
        .collect();
    rsx! {
        div { class: "row",
            h1 { class: "grow", "Security Checkup" }
            if !fixable.is_empty() {
                button { class: "btn primary", onclick: { let mut apply = apply.clone(); move |_| apply(fixable.clone()) }, "Turn on all protections" }
            }
        }
        div { class: "card row",
            div { class: "big", {format!("{good}/{}", list.len())} }
            div { class: "grow muted small", "checks passed. Hush protects what it can see on this Mac; hiding which servers you use from your Wi-Fi or provider needs a VPN (for example Cloudflare WARP)." }
        }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        for c in list {
            div { class: "card row", key: "{c.title}",
                span { class: match c.level { Level::Good => "status-ok", Level::Warn => "status-warn", Level::Bad => "status-bad" }, match c.level { Level::Good => "●", Level::Warn => "●", Level::Bad => "●" } }
                div { class: "grow", b { "{c.title}" } div { class: "muted small", "{c.detail}" } }
                if let Some(f) = c.fix {
                    button { class: "btn", onclick: { let mut apply = apply.clone(); move |_| apply(vec![f]) }, match f {
                        Fix::OpenFileVault | Fix::OpenFirewall => "Open Settings",
                        Fix::OpenWarp => "Open WARP",
                        Fix::TrustWarp => "Trust WARP",
                        Fix::EnableFilter => "Turn on",
                        Fix::AlertMode => "Use Alert mode",
                        Fix::Setup => "How to fix",
                        _ => "Turn on",
                    } }
                }
            }
        }
        LeakTest {}
        SelfCheckCard {}
        h2 { "Trusted network apps" }
        div { class: "card small",
            div { class: "muted", "VPN clients and similar tools that need their own DNS and connections. They are exempt from bypass protection and the unencrypted block; your other rules still apply." }
            if st.dns.trusted_apps.is_empty() { div { class: "muted", "None." } }
            for k in st.dns.trusted_apps.clone() {
                div { class: "row",
                    span { class: "grow", {match &k { ProcessKey::Code(c) => format!("{} ({})", c.signing_id, c.team.as_deref().unwrap_or("Apple")), ProcessKey::Path(p) => p.to_string() }} }
                    button { class: "btn tiny", onclick: { let s = s.clone(); let k = k.clone(); move |_| { let s = s.clone(); let k = k.clone(); spawn(async move {
                        let Response::Settings(mut st) = s.call(Request::GetSettings).await else { return };
                        st.dns.trusted_apps.retain(|x| *x != k);
                        let _ = s.call(Request::SetSettings(st)).await;
                    }); } }, "Remove" }
                }
            }
        }
    }
}

/// Problems found now that were not found last time.
pub fn regressions(before: &[String], now: &[String]) -> Vec<String> {
    now.iter().filter(|p| !before.contains(p)).cloned().collect()
}

/// Blocklists that are on but not updating (an error, or nothing new for 3 days).
pub fn stale_lists(lists: &[hush_core::BlocklistInfo], now: u64) -> Vec<String> {
    lists
        .iter()
        .filter(|l| l.enabled && l.url.is_some())
        .filter(|l| l.error.is_some() || l.last_update.is_none_or(|t| now.saturating_sub(t) > 3 * 86_400))
        .map(|l| format!("Blocklist not updating: {}", l.name))
        .collect()
}

/// Runs every check (checkup, leak test, list freshness) and returns the problems.
pub(crate) async fn self_check(s: &crate::store::Store) -> Vec<String> {
    let Response::Settings(st) = s.call(Request::GetSettings).await else {
        return vec!["Hush's background service is not reachable".into()];
    };
    let lists = match s.call(Request::ListBlocklists).await {
        Response::Blocklists(l) => l,
        _ => Vec::new(),
    };
    let (connected, ext) = {
        let d = s.data();
        (d.connected, d.status.as_ref().map(|x| x.extension))
    };
    let filter_on = super::read_filter_state().await;
    let proxy_on = super::read_proxy_state(s).await;
    let facts = tokio::task::spawn_blocking(read_facts).await.unwrap_or_default();
    let malware_on = lists.iter().any(|l| l.enabled && SAFETY_CATEGORIES.contains(&l.category.as_str()));
    let mut problems: Vec<String> = checks(&st, connected, ext, filter_on, proxy_on, malware_on, &facts)
        .into_iter()
        .filter(|c| c.level == Level::Bad)
        .map(|c| format!("{}: {}", c.title, c.detail))
        .collect();
    let lookup = async |name: &str| {
        let q = hush_ipc::DnsQuery { since: None, search: Some(name.to_owned()), limit: 5, blocked_only: false };
        match s.call(Request::QueryDns(q)).await {
            Response::Dns(r) => r.into_iter().find(|x| x.name.trim_end_matches('.').eq_ignore_ascii_case(name)).map(|x| x.resolver),
            _ => None,
        }
    };
    for c in crate::leak::run(&st, lookup).await {
        if let crate::leak::Outcome::Fail(t) = c.outcome {
            problems.push(format!("{}: {t}", c.name));
        }
    }
    problems.extend(stale_lists(&lists, super::now()));
    problems
}

/// Last self-check, with a button to run it now.
#[component]
fn SelfCheckCard() -> Element {
    let s = use_store();
    let mut prefs = use_signal(crate::prefs::load);
    let mut running = use_signal(|| false);
    let p = prefs();
    rsx! {
        h2 { "Daily self-check" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    div { class: "muted", "Once a day Hush runs this checkup, the leak test and a blocklist check by itself, and notifies you if anything got worse." }
                    if p.last_self_check == 0 {
                        div { "Not run yet." }
                    } else if p.self_check_problems.is_empty() {
                        div { class: "status-ok", {format!("● All good at {} (UTC).", hush_core::time::format_utc(p.last_self_check))} }
                    } else {
                        div { class: "status-bad", {format!("● {} problem(s) at {} (UTC):", p.self_check_problems.len(), hush_core::time::format_utc(p.last_self_check))} }
                        for x in p.self_check_problems.clone() { div { key: "{x}", "· {x}" } }
                    }
                }
                button { class: "btn", disabled: running(), onclick: move |_| {
                    let s = s.clone();
                    running.set(true);
                    spawn(async move {
                        let problems = self_check(&s).await;
                        let mut p = crate::prefs::load();
                        p.last_self_check = super::now();
                        p.self_check_problems = problems;
                        crate::prefs::save(&p);
                        prefs.set(p);
                        running.set(false);
                    });
                }, if running() { "Checking…" } else { "Run now" } }
            }
        }
    }
}

/// Runs the leak test and shows its results.
#[component]
fn LeakTest() -> Element {
    let s = use_store();
    let mut results = use_signal(|| None::<Vec<crate::leak::Check>>);
    let mut running = use_signal(|| false);
    let run = move |_| {
        let s = s.clone();
        running.set(true);
        spawn(async move {
            let Response::Settings(st) = s.call(Request::GetSettings).await else {
                running.set(false);
                return;
            };
            let lookup = async |name: &str| {
                let q = hush_ipc::DnsQuery { since: None, search: Some(name.to_owned()), limit: 5, blocked_only: false };
                match s.call(Request::QueryDns(q)).await {
                    Response::Dns(r) => r.into_iter().find(|x| x.name.trim_end_matches('.').eq_ignore_ascii_case(name)).map(|x| x.resolver),
                    _ => None,
                }
            };
            results.set(Some(crate::leak::run(&st, lookup).await));
            running.set(false);
        });
    };
    rsx! {
        h2 { "Leak test" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow muted", "Checks from this Mac that lookups go through Hush encrypted, that apps cannot reach their own DNS services, and that plain-text connections are blocked. Uses no outside test service." }
                button { class: "btn", disabled: running(), onclick: run, if running() { "Testing…" } else { "Run leak test" } }
            }
            if let Some(list) = results() {
                for c in list {
                    div { class: "row", key: "{c.name}", style: "margin-top:6px",
                        {match &c.outcome {
                            crate::leak::Outcome::Pass(_) => rsx! { span { class: "status-ok", "● Pass" } },
                            crate::leak::Outcome::Fail(_) => rsx! { span { class: "status-bad", "● Leak" } },
                            crate::leak::Outcome::Skipped(_) => rsx! { span { class: "status-warn", "● Off" } },
                        }}
                        b { style: "width:120px", "{c.name}" }
                        span { class: "grow", {match &c.outcome { crate::leak::Outcome::Pass(t) | crate::leak::Outcome::Fail(t) | crate::leak::Outcome::Skipped(t) => t.clone() }} }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_system_tools() {
        assert_eq!(parse_filevault("FileVault is On.\n"), Some(true));
        assert_eq!(parse_filevault("FileVault is Off.\n"), Some(false));
        assert_eq!(parse_firewall("Firewall is enabled. (State = 1)"), Some(true));
        assert_eq!(parse_firewall("Firewall is disabled. (State = 0)"), Some(false));
        assert_eq!(parse_tunnel("   route to: default\n  interface: utun4\n").as_deref(), Some("utun4"));
        assert_eq!(parse_tunnel("  interface: en0\n"), None);
    }

    #[test]
    fn checkup_reflects_settings() {
        let mut st = Settings::default();
        let facts = SystemFacts { filevault: Some(true), macos_firewall: Some(false), tunnel: None, warp_installed: true };
        let before = checks(&st, true, Some(ExtensionState::Connected), Some(true), Some(false), false, &facts);
        assert!(before.iter().any(|c| c.title == "Encrypted DNS" && c.level == Level::Bad));
        assert!(!before.iter().any(|c| c.title == "Cloudflare WARP compatibility"), "only relevant once WARP could be blocked");
        st.dns.enabled = true;
        st.dns.filtering = true;
        st.dns.block_bypass = true;
        st.block_unencrypted = true;
        st.dns.rebinding_protection = true;
        let mid = checks(&st, true, Some(ExtensionState::Connected), Some(true), Some(true), true, &facts);
        let warp = mid.iter().find(|c| c.title == "Cloudflare WARP compatibility").unwrap();
        assert_eq!((warp.level, warp.fix), (Level::Bad, Some(Fix::TrustWarp)));
        st.dns.trusted_apps = warp_keys();
        let after = checks(&st, true, Some(ExtensionState::Connected), Some(true), Some(true), true, &facts);
        let bad: Vec<_> = after.iter().filter(|c| c.level == Level::Bad).map(|c| c.title).collect();
        assert!(bad.is_empty(), "{bad:?}");
    }

    #[test]
    fn a_disabled_filter_is_a_failure_even_when_connected() {
        let facts = SystemFacts::default();
        let c = checks(&Settings::default(), true, Some(ExtensionState::Connected), Some(false), Some(true), true, &facts);
        let fw = c.iter().find(|c| c.title == "Firewall").unwrap();
        assert_eq!((fw.level, fw.fix), (Level::Bad, Some(Fix::EnableFilter)));
    }

    #[test]
    fn self_check_helpers() {
        assert_eq!(regressions(&["a".into()], &["a".into(), "b".into()]), vec!["b".to_owned()]);
        assert!(regressions(&["a".into()], &[]).is_empty(), "fixed problems are not news");
        let mut l = hush_blocklists_like("Ads", Some(1_000));
        assert!(stale_lists(&[l.clone()], 1_000 + 86_400).is_empty());
        assert_eq!(stale_lists(&[l.clone()], 1_000 + 4 * 86_400).len(), 1, "three days without an update");
        l.error = Some("timeout".into());
        assert_eq!(stale_lists(&[l.clone()], 1_001).len(), 1);
        l.enabled = false;
        assert!(stale_lists(&[l], 1_001).is_empty(), "off lists do not count");
    }

    fn hush_blocklists_like(name: &str, last_update: Option<u64>) -> hush_core::BlocklistInfo {
        hush_core::BlocklistInfo {
            id: hush_core::ListId(1),
            name: name.into(),
            description: String::new(),
            url: Some("https://example.com/list.txt".into()),
            format: hush_core::ListFormat::Domains,
            interval: hush_core::UpdateInterval::Daily,
            enabled: true,
            license: String::new(),
            etag: None,
            last_modified: None,
            last_update,
            entries: 1,
            error: None,
            category: "Ads & trackers".into(),
        }
    }

    #[test]
    fn all_fixes_apply_together() {
        let mut st = Settings::default();
        let all = [
            Fix::EncryptDns,
            Fix::DnsFiltering,
            Fix::BypassProtection,
            Fix::BlockUnencrypted,
            Fix::Rebinding,
            Fix::TrustWarp,
            Fix::AlertMode,
        ];
        apply_to_settings(&mut st, &all);
        assert!(st.dns.enabled && st.dns.filtering && st.dns.block_bypass && st.block_unencrypted && st.dns.rebinding_protection);
        assert_eq!(st.dns.trusted_apps, warp_keys());
        assert_eq!(st.mode, Settings::default().mode, "mode is changed by its own request, never by settings");
        apply_to_settings(&mut st, &[Fix::TrustWarp]);
        assert_eq!(st.dns.trusted_apps.len(), 2, "trusting twice adds nothing");
    }
}
