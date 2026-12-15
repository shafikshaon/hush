//! DNS Protection: filtering by category and by your own domain lists, safe
//! browsing, bypass and rebinding protection, encryption, analytics and the log.

use dioxus::prelude::*;
use hush_core::{Action, DnsSettings, ProcessMatcher, RemoteMatcher, Resolver, Rule, RuleMeta, RuleOrigin, RuleRecord, YoutubeMode};
use hush_ipc::{DnsQuery, DnsRecord, DnsStats, Request, Response};

use super::use_store;

/// Notes that mark rules created from this page.
const POLICY_NOTE: &str = "DNS policy";

/// A rule that blocks or always allows `domain` (and its subdomains) for every app.
pub(crate) fn policy_rule(domain: &str, action: Action) -> Option<RuleRecord> {
    let d = hush_core::name::normalize(domain).ok()?;
    let mut rule = Rule::new(0, action, RemoteMatcher::Domains(vec![d]));
    rule.process = ProcessMatcher::Any;
    let mut meta = RuleMeta::new(RuleOrigin::User, now());
    meta.notes = POLICY_NOTE.into();
    Some(RuleRecord { rule, meta })
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Turns the system DNS proxy on or off to match the settings.
#[cfg(target_os = "macos")]
fn sync_proxy(dns: &DnsSettings, mut note: Signal<Option<String>>, mut proxy_on: Signal<Option<bool>>) {
    let want = dns.needs_proxy();
    if proxy_on() == Some(want) {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    crate::setup::set_dns_proxy_enabled(want, tx);
    spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            match rx.try_recv() {
                Ok(crate::setup::SetupEvent::DnsProxyFailed(e)) => {
                    note.set(Some(format!("macOS did not switch the DNS proxy: {e}")));
                    return;
                }
                Ok(crate::setup::SetupEvent::DnsProxy(v)) => {
                    proxy_on.set(Some(v));
                    return;
                }
                _ => {}
            }
        }
    });
}

#[cfg(not(target_os = "macos"))]
fn sync_proxy(_: &DnsSettings, _: Signal<Option<String>>, _: Signal<Option<bool>>) {}

#[component]
pub fn Dns() -> Element {
    let menu = super::menu::use_menu();
    let s = use_store();
    let mut search = use_signal(String::new);
    let mut blocked_only = use_signal(|| false);
    let mut note = use_signal(|| None::<String>);
    let mut new_domain = use_signal(String::new);
    let mut proxy_on = use_signal(|| None::<bool>);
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
                let rules = match s.call(Request::ListRules).await {
                    Response::Rules(r) => r,
                    _ => Vec::new(),
                };
                let stats = match s.call(Request::DnsStats(now().saturating_sub(86_400))).await {
                    Response::DnsStats(st) => *st,
                    _ => DnsStats::default(),
                };
                (st, lists, rules, stats)
            }
        })
    };
    let log = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            let q = search();
            let only = blocked_only();
            let _ = version;
            async move {
                match s
                    .call(Request::QueryDns(DnsQuery { since: None, search: (!q.is_empty()).then_some(q), limit: 500, blocked_only: only }))
                    .await
                {
                    Response::Dns(r) => r,
                    _ => Vec::new(),
                }
            }
        })
    };
    #[cfg(target_os = "macos")]
    use_future(move || async move {
        loop {
            let (tx, rx) = std::sync::mpsc::channel();
            crate::setup::dns_proxy_enabled(tx);
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if let Ok(crate::setup::SetupEvent::DnsProxy(on)) = rx.try_recv() {
                proxy_on.set(Some(on));
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    // Each control changes one field of the latest settings, then the system proxy follows.
    let update = {
        let s = s.clone();
        move |f: Box<dyn FnOnce(&mut DnsSettings) + Send>| {
            let s = s.clone();
            spawn(async move {
                let Response::Settings(mut st) = s.call(Request::GetSettings).await else { return };
                f(&mut st.dns);
                let dns = st.dns.clone();
                match s.call(Request::SetSettings(st)).await {
                    Response::Error(e) => note.set(Some(e)),
                    _ => sync_proxy(&dns, note, proxy_on),
                }
            });
        }
    };
    let call = {
        let s = s.clone();
        move |req: Request| {
            let s = s.clone();
            spawn(async move {
                if let Response::Error(e) = s.call(req).await {
                    note.set(Some(e));
                }
            });
        }
    };

    let Some((Some(st), lists, rules, stats)) = data.read().clone() else {
        return rsx! { h1 { "DNS Protection" } p { class: "muted", "Connecting…" } };
    };
    let dns = st.dns.clone();
    let presets = Resolver::presets();
    let policies: Vec<RuleRecord> = rules.into_iter().filter(|r| r.meta.notes == POLICY_NOTE).collect();
    let mut categories: Vec<String> =
        lists.iter().map(|l| if l.category.is_empty() { "Other".into() } else { l.category.clone() }).collect();
    categories.sort();
    categories.dedup();
    let rows: Vec<DnsRecord> = log.read().clone().unwrap_or_default();
    let blocked_pct = if stats.total == 0 { 0.0 } else { stats.blocked as f64 * 100.0 / stats.total as f64 };

    let toggle = |label: &'static str, help: &'static str, on: bool, f: fn(&mut DnsSettings, bool)| {
        let update = update.clone();
        rsx! {
            div { class: "row",
                div { class: "grow", b { "{label}" } div { class: "muted small", "{help}" } }
                input { r#type: "checkbox", checked: on, onchange: move |e: FormEvent| { let v = e.checked(); update(Box::new(move |d| f(d, v))); } }
            }
        }
    };
    let add_policy = {
        let call = call.clone();
        move |action: Action| {
            let call = call.clone();
            move |_| {
                let Some(rec) = policy_rule(&new_domain(), action) else {
                    note.set(Some("Enter a domain like example.com".into()));
                    return;
                };
                call(Request::PutRule(Box::new(rec)));
                new_domain.set(String::new());
            }
        }
    };

    rsx! {
        h1 { "DNS Protection" }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        div { class: "card small",
            match (dns.needs_proxy(), proxy_on()) {
                (true, Some(true)) => rsx! { span { class: "status-ok", {format!("● Protecting every DNS lookup on this Mac{}", if dns.enabled { format!(" · encrypted via {}", dns.primary.name) } else { " · not encrypted".into() })} } },
                (true, Some(false)) => rsx! { span { class: "status-bad", "● Not active: macOS has the DNS proxy switched off. Toggle any option below and allow the prompt." } },
                (true, None) => rsx! { span { class: "muted", "Checking…" } },
                (false, _) => rsx! { span { class: "muted", "● Off: lookups go to your network's resolver unchanged." } },
            }
            div { class: "muted", "Browsers with their own secure DNS settings bypass any DNS filter; turn on Bypass protection below. Restart the browser after changing these settings: it caches answers." }
        }

        h2 { "Filtering" }
        div { class: "card",
            {toggle("Block by category and by your rules", "Blocked names get 0.0.0.0 before any connection is made. Uses the categories below and every domain rule for all apps.", dns.filtering, |d, v| d.filtering = v)}
            div { class: "cats",
                for cat in categories {
                    div { class: "row small", key: "{cat}",
                        b { class: "grow", "{cat}" }
                        for l in lists.iter().filter(|l| (if l.category.is_empty() { "Other" } else { l.category.as_str() }) == cat).cloned() {
                            label { class: "chip", title: "{l.description}",
                                input { r#type: "checkbox", checked: l.enabled, onchange: { let call = call.clone(); let l = l.clone(); move |e: FormEvent| { let mut l = l.clone(); l.enabled = e.checked(); call(Request::PutBlocklist(l)); } } }
                                {format!(" {} ({})", l.name, l.entries)}
                            }
                        }
                    }
                }
            }
        }
        div { class: "card",
            div { class: "row",
                b { class: "grow", "Your domains" }
                input { r#type: "text", placeholder: "example.com", value: "{new_domain}", oninput: move |e| new_domain.set(e.value()) }
                button { class: "btn deny", onclick: add_policy(Action::Deny), "Block" }
                button { class: "btn allow", onclick: add_policy(Action::Allow), "Always allow" }
            }
            div { class: "muted small", "Applies to every app and every subdomain. \"Always allow\" overrides the categories." }
            for r in policies {
                div { class: "row small", key: "{r.rule.id.0}",
                    span { class: if r.rule.action == Action::Deny { "v-denied" } else { "v-allowed" }, if r.rule.action == Action::Deny { "Blocked" } else { "Allowed" } }
                    span { class: "grow", {super::rules::describe_remote(&r.rule.remote)} }
                    button { class: "btn tiny", onclick: { let call = call.clone(); move |_| call(Request::DeleteRules(vec![r.rule.id])) }, "Remove" }
                }
            }
        }

        h2 { "Safe browsing" }
        div { class: "card",
            {toggle("SafeSearch", "Forces SafeSearch on Google and Bing for every browser.", dns.safe_search, |d, v| d.safe_search = v)}
            div { class: "row",
                div { class: "grow", b { "YouTube Restricted Mode" } div { class: "muted small", "Hides mature videos and comments on youtube.com and in apps that use YouTube." } }
                select { onchange: { let update = update.clone(); move |e: FormEvent| { let m = match e.value().as_str() { "strict" => YoutubeMode::Strict, "moderate" => YoutubeMode::Moderate, _ => YoutubeMode::Off }; update(Box::new(move |d| d.youtube = m)); } },
                    option { value: "off", selected: dns.youtube == YoutubeMode::Off, "Off" }
                    option { value: "moderate", selected: dns.youtube == YoutubeMode::Moderate, "Moderate" }
                    option { value: "strict", selected: dns.youtube == YoutubeMode::Strict, "Strict" }
                }
            }
        }

        h2 { "Hardening" }
        div { class: "card",
            {toggle("Bypass protection", "Stops apps from using their own DNS: blocks DNS-over-HTTPS services, DNS over TLS/QUIC (port 853), iCloud Private Relay, and Firefox's automatic DoH. A VPN client that needs its own resolver may need an allow rule.", dns.block_bypass, |d, v| d.block_bypass = v)}
            {toggle("Rebinding protection", "Blocks answers that point public names at addresses on your local network.", dns.rebinding_protection, |d, v| d.rebinding_protection = v)}
        }

        h2 { "Encryption" }
        div { class: "card",
            {toggle("Encrypt lookups", "Sends lookups to the resolver below over HTTPS, TLS or QUIC instead of your network's resolver.", dns.enabled, |d, v| d.enabled = v)}
            div { class: "form",
                label { "Resolver" }
                select { onchange: { let update = update.clone(); let presets = presets.clone(); move |e: FormEvent| { if let Some(r) = presets.iter().find(|r| r.name == e.value()).cloned() { update(Box::new(move |d| d.primary = r)); } } },
                    for r in presets.clone() { option { value: "{r.name}", selected: r.name == dns.primary.name, "{r.name}" } }
                }
                label { "Fallback" }
                select { onchange: { let update = update.clone(); let presets = presets.clone(); move |e: FormEvent| { let f = presets.iter().find(|r| r.name == e.value()).cloned(); update(Box::new(move |d| d.fallback = f)); } },
                    option { value: "", selected: dns.fallback.is_none(), "None" }
                    for r in presets.clone() { option { value: "{r.name}", selected: dns.fallback.as_ref().is_some_and(|f| f.name == r.name), "{r.name}" } }
                }
                label { "If both fail" }
                label { input { r#type: "checkbox", checked: dns.use_system_when_unavailable, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |d| d.use_system_when_unavailable = on)); } } } " use the network's own resolver (needed for hotel and airport sign-in pages)" }
            }
            for r in s.data().status.as_ref().map(|st| st.resolvers.clone()).unwrap_or_default() {
                div { class: "muted small", {format!("{}: {} answered, {} failed, {} ms average", r.name, r.ok, r.failed, r.avg_millis)} }
            }
        }

        h2 { "Last 24 hours" }
        div { class: "card",
            div { class: "row insights",
                div { class: "grow", div { class: "big", "{stats.total}" } div { class: "small muted", "lookups" } }
                div { class: "grow", div { class: "big v-denied", "{stats.blocked}" } div { class: "small muted", {format!("blocked or rewritten ({blocked_pct:.1}%)")} } }
            }
            div { class: "stats-cols",
                div { b { class: "small", "By reason" } for (k, v) in stats.by_reason.clone() { div { class: "small row", span { class: "grow", "{k}" } span { class: "muted", "{v}" } } } }
                div { b { class: "small", "Most blocked" } for (k, v) in stats.top_blocked.clone() { div { class: "small row", span { class: "grow ellipsis", "{k}" } span { class: "muted", "{v}" } } } }
                div { b { class: "small", "Most asked by" } for (k, v) in stats.top_apps.clone() { div { class: "small row", span { class: "grow ellipsis", "{k}" } span { class: "muted", "{v}" } } } }
            }
        }

        h2 { "Lookups" }
        div { class: "row toolbar",
            input { r#type: "search", class: "grow", placeholder: "Search names or apps", value: "{search}", oninput: move |e| search.set(e.value()) }
            label { input { r#type: "checkbox", checked: blocked_only(), onchange: move |e| blocked_only.set(e.checked()) } " blocked only" }
        }
        table {
            thead { tr { th { "Time (UTC)" } th { "App" } th { "Name" } th { "Type" } th { "Result" } th { "Answer" } th { "Via" } } }
            tbody {
                for r in rows {
                    tr { "data-menu": "1",
                        oncontextmenu: {
                            let s = s.clone();
                            let r = r.clone();
                            move |e: MouseEvent| {
                                menu.show(&e, dns_menu(&s, menu, &r, search));
                            }
                        },
                        td { class: "muted", {hush_core::time::format_utc(r.ts)[11..].to_owned()} }
                        td { {r.app.clone().unwrap_or_else(|| "system".into())} }
                        td { "{r.name}" }
                        td { "{r.qtype}" }
                        td { class: if r.blocked.is_some() { "v-denied" } else if r.rcode == "NOERROR" { "" } else { "v-pending" },
                            {r.blocked.clone().map(|b| format!("Blocked: {b}")).unwrap_or_else(|| r.rcode.clone())} }
                        td { {r.answers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")} }
                        td { class: "muted", {if r.millis > 0 { format!("{} · {} ms", r.resolver, r.millis) } else { r.resolver.clone() }} }
                    }
                }
            }
        }
    }
}

fn dns_menu(s: &crate::store::Store, menu: super::menu::Menu, r: &DnsRecord, search: Signal<String>) -> Vec<super::menu::Entry> {
    use super::menu::Entry;
    let name = r.name.trim_end_matches('.').to_owned();
    let site = hush_core::name::registrable_domain(&name);
    let mut v = Vec::new();
    let why = super::why::use_why_untracked();
    let subject = super::why::Subject::Lookup(Box::new(r.clone()));
    v.push(Entry::item(if r.blocked.is_some() { "Why was this blocked?" } else { "Explain this lookup" }, move || {
        why.open(subject.clone())
    }));
    v.push(Entry::Sep);
    let rule = |domain: &str, action: Action, label: String, done: &'static str| {
        let rec = policy_rule(domain, action);
        let s = s.clone();
        let run = move || match rec.clone() {
            Some(rec) => menu.call(&s, Request::PutRule(Box::new(rec)), done),
            None => menu.toast("Not a domain name"),
        };
        if action == Action::Deny { Entry::danger(label, run) } else { Entry::item(label, run) }
    };
    v.push(rule(&name, Action::Deny, format!("Block {name}"), "Blocked for every app"));
    if site != name {
        v.push(rule(&site, Action::Deny, format!("Block all of {site}"), "Blocked for every app"));
    }
    v.push(rule(&site, Action::Allow, format!("Always allow {site}"), "Always allowed"));
    v.push(Entry::Sep);
    v.push(Entry::item(format!("Show only {name}"), {
        let name = name.clone();
        move || super::menu::set(search, name.clone())
    }));
    if let Some(app) = r.app.clone() {
        v.push(Entry::item(format!("Show only {app}"), move || super::menu::set(search, app.clone())));
    }
    v.push(Entry::Sep);
    v.push(Entry::item("Copy name", move || menu.copy(&name)));
    if !r.answers.is_empty() {
        let answers = r.answers.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
        v.push(Entry::item("Copy answers", move || menu.copy(&answers)));
    }
    v
}
