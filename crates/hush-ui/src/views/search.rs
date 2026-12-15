//! Search everything: pages, apps, sites, rules and devices from one box.

use dioxus::prelude::*;
use hush_ipc::{Request, Response};

use super::{Page, Prefill, use_store};

/// One search result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Kind ("Page", "App", "Site", "Rule", "Device").
    pub kind: &'static str,
    /// What to show.
    pub label: String,
    /// Where it leads, and what to search there.
    pub target: (Page, Option<String>),
}

/// Sidebar pages with words they answer to.
pub const PAGES: &[(Page, &str, &str)] = &[
    (Page::Security, "Security Checkup", "overview checkup leak self-check filevault firewall trusted warp"),
    (Page::Monitor, "Network Monitor", "connections traffic map monitor"),
    (Page::Alerts, "Alerts & Review", "alerts review site visit"),
    (Page::Rules, "Rules", "rules allow deny undo"),
    (Page::Blocklists, "Blocklists", "lists blocklists categories"),
    (Page::Dns, "DNS Protection", "dns safesearch youtube encryption resolver lookups bypass"),
    (Page::Network, "Network", "wifi vpn kill switch metered hotspot devices away country data limits"),
    (Page::Threats, "Threat Watch", "threats lookalike fake startup ports scan camera microphone"),
    (Page::Time, "Time", "lockdown schedules budgets focus"),
    (Page::Reports, "Privacy Report", "report trackers weekly export"),
    (Page::Profiles, "Profiles", "profiles"),
    (Page::Settings, "Settings", "settings notifications backups browser export"),
    (Page::Setup, "Setup", "install extension service restart"),
    (Page::About, "About Hush", "about version"),
];

/// Ranks results for `query` among the given names (case-insensitive substring).
pub fn search(query: &str, apps: &[String], sites: &[String], rules: &[(u64, String)], devices: &[String]) -> Vec<Hit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let hit = |s: &str| s.to_lowercase().contains(&q);
    let mut out: Vec<Hit> = PAGES
        .iter()
        .filter(|(_, name, words)| hit(name) || words.split(' ').any(|w| w.starts_with(&q)))
        .map(|(p, name, _)| Hit { kind: "Page", label: (*name).to_owned(), target: (*p, None) })
        .collect();
    out.extend(apps.iter().filter(|a| hit(a)).take(10).map(|a| Hit {
        kind: "App",
        label: a.clone(),
        target: (Page::Monitor, Some(format!("app:\"{a}\""))),
    }));
    out.extend(sites.iter().filter(|s| hit(s)).take(15).map(|s| Hit {
        kind: "Site",
        label: s.clone(),
        target: (Page::Monitor, Some(format!("host:{s}"))),
    }));
    out.extend(rules.iter().filter(|(_, t)| hit(t)).take(15).map(|(_, t)| Hit {
        kind: "Rule",
        label: t.clone(),
        target: (Page::Rules, Some(query.trim().to_owned())),
    }));
    out.extend(devices.iter().filter(|d| hit(d)).take(10).map(|d| Hit { kind: "Device", label: d.clone(), target: (Page::Network, None) }));
    out
}

#[component]
pub fn Search(query: String) -> Element {
    let s = use_store();
    let prefill = use_context::<Prefill>();
    let q = query.clone();
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let rules: Vec<(u64, String)> = match s.call(Request::ListRules).await {
                    Response::Rules(r) => r.iter().map(|x| (x.rule.id.0, format!("{} {}", super::rules_text(x), x.meta.notes))).collect(),
                    _ => Vec::new(),
                };
                let devices: Vec<String> = match s.call(Request::Devices).await {
                    Response::Devices(d) => d
                        .into_iter()
                        .map(|x| format!("{} · {} · {}", x.name.unwrap_or_else(|| "Unknown".into()), x.vendor.unwrap_or_default(), x.ip))
                        .collect(),
                    _ => Vec::new(),
                };
                (rules, devices)
            }
        })
    };
    let (rules, devices) = data.read().clone().unwrap_or_default();
    let (apps, sites) = {
        let d = s.data();
        let mut apps: Vec<String> = d.recent.iter().map(|c| c.app.name.clone()).collect();
        apps.sort();
        apps.dedup();
        let mut sites: Vec<String> = d
            .recent
            .iter()
            .filter_map(|c| c.hostname.clone())
            .chain(d.dns.iter().map(|r| r.name.trim_end_matches('.').to_owned()))
            .collect();
        sites.sort();
        sites.dedup();
        (apps, sites)
    };
    let hits = search(&q, &apps, &sites, &rules, &devices);
    rsx! {
        h1 { {format!("Search: {query}")} }
        if hits.is_empty() { p { class: "muted", "Nothing found among pages, apps, sites, rules and devices." } }
        for (i, h) in hits.into_iter().enumerate() {
            div { class: "card row search-hit", key: "{i}",
                onclick: move |_| {
                    let mut p = prefill.0;
                    p.set(h.target.1.clone().map(|t| (h.target.0, t)));
                    super::command(super::Command::Show(h.target.0));
                },
                span { class: "muted", style: "width:60px", "{h.kind}" }
                span { class: "grow ellipsis", "{h.label}" }
                span { class: "muted", "›" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_everything() {
        let apps = vec!["Google Chrome".to_owned(), "Zoom".to_owned()];
        let sites = vec!["www.youtube.com".to_owned(), "i.ytimg.com".to_owned()];
        let rules = vec![(1, "Deny Google Chrome → doubleclick.net".to_owned())];
        let devices = vec!["Unknown · TP-Link Systems Inc · 192.168.68.1".to_owned()];
        let h = search("chrome", &apps, &sites, &rules, &devices);
        assert!(h.iter().any(|x| x.kind == "App" && x.target == (Page::Monitor, Some("app:\"Google Chrome\"".into()))));
        assert!(h.iter().any(|x| x.kind == "Rule"));
        assert!(
            search("youtube", &apps, &sites, &rules, &devices).iter().any(|x| x.kind == "Page" && x.label == "DNS Protection"),
            "by keyword"
        );
        assert!(search("tp-link", &apps, &sites, &rules, &devices).iter().any(|x| x.kind == "Device"));
        assert!(search("kill", &apps, &sites, &rules, &devices).iter().any(|x| x.label == "Network"));
        assert!(search("  ", &apps, &sites, &rules, &devices).is_empty());
    }
}
