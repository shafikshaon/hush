//! Time: Lockdown, daily time budgets and schedules.

use dioxus::prelude::*;
use hush_core::ProcessKey;
use hush_core::schedule::{BlockTarget, Budget, Schedule, clock, parse_clock};
use hush_ipc::{Request, Response};

use super::menu::use_menu;
use super::network::update_settings;
use super::use_store;

/// Ready-made site sets for budgets and schedules.
pub const PRESETS: &[(&str, &[&str])] = &[
    ("YouTube", &["youtube.com"]),
    (
        "Social media",
        &["facebook.com", "instagram.com", "tiktok.com", "x.com", "twitter.com", "reddit.com", "snapchat.com", "linkedin.com"],
    ),
    ("Video streaming", &["youtube.com", "netflix.com", "twitch.tv", "primevideo.com", "disneyplus.com", "hulu.com"]),
    ("News", &["bbc.co.uk", "cnn.com", "nytimes.com", "theguardian.com", "prothomalo.com", "thedailystar.net"]),
    ("Games", &["roblox.com", "epicgames.com", "steampowered.com", "steamcommunity.com", "chess.com"]),
];

/// Parses "youtube.com, reddit.com" into site names.
pub fn parse_sites(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
        let d = hush_core::name::normalize(part).map_err(|_| format!("\"{part}\" is not a site name"))?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        return Err("Enter at least one site, like youtube.com".into());
    }
    Ok(out)
}

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// "Weekdays 09:00–17:00".
pub fn describe(s: &Schedule) -> String {
    let days = match s.days {
        [true, true, true, true, true, false, false] => "Weekdays".to_owned(),
        [false, false, false, false, false, true, true] => "Weekends".to_owned(),
        d if d.iter().all(|x| *x) => "Every day".to_owned(),
        d => DAY_NAMES.iter().zip(d).filter(|(_, on)| *on).map(|(n, _)| *n).collect::<Vec<_>>().join(", "),
    };
    let what = match &s.block {
        BlockTarget::Category(c) => format!("blocks {c}"),
        BlockTarget::Domains(d) => format!("blocks {}", d.join(", ")),
        BlockTarget::EverythingExcept(a) if a.is_empty() => "blocks everything".to_owned(),
        BlockTarget::EverythingExcept(a) => format!("blocks everything except {} app{}", a.len(), if a.len() == 1 { "" } else { "s" }),
    };
    format!("{days} {}–{}: {what}", clock(s.start), clock(s.end))
}

#[component]
pub fn Time() -> Element {
    let s = use_store();
    let menu = use_menu();
    let version = s.data().rules_version;
    // Budget form.
    let mut b_name = use_signal(|| "YouTube".to_owned());
    let mut b_sites = use_signal(|| "youtube.com".to_owned());
    let mut b_minutes = use_signal(|| "60".to_owned());
    // Schedule form.
    let mut s_name = use_signal(|| "Focus".to_owned());
    let mut s_days = use_signal(|| [true, true, true, true, true, false, false]);
    let mut s_start = use_signal(|| "09:00".to_owned());
    let mut s_end = use_signal(|| "17:00".to_owned());
    let mut s_kind = use_signal(|| "sites".to_owned());
    let mut s_sites = use_signal(|| "youtube.com".to_owned());
    let mut s_category = use_signal(|| "Social media".to_owned());
    let mut s_apps = use_signal(std::collections::BTreeSet::<String>::new);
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
                let usage = match s.call(Request::BudgetUsage).await {
                    Response::BudgetUsage(u) => u,
                    _ => Vec::new(),
                };
                let categories: Vec<String> = match s.call(Request::ListBlocklists).await {
                    Response::Blocklists(l) => {
                        let mut c: Vec<String> = l.into_iter().map(|x| x.category).filter(|c| !c.is_empty()).collect();
                        c.sort();
                        c.dedup();
                        c
                    }
                    _ => Vec::new(),
                };
                (st, usage, categories)
            }
        })
    };
    let update = {
        let s = s.clone();
        move |f: Box<dyn FnOnce(&mut hush_core::Settings)>, done: &'static str| {
            let s = s.clone();
            spawn(async move {
                match update_settings(&s, f).await {
                    Ok(()) => menu.toast(done),
                    Err(e) => menu.toast(e),
                }
            });
        }
    };
    let Some((Some(st), usage, categories)) = data.read().clone() else { return rsx! { h1 { "Time" } p { class: "muted", "Loading…" } } };
    let apps: Vec<(String, ProcessKey)> = {
        let d = s.data();
        let mut seen = std::collections::BTreeMap::new();
        for c in d.recent.iter().filter(|c| !c.app.is_system) {
            let key = match &c.app.code_id {
                Some(id) => ProcessKey::Code(id.clone()),
                None => ProcessKey::Path(c.app.path.clone().into()),
            };
            seen.entry(c.app.name.clone()).or_insert(key);
        }
        seen.into_iter().collect()
    };
    rsx! {
        h1 { "Time" }

        div { class: if st.lockdown { "card row lockdown on" } else { "card row lockdown" },
            div { class: "grow",
                b { if st.lockdown { "Lockdown is on" } else { "Lockdown" } }
                div { class: "muted small", "Blocks every connection except the local network, your trusted network apps (VPN) and macOS's own services, overriding your rules. For when something seems wrong." }
            }
            button { class: if st.lockdown { "btn primary" } else { "btn deny" }, onclick: { let update = update.clone(); let on = !st.lockdown; move |_| update(Box::new(move |s| s.lockdown = on), if on { "Lockdown on" } else { "Lockdown off" }) },
                if st.lockdown { "End lockdown" } else { "Lock down now" } }
        }

        h2 { "Daily time budgets" }
        div { class: "card small",
            div { class: "muted", "Minutes a day for some sites, counted when they actually move data (an open but idle tab does not count). When the time is up they are blocked until midnight. Counts every app on this Mac." }
            for (i, b) in st.budgets.clone().into_iter().enumerate() {
                {
                    let (used, limit) = usage.iter().find(|(n, _, _)| *n == b.name).map_or((0, b.minutes), |(_, u, l)| (*u, *l));
                    let pct = (used as f64 / limit.max(1) as f64 * 100.0).min(100.0);
                    rsx! {
                        div { class: "row", key: "{b.name}", style: "margin-top:6px",
                            b { style: "width:130px", "{b.name}" }
                            div { class: "grow meter", div { class: if used >= limit { "meter-fill over" } else { "meter-fill" }, style: "width:{pct}%" } }
                            span { class: "muted", style: "width:120px", {format!("{used} of {limit} min")} }
                            button { class: "btn tiny", onclick: { let update = update.clone(); move |_| update(Box::new(move |s| { if i < s.budgets.len() { s.budgets.remove(i); } }), "Budget removed") }, "Remove" }
                        }
                    }
                }
            }
            div { class: "row", style: "margin-top:10px; flex-wrap:wrap",
                select { onchange: move |e| { let v = e.value(); if let Some((n, d)) = PRESETS.iter().find(|(n, _)| *n == v) { b_name.set((*n).to_owned()); b_sites.set(d.join(", ")); } },
                    for (n, _) in PRESETS.iter() { option { value: "{n}", "{n}" } }
                }
                input { r#type: "text", style: "width:120px", placeholder: "Name", value: "{b_name}", oninput: move |e| b_name.set(e.value()) }
                input { r#type: "text", class: "grow", placeholder: "Sites, e.g. youtube.com", value: "{b_sites}", oninput: move |e| b_sites.set(e.value()) }
                input { r#type: "number", min: "1", style: "width:70px", value: "{b_minutes}", oninput: move |e| b_minutes.set(e.value()) }
                span { "min a day" }
                button { class: "btn primary", onclick: { let update = update.clone(); move |_| {
                    let sites = match parse_sites(&b_sites()) { Ok(s) => s, Err(e) => { menu.toast(e); return } };
                    let Ok(minutes) = b_minutes().parse::<u32>() else { menu.toast("Enter minutes"); return };
                    let name = if b_name().trim().is_empty() { sites[0].clone() } else { b_name().trim().to_owned() };
                    update(Box::new(move |s| { s.budgets.retain(|b| b.name != name); s.budgets.push(Budget { name, domains: sites, minutes: minutes.max(1) }); }), "Budget added");
                } }, "Add budget" }
            }
        }

        h2 { "Schedules" }
        div { class: "card small",
            div { class: "muted", "Recurring blocks in local time. They override your allow rules while active." }
            for (i, sch) in st.schedules.clone().into_iter().enumerate() {
                div { class: "row", key: "{i}-{sch.name}", style: "margin-top:6px",
                    input { r#type: "checkbox", checked: sch.enabled, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |s| { if let Some(x) = s.schedules.get_mut(i) { x.enabled = on; } }), if on { "Schedule on" } else { "Schedule off" }); } } }
                    b { style: "width:130px", "{sch.name}" }
                    span { class: "grow", {describe(&sch)} }
                    button { class: "btn tiny", onclick: { let update = update.clone(); move |_| update(Box::new(move |s| { if i < s.schedules.len() { s.schedules.remove(i); } }), "Schedule removed") }, "Remove" }
                }
            }
            div { class: "form", style: "margin-top:12px",
                label { "Name" }
                input { r#type: "text", value: "{s_name}", oninput: move |e| s_name.set(e.value()) }
                label { "Days" }
                div { class: "row",
                    for (d, name) in DAY_NAMES.iter().enumerate() {
                        label { key: "{name}", input { r#type: "checkbox", checked: s_days()[d], onchange: move |e: FormEvent| { let mut x = s_days(); x[d] = e.checked(); s_days.set(x); } } " {name}" }
                    }
                }
                label { "From" }
                div { class: "row",
                    input { r#type: "time", value: "{s_start}", oninput: move |e| s_start.set(e.value()) }
                    span { "to" }
                    input { r#type: "time", value: "{s_end}", oninput: move |e| s_end.set(e.value()) }
                    span { class: "muted", "(an end before the start runs overnight)" }
                }
                label { "Block" }
                div { class: "row", style: "flex-wrap:wrap",
                    select { onchange: move |e| s_kind.set(e.value()),
                        option { value: "sites", selected: s_kind() == "sites", "These sites" }
                        option { value: "category", selected: s_kind() == "category", "A blocklist category" }
                        option { value: "all", selected: s_kind() == "all", "Everything except some apps" }
                    }
                    match s_kind().as_str() {
                        "category" => rsx! { select { onchange: move |e| s_category.set(e.value()),
                            for c in categories.clone() { option { value: "{c}", selected: s_category() == c, "{c}" } }
                        } },
                        "all" => rsx! { div { class: "row", style: "flex-wrap:wrap",
                            for (name, _) in apps.clone() {
                                label { key: "{name}", class: "chip", input { r#type: "checkbox", checked: s_apps().contains(&name), onchange: { let name = name.clone(); move |e: FormEvent| { let mut x = s_apps(); if e.checked() { x.insert(name.clone()); } else { x.remove(&name); } s_apps.set(x); } } } " {name}" }
                            }
                        } },
                        _ => rsx! { input { r#type: "text", class: "grow", value: "{s_sites}", oninput: move |e| s_sites.set(e.value()) } },
                    }
                }
                label { "" }
                div { button { class: "btn primary", onclick: { let update = update.clone(); let apps = apps.clone(); move |_| {
                    let (Some(start), Some(end)) = (parse_clock(&s_start()), parse_clock(&s_end())) else { menu.toast("Enter times like 09:00"); return };
                    if start == end { menu.toast("Start and end are the same"); return; }
                    if !s_days().iter().any(|d| *d) { menu.toast("Choose at least one day"); return; }
                    let block = match s_kind().as_str() {
                        "category" => BlockTarget::Category(s_category()),
                        "all" => BlockTarget::EverythingExcept(apps.iter().filter(|(n, _)| s_apps().contains(n)).map(|(_, k)| k.clone()).collect()),
                        _ => match parse_sites(&s_sites()) { Ok(d) => BlockTarget::Domains(d), Err(e) => { menu.toast(e); return } },
                    };
                    let sch = Schedule { name: s_name().trim().to_owned(), enabled: true, days: s_days(), start, end, block };
                    update(Box::new(move |s| s.schedules.push(sch)), "Schedule added");
                } }, "Add schedule" } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        assert_eq!(parse_sites("YouTube.com, reddit.com reddit.com").unwrap(), vec!["youtube.com", "reddit.com"]);
        assert!(parse_sites("not a site!").is_err());
        assert!(parse_sites("").is_err());
        let s = Schedule {
            name: "W".into(),
            enabled: true,
            days: [true, true, true, true, true, false, false],
            start: 540,
            end: 1020,
            block: BlockTarget::Category("Social media".into()),
        };
        assert_eq!(describe(&s), "Weekdays 09:00–17:00: blocks Social media");
        let n = Schedule {
            days: [false, false, false, false, true, true, false],
            start: 1380,
            end: 360,
            block: BlockTarget::EverythingExcept(vec![]),
            ..s
        };
        assert_eq!(describe(&n), "Fri, Sat 23:00–06:00: blocks everything");
    }
}
