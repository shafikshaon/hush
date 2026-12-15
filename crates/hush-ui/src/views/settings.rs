//! Settings, application groups, backup and restore, attributions.

use dioxus::prelude::*;
use hush_core::{AppGroup, CodeId, FilterMode, GroupId, GroupMembers, ProcessKey, Tone};
use hush_ipc::{AppGroupInfo, Request, Response};

use super::use_store;

#[cfg(target_os = "macos")]
fn open_at_login_control(at_login: &mut Signal<bool>, mut note: Signal<Option<String>>) -> Element {
    let mut at_login = *at_login;
    rsx! {
        label { input { r#type: "checkbox", checked: at_login(), onchange: move |e: FormEvent| {
            match crate::setup::set_open_at_login(e.checked()) {
                Ok(()) => at_login.set(crate::setup::open_at_login()),
                Err(err) => note.set(Some(err)),
            }
        } } " open Hush when I log in" }
    }
}

#[component]
pub fn Settings() -> Element {
    let s = use_store();
    let version = s.data().rules_version;
    let mut note = use_signal(|| None::<String>);
    let mut group_name = use_signal(String::new);
    let mut group_members = use_signal(String::new);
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
                let groups = match s.call(Request::ListAppGroups).await {
                    Response::AppGroups(g) => g,
                    _ => Vec::new(),
                };
                (st, groups)
            }
        })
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
    let (settings, groups) = data.read().clone().unwrap_or_default();
    let Some(st) = settings else { return rsx! { h1 { "Settings" } p { class: "muted", "Connecting…" } } };
    // Each control changes one field of the latest settings.
    let set = {
        let s = s.clone();
        move |f: Box<dyn Fn(&mut hush_core::Settings)>| {
            let s = s.clone();
            spawn(async move {
                let Response::Settings(mut latest) = s.call(Request::GetSettings).await else { return };
                f(&mut latest);
                if let Response::Error(e) = s.call(Request::SetSettings(latest)).await {
                    note.set(Some(e));
                }
            });
        }
    };
    let mut prefs = use_signal(crate::prefs::load);
    #[cfg(target_os = "macos")]
    let mut at_login = use_signal(crate::setup::open_at_login);
    rsx! {
        h1 { "Settings" }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        h2 { "App" }
        div { class: "card form",
            label { "Dock" }
            label { input { r#type: "checkbox", checked: prefs().show_in_dock, onchange: move |e: FormEvent| {
                let mut p = prefs();
                p.show_in_dock = e.checked();
                crate::prefs::save(&p);
                crate::prefs::apply_dock(p.show_in_dock);
                prefs.set(p);
            } } " show Hush in the Dock (otherwise it lives in the menu bar only)" }
            label { "Login" }
            {open_at_login_control(&mut at_login, note)}
            label { "Sidebar" }
            label { input { r#type: "checkbox", checked: prefs().simple_view, onchange: move |e: FormEvent| {
                let mut p = prefs();
                p.simple_view = e.checked();
                crate::prefs::save(&p);
                if let Some(sv) = try_consume_context::<super::SimpleView>() { let mut sig = sv.0; sig.set(p.simple_view); }
                prefs.set(p);
            } } " simple view: Overview, Alerts, Monitor, Network and Settings; the rest under More" }
            label { "Menu bar" }
            label { input { r#type: "checkbox", checked: prefs().menu_bar_activity, onchange: move |e: FormEvent| {
                let mut p = prefs();
                p.menu_bar_activity = e.checked();
                crate::prefs::save(&p);
                prefs.set(p);
            } } " show live connection activity next to the Hush icon" }
        }
        h2 { "Filtering" }
        div { class: "card form",
            label { "New connections" }
            select { onchange: { let set = set.clone(); move |e: FormEvent| { let m = match e.value().as_str() { "allow" => FilterMode::SilentAllow, "deny" => FilterMode::SilentDeny, _ => FilterMode::Alert }; set(Box::new(move |s| s.mode = m)); } },
                option { value: "alert", selected: st.mode == FilterMode::Alert, "Ask me (alert)" }
                option { value: "allow", selected: st.mode == FilterMode::SilentAllow, "Silent: allow and queue for review" }
                option { value: "deny", selected: st.mode == FilterMode::SilentDeny, "Silent: deny and queue for review" }
            }
            label { "If Hush is not working" }
            select { onchange: { let set = set.clone(); move |e: FormEvent| { let open = e.value() == "open"; set(Box::new(move |s| s.fail_open = open)); } },
                option { value: "open", selected: st.fail_open, "Allow connections (recommended)" }
                option { value: "closed", selected: !st.fail_open, "Block connections no rule allows" }
            }
            label { "Keep connection log" }
            div { class: "row", input { r#type: "number", min: "1", max: "366", value: "{st.log_retention_days}", onchange: { let set = set.clone(); move |e: FormEvent| { let d = e.value().parse().unwrap_or(30); set(Box::new(move |s| s.log_retention_days = d)); } } } span { "days" } }
            label { "Keep traffic statistics" }
            div { class: "row", input { r#type: "number", min: "1", max: "12", value: "{st.traffic_retention_months}", onchange: { let set = set.clone(); move |e: FormEvent| { let m = e.value().parse().unwrap_or(12); set(Box::new(move |s| s.traffic_retention_months = m)); } } } span { "months" } }
            label { "Sounds" }
            label { input { r#type: "checkbox", checked: st.sounds, onchange: { let set = set.clone(); move |e: FormEvent| { let on = e.checked(); set(Box::new(move |s| s.sounds = on)); } } } " play sounds chosen in rules" }
            label { "Sound for denied connections" }
            div { class: "row",
                select { onchange: { let set = set.clone(); move |e: FormEvent| { let t = Tone::ALL.into_iter().find(|t| format!("{t:?}") == e.value()); set(Box::new(move |s| s.deny_tone = t)); } },
                    option { value: "", selected: st.deny_tone.is_none(), "None" }
                    for t in Tone::ALL { option { value: "{t:?}", selected: st.deny_tone == Some(t), {format!("{t:?}")} } }
                }
                for t in Tone::ALL { button { class: "btn tiny", onclick: move |_| crate::tones::play(t, 20_000_000), {format!("▶ {t:?}")} } }
            }
            label { "Unencrypted traffic" }
            label { input { r#type: "checkbox", checked: st.block_unencrypted, onchange: { let set = set.clone(); move |e: FormEvent| { let on = e.checked(); set(Box::new(move |s| s.block_unencrypted = on)); } } } " block plain HTTP, FTP, Telnet, POP3 and IMAP to the internet (local devices still work)" }
            label { "Smart alerts" }
            label { input { r#type: "checkbox", checked: st.smart_alerts, onchange: { let set = set.clone(); move |e: FormEvent| { let on = e.checked(); set(Box::new(move |s| s.smart_alerts = on)); } } } " allow servers of a site an app may already use (i.ytimg.com after youtube.com) instead of asking" }
            label { "macOS services" }
            label { input { r#type: "checkbox", checked: st.quiet_system, onchange: { let set = set.clone(); move |e: FormEvent| { let on = e.checked(); set(Box::new(move |s| s.quiet_system = on)); } } } " never ask about macOS's own background services (your rules still apply to them)" }
            label { "Subscriptions" }
            label { input { r#type: "checkbox", checked: st.approve_subscription_allows, onchange: { let set = set.clone(); move |e: FormEvent| { let on = e.checked(); set(Box::new(move |s| s.approve_subscription_allows = on)); } } } " hold new allow rules from subscriptions until I enable them" }
        }
        h2 { "Notifications" }
        div { class: "card form small",
            {
                let n = st.notifications.clone();
                let rows: [NotifyRow; 11] = [
                    ("An app goes online for the first time (with its signature check)", n.first_connection, |x, v| x.first_connection = v),
                    ("Unusual uploads and data limits", n.uploads, |x, v| x.uploads = v),
                    ("A site is blocked (adult, malware, phishing, your rules; not ads)", n.blocked_sites, |x, v| x.blocked_sites = v),
                    ("Protection is switched off (firewall, DNS, service)", n.tamper, |x, v| x.tamper = v),
                    ("Untrusted Wi-Fi and the kill switch", n.networks, |x, v| x.networks = v),
                    ("Weekly privacy report", n.weekly_report, |x, v| x.weekly_report = v),
                    ("Threats: fake sites, new startup items, port scans", n.threats, |x, v| x.threats = v),
                    ("A new device joins your network", n.devices, |x, v| x.devices = v),
                    ("Time budgets running out; schedules starting", n.time, |x, v| x.time = v),
                    ("What connected while you were away", n.away_summary, |x, v| x.away_summary = v),
                    ("Camera or microphone used while the screen is locked", n.sensors, |x, v| x.sensors = v),
                ];
                rsx! {
                    for (label, on, apply) in rows {
                        label { key: "{label}", "" }
                        label { input { r#type: "checkbox", checked: on, onchange: { let set = set.clone(); move |e: FormEvent| { let v = e.checked(); set(Box::new(move |s| apply(&mut s.notifications, v))); } } } " {label}" }
                    }
                }
            }
        }
        h2 { "Application groups" }
        for g in groups.clone() {
            div { class: "card row small", key: "{g.group.id.0}",
                b { class: "grow", "{g.name}" }
                span { class: "muted", {match &g.group.members {
                    GroupMembers::System => "all system processes".to_string(),
                    GroupMembers::PathPrefix(p) => format!("everything under {p}"),
                    GroupMembers::PathContains(p) => format!("everything in …{p}…"),
                    GroupMembers::Keys(k) => format!("{} programs", k.len()),
                    GroupMembers::AppleServices => "macOS's own background services".to_string(),
                    GroupMembers::PathsContaining(p) => format!("{} kinds of apps", p.len()),
                }} }
                if !g.builtin { button { class: "btn tiny", onclick: { let call = call.clone(); move |_| call(Request::DeleteAppGroup(g.group.id)) }, "Delete" } }
            }
        }
        div { class: "card form",
            label { "New group" }
            input { r#type: "text", placeholder: "Name", value: "{group_name}", oninput: move |e| group_name.set(e.value()) }
            label { "Programs" }
            input { r#type: "text", placeholder: "Executable paths or TEAM/identifier, comma separated", value: "{group_members}", oninput: move |e| group_members.set(e.value()) }
            span {}
            button { class: "btn primary", onclick: { let call = call.clone(); move |_| {
                let keys: Vec<ProcessKey> = group_members().split(',').map(str::trim).filter(|x| !x.is_empty()).map(|x| {
                    if x.starts_with('/') { ProcessKey::Path(x.into()) } else {
                        let (team, id) = x.split_once('/').unwrap_or(("apple", x));
                        ProcessKey::Code(CodeId { team: (team != "apple").then(|| team.into()), signing_id: id.into() })
                    }
                }).collect();
                if group_name().trim().is_empty() || keys.is_empty() { note.set(Some("A group needs a name and at least one program.".into())); return; }
                call(Request::PutAppGroup(AppGroupInfo { group: AppGroup { id: GroupId(0), members: GroupMembers::Keys(keys) }, name: group_name().trim().into(), builtin: false }));
                group_name.set(String::new()); group_members.set(String::new());
            } }, "Add group" }
        }
        h2 { "Backup" }
        div { class: "card row",
            div { class: "grow small muted", "Settings, rules, groups, profiles and list sources in one file. History is not included." }
            button { class: "btn", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move {
                let Response::Text(t) = s.call(Request::Backup).await else { return };
                if let Some(f) = rfd::AsyncFileDialog::new().set_file_name("Hush backup.json").save_file().await {
                    match f.write(t.as_bytes()).await { Ok(()) => note.set(Some("Backup saved.".into())), Err(e) => note.set(Some(e.to_string())) }
                }
            }); } }, "Back up…" }
            button { class: "btn", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move {
                let Some(f) = rfd::AsyncFileDialog::new().add_filter("Hush backup", &["json"]).pick_file().await else { return };
                let text = String::from_utf8_lossy(&f.read().await).into_owned();
                match s.call(Request::Restore(text)).await { Response::Ok => note.set(Some("Restored.".into())), Response::Error(e) => note.set(Some(e)), _ => {} }
            }); } }, "Restore…" }
            button { class: "btn deny", onclick: { let call = call.clone(); move |_| call(Request::ClearHistory) }, "Erase history" }
        }
        ExportHistory {}
        AutoBackups {}
        BrowserHelper {}
        h2 { "About" }
        div { class: "card small muted",
            div { {format!("Hush {}", hush_core::product::running_build().display())} }
            div { "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0. Map: Made with Natural Earth (public domain)." }
            div { "Blocklists belong to their publishers; licenses are shown on the Blocklists page." }
            div { "Hush is a privacy tool, not a security boundary: software with administrator or kernel access can bypass it." }
        }
    }
}

/// A notification choice: label, current value, setter.
type NotifyRow = (&'static str, bool, fn(&mut hush_core::Notifications, bool));

/// The service's automatic daily rule backups, with restore.
#[component]
fn AutoBackups() -> Element {
    let s = use_store();
    let menu = super::menu::use_menu();
    let version = s.data().rules_version;
    let list = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                match s.call(Request::ListBackups).await {
                    Response::Backups(b) => b,
                    _ => Vec::new(),
                }
            }
        })
    };
    let backups = list.read().clone().unwrap_or_default();
    rsx! {
        div { class: "card small",
            b { "Automatic daily backups" }
            div { class: "muted", "Hush saves your rules and settings once a day and keeps two weeks. Restoring replaces your current rules (undo is not possible across a restore)." }
            if backups.is_empty() { div { class: "muted", "None yet: the first one is made within a day." } }
            for b in backups {
                div { class: "row", key: "{b.name}",
                    span { class: "grow", {format!("{} · {} rules", b.name.trim_start_matches("rules-").trim_end_matches(".json"), b.rules)} }
                    button { class: "btn tiny", onclick: { let s = s.clone(); let name = b.name.clone(); move |_| menu.call(&s, Request::RestoreBackup(name.clone()), "Backup restored") }, "Restore" }
                }
            }
        }
    }
}

/// Installs the browser helper that labels connections with their page.
#[component]
fn BrowserHelper() -> Element {
    let menu = super::menu::use_menu();
    let mut installed = use_signal(crate::browser::installed);
    rsx! {
        h2 { "Browser helper" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Exact pages for review by site" }
                    div { class: "muted", "A small extension for Chrome, Brave, Edge, Arc and other Chromium browsers tells Hush which tab loaded each server, so \"By site visit\" is exact instead of a timing guess. It sends host names only (no addresses, paths or page content), and only to Hush on this Mac." }
                }
                button { class: "btn primary", onclick: move |_| match crate::browser::install() {
                    Ok(list) => { installed.set(true); menu.toast(format!("Registered with {}", list.join(", "))); }
                    Err(e) => menu.toast(e),
                }, if installed() { "Reinstall" } else { "Install" } }
            }
            if installed() {
                ol { style: "margin:8px 0 0; padding-left:18px",
                    li { "In your browser, open the Extensions page and switch on Developer mode." }
                    li { "Choose Load unpacked and select the Hush BrowserHelper folder." }
                    li { "Restart the browser once." }
                }
                div { class: "row", style: "margin-top:6px",
                    button { class: "btn", onclick: move |_| { if let Some(d) = crate::browser::extension_dir() { let _ = std::process::Command::new("/usr/bin/open").arg(d).status(); } }, "Show folder" }
                    button { class: "btn", onclick: move |_| { let _ = std::process::Command::new("/usr/bin/open").args(["-a", "Google Chrome", "chrome://extensions"]).status(); }, "Open Chrome extensions" }
                }
            }
        }
    }
}

/// Exports the connection or DNS log for a period.
#[component]
fn ExportHistory() -> Element {
    let s = use_store();
    let menu = super::menu::use_menu();
    let mut days = use_signal(|| 7u64);
    let mut kind = use_signal(|| "connections".to_owned());
    let mut format = use_signal(|| "csv".to_owned());
    let mut busy = use_signal(|| false);
    rsx! {
        h2 { "Export history" }
        div { class: "card row small",
            select { onchange: move |e| kind.set(e.value()),
                option { value: "connections", "Connections" }
                option { value: "dns", "DNS lookups" }
            }
            select { onchange: move |e| days.set(e.value().parse().unwrap_or(7)),
                option { value: "1", "last 24 hours" }
                option { value: "7", selected: true, "last 7 days" }
                option { value: "30", "last 30 days" }
            }
            select { onchange: move |e| format.set(e.value()),
                option { value: "csv", "CSV (spreadsheets)" }
                option { value: "json", "JSON" }
            }
            span { class: "grow muted", "At most 100,000 entries. Times are UTC." }
            button { class: "btn", disabled: busy(), onclick: move |_| {
                let s = s.clone();
                busy.set(true);
                spawn(async move {
                    let since = Some(super::now().saturating_sub(days() * 86_400));
                    let (fmt, k) = (format(), kind());
                    let text = if k == "dns" {
                        let q = hush_ipc::DnsQuery { since, search: None, limit: 100_000, blocked_only: false };
                        match s.call(Request::QueryDns(q)).await {
                            Response::Dns(r) => Some(if fmt == "json" { serde_json::to_string_pretty(&r).unwrap_or_default() } else { crate::export::dns_csv(&r) }),
                            _ => None,
                        }
                    } else {
                        let q = hush_ipc::ConnectionQuery { since, limit: 100_000, ..hush_ipc::ConnectionQuery::default() };
                        match s.call(Request::QueryConnections(q)).await {
                            Response::Connections(r) => Some(if fmt == "json" { serde_json::to_string_pretty(&r).unwrap_or_default() } else { crate::export::connections_csv(&r) }),
                            _ => None,
                        }
                    };
                    busy.set(false);
                    let Some(text) = text else { menu.toast("Could not read the log"); return };
                    let name = format!("Hush {} {}d.{}", if k == "dns" { "DNS" } else { "connections" }, days(), fmt);
                    if let Some(f) = rfd::AsyncFileDialog::new().set_file_name(&name).save_file().await {
                        match f.write(text.as_bytes()).await { Ok(()) => menu.toast("Exported"), Err(e) => menu.toast(e.to_string()) }
                    }
                });
            }, if busy() { "Reading…" } else { "Export…" } }
        }
    }
}
