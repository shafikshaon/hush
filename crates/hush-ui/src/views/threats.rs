//! Threat Watch: lookalike sites, startup items, programs open to the
//! network (and scanners blocked), and camera, microphone and screen use.

use dioxus::prelude::*;
use hush_ipc::{DnsQuery, Request, Response};

use super::live::bytes;
use super::menu::use_menu;
use super::network::update_settings;
use super::use_store;

/// Notes on rules that block scanning addresses (as written by the service).
const SCANNER_NOTE: &str = "Scanned this Mac";

fn duration(start: u64, end: Option<u64>) -> String {
    let secs = end.unwrap_or_else(super::now).saturating_sub(start);
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s => format!("{} h {} min", s / 3600, (s % 3600) / 60),
    }
}

#[component]
pub fn Threats() -> Element {
    let s = use_store();
    let menu = use_menu();
    let version = s.data().rules_version;
    let mut checks = use_signal(std::collections::HashMap::<String, String>::new);
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let week = super::now().saturating_sub(7 * 86_400);
                let st = match s.call(Request::GetSettings).await {
                    Response::Settings(st) => Some(*st),
                    _ => None,
                };
                let lookalikes =
                    match s.call(Request::QueryDns(DnsQuery { since: Some(week), search: None, limit: 5000, blocked_only: true })).await {
                        Response::Dns(r) => {
                            r.into_iter().filter(|x| x.blocked.as_deref().is_some_and(|b| b.starts_with("Lookalike of "))).collect()
                        }
                        _ => Vec::new(),
                    };
                let startup = match s.call(Request::StartupItems).await {
                    Response::StartupItems(i) => i,
                    _ => Vec::new(),
                };
                let ports = match s.call(Request::ListeningPorts).await {
                    Response::ListeningPorts(p) => p,
                    _ => Vec::new(),
                };
                let sensors = match s.call(Request::SensorLog(week)).await {
                    Response::SensorLog(l) => l,
                    _ => Vec::new(),
                };
                let scanners = match s.call(Request::ListRules).await {
                    Response::Rules(r) => r.into_iter().filter(|x| x.meta.notes == SCANNER_NOTE).collect(),
                    _ => Vec::new(),
                };
                (st, lookalikes, startup, ports, sensors, scanners)
            }
        })
    };
    let Some((Some(st), lookalikes, startup, ports, sensors, scanners)) = data.read().clone() else {
        return rsx! { h1 { "Threat Watch" } p { class: "muted", "Loading…" } };
    };
    let toggle = {
        let s = s.clone();
        move |f: fn(&mut hush_core::Settings, bool)| {
            let s = s.clone();
            move |e: FormEvent| {
                let on = e.checked();
                let s = s.clone();
                spawn(async move {
                    if let Err(err) = update_settings(&s, |st| f(st, on)).await {
                        menu.toast(err);
                    }
                });
            }
        }
    };
    let exposed: Vec<_> = ports.iter().filter(|p| p.exposed).cloned().collect();
    let local_only = ports.len() - exposed.len();
    rsx! {
        h1 { "Threat Watch" }

        h2 { "Fake sites" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Block lookalike sites" }
                    div { class: "muted", "Names made to pass for a well-known site: paypa1.com, rnicrosoft.com, pаypal.com with a Cyrillic а, or paypal.com.secure-login.net. Needs DNS filtering (DNS Protection). An \"Always allow\" you add wins." }
                }
                input { r#type: "checkbox", checked: st.dns.block_lookalikes, onchange: toggle(|s, v| s.dns.block_lookalikes = v) }
            }
            if lookalikes.is_empty() { div { class: "muted", style: "margin-top:6px", "None in the last 7 days." } }
            for r in lookalikes.iter().take(30) {
                div { class: "row", key: "{r.ts}-{r.name}",
                    span { class: "v-denied", "Blocked" }
                    b { {hush_core::lookalike::display_form(r.name.trim_end_matches('.'))} }
                    span { class: "grow muted", {r.blocked.clone().unwrap_or_default()} }
                    span { class: "muted", {format!("{} · {}", r.app.clone().unwrap_or_else(|| "system".into()), hush_core::time::format_utc(r.ts))} }
                }
            }
        }

        h2 { "Startup items" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Tell me when something new runs at startup" }
                    div { class: "muted", "Malware almost always installs itself here. Checked every minute; anything new or changed is reported with its signature." }
                }
                input { r#type: "checkbox", checked: st.watch_startup_items, onchange: toggle(|s, v| s.watch_startup_items = v) }
            }
            table { style: "margin-top:6px",
                thead { tr { th { "Kind" } th { "Item" } th { "Runs" } th { "Signature" } } }
                tbody {
                    for i in startup.clone() {
                        tr { key: "{i.path}",
                            td { class: "muted", "{i.kind}" }
                            td { title: "{i.path}", {i.path.rsplit('/').next().unwrap_or(&i.path).to_owned()} }
                            td { title: "{i.program}", "{i.program}" }
                            td {
                                if let Some(c) = checks().get(&i.path) { span { class: "muted", "{c}" } }
                                else if i.kind == "System extension" { span { class: "muted", {i.team.clone().map(|t| format!("Team {t}")).unwrap_or_default()} } }
                                else {
                                    button { class: "btn tiny", onclick: { let i = i.clone(); move |_| {
                                        let i = i.clone();
                                        spawn(async move {
                                            let program = i.program.split(' ').next().unwrap_or("").to_owned();
                                            let text = tokio::task::spawn_blocking(move || crate::notify::assess(&program, true)).await.unwrap_or_default();
                                            checks.write().insert(i.path.clone(), if text.is_empty() { "No verdict".into() } else { text });
                                        });
                                    } }, "Check" }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "row", style: "margin-top:6px",
                span { class: "grow muted", "Remove an item you do not trust by deleting its file (and the app it belongs to)." }
                button { class: "btn", onclick: move |_| { let _ = std::process::Command::new("/usr/bin/open").arg("/Library/LaunchAgents").status(); }, "Show in Finder" }
            }
        }

        h2 { "Open to the network" }
        div { class: "card small",
            div { class: "muted", {format!("Programs other devices can connect to. {local_only} more listen only to this Mac and are not shown.")} }
            table { style: "margin-top:6px",
                thead { tr { th { "Program" } th { "Port" } th { "Address" } th { "User" } } }
                tbody {
                    for p in exposed {
                        tr { key: "{p.pid}-{p.protocol}-{p.port}",
                            td { "{p.command}" }
                            td { {format!("{} {}", p.protocol, p.port)} }
                            td { class: "muted", {if p.address == "*" { "all networks".to_owned() } else { p.address.clone() }} }
                            td { class: "muted", "{p.user}" }
                        }
                    }
                }
            }
            div { class: "row", style: "margin-top:8px",
                div { class: "grow",
                    b { "Block addresses that probe this Mac" }
                    div { class: "muted", "An address making 30 attempts, or trying 8 ports, within a minute is blocked for 24 hours. Only connections reaching an open program can be seen." }
                }
                input { r#type: "checkbox", checked: st.block_scanners, onchange: toggle(|s, v| s.block_scanners = v) }
            }
            for r in scanners {
                div { class: "row", key: "{r.rule.id.0}",
                    span { class: "v-denied", "Blocked" }
                    span { class: "grow", {super::rules::describe_remote(&r.rule.remote)} }
                    span { class: "muted", {r.rule.expires_at.map(|t| format!("until {}", hush_core::time::format_utc(t))).unwrap_or_default()} }
                    button { class: "btn tiny", onclick: { let s = s.clone(); move |_| menu.call(&s, Request::DeleteRules(vec![r.rule.id]), "Unblocked") }, "Unblock" }
                }
            }
        }

        h2 { "Camera, microphone and screen" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Keep a log" }
                    div { class: "muted", "Which app used them, for how long, and how much it sent meanwhile. Use while the screen is locked is reported at once." }
                }
                input { r#type: "checkbox", checked: st.record_sensors, onchange: toggle(|s, v| s.record_sensors = v) }
            }
            if sensors.is_empty() { div { class: "muted", style: "margin-top:6px", "Nothing in the last 7 days." } }
            table { style: "margin-top:6px",
                thead { tr { th { "When (UTC)" } th { "What" } th { "App" } th { "How long" } th { "Sent meanwhile" } } }
                tbody {
                    for u in sensors {
                        tr { key: "{u.start}-{u.sensor}-{u.app}",
                            td { class: "muted", {hush_core::time::format_utc(u.start)} }
                            td { "{u.sensor}" }
                            td { "{u.app}" }
                            td { {if u.end.is_none() { format!("{} (in use)", duration(u.start, None)) } else { duration(u.start, u.end) }} }
                            td { {bytes(u.bytes_out)} }
                        }
                    }
                }
            }
        }
    }
}
