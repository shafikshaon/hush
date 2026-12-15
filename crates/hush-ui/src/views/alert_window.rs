//! The connection alert window: one waiting connection at a time, with the
//! full choice of scope and duration.

use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
use dioxus::prelude::*;
use hush_core::Action;
use hush_ipc::{Alert, AlertAnswer, Duration, ProcessScope, RemoteScope, Request, Response};

use super::live::bytes;
use super::use_store;

/// Whether the alert window is open (one per app).
pub static OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Opens the alert window if it is not open yet.
pub fn open() {
    if OPEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let cfg = Config::new()
        .with_window(
            WindowBuilder::new()
                .with_title("Hush – Connection Alert")
                .with_inner_size(LogicalSize::new(560.0, 470.0))
                .with_resizable(false)
                .with_always_on_top(true)
                .with_visible_on_all_workspaces(true)
                .with_focused(true),
        )
        .with_custom_head(format!("<meta charset=\"utf-8\"><style>{}</style>", super::CSS))
        .with_close_behaviour(dioxus::desktop::WindowCloseBehaviour::WindowCloses);
    dioxus::desktop::window().new_window(VirtualDom::new(AlertWindow), cfg);
}

/// Scope of the server part of an answer, as chosen in the menu.
fn remote_options(a: &Alert) -> Vec<(String, RemoteScope)> {
    let c = &a.connection;
    let mut out = Vec::new();
    match &c.hostname {
        Some(h) => {
            out.push((h.clone(), RemoteScope::Host));
            for d in hush_core::name::domain_choices(h) {
                out.push((format!("any server in {d}"), RemoteScope::Domain(d)));
            }
            out.push((format!("the address {}", c.remote_ip), RemoteScope::Address));
        }
        None => out.push((c.remote_ip.to_string(), RemoteScope::Address)),
    }
    out.push(("any server".into(), RemoteScope::Any));
    out
}

const DURATIONS: [(&str, Duration); 8] = [
    ("Once", Duration::Once),
    ("Until the app quits", Duration::UntilQuit),
    ("Until restart", Duration::UntilRestart),
    ("For 5 minutes", Duration::Minutes(5)),
    ("For 15 minutes", Duration::Minutes(15)),
    ("For 1 hour", Duration::Minutes(60)),
    ("For 24 hours", Duration::Minutes(1440)),
    ("Forever", Duration::Forever),
];

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "IP",
    }
}

#[component]
fn AlertWindow() -> Element {
    let s = use_store();
    let pending: Vec<Alert> = s.data().alerts.values().filter(|a| a.pending).cloned().collect();
    use_drop(|| OPEN.store(false, std::sync::atomic::Ordering::SeqCst));
    let mut one_by_one = use_signal(|| false);
    let Some(a) = pending.first().cloned() else {
        // Nothing left to answer.
        dioxus::desktop::window().close();
        return rsx! {};
    };
    if let Some(batch) = batch_for(&pending).filter(|_| !one_by_one()) {
        return rsx! { BatchForm { key: "{batch.0.app_path}-{batch.0.start}", visit: batch.0, alerts: batch.1, more: pending.len(), on_single: move |_| one_by_one.set(true) } };
    }
    rsx! { AlertForm { key: "{a.id}", alert: a, more: pending.len() - 1 } }
}

/// The page load of the first waiting alert, if it asks about several domains.
pub fn batch_for(pending: &[Alert]) -> Option<(crate::sites::Visit, Vec<Alert>)> {
    let first = pending.first()?;
    let rows: Vec<_> = pending.iter().map(|a| a.connection.clone()).collect();
    let visit = crate::sites::visits(&rows, crate::sites::GAP_SECS).into_iter().find(|v| {
        v.app_path == first.connection.app.path
            && v.domains.iter().any(|d| d.hosts.iter().any(|h| Some(h) == first.connection.hostname.as_ref()))
    })?;
    if visit.domains.len() < 2 {
        return None;
    }
    let names: std::collections::HashSet<String> = visit.domains.iter().flat_map(|d| d.hosts.clone()).collect();
    let alerts = pending
        .iter()
        .filter(|a| {
            a.connection.app.path == visit.app_path
                && names.contains(&a.connection.hostname.clone().unwrap_or_else(|| a.connection.remote_ip.to_string()))
        })
        .cloned()
        .collect();
    Some((visit, alerts))
}

/// One decision for a whole page load.
#[component]
fn BatchForm(visit: crate::sites::Visit, alerts: Vec<Alert>, more: usize, on_single: EventHandler<()>) -> Element {
    let s = use_store();
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let act = {
        let s = s.clone();
        let alerts = alerts.clone();
        let domains = visit.domains.clone();
        move |action: Action| {
            let s = s.clone();
            let alerts = alerts.clone();
            let domains = domains.clone();
            busy.set(true);
            spawn(async move {
                // One rule per domain (whole domain, this app, forever); the
                // first alert of each domain creates it, the rest follow.
                for d in &domains {
                    let Some(a) = alerts
                        .iter()
                        .find(|a| d.hosts.contains(&a.connection.hostname.clone().unwrap_or_else(|| a.connection.remote_ip.to_string())))
                    else {
                        continue;
                    };
                    let answer = super::alerts::domain_answer(action, &d.domain, d.is_name);
                    if let Response::Error(e) = s.call(Request::AnswerAlert { alert: a.id, answer }).await
                        && !e.contains("no longer open")
                    {
                        error.set(Some(e));
                    }
                }
                busy.set(false);
            });
        }
    };
    let mut allow = act.clone();
    let mut deny = act;
    rsx! {
        div { class: "alert",
            div { class: "alert-title", b { "{visit.app}" } {format!(" wants {} servers for ", visit.domains.len())} b { "{visit.site}" } }
            div { class: "muted small", "Opening a page loads servers from several domains at once. Decide for all of them, or one by one." }
            if let Some(e) = error() { div { class: "banner", "{e}" } }
            div { class: "card small", style: "max-height:220px; overflow:auto",
                for d in visit.domains.clone() {
                    div { class: "row", key: "{d.domain}", b { "{d.domain}" } span { class: "grow muted ellipsis", {d.hosts.join(", ")} } }
                }
            }
            div { class: "row alert-buttons",
                span { class: "muted small grow", {format!("{more} waiting in all")} }
                button { class: "btn", disabled: busy(), onclick: move |_| on_single.call(()), "One by one" }
                button { class: "btn deny", disabled: busy(), onclick: move |_| deny(Action::Deny), "Deny all" }
                button { class: "btn allow", disabled: busy(), onclick: move |_| allow(Action::Allow), "Allow all" }
            }
            div { class: "muted small", "Rules cover each whole domain for this app, permanently. Change them later on the Rules page." }
        }
    }
}

#[component]
fn AlertForm(alert: Alert, more: usize) -> Element {
    let s = use_store();
    let options = remote_options(&alert);
    let mut process = use_signal(|| "app".to_string());
    let mut remote = use_signal(|| 0usize);
    let mut this_port = use_signal(|| false);
    let mut this_proto = use_signal(|| false);
    let mut duration = use_signal(|| 7usize);
    let mut error = use_signal(|| None::<String>);
    let c = alert.connection.clone();
    let server = c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string());
    let port = if c.direction == hush_core::Direction::Outgoing { c.remote_port } else { c.local_port };
    let place = [c.location.city.clone(), c.location.country.clone()].into_iter().flatten().collect::<Vec<_>>().join(", ");

    let answer = {
        let options = options.clone();
        let s = s.clone();
        let id = alert.id;
        move |action: Action| {
            let s = s.clone();
            let process = match process().as_str() {
                "any" => ProcessScope::Any,
                g if g.starts_with('g') => ProcessScope::Group(hush_core::GroupId(g[1..].parse().unwrap_or(0))),
                _ => ProcessScope::ThisApp,
            };
            let a = AlertAnswer {
                action,
                process,
                remote: options.get(remote()).map_or(RemoteScope::Host, |o| o.1.clone()),
                this_port: this_port(),
                this_protocol: this_proto(),
                duration: DURATIONS[duration()].1,
            };
            spawn(async move {
                if let Response::Error(e) = s.call(Request::AnswerAlert { alert: id, answer: a }).await {
                    error.set(Some(e));
                }
            });
        }
    };
    let allow = answer.clone();
    let deny = answer;
    rsx! {
        div { class: "alert",
            div { class: "alert-head",
                div { class: "alert-title", b { "{c.app.name}" } " wants to connect to " b { "{server}" } }
                div { class: "muted small",
                    {format!("{} port {}{}{}", proto_name(c.protocol), port, if place.is_empty() { String::new() } else { format!(" · {place}") },
                        if c.direction == hush_core::Direction::Incoming { " · incoming" } else { "" })}
                    if alert.attempts > 1 { {format!(" · {} attempts", alert.attempts)} }
                }
                div { class: "muted small ellipsis", title: "{c.app.path}", "{c.app.path}" }
                if let Some(h) = &c.helper { div { class: "muted small", {format!("via {}", h.name)} } }
                div { class: "muted small", {match &c.app.code_id {
                    Some(id) => format!("Signed: {} ({})", id.signing_id, id.team.as_deref().unwrap_or("Apple")),
                    None => "Not signed by a known developer: identified by its path".into(),
                }} }
            }
            if let Some(e) = error() { div { class: "banner", "{e}" } }
            div { class: "form",
                label { "Apply to" }
                select { onchange: move |e| process.set(e.value()),
                    option { value: "app", "{c.app.name}" }
                    for (gid, name) in alert.groups.clone() { option { value: "g{gid.0}", {format!("all of \"{name}\"")} } }
                    option { value: "any", "any process" }
                }
                label { "Connecting to" }
                select { onchange: move |e| remote.set(e.value().parse().unwrap_or(0)),
                    for (i, (label, _)) in options.iter().enumerate() { option { value: "{i}", "{label}" } }
                }
                label { "Limit" }
                div { class: "row",
                    label { input { r#type: "checkbox", checked: this_port(), onchange: move |e| this_port.set(e.checked()) } {format!(" only port {port}")} }
                    label { input { r#type: "checkbox", checked: this_proto(), onchange: move |e| this_proto.set(e.checked()) } {format!(" only {}", proto_name(c.protocol))} }
                }
                label { "For" }
                select { onchange: move |e| duration.set(e.value().parse().unwrap_or(7)),
                    for (i, (label, _)) in DURATIONS.iter().enumerate() { option { value: "{i}", selected: i == duration(), "{label}" } }
                }
            }
            div { class: "row alert-buttons",
                span { class: "muted small grow", if more > 0 { {format!("{more} more waiting")} } }
                button { class: "btn deny", onclick: move |_| deny(Action::Deny), "Deny" }
                button { class: "btn allow", onclick: move |_| allow(Action::Allow), "Allow" }
            }
            div { class: "muted small", {format!("Data so far: in {} · out {}", bytes(c.bytes_in), bytes(c.bytes_out))} }
        }
    }
}
