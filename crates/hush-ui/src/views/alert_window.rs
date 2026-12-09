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
    let Some(a) = pending.first().cloned() else {
        // Nothing left to answer.
        dioxus::desktop::window().close();
        return rsx! {};
    };
    rsx! { AlertForm { key: "{a.id}", alert: a, more: pending.len() - 1 } }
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
