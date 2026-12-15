//! Alerts and review items, by site visit or one by one.

use std::collections::{BTreeSet, HashMap};

use dioxus::prelude::*;
use hush_core::Action;
use hush_ipc::{Alert, AlertAnswer, Duration, ProcessScope, RemoteScope, Request, Response};

use super::use_store;
use crate::sites::{GAP_SECS, Visit, visits};

/// Answers one alert for a whole domain (or address) for this app, forever.
pub(crate) fn domain_answer(action: Action, domain: &str, is_name: bool) -> AlertAnswer {
    AlertAnswer {
        action,
        process: ProcessScope::ThisApp,
        remote: if is_name { RemoteScope::Domain(domain.to_owned()) } else { RemoteScope::Address },
        this_port: false,
        this_protocol: false,
        duration: Duration::Forever,
    }
}

#[component]
pub fn Alerts() -> Element {
    let s = use_store();
    let mut by_site = use_signal(|| true);
    let mut error = use_signal(|| None::<String>);
    let alerts: Vec<Alert> = s.data().alerts.values().rev().cloned().collect();
    let waiting = alerts.iter().filter(|a| a.pending).count();
    rsx! {
        div { class: "row",
            h1 { class: "grow", "Alerts & Review" }
            div { class: "seg",
                button { class: if by_site() { "btn primary" } else { "btn" }, onclick: move |_| by_site.set(true), "By site visit" }
                button { class: if by_site() { "btn" } else { "btn primary" }, onclick: move |_| by_site.set(false), "One by one" }
            }
        }
        p { class: "muted small",
            {format!("{} waiting for an answer, {} to review. ", waiting, alerts.len() - waiting)}
            "Review items are connections Silent Mode or the fallback already decided; answering them creates rules for next time."
        }
        if let Some(e) = error() { div { class: "banner", onclick: move |_| error.set(None), "{e}" } }
        if alerts.is_empty() { p { class: "muted", "Nothing to review." } }
        if by_site() {
            BySite { alerts: alerts.clone(), on_error: move |e| error.set(Some(e)) }
        } else {
            OneByOne { alerts: alerts.clone(), on_error: move |e| error.set(Some(e)) }
        }
    }
}

#[component]
fn BySite(alerts: Vec<Alert>, on_error: EventHandler<String>) -> Element {
    let conns: Vec<_> = alerts.iter().map(|a| a.connection.clone()).collect();
    let alert_of: HashMap<u64, u64> = alerts.iter().map(|a| (a.connection.id, a.id)).collect();
    let list = visits(&conns, GAP_SECS);
    rsx! {
        p { class: "muted small", "Connections an app made within a few seconds of each other are grouped under the site that started them. This is a best guess: two sites loading at the same moment can end up together." }
        for v in list {
            VisitCard { key: "{v.app_path}-{v.start}", visit: v.clone(), alert_of: alert_of.clone(), on_error }
        }
    }
}

#[component]
fn VisitCard(visit: Visit, alert_of: HashMap<u64, u64>, on_error: EventHandler<String>) -> Element {
    let s = use_store();
    // The site itself starts checked; everything else is the user's call.
    let site = visit.site.clone();
    let mut checked = use_signal(move || BTreeSet::from([site]));
    let mut busy = use_signal(|| false);
    let dismiss = {
        let s = s.clone();
        let ids: Vec<u64> = visit.domains.iter().flat_map(|d| d.connections.iter().filter_map(|c| alert_of.get(c).copied())).collect();
        move |_| {
            let s = s.clone();
            let ids = ids.clone();
            spawn(async move {
                let _ = s.call(Request::DismissAlerts(ids)).await;
            });
        }
    };
    let v = visit.clone();
    let act = move |allow_checked: bool, deny_rest: bool| {
        let s = s.clone();
        let v = v.clone();
        let alert_of = alert_of.clone();
        let chosen = checked();
        move |_| {
            let s = s.clone();
            let v = v.clone();
            let alert_of = alert_of.clone();
            let chosen = chosen.clone();
            busy.set(true);
            spawn(async move {
                for d in &v.domains {
                    let ids: Vec<u64> = d.connections.iter().filter_map(|c| alert_of.get(c).copied()).collect();
                    let Some(first) = ids.first().copied() else { continue };
                    let action = match (chosen.contains(&d.domain), allow_checked, deny_rest) {
                        (true, true, _) => Some(Action::Allow),
                        (false, _, true) => Some(Action::Deny),
                        _ => None,
                    };
                    if let Some(action) = action {
                        // One answer makes the rule; the rest of the domain's items are now covered.
                        if let Response::Error(e) =
                            s.call(Request::AnswerAlert { alert: first, answer: domain_answer(action, &d.domain, d.is_name) }).await
                        {
                            on_error.call(format!("{}: {e}", d.domain));
                        }
                        let _ = s.call(Request::DismissAlerts(ids[1..].to_vec())).await;
                    }
                }
                busy.set(false);
            });
        }
    };
    let n = visit.domains.len();
    rsx! {
        div { class: "card site-group",
            div { class: "row",
                div { class: "grow",
                    b { "{visit.app}" } " opened " b { "{visit.site}" }
                    span { class: "muted small", {format!(" · {} · {} domain{}", &hush_core::time::format_utc(visit.start)[11..], n, if n == 1 { "" } else { "s" })} }
                }
                button { class: "btn tiny", onclick: move |_| { let all = visit.domains.iter().map(|d| d.domain.clone()).collect(); checked.set(all); }, "Check all" }
                button { class: "btn tiny", onclick: move |_| checked.set(BTreeSet::new()), "None" }
            }
            for d in visit.domains.clone() {
                div { class: "row small domain", key: "{d.domain}",
                    input { r#type: "checkbox", checked: checked().contains(&d.domain),
                        onchange: { let dom = d.domain.clone(); move |e: FormEvent| { let mut c = checked(); if e.checked() { c.insert(dom.clone()); } else { c.remove(&dom); } checked.set(c); } } }
                    b { "{d.domain}" }
                    span { class: "grow muted ellipsis", title: "{d.hosts.join(\", \")}", {d.hosts.join(", ")} }
                    if d.denied > 0 { span { class: "v-denied", {format!("{} denied", d.denied)} } }
                    if d.allowed > 0 { span { class: "v-allowed", {format!("{} allowed", d.allowed)} } }
                }
            }
            div { class: "row", style: "margin-top:8px",
                span { class: "grow muted small", "Rules apply to this app only, for the whole domain." }
                button { class: "btn", disabled: busy(), onclick: dismiss, "Dismiss" }
                button { class: "btn deny", disabled: busy(), onclick: act(false, true), "Deny unchecked" }
                button { class: "btn allow", disabled: busy(), onclick: act(true, false), "Allow checked" }
                button { class: "btn primary", disabled: busy(), onclick: act(true, true), "Allow checked, deny the rest" }
            }
        }
    }
}

#[component]
fn OneByOne(alerts: Vec<Alert>, on_error: EventHandler<String>) -> Element {
    let s = use_store();
    let menu = super::menu::use_menu();
    rsx! {
        for a in alerts {
            div { class: "card row", key: "{a.id}", "data-menu": "1",
                oncontextmenu: { let s = s.clone(); let a = a.clone(); move |e: MouseEvent| menu.show(&e, alert_menu(&s, menu, &a)) },
                div { class: "grow",
                    div { b { "{a.connection.app.name}" } " → " b { {a.connection.hostname.clone().unwrap_or_else(|| a.connection.remote_ip.to_string())} } }
                    div { class: "muted small", {format!("port {} · {} attempt(s) · {}", a.connection.remote_port, a.attempts, if a.pending { "waiting for you" } else { "for review" })} }
                }
                for (label, action, class) in [("Allow", Action::Allow, "btn allow"), ("Deny", Action::Deny, "btn deny")] {
                    button { class: class,
                        onclick: {
                            let s = s.clone();
                            let id = a.id;
                            move |_| {
                                let s = s.clone();
                                spawn(async move {
                                    let answer = AlertAnswer { action, process: ProcessScope::ThisApp, remote: RemoteScope::Host, this_port: false, this_protocol: false, duration: Duration::Forever };
                                    if let Response::Error(e) = s.call(Request::AnswerAlert { alert: id, answer }).await {
                                        on_error.call(e);
                                    }
                                });
                            }
                        },
                        "{label}"
                    }
                }
                if !a.pending {
                    button { class: "btn", onclick: { let s = s.clone(); let id = a.id; move |_| { let s = s.clone(); spawn(async move { let _ = s.call(Request::DismissAlerts(vec![id])).await; }); } }, "Dismiss" }
                }
            }
        }
    }
}

fn alert_menu(s: &crate::store::Store, menu: super::menu::Menu, a: &Alert) -> Vec<super::menu::Entry> {
    use super::menu::Entry;
    let c = &a.connection;
    let server = c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string());
    let site = c.hostname.as_deref().map(hush_core::name::registrable_domain);
    let mut v = Vec::new();
    let answer = |label: String, action: Action, remote: RemoteScope, duration: Duration| {
        let s = s.clone();
        let id = a.id;
        let ans = AlertAnswer { action, process: ProcessScope::ThisApp, remote, this_port: false, this_protocol: false, duration };
        let run = move || menu.call(&s, Request::AnswerAlert { alert: id, answer: ans.clone() }, "Answered");
        if action == Action::Deny { Entry::danger(label, run) } else { Entry::item(label, run) }
    };
    v.push(answer(format!("Allow {server}"), Action::Allow, RemoteScope::Host, Duration::Forever));
    v.push(answer(format!("Deny {server}"), Action::Deny, RemoteScope::Host, Duration::Forever));
    if let Some(site) = site.clone() {
        v.push(answer(format!("Allow all of {site}"), Action::Allow, RemoteScope::Domain(site.clone()), Duration::Forever));
        v.push(answer(format!("Deny all of {site}"), Action::Deny, RemoteScope::Domain(site), Duration::Forever));
    }
    v.push(answer("Allow for 1 hour".into(), Action::Allow, RemoteScope::Host, Duration::Minutes(60)));
    v.push(answer("Allow once".into(), Action::Allow, RemoteScope::Host, Duration::Once));
    if !a.pending {
        v.push(Entry::Sep);
        let s = s.clone();
        let id = a.id;
        v.push(Entry::item("Dismiss", move || menu.call(&s, Request::DismissAlerts(vec![id]), "Dismissed")));
    }
    v.push(Entry::Sep);
    v.push(Entry::item("Copy server", move || menu.copy(&server)));
    let path = c.app.path.to_string();
    v.push(Entry::item("Copy app path", move || menu.copy(&path)));
    v
}
