//! "Why was this blocked?": a dialog explaining a connection or lookup, with
//! the fixes that fit its cause.

use dioxus::prelude::*;
use hush_core::{Action, RuleId};
use hush_ipc::{ConnectionEvent, DnsRecord, Request, Response};

use super::menu::use_menu;
use super::{Command, Page, command, use_store};
use crate::explain::{self, Remedy};

/// What the dialog explains.
#[derive(Clone, Debug, PartialEq)]
pub enum Subject {
    /// A connection.
    Connection(Box<ConnectionEvent>),
    /// A DNS lookup.
    Lookup(Box<DnsRecord>),
}

/// Handle to the dialog.
#[derive(Clone, Copy)]
pub struct Why(pub Signal<Option<Subject>>);

impl Why {
    /// Opens the dialog.
    pub fn open(self, subject: Subject) {
        let mut s = self.0;
        s.set(Some(subject));
    }
}

/// Creates the dialog state; call once in the root component.
pub fn provide() -> Why {
    use_context_provider(|| Why(Signal::new(None)))
}

/// The window's dialog.
pub fn use_why() -> Why {
    use_context::<Why>()
}

/// The dialog, from outside a component body (menu builders run in event
/// handlers, where hooks are not allowed; reading context is).
pub fn use_why_untracked() -> Why {
    consume_context::<Why>()
}

fn page_named(name: &str) -> Page {
    match name {
        "Network" => Page::Network,
        "Time" => Page::Time,
        "DNS Protection" => Page::Dns,
        "Settings" => Page::Settings,
        _ => Page::Security,
    }
}

#[component]
pub fn WhyDialog() -> Element {
    let s = use_store();
    let menu = use_menu();
    let why = use_why();
    let subject = (why.0)();
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            let subject = (why.0)();
            async move {
                let Some(Subject::Connection(_)) = subject else { return (Vec::new(), Vec::new()) };
                let rules = match s.call(Request::ListRules).await {
                    Response::Rules(r) => r,
                    _ => Vec::new(),
                };
                let lists = match s.call(Request::ListBlocklists).await {
                    Response::Blocklists(l) => l,
                    _ => Vec::new(),
                };
                (rules, lists)
            }
        })
    };
    let Some(subject) = subject else { return rsx! {} };
    let (rules, lists) = data.read().clone().unwrap_or_default();
    let close = move |_| {
        let mut w = why.0;
        w.set(None);
    };
    let (e, conn) = match &subject {
        Subject::Connection(c) => {
            let rule = match c.decided_by {
                hush_ipc::DecidedBy::Rule(id) => rules.iter().find(|r| r.rule.id == id),
                _ => None,
            };
            let list = match c.decided_by {
                hush_ipc::DecidedBy::Blocklist(id) => lists.iter().find(|l| l.id == id),
                _ => None,
            };
            (explain::connection(c, rule, list), Some((**c).clone()))
        }
        Subject::Lookup(r) => (explain::lookup(&r.name, r.app.as_deref(), r.blocked.as_deref()), None),
    };
    let act = {
        let s = s.clone();
        move |r: Remedy| {
            let s = s.clone();
            let conn = conn.clone();
            move |_| {
                match &r {
                    Remedy::AllowThisApp => {
                        if let Some(c) = &conn {
                            let rec = super::monitor::quick_rule(c, Action::Allow, None);
                            menu.call(&s, Request::PutRule(Box::new(rec)), "Allowed: rule created");
                        }
                    }
                    Remedy::AllowSiteEverywhere(site) => match super::dns::policy_rule(site, Action::Allow) {
                        Some(rec) => menu.call(&s, Request::PutRule(Box::new(rec)), format!("{site} is always allowed")),
                        None => menu.toast("Not a domain name"),
                    },
                    Remedy::EditRule(id) => {
                        menu.call(&s, Request::DeleteRules(vec![RuleId(*id)]), "Rule deleted (Undo is on the Rules page)")
                    }
                    Remedy::Setting { page, .. } => command(Command::Show(page_named(page))),
                    Remedy::None => command(Command::Show(Page::Alerts)),
                }
                let mut w = why.0;
                w.set(None);
            }
        }
    };
    rsx! {
        div { class: "modal-bg", onclick: close,
            div { class: "modal", onclick: |e| e.stop_propagation(),
                h1 { style: "font-size:17px", "{e.headline}" }
                p { "{e.detail}" }
                if !e.remedies.is_empty() {
                    b { class: "small", "To change it" }
                    div { class: "row", style: "flex-wrap:wrap; margin-top:6px",
                        for r in e.remedies.clone() {
                            button { class: "btn", onclick: act(r.clone()), {match &r {
                                Remedy::AllowThisApp => "Allow this app to this server".to_owned(),
                                Remedy::AllowSiteEverywhere(site) => format!("Always allow {site}"),
                                Remedy::EditRule(id) => format!("Delete rule {id}"),
                                Remedy::Setting { page, what } => format!("{page}: {what}"),
                                Remedy::None => "Go to Alerts & Review".to_owned(),
                            }} }
                        }
                    }
                }
                div { class: "row", style: "justify-content:flex-end; margin-top:12px",
                    button { class: "btn primary", onclick: close, "Done" }
                }
            }
        }
    }
}
