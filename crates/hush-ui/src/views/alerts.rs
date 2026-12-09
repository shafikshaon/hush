//! Pending alerts and review items.

use dioxus::prelude::*;
use hush_core::Action;
use hush_ipc::{AlertAnswer, Duration, ProcessScope, RemoteScope, Request, Response};

use super::use_store;

/// Lists alerts with quick answers.
#[component]
pub fn Alerts() -> Element {
    let s = use_store();
    let alerts: Vec<_> = s.data().alerts.values().rev().cloned().collect();
    let mut error = use_signal(|| None::<String>);
    rsx! {
        h1 { "Alerts" }
        if let Some(e) = error() { div { class: "banner", "{e}" } }
        if alerts.is_empty() { p { class: "muted", "Nothing waiting." } }
        for a in alerts {
            div { class: "card row", key: "{a.id}",
                div { class: "grow",
                    div { b { "{a.connection.app.name}" } " wants to connect to " b { {a.connection.hostname.clone().unwrap_or_else(|| a.connection.remote_ip.to_string())} } }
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
                                        error.set(Some(e));
                                    }
                                });
                            }
                        },
                        "{label}"
                    }
                }
            }
        }
    }
}
