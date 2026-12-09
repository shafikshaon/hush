//! Profiles and automatic switching.

use dioxus::prelude::*;
use hush_core::{NetworkTrigger, Profile, ProfileId};
use hush_ipc::{Request, Response};

use super::use_store;

#[component]
pub fn Profiles() -> Element {
    let s = use_store();
    let version = s.data().rules_version;
    let active = s.data().status.as_ref().and_then(|st| st.profile);
    let mut note = use_signal(|| None::<String>);
    let mut new_name = use_signal(String::new);
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let p = match s.call(Request::ListProfiles).await {
                    Response::Profiles(p) => p,
                    _ => Vec::new(),
                };
                let st = match s.call(Request::GetSettings).await {
                    Response::Settings(st) => Some(*st),
                    _ => None,
                };
                (p, st)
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
    let (profiles, settings) = data.read().clone().unwrap_or_default();
    let current = crate::netwatch::current();
    rsx! {
        h1 { "Profiles" }
        p { class: "muted small", "A profile adds its own rules on top of the rules for all profiles. Rules created while a profile is active belong to it." }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        if let Some(st) = settings.clone() {
            div { class: "card row",
                div { class: "grow", b { "Switch automatically" } div { class: "muted small", "Picks the first profile whose network matches; otherwise uses the default rules." } }
                input { r#type: "checkbox", checked: st.auto_switch_profiles, onchange: { let call = call.clone(); move |e: FormEvent| { let mut st = st.clone(); st.auto_switch_profiles = e.checked(); call(Request::SetSettings(Box::new(st))); } } }
            }
        }
        div { class: "card small muted",
            {format!("This network: Wi-Fi {} · gateway {} · domain {}",
                current.ssid.clone().unwrap_or_else(|| "unknown (needs Location access)".into()),
                current.gateway_mac.clone().unwrap_or_else(|| "unknown".into()),
                current.dns_domains.first().cloned().unwrap_or_else(|| "none".into()))}
            if current.ssid.is_none() { button { class: "btn", style: "margin-left:8px", onclick: |_| crate::netwatch::request_location_permission(), "Allow Location access" } }
        }
        div { class: "card row",
            div { class: "grow", b { "Default" } div { class: "muted small", "Only rules that belong to no profile." } }
            if active.is_none() { span { class: "badge", "active" } } else {
                button { class: "btn", onclick: { let call = call.clone(); move |_| call(Request::SetProfile(None)) }, "Activate" }
            }
        }
        for p in profiles {
            div { class: "card", key: "{p.id.0}",
                div { class: "row",
                    b { class: "grow", "{p.name}" }
                    if active == Some(p.id) { span { class: "badge", "active" } } else {
                        button { class: "btn", onclick: { let call = call.clone(); move |_| call(Request::SetProfile(Some(p.id))) }, "Activate" }
                    }
                    button { class: "btn deny", onclick: { let call = call.clone(); move |_| call(Request::DeleteProfile(p.id)) }, "Delete" }
                }
                for (i, t) in p.triggers.iter().enumerate() {
                    div { class: "row small",
                        span { class: "grow", {match t { NetworkTrigger::WifiSsid(s) => format!("Wi-Fi network \"{s}\""), NetworkTrigger::GatewayMac(m) => format!("Router {m}"), NetworkTrigger::DnsDomain(d) => format!("DNS domain {d}") }} }
                        button { class: "btn tiny", onclick: { let call = call.clone(); let p = p.clone(); move |_| { let mut p = p.clone(); p.triggers.remove(i); call(Request::PutProfile(p)); } }, "Remove" }
                    }
                }
                div { class: "row small",
                    span { class: "muted grow", "Switch to this profile on:" }
                    if let Some(ssid) = current.ssid.clone() {
                        button { class: "btn tiny", onclick: { let call = call.clone(); let p = p.clone(); move |_| { let mut p = p.clone(); p.triggers.push(NetworkTrigger::WifiSsid(ssid.clone())); call(Request::PutProfile(p)); } }, "this Wi-Fi" }
                    }
                    if let Some(mac) = current.gateway_mac.clone() {
                        button { class: "btn tiny", onclick: { let call = call.clone(); let p = p.clone(); move |_| { let mut p = p.clone(); p.triggers.push(NetworkTrigger::GatewayMac(mac.clone())); call(Request::PutProfile(p)); } }, "this router" }
                    }
                    if let Some(d) = current.dns_domains.first().cloned() {
                        button { class: "btn tiny", onclick: { let call = call.clone(); let p = p.clone(); move |_| { let mut p = p.clone(); p.triggers.push(NetworkTrigger::DnsDomain(d.clone())); call(Request::PutProfile(p)); } }, "this domain" }
                    }
                }
            }
        }
        div { class: "row",
            input { r#type: "text", placeholder: "New profile name", value: "{new_name}", oninput: move |e| new_name.set(e.value()) }
            button { class: "btn primary", onclick: { let call = call.clone(); move |_| { if !new_name().trim().is_empty() { call(Request::PutProfile(Profile { id: ProfileId(0), name: new_name().trim().to_owned(), triggers: vec![] })); new_name.set(String::new()); } } }, "Add profile" }
        }
    }
}
