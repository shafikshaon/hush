//! Encrypted DNS settings, resolver health and the lookup log.

use dioxus::prelude::*;
use hush_core::{Resolver, Settings};
use hush_ipc::{DnsQuery, DnsRecord, Request, Response};

use super::use_store;

#[component]
pub fn Dns() -> Element {
    let s = use_store();
    let mut search = use_signal(String::new);
    let mut note = use_signal(|| None::<String>);
    let version = s.data().rules_version;
    let settings = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                match s.call(Request::GetSettings).await {
                    Response::Settings(st) => Some(*st),
                    _ => None,
                }
            }
        })
    };
    let log = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            let q = search();
            async move {
                match s.call(Request::QueryDns(DnsQuery { since: None, search: (!q.is_empty()).then_some(q), limit: 500 })).await {
                    Response::Dns(r) => r,
                    _ => Vec::new(),
                }
            }
        })
    };
    let resolvers = s.data().status.as_ref().map(|st| st.resolvers.clone()).unwrap_or_default();
    let live: Vec<DnsRecord> = s.data().dns.iter().rev().take(50).cloned().collect();
    let presets = Resolver::presets();
    let save = {
        let s = s.clone();
        move |st: Settings| {
            let s = s.clone();
            spawn(async move {
                if let Response::Error(e) = s.call(Request::SetSettings(Box::new(st))).await {
                    note.set(Some(e));
                }
            });
        }
    };
    let Some(Some(st)) = settings.read().clone() else { return rsx! { h1 { "DNS" } p { class: "muted", "Connecting…" } } };
    let mut rows = live;
    if !search().is_empty() || rows.is_empty() {
        rows = log.read().clone().unwrap_or_default();
    }
    rsx! {
        h1 { "DNS" }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        div { class: "card",
            div { class: "row",
                div { class: "grow",
                    b { "Encrypted DNS" }
                    div { class: "muted small", "Sends every DNS lookup of this Mac to the resolver below over an encrypted connection. Names your VPN or company network handles itself keep using that network's resolver." }
                }
                input { r#type: "checkbox", checked: st.dns.enabled, onchange: {
                    let save = save.clone(); let st = st.clone();
                    move |e: FormEvent| {
                        let mut st = st.clone();
                        st.dns.enabled = e.checked();
                        #[cfg(target_os = "macos")]
                        {
                            let (tx, rx) = std::sync::mpsc::channel();
                            crate::setup::set_dns_proxy_enabled(st.dns.enabled, tx);
                            spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                if let Ok(crate::setup::SetupEvent::DnsProxyFailed(e)) = rx.try_recv() { note.set(Some(e)); }
                            });
                        }
                        save(st);
                    }
                } }
            }
            div { class: "form",
                label { "Resolver" }
                select { onchange: { let save = save.clone(); let st = st.clone(); let presets = presets.clone(); move |e: FormEvent| { let mut st = st.clone(); if let Some(r) = presets.iter().find(|r| r.name == e.value()) { st.dns.primary = r.clone(); save(st); } } },
                    for r in presets.clone() { option { value: "{r.name}", selected: r.name == st.dns.primary.name, "{r.name}" } }
                }
                label { "Fallback" }
                select { onchange: { let save = save.clone(); let st = st.clone(); let presets = presets.clone(); move |e: FormEvent| { let mut st = st.clone(); st.dns.fallback = presets.iter().find(|r| r.name == e.value()).cloned(); save(st); } },
                    option { value: "", selected: st.dns.fallback.is_none(), "None" }
                    for r in presets.clone() { option { value: "{r.name}", selected: st.dns.fallback.as_ref().is_some_and(|f| f.name == r.name), "{r.name}" } }
                }
                label { "If both fail" }
                label { input { r#type: "checkbox", checked: st.dns.use_system_when_unavailable, onchange: { let save = save.clone(); let st = st.clone(); move |e: FormEvent| { let mut st = st.clone(); st.dns.use_system_when_unavailable = e.checked(); save(st); } } } " use the network's own resolver (needed for hotel and airport sign-in pages)" }
            }
        }
        if !resolvers.is_empty() {
            h2 { "Resolver health" }
            table {
                thead { tr { th { "Resolver" } th { "Answered" } th { "Failed" } th { "Success" } th { "Average time" } } }
                tbody {
                    for r in resolvers {
                        tr { td { "{r.name}" } td { "{r.ok}" } td { "{r.failed}" }
                            td { {format!("{:.1}%", if r.ok + r.failed == 0 { 100.0 } else { r.ok as f64 * 100.0 / (r.ok + r.failed) as f64 })} }
                            td { "{r.avg_millis} ms" } }
                    }
                }
            }
        }
        h2 { "Lookups" }
        input { r#type: "search", placeholder: "Search names or apps", value: "{search}", oninput: move |e| search.set(e.value()) }
        table {
            thead { tr { th { "Time (UTC)" } th { "App" } th { "Name" } th { "Type" } th { "Result" } th { "Answer" } th { "Via" } } }
            tbody {
                for r in rows {
                    tr {
                        td { class: "muted", {hush_core::time::format_utc(r.ts)[11..].to_owned()} }
                        td { {r.app.clone().unwrap_or_else(|| "system".into())} }
                        td { "{r.name}" }
                        td { "{r.qtype}" }
                        td { class: if r.rcode == "NOERROR" { "" } else { "v-denied" }, "{r.rcode}" }
                        td { {r.answers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")} }
                        td { class: "muted", {if r.millis > 0 { format!("{} · {} ms", r.resolver, r.millis) } else { r.resolver.clone() }} }
                    }
                }
            }
        }
    }
}
