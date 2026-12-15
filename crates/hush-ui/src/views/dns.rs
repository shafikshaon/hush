//! Encrypted DNS settings, resolver health and the lookup log.

use dioxus::prelude::*;
use hush_core::Resolver;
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
    // Each control changes one field of the latest settings, so two quick
    // changes can never undo each other.
    let update = {
        let s = s.clone();
        move |f: Box<dyn FnOnce(&mut hush_core::DnsSettings) + Send>| {
            let s = s.clone();
            spawn(async move {
                let Response::Settings(mut st) = s.call(Request::GetSettings).await else { return };
                f(&mut st.dns);
                if let Response::Error(e) = s.call(Request::SetSettings(st)).await {
                    note.set(Some(e));
                }
            });
        }
    };
    // Whether macOS actually has the DNS proxy switched on.
    let mut proxy_on = use_signal(|| None::<bool>);
    #[cfg(target_os = "macos")]
    use_future(move || async move {
        loop {
            let (tx, rx) = std::sync::mpsc::channel();
            crate::setup::dns_proxy_enabled(tx);
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if let Ok(crate::setup::SetupEvent::DnsProxy(on)) = rx.try_recv() {
                proxy_on.set(Some(on));
            }
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        }
    });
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
                    let update = update.clone();
                    move |e: FormEvent| {
                        let on = e.checked();
                        #[cfg(target_os = "macos")]
                        {
                            let (tx, rx) = std::sync::mpsc::channel();
                            crate::setup::set_dns_proxy_enabled(on, tx);
                            spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                match rx.try_recv() {
                                    Ok(crate::setup::SetupEvent::DnsProxyFailed(e)) => note.set(Some(format!("macOS did not enable the DNS proxy: {e}"))),
                                    Ok(crate::setup::SetupEvent::DnsProxy(v)) => proxy_on.set(Some(v)),
                                    _ => {}
                                }
                            });
                        }
                        update(Box::new(move |d| d.enabled = on));
                    }
                } }
            }
            div { class: "small", style: "margin:6px 0",
                match (st.dns.enabled, proxy_on()) {
                    (true, Some(true)) => rsx! { span { class: "status-ok", "● Active: lookups go to {st.dns.primary.name}" } },
                    (true, Some(false)) => rsx! { span { class: "status-bad", "● On in Hush, but the system DNS proxy is off. Turn the switch off and on, and allow the prompt." } },
                    (false, Some(true)) => rsx! { span { class: "status-warn", "● The system DNS proxy is on, but encrypted DNS is off: lookups pass through unchanged." } },
                    (false, _) => rsx! { span { class: "muted", "● Off: lookups use your network's resolver." } },
                    (true, None) => rsx! { span { class: "muted", "Checking…" } },
                }
            }
            div { class: "form",
                label { "Resolver" }
                select { onchange: { let update = update.clone(); let presets = presets.clone(); move |e: FormEvent| { if let Some(r) = presets.iter().find(|r| r.name == e.value()).cloned() { update(Box::new(move |d| d.primary = r)); } } },
                    for r in presets.clone() { option { value: "{r.name}", selected: r.name == st.dns.primary.name, "{r.name}" } }
                }
                label { "Fallback" }
                select { onchange: { let update = update.clone(); let presets = presets.clone(); move |e: FormEvent| { let f = presets.iter().find(|r| r.name == e.value()).cloned(); update(Box::new(move |d| d.fallback = f)); } },
                    option { value: "", selected: st.dns.fallback.is_none(), "None" }
                    for r in presets.clone() { option { value: "{r.name}", selected: st.dns.fallback.as_ref().is_some_and(|f| f.name == r.name), "{r.name}" } }
                }
                label { "If both fail" }
                label { input { r#type: "checkbox", checked: st.dns.use_system_when_unavailable, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |d| d.use_system_when_unavailable = on)); } } } " use the network's own resolver (needed for hotel and airport sign-in pages)" }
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
