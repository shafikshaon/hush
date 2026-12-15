//! Blocklists: catalog, custom lists, updates.

use dioxus::prelude::*;
use hush_core::{BlocklistInfo, ListFormat, ListId, UpdateInterval};
use hush_ipc::{Request, Response};

use super::use_store;

fn format_name(f: ListFormat) -> &'static str {
    match f {
        ListFormat::Hosts => "hosts file",
        ListFormat::Domains => "domain list",
        ListFormat::Addresses => "address list",
        ListFormat::Lsrules => ".lsrules",
        ListFormat::Adblock => "adblock list",
    }
}

#[component]
pub fn Blocklists() -> Element {
    let s = use_store();
    let menu = super::menu::use_menu();
    let version = s.data().rules_version;
    let lists = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                match s.call(Request::ListBlocklists).await {
                    Response::Blocklists(l) => l,
                    _ => Vec::new(),
                }
            }
        })
    };
    let mut note = use_signal(|| None::<String>);
    let mut name = use_signal(String::new);
    let mut url = use_signal(String::new);
    let mut format = use_signal(|| ListFormat::Domains);
    let mut interval = use_signal(|| UpdateInterval::Daily);
    let mut local_text = use_signal(String::new);
    let mut editing_local = use_signal(|| None::<ListId>);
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
    let all = lists.read().clone().unwrap_or_default();
    rsx! {
        h1 { "Blocklists" }
        p { class: "muted small", "Lists deny outgoing connections for every app. Your own rules for the same server take precedence." }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        for l in all.clone() {
            div { class: "card", key: "{l.id.0}", "data-menu": "1",
                oncontextmenu: { let s = s.clone(); let l = l.clone(); move |e: MouseEvent| menu.show(&e, list_menu(&s, menu, &l)) },
                div { class: "row",
                    input { r#type: "checkbox", checked: l.enabled, onchange: { let call = call.clone(); let l = l.clone(); move |e: FormEvent| { let mut l = l.clone(); l.enabled = e.checked(); call(Request::PutBlocklist(l)); } } }
                    div { class: "grow",
                        b { "{l.name}" }
                        div { class: "muted small", "{l.description}" }
                        div { class: "muted small", {format!("{} entries · {} · {} · updated {}", l.entries, format_name(l.format),
                            match l.interval { UpdateInterval::Hourly => "hourly", UpdateInterval::Daily => "daily", UpdateInterval::Weekly => "weekly", UpdateInterval::Manual => "manual" },
                            l.last_update.map(hush_core::time::format_utc).unwrap_or_else(|| "never".into()))} }
                        div { class: "muted small", {format!("License: {}", l.license)} }
                        if let Some(e) = &l.error { div { class: "v-denied small", "Last update failed: {e}" } }
                    }
                    if l.url.is_some() {
                        button { class: "btn", onclick: { let call = call.clone(); move |_| call(Request::RefreshBlocklist(l.id)) }, "Update" }
                    } else {
                        button { class: "btn", onclick: move |_| { editing_local.set(Some(l.id)); local_text.set(String::new()); }, "Edit entries" }
                    }
                    button { class: "btn", onclick: { let call = call.clone(); move |_| call(Request::DeleteBlocklist(l.id)) }, "Remove" }
                }
                if editing_local() == Some(l.id) {
                    textarea { class: "entries", rows: "8", placeholder: "One entry per line (replaces the current entries)", value: "{local_text}", oninput: move |e| local_text.set(e.value()) }
                    div { class: "row",
                        span { class: "grow" }
                        button { class: "btn", onclick: move |_| editing_local.set(None), "Cancel" }
                        button { class: "btn primary", onclick: { let call = call.clone(); move |_| { call(Request::SetBlocklistText { id: l.id, text: local_text() }); editing_local.set(None); } }, "Save entries" }
                    }
                }
            }
        }
        h2 { "Add a list" }
        div { class: "card form",
            label { "Name" }
            input { r#type: "text", value: "{name}", oninput: move |e| name.set(e.value()) }
            label { "URL" }
            input { r#type: "text", placeholder: "https://… (leave empty for a list you type yourself)", value: "{url}", oninput: move |e| url.set(e.value()) }
            label { "Format" }
            select { onchange: move |e| format.set(match e.value().as_str() { "hosts" => ListFormat::Hosts, "addresses" => ListFormat::Addresses, "lsrules" => ListFormat::Lsrules, "adblock" => ListFormat::Adblock, _ => ListFormat::Domains }),
                option { value: "domains", "Domains, one per line" }
                option { value: "hosts", "Hosts file" }
                option { value: "addresses", "Addresses or networks" }
                option { value: "lsrules", ".lsrules (denied-remote-* keys)" }
                option { value: "adblock", "Adblock / AdGuard DNS (||domain^)" }
            }
            label { "Update" }
            select { onchange: move |e| interval.set(match e.value().as_str() { "hourly" => UpdateInterval::Hourly, "weekly" => UpdateInterval::Weekly, "manual" => UpdateInterval::Manual, _ => UpdateInterval::Daily }),
                option { value: "daily", "Daily" } option { value: "hourly", "Hourly" } option { value: "weekly", "Weekly" } option { value: "manual", "Manually" }
            }
            span {}
            button { class: "btn primary", onclick: move |_| {
                if name().trim().is_empty() { note.set(Some("Give the list a name.".into())); return; }
                let u = url().trim().to_owned();
                call(Request::PutBlocklist(BlocklistInfo {
                    id: ListId(0), name: name(), description: String::new(), url: (!u.is_empty()).then_some(u.clone()), format: format(),
                    interval: if u.is_empty() { UpdateInterval::Manual } else { interval() }, enabled: true,
                    license: if u.is_empty() { "Your own list".into() } else { "Check the publisher's terms".into() },
                    etag: None, last_modified: None, last_update: None, entries: 0, error: None, category: "Custom".into(),
                }));
                name.set(String::new());
                url.set(String::new());
            }, "Add" }
        }
    }
}

fn list_menu(s: &crate::store::Store, menu: super::menu::Menu, l: &hush_core::BlocklistInfo) -> Vec<super::menu::Entry> {
    use super::menu::Entry;
    let mut v = Vec::new();
    let mut toggled = l.clone();
    toggled.enabled = !l.enabled;
    v.push(Entry::item(if l.enabled { "Turn off" } else { "Turn on" }, {
        let s = s.clone();
        let done = if toggled.enabled { "List turned on" } else { "List turned off" };
        move || menu.call(&s, Request::PutBlocklist(toggled.clone()), done)
    }));
    if let Some(url) = l.url.clone() {
        let s2 = s.clone();
        let id = l.id;
        v.push(Entry::item("Update now", move || menu.call(&s2, Request::RefreshBlocklist(id), "Updating")));
        v.push(Entry::Sep);
        v.push(Entry::item("Copy address", move || menu.copy(&url)));
    }
    v.push(Entry::Sep);
    let id = l.id;
    let s = s.clone();
    v.push(Entry::danger("Remove list", move || menu.call(&s, Request::DeleteBlocklist(id), "List removed")));
    v
}
