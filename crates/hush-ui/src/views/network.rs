//! Network: VPN kill switch, trusted Wi-Fi and per-network profiles, Away
//! mode, country blocking, data limits and upload warnings.

use dioxus::prelude::*;
use hush_core::{DataLimit, KillSwitch, NetworkTrigger, ProcessKey, Settings};
use hush_ipc::{Request, Response};

use super::menu::use_menu;
use super::use_store;

/// Countries offered as one-click choices (ISO 3166 codes and names).
pub const COMMON_COUNTRIES: &[(&str, &str)] = &[
    ("CN", "China"),
    ("RU", "Russia"),
    ("KP", "North Korea"),
    ("IR", "Iran"),
    ("BY", "Belarus"),
    ("VN", "Vietnam"),
    ("NG", "Nigeria"),
    ("BR", "Brazil"),
    ("IN", "India"),
    ("US", "United States"),
    ("DE", "Germany"),
    ("NL", "Netherlands"),
];

/// Parses "RU, cn kp" into valid two-letter codes.
pub fn parse_countries(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
        if part.len() != 2 || !part.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(format!("\"{part}\" is not a two-letter country code (like DE or JP)"));
        }
        let code = part.to_ascii_uppercase();
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

/// Changes the latest settings with `f` and saves them.
pub(crate) async fn update_settings(s: &crate::store::Store, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
    let Response::Settings(mut st) = s.call(Request::GetSettings).await else { return Err("could not read settings".into()) };
    f(&mut st);
    match s.call(Request::SetSettings(st)).await {
        Response::Error(e) => Err(e),
        _ => Ok(()),
    }
}

#[component]
pub fn Network() -> Element {
    let s = use_store();
    let menu = use_menu();
    let version = s.data().rules_version;
    let mut country_text = use_signal(String::new);
    let mut limit_app = use_signal(String::new);
    let mut limit_mb = use_signal(|| "1000".to_owned());
    let mut limit_block = use_signal(|| false);
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let st = match s.call(Request::GetSettings).await {
                    Response::Settings(st) => Some(*st),
                    _ => None,
                };
                let profiles = match s.call(Request::ListProfiles).await {
                    Response::Profiles(p) => p,
                    _ => Vec::new(),
                };
                (st, profiles)
            }
        })
    };
    let update = {
        let s = s.clone();
        move |f: Box<dyn FnOnce(&mut Settings)>| {
            let s = s.clone();
            spawn(async move {
                if let Err(e) = update_settings(&s, f).await {
                    menu.toast(e);
                }
            });
        }
    };
    let Some((Some(st), profiles)) = data.read().clone() else { return rsx! { h1 { "Network" } p { class: "muted", "Connecting…" } } };
    let guard = s.data().status.as_ref().map(|x| x.guard.clone()).unwrap_or_default();
    let ssid = guard.network.clone();
    let apps: Vec<(String, ProcessKey)> = {
        let d = s.data();
        let mut seen = std::collections::BTreeMap::new();
        for c in d.recent.iter() {
            let key = match &c.app.code_id {
                Some(id) => ProcessKey::Code(id.clone()),
                None => ProcessKey::Path(c.app.path.clone().into()),
            };
            seen.entry(c.app.name.clone()).or_insert(key);
        }
        seen.into_iter().collect()
    };
    let seen_countries: Vec<String> = {
        let d = s.data();
        let mut set: std::collections::BTreeSet<String> = d.recent.iter().filter_map(|c| c.location.country.clone()).collect();
        for (cc, _) in COMMON_COUNTRIES {
            set.remove(*cc);
        }
        set.into_iter().take(20).collect()
    };
    let trusted_here = ssid.as_ref().is_some_and(|n| st.trusted_networks.contains(n));
    rsx! {
        h1 { "Network" }
        div { class: "card",
            div { class: "row",
                div { class: "grow",
                    b { {ssid.clone().map_or_else(|| "Wired or unknown network".to_owned(), |n| format!("Wi-Fi: {n}"))} }
                    div { class: "muted small", {match (&ssid, trusted_here) {
                        (None, _) => "Hush cannot read the Wi-Fi name (Ethernet, or Location access is off for Hush). Unknown networks count as trusted.".to_owned(),
                        (Some(_), true) => "A trusted network.".to_owned(),
                        (Some(_), false) => "Untrusted: others on this network can see which servers you use.".to_owned(),
                    }} }
                }
                if let Some(n) = ssid.clone() {
                    if trusted_here {
                        button { class: "btn", onclick: { let update = update.clone(); move |_| { let n = n.clone(); update(Box::new(move |s| s.trusted_networks.retain(|x| *x != n))); } }, "Stop trusting" }
                    } else {
                        button { class: "btn primary", onclick: { let update = update.clone(); move |_| { let n = n.clone(); update(Box::new(move |s| s.trusted_networks.push(n))); } }, "Trust this network" }
                    }
                }
            }
            div { class: "row", style: "margin-top:8px",
                span { class: if guard.vpn.is_some() { "status-ok" } else { "status-warn" }, "●" }
                span { class: "grow", {guard.vpn.clone().map_or_else(|| "No VPN tunnel is up.".to_owned(), |t| format!("VPN tunnel up ({t}): traffic leaves this Mac encrypted."))} }
            }
            if guard.kill_switch_active {
                div { class: "banner bad row", style: "margin:8px 0 0",
                    span { class: "grow", "The kill switch is blocking the internet until a VPN connects." }
                    button { class: "btn", onclick: { let update = update.clone(); move |_| { let t = super::now() + 300; update(Box::new(move |s| s.kill_switch_paused_until = Some(t))); } }, "Pause 5 minutes (Wi-Fi sign-in)" }
                }
            }
        }

        h2 { "VPN kill switch" }
        div { class: "card",
            div { class: "muted small", "Blocks the internet whenever no VPN tunnel is up, so nothing leaks while the VPN reconnects. The local network and trusted network apps (your VPN client, see Security Checkup) stay reachable." }
            div { class: "seg",
                for (k, label) in [(KillSwitch::Off, "Off"), (KillSwitch::UntrustedNetworks, "On untrusted Wi-Fi"), (KillSwitch::Always, "Always")] {
                    button { class: if st.kill_switch == k { "btn primary" } else { "btn" }, onclick: { let update = update.clone(); move |_| update(Box::new(move |s| s.kill_switch = k)) }, "{label}" }
                }
            }
            if st.kill_switch != KillSwitch::Off && st.dns.trusted_apps.is_empty() {
                div { class: "small status-warn", style: "margin-top:6px", "No trusted network app yet: add your VPN client in Security Checkup, or it may not be able to connect." }
            }
        }

        h2 { "Trusted networks and profiles" }
        div { class: "card small",
            if st.trusted_networks.is_empty() { div { class: "muted", "No trusted networks yet. Join your home Wi-Fi and press Trust this network." } }
            for n in st.trusted_networks.clone() {
                div { class: "row", key: "{n}",
                    span { class: "grow", "{n}" }
                    select { onchange: { let s = s.clone(); let n = n.clone(); let profiles = profiles.clone(); move |e: FormEvent| {
                            let s = s.clone();
                            let n = n.clone();
                            let chosen: Option<u32> = e.value().parse().ok();
                            let profiles = profiles.clone();
                            spawn(async move {
                                for mut p in profiles {
                                    let had = p.triggers.contains(&NetworkTrigger::WifiSsid(n.clone()));
                                    let want = Some(p.id.0) == chosen;
                                    if had != want {
                                        p.triggers.retain(|t| *t != NetworkTrigger::WifiSsid(n.clone()));
                                        if want { p.triggers.push(NetworkTrigger::WifiSsid(n.clone())); }
                                        if let Response::Error(e) = s.call(Request::PutProfile(p)).await { menu.toast(e); }
                                    }
                                }
                            });
                        } },
                        option { value: "", "No profile" }
                        for p in profiles.clone() {
                            option { value: "{p.id.0}", selected: p.triggers.contains(&NetworkTrigger::WifiSsid(n.clone())), "Profile: {p.name}" }
                        }
                    }
                    button { class: "btn tiny", onclick: { let update = update.clone(); let n = n.clone(); move |_| { let n = n.clone(); update(Box::new(move |s| s.trusted_networks.retain(|x| *x != n))); } }, "Remove" }
                }
            }
            div { class: "muted", style: "margin-top:6px", "A profile chosen here switches on automatically on that network (Settings → switch profiles automatically). Create profiles on the Profiles page." }
        }

        Devices {}

        h2 { "Metered networks" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Pause background downloads on metered networks" }
                    div { class: "muted", "On your iPhone's hotspot (found by itself) or networks you mark: macOS updates, App Store, iCloud Drive and CloudKit sync, Time Machine, and apps like Dropbox, Google Drive, OneDrive, Steam and Adobe wait until you are back." }
                }
                input { r#type: "checkbox", checked: st.pause_on_metered, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |s| s.pause_on_metered = on)); } } }
            }
            if guard.metered { div { class: "status-warn", style: "margin-top:6px", "● Metered now: background downloads are paused." } }
            for n in st.metered_networks.clone() {
                div { class: "row", key: "{n}", span { class: "grow", "{n}" }
                    button { class: "btn tiny", onclick: { let update = update.clone(); let n = n.clone(); move |_| { let n = n.clone(); update(Box::new(move |s| s.metered_networks.retain(|x| *x != n))); } }, "Remove" } }
            }
            if let Some(n) = ssid.clone().filter(|n| !st.metered_networks.contains(n)) {
                button { class: "btn", style: "margin-top:6px", onclick: { let update = update.clone(); move |_| { let n = n.clone(); update(Box::new(move |s| s.metered_networks.push(n))); } }, "Mark {n} as metered" }
            }
        }

        h2 { "Network checks" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow",
                    b { "Check each network I join" }
                    div { class: "muted", "Looks for a Wi-Fi sign-in page, then checks that apple.com, google.com and cloudflare.com present genuine certificates. If they do not, the network is intercepting encrypted traffic." }
                }
                input { r#type: "checkbox", checked: st.check_networks, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |s| s.check_networks = on)); } } }
            }
            div { class: "row", style: "margin-top:6px",
                div { class: "grow",
                    b { "Let sign-in pages through" }
                    div { class: "muted", "While the kill switch blocks the internet and a hotel or airport sign-in page is found, pause the kill switch until you are online (up to 5 minutes)." }
                }
                input { r#type: "checkbox", checked: st.captive_helper, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |s| s.captive_helper = on)); } } }
            }
            div { class: "muted", style: "margin-top:6px", {match (guard.captive, guard.intercepted) {
                (true, _) => "● A sign-in page answers on this network.",
                (_, true) => "● This network intercepts encrypted traffic.",
                _ => "● Last check: no sign-in page and no interception.",
            }} }
        }

        h2 { "Away mode" }
        div { class: "card row",
            div { class: "grow", b { "While the screen is locked" } div { class: "muted small", "New connections that no rule allows are blocked silently, so nothing new starts talking while you are away. Needs the Hush app running." } }
            input { r#type: "checkbox", checked: st.away_mode, onchange: { let update = update.clone(); move |e: FormEvent| { let on = e.checked(); update(Box::new(move |s| s.away_mode = on)); } } }
        }

        h2 { "Country blocking" }
        div { class: "card small",
            div { class: "muted", "No app may connect to servers located in these countries (by the DB-IP location database; locations are approximate and CDNs serve from many places)." }
            div { class: "row", style: "flex-wrap:wrap; margin:6px 0",
                for (cc, name) in COMMON_COUNTRIES.iter().map(|(c, n)| ((*c).to_owned(), (*n).to_owned())).chain(seen_countries.iter().map(|c| (c.clone(), c.clone()))) {
                    label { key: "{cc}", class: "chip",
                        input { r#type: "checkbox", checked: st.blocked_countries.contains(&cc), onchange: { let update = update.clone(); let cc = cc.clone(); move |e: FormEvent| {
                            let on = e.checked();
                            let cc = cc.clone();
                            update(Box::new(move |s| { s.blocked_countries.retain(|x| *x != cc); if on { s.blocked_countries.push(cc); } }));
                        } } }
                        " {name}"
                    }
                }
            }
            div { class: "row",
                input { r#type: "text", placeholder: "Other codes, e.g. KZ, PK", value: "{country_text}", oninput: move |e| country_text.set(e.value()) }
                button { class: "btn", onclick: { let update = update.clone(); move |_| match parse_countries(&country_text()) {
                    Ok(codes) => { country_text.set(String::new()); update(Box::new(move |s| for c in codes { if !s.blocked_countries.contains(&c) { s.blocked_countries.push(c); } })); }
                    Err(e) => menu.toast(e),
                } }, "Block" }
                span { class: "grow muted", {if st.blocked_countries.is_empty() { "Nothing blocked.".to_owned() } else { format!("Blocked: {}", st.blocked_countries.join(", ")) }} }
            }
        }

        h2 { "Data use" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow", b { "Upload warning" } div { class: "muted", "Notify when one app sends more than this within 10 minutes (0 turns it off)." } }
                input { r#type: "number", min: "0", style: "width:90px", value: "{st.upload_alert_mb}", onchange: { let update = update.clone(); move |e: FormEvent| { if let Ok(v) = e.value().parse::<u32>() { update(Box::new(move |s| s.upload_alert_mb = v)); } } } }
                span { "MB" }
            }
            b { style: "display:block; margin-top:10px", "Daily limits" }
            for l in st.data_limits.clone() {
                div { class: "row", key: "{l.name}",
                    span { class: "grow", {format!("{}: {} MB a day, then {}", l.name, l.daily_mb, if l.block { "block until midnight" } else { "notify" })} }
                    button { class: "btn tiny", onclick: { let update = update.clone(); let name = l.name.clone(); move |_| { let name = name.clone(); update(Box::new(move |s| s.data_limits.retain(|x| x.name != name))); } }, "Remove" }
                }
            }
            div { class: "row", style: "margin-top:6px",
                select { onchange: move |e| limit_app.set(e.value()),
                    option { value: "", "Choose an app…" }
                    for (name, _) in apps.clone() { option { value: "{name}", selected: limit_app() == name, "{name}" } }
                }
                input { r#type: "number", min: "1", style: "width:90px", value: "{limit_mb}", oninput: move |e| limit_mb.set(e.value()) }
                span { "MB a day" }
                label { input { r#type: "checkbox", checked: limit_block(), onchange: move |e| limit_block.set(e.checked()) } " block when reached" }
                button { class: "btn", onclick: { let update = update.clone(); let apps = apps.clone(); move |_| {
                    let Some((name, key)) = apps.iter().find(|(n, _)| *n == limit_app()).cloned() else { menu.toast("Choose an app"); return };
                    let Ok(mb) = limit_mb().parse::<u32>() else { menu.toast("Enter megabytes"); return };
                    let block = limit_block();
                    update(Box::new(move |s| { s.data_limits.retain(|x| x.name != name); s.data_limits.push(DataLimit { app: key, name, daily_mb: mb.max(1), block }); }));
                } }, "Add limit" }
            }
            div { class: "muted", "Apps appear here once they have connected recently. \"Today\" is your local day." }
        }
    }
}

/// Devices seen on the current network.
#[component]
pub fn Devices() -> Element {
    let s = use_store();
    let menu = use_menu();
    let version = s.data().rules_version;
    let data = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let devices = match s.call(Request::Devices).await {
                    Response::Devices(d) => d,
                    _ => Vec::new(),
                };
                let on = matches!(s.call(Request::GetSettings).await, Response::Settings(st) if st.scan_devices);
                (devices, on)
            }
        })
    };
    let (devices, on) = data.read().clone().unwrap_or_default();
    let now = super::now();
    rsx! {
        h2 { "Devices on this network" }
        div { class: "card small",
            div { class: "row",
                div { class: "grow muted", "Hush checks every 10 minutes which devices answer on your network, and tells you when a new one joins. The first check of a network only learns what is there." }
                input { r#type: "checkbox", checked: on, onchange: { let s = s.clone(); move |e: FormEvent| { let v = e.checked(); let s = s.clone(); spawn(async move { if let Err(err) = update_settings(&s, |st| st.scan_devices = v).await { menu.toast(err); } }); } } }
            }
            if devices.is_empty() { div { class: "muted", style: "margin-top:6px", "No devices recorded yet." } }
            table { style: "margin-top:6px",
                thead { tr { th { "Device" } th { "Maker" } th { "Address" } th { "First seen" } th { "Last seen" } } }
                tbody {
                    for d in devices {
                        tr { key: "{d.mac}",
                            td { {d.name.clone().unwrap_or_else(|| "Unknown".into())} }
                            td { class: "muted", title: "{d.mac}", {d.vendor.clone().unwrap_or_else(|| d.mac.clone())} }
                            td { "{d.ip}" }
                            td { class: "muted", {hush_core::time::format_utc(d.first_seen)} }
                            td { class: if now.saturating_sub(d.last_seen) < 1200 { "status-ok" } else { "muted" },
                                {if now.saturating_sub(d.last_seen) < 1200 { "now".to_owned() } else { hush_core::time::format_utc(d.last_seen) }} }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_countries;

    #[test]
    fn country_codes() {
        assert_eq!(parse_countries("ru, CN kp ru").unwrap(), vec!["RU", "CN", "KP"]);
        assert!(parse_countries("Russia").is_err());
        assert!(parse_countries("").unwrap().is_empty());
    }
}
