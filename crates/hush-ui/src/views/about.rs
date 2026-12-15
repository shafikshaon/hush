//! About Hush: versions of every component, what changed, where data lives,
//! and credits for the data Hush uses.

use dioxus::prelude::*;
use hush_core::product::{self, BuildInfo};

use super::menu::use_menu;
use super::use_store;

const ICON: &[u8] = include_bytes!("../../assets/icon_128.png");

/// What changed, newest first.
pub const CHANGES: &[(&str, &[&str])] = &[
    (
        "0.6.0",
        &[
            "Daily self-check that notifies only when something gets worse; simple view; search everything; export the logs as CSV or JSON",
            "Network checks: sign-in pages (the kill switch steps aside until you are online) and HTTPS interception warnings",
            "Metered networks: background downloads pause on your iPhone hotspot or networks you mark",
            "Threat-intelligence blocklist (HaGeZi TIF); Hush's own service is never filtered",
        ],
    ),
    (
        "0.5.0",
        &[
            "Threat Watch: fake-site (lookalike) blocking, startup item monitor, programs open to the network with scan blocking, camera/microphone/screen log",
            "Time: Lockdown, daily time budgets, schedules (sites, categories, or everything except chosen apps)",
            "Block one app's trackers; summary of what connected while you were away",
            "Device list on the Network page with new-device alerts",
        ],
    ),
    (
        "0.4.0",
        &[
            "Fewer stalls: smart alerts, one alert per page load, snooze, learning mode, and an exact per-tab browser helper",
            "Network page: VPN kill switch, trusted Wi-Fi with per-network profiles, Away mode, country blocking, data limits and upload warnings",
            "Notifications: new apps (with signature check), uploads, data limits, blocked sites, untrusted Wi-Fi, protection switched off, weekly report",
            "Privacy Report with tracker scores per app; leak test in the Security Checkup; why-was-this-blocked explanations",
            "Undo for rule changes and automatic daily backups; quiet macOS services; newly registered domain lists",
            "Encrypted database (SQLCipher, key in the System keychain); live activity in the menu bar; hush:// links for Shortcuts and Focus",
        ],
    ),
    (
        "0.3.1",
        &[
            "Red banner whenever macOS has the firewall switched off, with a Turn on button; Security Checkup checks the real filter state",
            "Turning the firewall off in Setup asks for confirmation",
            "\"Turn on all protections\" applies every change at once (some were lost before) and turns on the malware and phishing lists",
            "A finished blocklist download no longer overwrites list changes made meanwhile",
            "Use Alert mode button in the Security Checkup",
        ],
    ),
    (
        "0.3.0",
        &[
            "About page, version display, and a warning when the background service runs an older build",
            "Right-click menus on connections, rules, DNS lookups, alerts and blocklists",
            "Menu bar menu: open Hush, switch mode, Security Checkup, About, Quit",
        ],
    ),
    (
        "0.2.0",
        &[
            "Security Checkup: firewall, encrypted DNS, FileVault, macOS firewall, VPN tunnel, with one-click fixes",
            "Block unencrypted connections (HTTP, FTP, Telnet, POP3, IMAP); trusted network apps such as Cloudflare WARP",
            "DNS Protection: category filtering, your own domains, SafeSearch, YouTube Restricted Mode, bypass and rebinding protection, 24 h analytics",
            "Review by site visit: allow or deny all of a page's domains at once",
        ],
    ),
    ("0.1.0", &["Per-app firewall with alerts, rules, profiles, blocklists, network monitor and encrypted DNS"]),
];

/// Data sources Hush ships with or downloads, and their terms.
const CREDITS: &[(&str, &str)] = &[
    ("IP geolocation", "DB-IP Lite (CC BY 4.0)"),
    ("World map", "Natural Earth (public domain)"),
    (
        "Blocklists",
        "Spamhaus DROP (Spamhaus terms), StevenBlack hosts (MIT), AdGuard DNS filter (GPL-3.0, downloaded, not bundled), Phishing Army (see phishing.army for terms)",
    ),
    (
        "Software",
        "Rust, Dioxus, tokio, rustls, quinn, h2, SQLite and about 400 other open-source crates (MIT, Apache-2.0, BSD, ISC, Unicode-3.0)",
    ),
];

/// Parses `systemextensionsctl list` for the active Hush extension.
pub fn parse_extension_build(text: &str) -> Option<BuildInfo> {
    let line = text.lines().find(|l| l.contains(product::EXTENSION_ID) && l.contains("[activated enabled]"))?;
    let inner = line.split(&format!("{} (", product::EXTENSION_ID)).nth(1)?.split(')').next()?;
    let (version, build) = inner.split_once('/')?;
    Some(BuildInfo { version: version.into(), build: build.into() })
}

fn extension_build() -> Option<BuildInfo> {
    let out = std::process::Command::new("/usr/bin/systemextensionsctl").arg("list").output().ok()?;
    parse_extension_build(&String::from_utf8_lossy(&out.stdout))
}

fn macos_version() -> String {
    let get = |arg| {
        std::process::Command::new("/usr/bin/sw_vers")
            .arg(arg)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    format!("macOS {} ({})", get("-productVersion"), get("-buildVersion"))
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// Whether the service needs a restart to run this app's build.
pub fn service_outdated(app: &BuildInfo, service_build: &str) -> bool {
    app.build != "dev" && service_build != app.build
}

#[component]
pub fn About() -> Element {
    let s = use_store();
    let menu = use_menu();
    let app = product::running_build().clone();
    let mut ext = use_signal(|| None::<BuildInfo>);
    let mut os = use_signal(String::new);
    use_future(move || async move {
        if let Ok((e, o)) = tokio::task::spawn_blocking(|| (extension_build(), macos_version())).await {
            ext.set(e);
            os.set(o);
        }
    });
    let (connected, service) = {
        let d = s.data();
        (d.connected, d.status.as_ref().map(|st| (st.version.clone(), st.build.clone(), st.started)))
    };
    let icon = use_hook(|| format!("data:image/png;base64,{}", base64(ICON)));
    let restart = move |_| match crate::setup::restart_daemon_with_admin() {
        Ok(()) => menu.toast("Background service restarted"),
        Err(e) => menu.toast(format!("Restart failed: {e}")),
    };
    let row = |name: &'static str, info: Option<BuildInfo>, ok: bool, note: String| {
        rsx! {
            tr {
                td { b { "{name}" } }
                td { {info.as_ref().map(BuildInfo::display).unwrap_or_else(|| "—".into())} }
                td { class: if ok { "status-ok" } else { "status-warn" }, "{note}" }
            }
        }
    };
    let service_info = service
        .as_ref()
        .map(|(v, b, _)| BuildInfo { version: v.clone(), build: if b.is_empty() { "older than 0.3".into() } else { b.clone() } });
    let service_ok = service.as_ref().is_some_and(|(_, b, _)| !service_outdated(&app, b));
    let ext_ok = ext().as_ref().is_some_and(|e| e.same_build(&app));
    let diagnostics = {
        let app = app.clone();
        let service = service.clone();
        move || {
            format!(
                "Hush {}\nService: {}\nExtension: {}\n{}\nConnected: {}",
                app.display(),
                service.as_ref().map(|(v, b, _)| format!("{v} (build {b})")).unwrap_or_else(|| "not reachable".into()),
                ext().map(|e| e.display()).unwrap_or_else(|| "not active".into()),
                os(),
                connected
            )
        }
    };
    rsx! {
        div { class: "about-head",
            img { src: "{icon}", width: "96", height: "96" }
            div {
                h1 { style: "margin:0", "Hush" }
                div { "Version {app.version}" }
                div { class: "muted small", {format!("Build {}{}", app.build, app.built_at().map(|t| format!(" · built {t}")).unwrap_or_default())} }
                div { class: "muted small", "Per-app firewall, DNS protection and network monitor for macOS." }
            }
        }
        if !service_ok && connected {
            div { class: "banner row",
                span { class: "grow", "The background service is running an older build. Restart it to finish updating (macOS asks for your password)." }
                button { class: "btn primary", onclick: restart, "Restart service" }
            }
        }
        h2 { "Components" }
        div { class: "card",
            table {
                tbody {
                    {row("App", Some(app.clone()), true, "This window".into())}
                    {row("Background service", service_info, service_ok && connected, match (connected, service_ok) {
                        (false, _) => "Not reachable: see Setup".into(),
                        (true, false) => "Older build: restart it".into(),
                        (true, true) => format!("Up to date · running since {}", service.as_ref().map(|(_, _, t)| hush_core::time::format_utc(*t)).unwrap_or_default()),
                    })}
                    {row("Network extension", ext(), ext_ok, match ext() {
                        None => "Not active: see Setup".into(),
                        Some(_) if ext_ok => "Up to date".into(),
                        Some(_) => "Older build: macOS replaces it after the next restart of Hush".into(),
                    })}
                    {row("Command-line tool", Some(app.clone()), true, "Hush.app/Contents/Helpers/hush".into())}
                }
            }
            div { class: "row", style: "margin-top:8px",
                span { class: "grow muted small", "{os}" }
                button { class: "btn", onclick: move |_| menu.copy(&diagnostics()), "Copy diagnostics" }
                if connected && service_ok { button { class: "btn", onclick: restart, "Restart service" } }
            }
        }
        h2 { "What's new" }
        div { class: "card small",
            for (v, items) in CHANGES.iter() {
                div { key: "{v}", style: "margin-bottom:6px",
                    b { "{v}" }
                    ul { style: "margin:2px 0 0; padding-left:18px", for it in items.iter() { li { "{it}" } } }
                }
            }
        }
        h2 { "Your data" }
        div { class: "card small",
            div { "Rules, settings and history stay on this Mac, readable only by administrators, in " code { "{product::DATA_DIR}" } ". FileVault encrypts them on disk." }
            div { class: "muted", "Hush sends nothing anywhere except: DNS lookups to the resolver you choose, and blocklist and map-data downloads you enable." }
            div { class: "row", style: "margin-top:6px",
                button { class: "btn", onclick: move |_| { let _ = std::process::Command::new("/usr/bin/open").arg(product::DATA_DIR).status(); }, "Show in Finder" }
                button { class: "btn", onclick: move |_| { let _ = std::process::Command::new("/usr/bin/open").args(["-a", "Console", "/var/log/hushd.log"]).status(); }, "Open service log" }
            }
        }
        h2 { "Credits" }
        div { class: "card small",
            for (k, v) in CREDITS.iter() { div { key: "{k}", class: "row", span { class: "muted", style: "width:110px", "{k}" } span { class: "grow", "{v}" } } }
        }
        div { class: "muted small", style: "margin-top:10px", {format!("{} · team {} · for personal use", product::BUNDLE_ID, product::TEAM_ID)} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_active_extension() {
        let text = "1 extension(s)\n--- com.apple.system_extension.network_extension\nenabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n*\t*\t773VX9J2VD\txyz.shafik.hush.extension (0.2.0/202612152145)\tHush Network Filter\t[activated enabled]\n\t\t773VX9J2VD\txyz.shafik.hush.extension (0.1.0/202612091200)\tHush Network Filter\t[terminated waiting to uninstall on reboot]\n";
        assert_eq!(parse_extension_build(text), Some(BuildInfo { version: "0.2.0".into(), build: "202612152145".into() }));
        assert_eq!(parse_extension_build("0 extension(s)"), None);
    }

    #[test]
    fn spots_an_outdated_service() {
        let app = BuildInfo { version: "0.3.0".into(), build: "202612160900".into() };
        assert!(service_outdated(&app, ""), "pre-0.3 services report no build");
        assert!(service_outdated(&app, "202612152145"));
        assert!(!service_outdated(&app, "202612160900"));
        assert!(!service_outdated(&BuildInfo { version: "0.3.0".into(), build: "dev".into() }, ""), "development runs are not nagged");
    }

    #[test]
    fn encodes_base64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b""), "");
    }
}
