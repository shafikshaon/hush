//! Installation status and controls.

use std::sync::mpsc;

use dioxus::prelude::*;

use super::use_store;
use crate::setup::{self, DaemonState, SetupEvent};

/// Shows and fixes the state of the extension, filter and daemon.
#[component]
pub fn Setup() -> Element {
    let s = use_store();
    let mut log = use_signal(Vec::<String>::new);
    let mut daemon = use_signal(setup::daemon_state);
    let mut filter = use_signal(|| None::<bool>);
    let mut confirm_off = use_signal(|| false);
    let (tx, rx) = use_hook(|| {
        let (tx, rx) = mpsc::channel::<SetupEvent>();
        (tx, std::rc::Rc::new(rx))
    });
    {
        let tx = tx.clone();
        use_hook(move || setup::filter_enabled(tx));
    }
    use_future(move || {
        let rx = rx.clone();
        async move {
            loop {
                while let Ok(ev) = rx.try_recv() {
                    if let SetupEvent::Filter(on) = ev {
                        filter.set(Some(on));
                    }
                    log.write().push(format!("{ev:?}"));
                }
                daemon.set(setup::daemon_state());
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
    });
    let status = s.data().status.clone();
    let ext = status.as_ref().map(|st| st.extension);
    rsx! {
        h1 { "Setup" }
        div { class: "card row",
            div { class: "grow",
                b { "Background service (hushd)" }
                div { class: "muted small", match daemon() {
                    DaemonState::Enabled => "Running. It starts with the Mac.",
                    DaemonState::NeedsApproval => "Waiting for approval in System Settings → General → Login Items.",
                    DaemonState::NotRegistered => "Not installed.",
                    DaemonState::NotFound => "Not available: run Hush from /Applications.",
                } }
            }
            if daemon() == DaemonState::NeedsApproval {
                button { class: "btn", onclick: move |_| setup::open_login_items(), "Open Login Items" }
            }
            button { class: "btn primary",
                onclick: move |_| match setup::register_daemon() {
                    Ok(st) => daemon.set(st),
                    Err(e) => log.write().push(format!("daemon: {e}")),
                },
                "Install"
            }
        }
        if !s.data().connected && daemon() != DaemonState::NotFound {
            div { class: "card row",
                div { class: "grow small",
                    b { "Service approved but not running?" }
                    div { class: "muted", "Some macOS versions keep the service blocked even after approval. This installs it as a classic system service instead; macOS asks for your administrator password." }
                }
                button { class: "btn",
                    onclick: move |_| match setup::install_daemon_with_admin() {
                        Ok(()) => { log.write().push("daemon: installed as a system service".into()); daemon.set(setup::daemon_state()); }
                        Err(e) => log.write().push(format!("daemon: {e}")),
                    },
                    "Install with administrator password"
                }
            }
        }
        if s.data().connected {
            div { class: "card row",
                div { class: "grow small",
                    b { "Restart the background service" }
                    div { class: "muted", "Reloads the service from the installed app. Hush shows a banner when an update needs this." }
                }
                button { class: "btn",
                    onclick: move |_| match setup::restart_daemon_with_admin() {
                        Ok(()) => log.write().push("daemon: restarted".into()),
                        Err(e) => log.write().push(format!("daemon: {e}")),
                    },
                    "Restart"
                }
            }
        }
        div { class: "card row",
            div { class: "grow",
                b { "Network extension" }
                div { class: "muted small", match ext {
                    Some(hush_ipc::ExtensionState::Connected) => "Active and connected to the service.",
                    Some(hush_ipc::ExtensionState::Disconnected) => "Not connected. Install it, then allow it in System Settings.",
                    None => "Unknown until the service is running.",
                } }
            }
            button { class: "btn", onclick: move |_| setup::open_extension_settings(), "Open Settings" }
            button { class: "btn primary", onclick: { let tx = tx.clone(); move |_| setup::activate_extension(tx.clone()) }, "Install" }
        }
        div { class: "card row",
            div { class: "grow",
                b { "Content filter" }
                div { class: "muted small", match filter() {
                    Some(true) => "On: Hush sees every connection.",
                    Some(false) => "Off.",
                    None => "Checking…",
                } }
            }
            if confirm_off() {
                span { class: "small status-bad", "Connections will not be checked. Sure?" }
                button { class: "btn", onclick: move |_| confirm_off.set(false), "Cancel" }
                button { class: "btn deny", onclick: { let tx = tx.clone(); move |_| { confirm_off.set(false); setup::set_filter_enabled(false, tx.clone()); } }, "Turn off firewall" }
            } else {
                button { class: "btn", onclick: move |_| confirm_off.set(true), "Turn off" }
            }
            button { class: "btn primary", onclick: { let tx = tx.clone(); move |_| setup::set_filter_enabled(true, tx.clone()) }, "Turn on" }
        }
        h2 { "Activity" }
        div { class: "card small",
            for line in log().iter().rev() { div { class: "muted", "{line}" } }
        }
    }
}
