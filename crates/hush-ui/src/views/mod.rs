//! Windows and pages.

use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
use dioxus::prelude::*;

use crate::store::{Store, store};

mod about;
mod alert_window;
mod alerts;
mod blocklists;
pub mod control_center;
mod dns;
mod live;
pub(crate) mod menu;
pub mod monitor;
mod profiles;
pub(crate) mod rules;
mod security;
mod settings;
#[cfg(target_os = "macos")]
mod setup_page;

pub(crate) const CSS: &str = include_str!("style.css");

/// Opens the main window and runs the app.
pub fn launch() {
    let cfg = Config::new()
        .with_window(
            WindowBuilder::new()
                .with_title("Hush")
                .with_inner_size(LogicalSize::new(1240.0, 800.0))
                .with_min_inner_size(LogicalSize::new(900.0, 560.0)),
        )
        .with_custom_head(format!("<meta charset=\"utf-8\"><style>{CSS}</style>"))
        .with_disable_context_menu(true)
        // Hush keeps running in the menu bar when the window is closed.
        .with_close_behaviour(WindowCloseBehaviour::WindowHides);
    dioxus::LaunchBuilder::desktop().with_cfg(cfg).launch(App);
}

thread_local! {
    static MAIN: std::cell::RefCell<Option<std::rc::Weak<dioxus::desktop::DesktopService>>> = const { std::cell::RefCell::new(None) };
}

/// Brings the main window to the front.
pub fn show_main_window() {
    if let Some(ctx) = MAIN.with(|m| m.borrow().as_ref().and_then(std::rc::Weak::upgrade)) {
        ctx.window.set_visible(true);
        ctx.window.set_focus();
    }
}

/// Re-renders the calling component whenever the store changes.
pub fn use_store() -> Store {
    let s = use_hook(store);
    let mut version = use_signal(|| 0u64);
    let watched = s.clone();
    use_future(move || {
        let s = watched.clone();
        async move {
            let mut rx = s.watch();
            while rx.changed().await.is_ok() {
                let v = *rx.borrow();
                version.set(v);
            }
        }
    });
    let _ = version();
    s
}

/// Commands from outside the main window (the menu bar menu).
pub(crate) enum Command {
    /// Bring the main window forward on a page.
    Show(Page),
    /// Switch the filter mode.
    Mode(hush_core::FilterMode),
    /// Quit the app (protection continues: the service and extension keep running).
    Quit,
}

thread_local! {
    static COMMANDS: std::cell::RefCell<Option<tokio::sync::mpsc::UnboundedSender<Command>>> = const { std::cell::RefCell::new(None) };
}

/// Sends a command to the main window.
pub(crate) fn command(c: Command) {
    COMMANDS.with(|x| {
        if let Some(tx) = x.borrow().as_ref() {
            let _ = tx.send(c);
        }
    });
}

/// Whether macOS has Hush's content filter switched on (None until known).
#[derive(Clone, Copy)]
pub(crate) struct FilterState(pub Signal<Option<bool>>);

/// Reads the content filter's state from macOS.
#[cfg(target_os = "macos")]
pub(crate) async fn read_filter_state() -> Option<bool> {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::setup::filter_enabled(tx);
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Ok(crate::setup::SetupEvent::Filter(on)) = rx.try_recv() {
            return Some(on);
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub(crate) async fn read_filter_state() -> Option<bool> {
    Some(true)
}

/// Turns the content filter on and re-reads its state.
pub(crate) fn turn_filter_on(state: FilterState, menu: menu::Menu) {
    #[cfg(target_os = "macos")]
    {
        let (tx, _rx) = std::sync::mpsc::channel();
        crate::setup::set_filter_enabled(true, tx);
    }
    spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let on = read_filter_state().await;
        let mut sig = state.0;
        sig.set(on);
        if on == Some(true) {
            menu.toast("Firewall turned on");
        } else {
            menu.toast("macOS did not turn the firewall on: see Setup");
        }
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Security,
    Monitor,
    Alerts,
    Rules,
    Blocklists,
    Dns,
    Profiles,
    Settings,
    Setup,
    About,
}

/// Work that runs for the life of the app: sounds, alert windows, network changes.
fn use_background() {
    let s = use_hook(store);
    // Sounds requested by the daemon.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                loop {
                    let sounds = std::mem::take(&mut s.data().sounds);
                    for (tone, bytes) in sounds.into_iter().take(3) {
                        crate::tones::play(tone, bytes);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
            }
        });
    }
    // Keep the system DNS proxy in line with the DNS protection settings,
    // whichever way they were changed (this app, the CLI, a restored backup).
    #[cfg(target_os = "macos")]
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let mut last: Option<bool> = None;
                loop {
                    if let hush_ipc::Response::Settings(st) = s.call(hush_ipc::Request::GetSettings).await {
                        let want = st.dns.needs_proxy();
                        if last != Some(want) {
                            let (tx, _rx) = std::sync::mpsc::channel();
                            crate::setup::set_dns_proxy_enabled(want, tx);
                            last = Some(want);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            }
        });
    }
    // Network changes, for automatic profile switching.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let mut last = None;
                loop {
                    let info = tokio::task::spawn_blocking(crate::netwatch::current).await.ok();
                    if info.is_some() && info != last {
                        if let Some(i) = info.clone() {
                            let _ = s.call(hush_ipc::Request::NetworkChanged(i)).await;
                        }
                        last = info;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                }
            }
        });
    }
}

#[component]
fn App() -> Element {
    let s = use_store();
    use_hook(|| MAIN.with(|m| *m.borrow_mut() = Some(std::rc::Rc::downgrade(&dioxus::desktop::window()))));
    control_center::use_tray();
    use_background();
    use_hook(|| crate::prefs::apply_dock(crate::prefs::load().show_in_dock));
    // Apple recommends requesting activation at every launch, so an updated
    // extension inside a new app version replaces the old one.
    #[cfg(target_os = "macos")]
    use_hook(|| {
        let (tx, _rx) = std::sync::mpsc::channel();
        crate::setup::activate_extension(tx.clone());
        crate::setup::refresh_configurations(tx);
    });
    let menu = menu::provide();
    let filter = use_context_provider(|| FilterState(Signal::new(None)));
    use_future(move || async move {
        loop {
            let on = read_filter_state().await;
            if on.is_some() && *filter.0.peek() != on {
                let mut sig = filter.0;
                sig.set(on);
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let mut page = use_signal(|| Page::Security);
    // Commands from the menu bar menu.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                COMMANDS.with(|x| *x.borrow_mut() = Some(tx));
                while let Some(c) = rx.recv().await {
                    match c {
                        Command::Show(p) => {
                            page.set(p);
                            show_main_window();
                        }
                        Command::Mode(m) => {
                            if let hush_ipc::Response::Error(e) = s.call(hush_ipc::Request::SetMode(m)).await {
                                menu.toast(e);
                            }
                        }
                        Command::Quit => std::process::exit(0),
                    }
                }
            }
        });
    }
    let (connected, error, pending, ext, mode, service_build) = {
        let d = s.data();
        (
            d.connected,
            d.error.clone(),
            d.alerts.values().filter(|a| a.pending).count(),
            d.status.as_ref().map(|st| st.extension),
            d.status.as_ref().map(|st| st.mode),
            d.status.as_ref().map(|st| st.build.clone()),
        )
    };
    control_center::sync_tray_mode(mode);
    let app_build = hush_core::product::running_build();
    let outdated = connected && service_build.as_deref().is_some_and(|b| about::service_outdated(app_build, b));
    // Waiting connections open the alert window.
    use_effect(move || {
        if pending > 0 {
            alert_window::open();
        }
    });
    let nav = |p: Page, label: &'static str, badge: usize| {
        rsx! {
            button {
                class: if page() == p { "nav active" } else { "nav" },
                onclick: move |_| page.set(p),
                span { class: "grow", "{label}" }
                if badge > 0 { span { class: "badge", "{badge}" } }
            }
        }
    };
    let setup_needed = !connected || ext != Some(hush_ipc::ExtensionState::Connected);
    rsx! {
        div { class: "shell",
            nav { class: "sidebar",
                div { class: "brand", "Hush" }
                {nav(Page::Security, "Security Checkup", 0)}
                {nav(Page::Monitor, "Network Monitor", 0)}
                {nav(Page::Alerts, "Alerts & Review", pending)}
                {nav(Page::Rules, "Rules", 0)}
                {nav(Page::Blocklists, "Blocklists", 0)}
                {nav(Page::Dns, "DNS Protection", 0)}
                {nav(Page::Profiles, "Profiles", 0)}
                {nav(Page::Settings, "Settings", 0)}
                {nav(Page::Setup, "Setup", usize::from(setup_needed))}
                {nav(Page::About, "About Hush", usize::from(outdated))}
                div { class: if connected { "conn ok" } else { "conn bad" },
                    if connected { "Connected" } else { "Not connected" }
                }
                div { class: "version", title: "About Hush", onclick: move |_| page.set(Page::About),
                    {format!("Version {} · build {}", app_build.version, app_build.build)}
                }
            }
            main { class: "content",
                if let (false, Some(e)) = (connected, error.as_ref()) {
                    div { class: "banner", "The Hush service is not reachable ({e}). See Setup." }
                }
                if (filter.0)() == Some(false) {
                    div { class: "banner bad row",
                        span { class: "grow", b { "Firewall is off. " } "macOS has Hush's content filter switched off, so connections are not checked against your rules (DNS protection still works)." }
                        button { class: "btn primary", onclick: move |_| turn_filter_on(filter, menu), "Turn on" }
                    }
                }
                if outdated && page() != Page::About {
                    div { class: "banner row",
                        span { class: "grow", {format!("Hush {} is installed, but the background service is still running an older build. Restart it to finish updating.", app_build.version)} }
                        button { class: "btn primary", onclick: move |_| match crate::setup::restart_daemon_with_admin() {
                            Ok(()) => menu.toast("Background service restarted"),
                            Err(e) => menu.toast(format!("Restart failed: {e}")),
                        }, "Restart service" }
                    }
                }
                match page() {
                    Page::Security => rsx! { security::Security {} },
                    Page::Monitor => rsx! { monitor::Monitor {} },
                    Page::Alerts => rsx! { alerts::Alerts {} },
                    Page::Rules => rsx! { rules::Rules {} },
                    Page::Blocklists => rsx! { blocklists::Blocklists {} },
                    Page::Dns => rsx! { dns::Dns {} },
                    Page::Profiles => rsx! { profiles::Profiles {} },
                    Page::Settings => rsx! { settings::Settings {} },
                    Page::Setup => setup_view(),
                    Page::About => rsx! { about::About {} },
                }
            }
        }
        menu::MenuLayer {}
    }
}

#[cfg(target_os = "macos")]
fn setup_view() -> Element {
    rsx! { setup_page::Setup {} }
}

#[cfg(not(target_os = "macos"))]
fn setup_view() -> Element {
    rsx! { p { "Setup is only available on macOS." } }
}
