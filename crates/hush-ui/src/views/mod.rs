//! Windows and pages.

use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
use dioxus::prelude::*;

use crate::store::{Store, store};

mod alerts;
mod live;
#[cfg(target_os = "macos")]
mod setup_page;

const CSS: &str = include_str!("style.css");

/// Opens the main window and runs the app.
pub fn launch() {
    let cfg = Config::new()
        .with_window(
            WindowBuilder::new()
                .with_title("Hush")
                .with_inner_size(LogicalSize::new(1180.0, 760.0))
                .with_min_inner_size(LogicalSize::new(820.0, 520.0)),
        )
        .with_custom_head(format!("<meta charset=\"utf-8\"><style>{CSS}</style>"))
        .with_disable_context_menu(true);
    dioxus::LaunchBuilder::desktop().with_cfg(cfg).launch(App);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Live,
    Alerts,
    Setup,
}

#[component]
fn App() -> Element {
    let s = use_store();
    let mut page = use_signal(|| Page::Live);
    let (connected, error, pending) = {
        let d = s.data();
        (d.connected, d.error.clone(), d.alerts.values().filter(|a| a.pending).count())
    };
    let nav = |p: Page, label: &'static str, badge: usize| {
        rsx! {
            button {
                class: if page() == p { "nav active" } else { "nav" },
                onclick: move |_| page.set(p),
                "{label}"
                if badge > 0 { span { class: "badge", "{badge}" } }
            }
        }
    };
    rsx! {
        div { class: "shell",
            nav { class: "sidebar",
                div { class: "brand", "Hush" }
                {nav(Page::Live, "Live", 0)}
                {nav(Page::Alerts, "Alerts", pending)}
                {nav(Page::Setup, "Setup", 0)}
                div { class: "conn", class: if connected { "ok" } else { "bad" },
                    if connected { "Connected" } else { "Not connected" }
                }
            }
            main { class: "content",
                if let (false, Some(e)) = (connected, error.as_ref()) {
                    div { class: "banner", "{e}" }
                }
                match page() {
                    Page::Live => rsx! { live::Live {} },
                    Page::Alerts => rsx! { alerts::Alerts {} },
                    Page::Setup => setup_view(),
                }
            }
        }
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
