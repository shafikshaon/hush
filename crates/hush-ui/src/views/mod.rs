//! Windows and pages.

use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
use dioxus::prelude::*;

use crate::store::{Store, store};

mod about;
mod alert_window;
pub(crate) mod alerts;
mod blocklists;
pub mod control_center;
mod dns;
mod live;
pub(crate) mod menu;
pub mod monitor;
mod network;
mod profiles;
pub(crate) mod reports;
pub(crate) mod rules;
mod search;
mod security;
mod settings;
#[cfg(target_os = "macos")]
mod setup_page;
mod threats;
mod time;
pub(crate) mod why;

pub(crate) const CSS: &str = include_str!("style.css");

/// Seconds since 1970.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Seconds east of UTC for local time, read once.
pub(crate) fn utc_offset() -> i64 {
    static OFFSET: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *OFFSET.get_or_init(|| {
        let out = std::process::Command::new("/bin/date").arg("+%z").output().ok();
        let t = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default();
        let (sign, d) = match t.as_bytes().first() {
            Some(b'-') => (-1, &t[1..]),
            Some(b'+') => (1, &t[1..]),
            _ => return 0,
        };
        if d.len() != 4 {
            return 0;
        }
        sign * (d[..2].parse::<i64>().unwrap_or(0) * 3600 + d[2..].parse::<i64>().unwrap_or(0) * 60)
    })
}

/// "14:05" in local time.
pub(crate) fn local_clock(ts: u64) -> String {
    let t = i64::try_from(ts).unwrap_or(0) + utc_offset();
    let m = t.rem_euclid(86_400) / 60;
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// Starts or stops a temporary mode: snooze or learning for `minutes` (0 stops).
pub(crate) fn set_temporary(s: &Store, learning: bool, minutes: u64, menu: menu::Menu) {
    let s = s.clone();
    spawn(async move {
        let until = (minutes > 0).then(|| now() + minutes * 60);
        let r = network::update_settings(&s, move |st| if learning { st.learning_until = until } else { st.snooze_until = until }).await;
        match (r, until) {
            (Err(e), _) => menu.toast(e),
            (Ok(()), Some(t)) => menu.toast(format!("{} until {}", if learning { "Learning" } else { "Snoozed" }, local_clock(t))),
            (Ok(()), None) => menu.toast(format!("{} stopped", if learning { "Learning" } else { "Snooze" })),
        }
    });
}

/// A rule in a few words: "Deny Safari → example.com".
pub(crate) fn rules_text(r: &hush_core::RuleRecord) -> String {
    format!("{:?} {} → {}", r.rule.action, rules::describe_process(&r.rule.process, &[]), rules::describe_remote(&r.rule.remote))
}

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
        .with_custom_event_handler(|event, _| on_event(event))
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
    /// Snooze (false) or learn (true) for minutes; 0 stops.
    Temporary(bool, u64),
    /// Quit the app (protection continues: the service and extension keep running).
    Quit,
    /// A `hush://` link (Shortcuts, Focus automations).
    Link(crate::urlcmd::UrlAction),
}

thread_local! {
    static COMMANDS: std::cell::RefCell<Option<tokio::sync::mpsc::UnboundedSender<Command>>> = const { std::cell::RefCell::new(None) };
    /// Commands sent before the main window was ready (a link that launched the app).
    static EARLY: std::cell::RefCell<Vec<Command>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Sends a command to the main window.
pub(crate) fn command(c: Command) {
    COMMANDS.with(|x| match x.borrow().as_ref() {
        Some(tx) => {
            let _ = tx.send(c);
        }
        None => EARLY.with(|e| e.borrow_mut().push(c)),
    });
}

/// Handles `hush://` links opened while Hush runs or that launched it.
fn on_event<T>(event: &dioxus::desktop::tao::event::Event<'_, T>) {
    if let dioxus::desktop::tao::event::Event::Opened { urls } = event {
        for url in urls {
            match crate::urlcmd::parse(url.as_str()) {
                Ok(action) => command(Command::Link(action)),
                Err(e) => tracing::warn!(%url, %e, "ignored link"),
            }
        }
    }
}

/// Carries out a link.
async fn follow_link(s: &Store, action: crate::urlcmd::UrlAction, mut page: Signal<Page>, menu: menu::Menu) -> Result<(), String> {
    use crate::urlcmd::UrlAction;
    use hush_ipc::{Request, Response};
    let check = |r: Response| match r {
        Response::Error(e) => Err(e),
        _ => Ok(()),
    };
    match action {
        UrlAction::Mode(m) => check(s.call(Request::SetMode(m)).await),
        UrlAction::Profile(None) => check(s.call(Request::SetProfile(None)).await),
        UrlAction::Profile(Some(name)) => {
            let Response::Profiles(list) = s.call(Request::ListProfiles).await else { return Err("could not read profiles".into()) };
            let p = list.iter().find(|p| p.name.eq_ignore_ascii_case(&name)).ok_or(format!("no profile named \"{name}\""))?;
            check(s.call(Request::SetProfile(Some(p.id))).await)
        }
        UrlAction::Snooze(m) => {
            set_temporary(s, false, m, menu);
            Ok(())
        }
        UrlAction::Learn(m) => {
            set_temporary(s, true, m, menu);
            Ok(())
        }
        UrlAction::Category(cat, on) => {
            let Response::Blocklists(lists) = s.call(Request::ListBlocklists).await else { return Err("could not read blocklists".into()) };
            let matching: Vec<_> = lists.into_iter().filter(|l| l.category.eq_ignore_ascii_case(&cat)).collect();
            if matching.is_empty() {
                return Err(format!("no blocklist category \"{cat}\""));
            }
            for mut l in matching {
                l.enabled = on;
                check(s.call(Request::PutBlocklist(l)).await)?;
            }
            if on {
                network::update_settings(s, |st| st.dns.filtering = true).await?;
            }
            Ok(())
        }
        UrlAction::Lockdown(on) => {
            network::update_settings(s, |st| st.lockdown = on).await?;
            menu.toast(if on { "Lockdown on" } else { "Lockdown off" });
            Ok(())
        }
        UrlAction::Open(name) => {
            let p = match name.as_str() {
                "monitor" => Page::Monitor,
                "alerts" => Page::Alerts,
                "rules" => Page::Rules,
                "blocklists" => Page::Blocklists,
                "dns" => Page::Dns,
                "network" => Page::Network,
                "report" | "reports" => Page::Reports,
                "threats" => Page::Threats,
                "time" => Page::Time,
                "profiles" => Page::Profiles,
                "settings" => Page::Settings,
                "about" => Page::About,
                _ => Page::Security,
            };
            page.set(p);
            show_main_window();
            Ok(())
        }
    }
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

/// Protection pieces watched for tamper alerts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Protection {
    filter: Option<bool>,
    proxy: Option<bool>,
    service: Option<bool>,
}

impl Protection {
    /// What was on before and is off now.
    pub(crate) fn lost(&self, now: &Protection) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.filter == Some(true) && now.filter == Some(false) {
            out.push("Hush's firewall");
        }
        if self.proxy == Some(true) && now.proxy == Some(false) {
            out.push("DNS protection");
        }
        if self.service == Some(true) && now.service == Some(false) {
            out.push("Hush's background service");
        }
        out
    }
}

/// Whether DNS protection is working: None when it is not wanted.
async fn read_proxy_state(s: &Store) -> Option<bool> {
    let hush_ipc::Response::Settings(st) = s.call(hush_ipc::Request::GetSettings).await else { return None };
    if !st.dns.needs_proxy() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = std::sync::mpsc::channel();
        crate::setup::dns_proxy_enabled(tx);
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if let Ok(crate::setup::SetupEvent::DnsProxy(on)) = rx.try_recv() {
                return Some(on);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::Protection;

    #[test]
    fn tamper_detection_reports_only_losses() {
        let on = Protection { filter: Some(true), proxy: Some(true), service: Some(true) };
        let off = Protection { filter: Some(false), proxy: Some(false), service: Some(false) };
        assert_eq!(on.lost(&off).len(), 3);
        assert!(off.lost(&on).is_empty(), "turning on is not tampering");
        let unknown = Protection { filter: None, proxy: None, service: Some(true) };
        assert!(on.lost(&unknown).is_empty(), "not knowing is not losing");
    }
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

/// A search a page should start with (set by Search everything).
#[derive(Clone, Copy)]
pub(crate) struct Prefill(pub Signal<Option<(Page, String)>>);

/// Takes the prefilled search for `page`, if any.
pub(crate) fn take_prefill(page: Page) -> Option<String> {
    let mut p = try_consume_context::<Prefill>()?.0;
    let (target, text) = p.peek().clone()?;
    (target == page).then(|| {
        p.set(None);
        text
    })
}

/// The short sidebar, shared with Settings.
#[derive(Clone, Copy)]
pub(crate) struct SimpleView(pub Signal<bool>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Page {
    Security,
    Monitor,
    Alerts,
    Rules,
    Blocklists,
    Dns,
    Profiles,
    Settings,
    Network,
    Reports,
    Threats,
    Time,
    Setup,
    About,
    Search,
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
    // Notifications for notices from the service.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                crate::notify::request_permission();
                let mut prefs = hush_core::Notifications::default();
                let mut last_prefs = 0u64;
                loop {
                    let notices = std::mem::take(&mut s.data().notices);
                    if !notices.is_empty() {
                        let version = s.data().rules_version;
                        if version != last_prefs {
                            if let hush_ipc::Response::Settings(st) = s.call(hush_ipc::Request::GetSettings).await {
                                prefs = st.notifications.clone();
                            }
                            last_prefs = version;
                        }
                    }
                    for (i, n) in notices.into_iter().enumerate().take(5) {
                        let reputation = match &n {
                            hush_ipc::Notice::FirstConnection { app, .. } => {
                                let (path, signed) = (app.path.clone(), app.code_id.is_some());
                                tokio::task::spawn_blocking(move || crate::notify::assess(&path, signed)).await.ok()
                            }
                            hush_ipc::Notice::StartupItem(item) => {
                                let program = item.program.split(' ').next().unwrap_or("").to_owned();
                                tokio::task::spawn_blocking(move || crate::notify::assess(&program, true)).await.ok()
                            }
                            _ => None,
                        };
                        if let Some((title, body)) = crate::notify::text(&n, &prefs, reputation.as_deref()) {
                            crate::notify::post(&format!("hush-{}-{i}", title.len()), &title, &body);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                }
            }
        });
    }
    // Daily self-check: notify only about problems that are new since the last one.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                loop {
                    let prefs = crate::prefs::load();
                    let wanted =
                        matches!(s.call(hush_ipc::Request::GetSettings).await, hush_ipc::Response::Settings(st) if st.notifications.tamper);
                    if now().saturating_sub(prefs.last_self_check) >= 86_400 && s.data().connected {
                        let problems = security::self_check(&s).await;
                        let new = security::regressions(&prefs.self_check_problems, &problems);
                        if wanted && prefs.last_self_check != 0 && !new.is_empty() {
                            crate::notify::post("hush-selfcheck", &format!("Self-check: {} new problem(s)", new.len()), &new.join(" · "));
                        }
                        let mut p = crate::prefs::load();
                        p.last_self_check = now();
                        p.self_check_problems = problems;
                        crate::prefs::save(&p);
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
                }
            }
        });
    }
    // Weekly privacy report notification.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                    let mut prefs = crate::prefs::load();
                    let t = now();
                    if t.saturating_sub(prefs.last_weekly_report) < 7 * 86_400 || !s.data().connected {
                        continue;
                    }
                    let wanted = matches!(s.call(hush_ipc::Request::GetSettings).await, hush_ipc::Response::Settings(st) if st.notifications.weekly_report);
                    if prefs.last_weekly_report == 0 {
                        // First run: start counting from now, report next week.
                        prefs.last_weekly_report = t;
                        crate::prefs::save(&prefs);
                        continue;
                    }
                    if wanted && let hush_ipc::Response::AppReport(rows) = s.call(hush_ipc::Request::AppReport(t - 7 * 86_400)).await {
                        crate::notify::post("hush-weekly", "Your weekly privacy report", &reports::weekly_summary(&rows));
                    }
                    prefs.last_weekly_report = t;
                    crate::prefs::save(&prefs);
                }
            }
        });
    }
    // Away mode: tell the service when the screen locks or unlocks.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let mut last = None;
                loop {
                    let locked = tokio::task::spawn_blocking(crate::notify::screen_locked).await.ok().flatten();
                    if let Some(l) = locked
                        && locked != last
                        && s.data().connected
                        && !matches!(s.call(hush_ipc::Request::SetLocked(l)).await, hush_ipc::Response::Error(_))
                    {
                        last = locked;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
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
    why::provide();
    use_context_provider(|| Prefill(Signal::new(None)));
    let simple = use_context_provider(|| SimpleView(Signal::new(crate::prefs::load().simple_view)));
    let mut more = use_signal(|| false);
    let mut query = use_signal(String::new);
    let filter = use_context_provider(|| FilterState(Signal::new(None)));
    // Firewall state, and tamper alerts: protection that was on and went off.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let mut was = Protection::default();
                loop {
                    let on = read_filter_state().await;
                    if on.is_some() && *filter.0.peek() != on {
                        let mut sig = filter.0;
                        sig.set(on);
                    }
                    let now = Protection { filter: on, proxy: read_proxy_state(&s).await, service: Some(s.data().connected) };
                    let tamper = match s.call(hush_ipc::Request::GetSettings).await {
                        hush_ipc::Response::Settings(st) => st.notifications.tamper,
                        _ => true,
                    };
                    if tamper {
                        for what in was.lost(&now) {
                            let (title, body) = crate::notify::tamper_text(what);
                            crate::notify::post(&format!("hush-tamper-{what}"), &title, &body);
                        }
                    }
                    was = now;
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            }
        });
    }
    let mut page = use_signal(|| Page::Security);
    // Commands from the menu bar menu.
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                for c in EARLY.with(|e| std::mem::take(&mut *e.borrow_mut())) {
                    let _ = tx.send(c);
                }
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
                        Command::Temporary(learning, minutes) => set_temporary(&s, learning, minutes, menu),
                        Command::Link(action) => {
                            let label = format!("{action:?}");
                            match follow_link(&s, action, page, menu).await {
                                Ok(()) => tracing::info!(%label, "followed link"),
                                Err(e) => menu.toast(format!("Link failed: {e}")),
                            }
                        }
                        Command::Quit => std::process::exit(0),
                    }
                }
            }
        });
    }
    let guard = s.data().status.as_ref().map(|st| st.guard.clone()).unwrap_or_default();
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
                input { r#type: "search", class: "side-search", placeholder: "Search everything", value: "{query}",
                    oninput: move |e| { let v = e.value(); let empty = v.trim().is_empty(); query.set(v); if !empty { page.set(Page::Search); } } }
                {nav(Page::Security, if (simple.0)() { "Overview" } else { "Security Checkup" }, 0)}
                {nav(Page::Alerts, "Alerts & Review", pending)}
                {nav(Page::Monitor, "Network Monitor", 0)}
                {nav(Page::Network, "Network", 0)}
                if !(simple.0)() || more() {
                    {nav(Page::Rules, "Rules", 0)}
                    {nav(Page::Blocklists, "Blocklists", 0)}
                    {nav(Page::Dns, "DNS Protection", 0)}
                    {nav(Page::Threats, "Threat Watch", 0)}
                    {nav(Page::Time, "Time", 0)}
                    {nav(Page::Reports, "Privacy Report", 0)}
                    {nav(Page::Profiles, "Profiles", 0)}
                }
                {nav(Page::Settings, "Settings", 0)}
                if !(simple.0)() || more() || setup_needed { {nav(Page::Setup, "Setup", usize::from(setup_needed))} }
                if !(simple.0)() || more() || outdated { {nav(Page::About, "About Hush", usize::from(outdated))} }
                if (simple.0)() {
                    button { class: "nav more", onclick: move |_| more.set(!more()), if more() { "Less ▴" } else { "More ▾" } }
                }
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
                if let Some(t) = guard.snooze_until.filter(|t| *t > now()) {
                    div { class: "banner row",
                        span { class: "grow", {format!("Snoozed until {}: everything not blocked by a rule or list is allowed.", local_clock(t))} }
                        button { class: "btn", onclick: { let s = s.clone(); move |_| set_temporary(&s, false, 0, menu) }, "Resume protection" }
                    }
                }
                if let Some(t) = guard.learning_until.filter(|t| *t > now()) {
                    div { class: "banner row",
                        span { class: "grow", {format!("Learning until {}: connections are allowed and recorded for review.", local_clock(t))} }
                        button { class: "btn", onclick: { let s = s.clone(); move |_| set_temporary(&s, true, 0, menu) }, "Stop learning" }
                    }
                }
                if guard.intercepted {
                    div { class: "banner bad row",
                        span { class: "grow", b { "This network intercepts encrypted traffic. " } "Well-known sites failed certificate checks: someone may be reading your HTTPS connections. Use your VPN or another network." }
                    }
                }
                if guard.captive {
                    div { class: "banner row", span { class: "grow", "A Wi-Fi sign-in page is open on this network. Sign in to reach the internet; Hush checks again every 30 seconds." } }
                }
                if guard.metered {
                    div { class: "banner row",
                        span { class: "grow", "Metered network: background downloads (updates, iCloud, backups, cloud sync) are paused." }
                        button { class: "btn", onclick: move |_| page.set(Page::Network), "Details" }
                    }
                }
                if guard.lockdown {
                    div { class: "banner bad row",
                        span { class: "grow", b { "Lockdown is on. " } "Only the local network, your VPN and macOS's own services can connect." }
                        button { class: "btn", onclick: move |_| command(Command::Link(crate::urlcmd::UrlAction::Lockdown(false))), "End lockdown" }
                    }
                }
                if !guard.schedules.is_empty() && page() != Page::Time {
                    div { class: "banner row",
                        span { class: "grow", {format!("Schedule active: {}.", guard.schedules.join(", "))} }
                        button { class: "btn", onclick: move |_| page.set(Page::Time), "Details" }
                    }
                }
                if guard.kill_switch_active && page() != Page::Network {
                    div { class: "banner bad row",
                        span { class: "grow", "Kill switch: the internet is blocked until a VPN connects." }
                        button { class: "btn", onclick: move |_| page.set(Page::Network), "Details" }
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
                    Page::Network => rsx! { network::Network {} },
                    Page::Reports => rsx! { reports::Reports {} },
                    Page::Threats => rsx! { threats::Threats {} },
                    Page::Time => rsx! { time::Time {} },
                    Page::Search => rsx! { search::Search { query: query() } },
                    Page::Profiles => rsx! { profiles::Profiles {} },
                    Page::Settings => rsx! { settings::Settings {} },
                    Page::Setup => setup_view(),
                    Page::About => rsx! { about::About {} },
                }
            }
        }
        why::WhyDialog {}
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
