//! Control Center: the menu bar icon and its panel of customizable widgets.

use dioxus::desktop::tao::dpi::PhysicalPosition;
use dioxus::desktop::trayicon::{Icon, TrayIconBuilder, TrayIconEvent};
use dioxus::desktop::{Config, LogicalSize, WindowBuilder, use_tray_icon_event_handler};
use dioxus::prelude::*;
use hush_core::{Action, FilterMode};
use hush_ipc::{Request, Resolution, Response, TrafficPoint, TrafficQuery, Verdict};
use serde::{Deserialize, Serialize};

use super::live::bytes;
use super::monitor::quick_rule;
use super::use_store;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A widget kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Widget {
    /// Filter mode switch.
    Mode,
    /// Active profile.
    Profile,
    /// Connections of the last minutes, with quick allow/deny.
    Recent,
    /// Denied connections, traffic and DNS lookups.
    Insights,
    /// Traffic graph that can be scrubbed.
    Graph,
}

/// Widget size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Size {
    /// Compact.
    S,
    /// Normal.
    M,
    /// Tall.
    L,
}

/// One widget's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WidgetPref {
    /// Kind.
    pub kind: Widget,
    /// Shown.
    pub visible: bool,
    /// Size.
    pub size: Size,
}

/// The Control Center layout, saved in the user's Application Support folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    /// Widgets in display order.
    pub widgets: Vec<WidgetPref>,
    /// Open as a floating window instead of a panel under the menu bar icon.
    pub detached: bool,
}

impl Default for Layout {
    fn default() -> Self {
        let w = |kind, size| WidgetPref { kind, visible: true, size };
        Layout {
            widgets: vec![
                w(Widget::Mode, Size::M),
                w(Widget::Profile, Size::S),
                w(Widget::Insights, Size::M),
                w(Widget::Graph, Size::M),
                w(Widget::Recent, Size::L),
            ],
            detached: false,
        }
    }
}

fn layout_path() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Library/Application Support/Hush/control-center.json"))
}

/// Loads the saved layout, or the default.
pub fn load_layout() -> Layout {
    layout_path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_layout(l: &Layout) {
    if let Some(p) = layout_path() {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, serde_json::to_vec_pretty(l).unwrap_or_default());
    }
}

/// Moves a widget up (-1) or down (+1).
pub fn move_widget(l: &mut Layout, index: usize, delta: isize) {
    let j = index as isize + delta;
    if j >= 0 && (j as usize) < l.widgets.len() {
        l.widgets.swap(index, j as usize);
    }
}

/// Activity bars: connections in each of the last eight 5-second slices,
/// scaled to heights 0..=4 (the busiest slice is 4; any activity is at least 1).
pub fn activity_levels(timestamps: impl Iterator<Item = u64>, now: u64) -> [u8; 8] {
    let mut counts = [0u32; 8];
    for t in timestamps {
        let age = now.saturating_sub(t);
        if age < 40 {
            counts[7 - (age / 5) as usize] += 1;
        }
    }
    let max = counts.iter().copied().max().unwrap_or(0).max(1);
    counts.map(|c| if c == 0 { 0 } else { (c * 4).div_ceil(max).clamp(1, 4) as u8 })
}

/// A 22-point template image: a shield with a slash, drawn in code, with
/// optional activity bars to its right.
fn icon_with(levels: Option<[u8; 8]>) -> Option<Icon> {
    const N: u32 = 44;
    const BAR: u32 = 5;
    let width = if levels.is_some() { N + 8 * BAR + 4 } else { N };
    let mut rgba = vec![0u8; (width * N * 4) as usize];
    if let Some(levels) = levels {
        for (b, level) in levels.iter().enumerate() {
            let h = u32::from(*level) * 8;
            let x0 = N + 4 + b as u32 * BAR;
            for y in (N - 6 - h)..(N - 6) {
                for x in x0..x0 + BAR - 1 {
                    rgba[((y * width + x) * 4 + 3) as usize] = 255;
                }
            }
        }
    }
    for y in 0..N {
        for x in 0..N {
            let (fx, fy) = (x as f32 / N as f32 - 0.5, y as f32 / N as f32);
            // Shield outline: straight top, rounded bottom.
            let half = if fy < 0.55 { 0.36 } else { 0.36 * (1.0 - (fy - 0.55) / 0.40).max(0.0).sqrt() };
            let inside = fy > 0.08 && fy < 0.95 && fx.abs() < half;
            let inner = fy > 0.16 && fy < 0.87 && fx.abs() < half - 0.08;
            let slash = (fx + (fy - 0.5)).abs() < 0.05 && inside;
            if (inside && !inner) || slash {
                let i = ((y * width + x) * 4) as usize;
                rgba[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, width, N).ok()
}

fn icon() -> Option<Icon> {
    icon_with(None)
}

/// Modes in the menu bar menu, with their check items.
const MODES: [(&str, FilterMode, &str); 3] = [
    ("mode:alert", FilterMode::Alert, "Alert"),
    ("mode:deny", FilterMode::SilentDeny, "Silent: deny"),
    ("mode:allow", FilterMode::SilentAllow, "Silent: allow"),
];

thread_local! {
    static MODE_ITEMS: std::cell::RefCell<Vec<(FilterMode, dioxus::desktop::trayicon::menu::CheckMenuItem)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn tray_menu() -> dioxus::desktop::trayicon::menu::Menu {
    use dioxus::desktop::trayicon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
    let menu = Menu::new();
    let item = |id: &str, text: &str| MenuItem::with_id(id, text, true, None);
    let version = MenuItem::new(format!("Hush {}", hush_core::product::running_build().version), false, None);
    let _ = menu.append(&version);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item("open", "Open Hush"));
    let _ = menu.append(&item("alerts", "Alerts & Review"));
    let _ = menu.append(&item("checkup", "Security Checkup"));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::new("Mode", false, None));
    let checks: Vec<_> = MODES.iter().map(|(id, m, label)| (*m, CheckMenuItem::with_id(*id, *label, true, false, None))).collect();
    for (_, c) in &checks {
        let _ = menu.append(c);
    }
    MODE_ITEMS.with(|x| *x.borrow_mut() = checks);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item("snooze:15", "Allow everything for 15 minutes"));
    let _ = menu.append(&item("snooze:60", "Allow everything for 1 hour"));
    let _ = menu.append(&item("snooze:0", "Resume protection"));
    let _ = menu.append(&item("learn:1440", "Learn for 24 hours"));
    let _ = menu.append(&item("lockdown:on", "Lock down now"));
    let _ = menu.append(&item("lockdown:off", "End lockdown"));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item("about", "About Hush"));
    let _ = menu.append(&item("quit", "Quit Hush"));
    menu
}

/// Ticks the current mode in the menu bar menu.
pub fn sync_tray_mode(mode: Option<FilterMode>) {
    MODE_ITEMS.with(|x| {
        for (m, item) in x.borrow().iter() {
            if item.is_checked() != (Some(*m) == mode) {
                item.set_checked(Some(*m) == mode);
            }
        }
    });
}

/// Whether the panel window is open.
static OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

thread_local! {
    static TRAY: std::cell::RefCell<Option<dioxus::desktop::trayicon::TrayIcon>> = const { std::cell::RefCell::new(None) };
    static PANEL: std::cell::RefCell<Option<std::rc::Weak<dioxus::desktop::DesktopService>>> = const { std::cell::RefCell::new(None) };
}

/// Installs the menu bar icon; clicking it shows or hides the Control Center.
pub fn use_tray() {
    use_hook(|| {
        // Left click opens the Control Center; right click (or Control-click) opens this menu.
        let tray = TrayIconBuilder::new()
            .with_tooltip("Hush")
            .with_icon_as_template(true)
            .with_menu(Box::new(tray_menu()))
            .with_menu_on_left_click(false);
        let tray = match icon() {
            Some(i) => tray.with_icon(i),
            None => tray.with_title("Hush"),
        };
        match tray.build() {
            Ok(t) => TRAY.with(|x| *x.borrow_mut() = Some(t)),
            Err(e) => tracing::error!(%e, "menu bar icon failed"),
        }
    });
    dioxus::desktop::use_tray_menu_event_handler(|ev| {
        use super::{Command, Page, command};
        match ev.id.0.as_str() {
            "open" => command(Command::Show(Page::Monitor)),
            "alerts" => command(Command::Show(Page::Alerts)),
            "checkup" => command(Command::Show(Page::Security)),
            "about" => command(Command::Show(Page::About)),
            "mode:alert" => command(Command::Mode(FilterMode::Alert)),
            "mode:deny" => command(Command::Mode(FilterMode::SilentDeny)),
            "mode:allow" => command(Command::Mode(FilterMode::SilentAllow)),
            "quit" => command(Command::Quit),
            "lockdown:on" => command(Command::Link(crate::urlcmd::UrlAction::Lockdown(true))),
            "lockdown:off" => command(Command::Link(crate::urlcmd::UrlAction::Lockdown(false))),
            id if id.starts_with("snooze:") => command(Command::Temporary(false, id[7..].parse().unwrap_or(0))),
            id if id.starts_with("learn:") => command(Command::Temporary(true, id[6..].parse().unwrap_or(0))),
            _ => {}
        }
    });
    // Live activity in the menu bar icon.
    use_future(|| async {
        let s = crate::store::store();
        let mut last = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let want = crate::prefs::load().menu_bar_activity.then(|| {
                let now = super::now();
                activity_levels(s.data().recent.iter().rev().take_while(|c| now.saturating_sub(c.ts) < 40).map(|c| c.ts), now)
            });
            if want != last {
                if let Some(i) = icon_with(want) {
                    TRAY.with(|t| {
                        if let Some(t) = t.borrow().as_ref() {
                            let _ = t.set_icon_with_as_template(Some(i), true);
                        }
                    });
                }
                last = want;
            }
        }
    });
    use_tray_icon_event_handler(|ev| {
        if let TrayIconEvent::Click { rect, button_state: dioxus::desktop::trayicon::MouseButtonState::Up, .. } = ev {
            toggle(Some((rect.position.x, rect.position.y, rect.size.width as f64, rect.size.height as f64)));
        }
    });
}

/// Shows the panel (below the icon at `anchor`) or hides it if visible.
pub fn toggle(anchor: Option<(f64, f64, f64, f64)>) {
    let existing = PANEL.with(|p| p.borrow().as_ref().and_then(std::rc::Weak::upgrade));
    if let Some(ctx) = existing {
        let visible = ctx.window.is_visible();
        ctx.window.set_visible(!visible);
        if !visible {
            ctx.window.set_focus();
        }
        return;
    }
    if OPEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let layout = load_layout();
    let mut wb = WindowBuilder::new()
        .with_title("Hush Control Center")
        .with_inner_size(LogicalSize::new(360.0, 600.0))
        .with_resizable(true)
        .with_always_on_top(true)
        .with_visible_on_all_workspaces(true)
        .with_decorations(layout.detached);
    if let (Some((x, y, w, h)), false) = (anchor, layout.detached) {
        // Centered under the icon (physical pixels; the panel is 720 px wide at 2x).
        wb = wb.with_position(PhysicalPosition::new((x + w / 2.0 - 360.0).max(0.0), y + h + 4.0));
    }
    let cfg = Config::new()
        .with_window(wb)
        .with_custom_head(format!("<meta charset=\"utf-8\"><style>{}</style>", super::CSS))
        .with_close_behaviour(dioxus::desktop::WindowCloseBehaviour::WindowCloses);
    let pending = dioxus::desktop::window().new_window(VirtualDom::new(Panel), cfg);
    spawn(async move {
        let ctx = pending.await;
        PANEL.with(|p| *p.borrow_mut() = Some(std::rc::Rc::downgrade(&ctx)));
    });
}

#[component]
fn Panel() -> Element {
    let mut layout = use_signal(load_layout);
    let mut editing = use_signal(|| false);
    use_drop(|| {
        OPEN.store(false, std::sync::atomic::Ordering::SeqCst);
        PANEL.with(|p| *p.borrow_mut() = None);
    });
    let mut update = move |f: &dyn Fn(&mut Layout)| {
        let mut l = layout();
        f(&mut l);
        save_layout(&l);
        layout.set(l);
    };
    let detach = move |_| {
        let detached = !layout().detached;
        update(&|l: &mut Layout| l.detached = detached);
        let w = dioxus::desktop::window();
        w.window.set_decorations(detached);
    };
    rsx! {
        div { class: "cc",
            div { class: "row cc-head",
                b { class: "grow", "Hush" }
                button { class: "btn small", onclick: move |_| editing.set(!editing()), if editing() { "Done" } else { "Customize" } }
                button { class: "btn small", onclick: detach, if layout().detached { "Attach" } else { "Detach" } }
                button { class: "btn small", onclick: move |_| dioxus::desktop::window().window.set_visible(false), "✕" }
            }
            for (i, w) in layout().widgets.iter().enumerate() {
                if editing() {
                    div { class: "card row small", key: "edit-{i}",
                        input { r#type: "checkbox", checked: w.visible, onchange: move |e| { let on = e.checked(); update(&|l: &mut Layout| l.widgets[i].visible = on); } }
                        span { class: "grow", {format!("{:?}", w.kind)} }
                        select { onchange: move |e| { let s = match e.value().as_str() { "S" => Size::S, "L" => Size::L, _ => Size::M }; update(&|l: &mut Layout| l.widgets[i].size = s); },
                            for s in ["S", "M", "L"] { option { value: s, selected: format!("{:?}", w.size) == s, "{s}" } }
                        }
                        button { class: "btn small", onclick: move |_| update(&|l: &mut Layout| move_widget(l, i, -1)), "↑" }
                        button { class: "btn small", onclick: move |_| update(&|l: &mut Layout| move_widget(l, i, 1)), "↓" }
                    }
                } else if w.visible {
                    div { class: match w.size { Size::S => "card cc-w s", Size::M => "card cc-w m", Size::L => "card cc-w l" }, key: "w-{i}",
                        match w.kind {
                            Widget::Mode => rsx! { ModeWidget {} },
                            Widget::Profile => rsx! { ProfileWidget {} },
                            Widget::Recent => rsx! { RecentWidget { size: w.size } },
                            Widget::Insights => rsx! { InsightsWidget {} },
                            Widget::Graph => rsx! { GraphWidget {} },
                        }
                    }
                }
            }
            button { class: "btn", style: "width:100%", onclick: |_| super::show_main_window(), "Open Network Monitor" }
        }
    }
}

#[component]
fn ModeWidget() -> Element {
    let s = use_store();
    let mode = s.data().status.as_ref().map(|st| st.mode);
    let set = move |m: FilterMode| {
        let s = s.clone();
        move |_| {
            let s = s.clone();
            spawn(async move {
                let _ = s.call(Request::SetMode(m)).await;
            });
        }
    };
    rsx! {
        div { class: "small muted", "Mode" }
        div { class: "seg",
            for (m, label) in [(FilterMode::Alert, "Alert"), (FilterMode::SilentAllow, "Silent: allow"), (FilterMode::SilentDeny, "Silent: deny")] {
                button { class: if mode == Some(m) { "btn primary" } else { "btn" }, onclick: set(m), "{label}" }
            }
        }
    }
}

#[component]
fn ProfileWidget() -> Element {
    let s = use_store();
    let active = s.data().status.as_ref().and_then(|st| st.profile);
    let version = s.data().rules_version;
    let profiles = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                match s.call(Request::ListProfiles).await {
                    Response::Profiles(p) => p,
                    _ => Vec::new(),
                }
            }
        })
    };
    let list = profiles.read().clone().unwrap_or_default();
    rsx! {
        div { class: "row",
            span { class: "small muted grow", "Profile" }
            select { onchange: move |e| { let s = s.clone(); let v = e.value(); spawn(async move { let _ = s.call(Request::SetProfile(v.parse().ok().map(hush_core::ProfileId))).await; }); },
                option { value: "", selected: active.is_none(), "Default" }
                for p in list { option { value: "{p.id.0}", selected: active == Some(p.id), "{p.name}" } }
            }
        }
    }
}

#[component]
fn RecentWidget(size: Size) -> Element {
    let s = use_store();
    let t = now();
    let window = match size {
        Size::S => 120,
        Size::M => 300,
        Size::L => 600,
    };
    let rows: Vec<_> = s.data().recent.iter().rev().filter(|c| c.ts + window >= t).take(40).cloned().collect();
    rsx! {
        div { class: "small muted", {format!("Last {} minutes", window / 60)} }
        div { class: "cc-list",
            for c in rows {
                div { class: "row small", key: "{c.id}",
                    span { class: match c.verdict { Verdict::Denied => "v-denied", Verdict::Allowed => "v-allowed", Verdict::Pending => "v-pending" }, match c.verdict { Verdict::Denied => "✕", Verdict::Allowed => "✓", Verdict::Pending => "…" } }
                    span { class: "grow ellipsis", {format!("{} → {}", c.app.name, c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string()))} }
                    button { class: "btn tiny", title: "Allow for 1 hour", onclick: { let s = s.clone(); let c = c.clone(); move |_| { let s = s.clone(); let r = quick_rule(&c, Action::Allow, Some(60)); spawn(async move { let _ = s.call(Request::PutRule(Box::new(r))).await; }); } }, "✓1h" }
                    button { class: "btn tiny", title: "Deny for 1 hour", onclick: { let s = s.clone(); let c = c.clone(); move |_| { let s = s.clone(); let r = quick_rule(&c, Action::Deny, Some(60)); spawn(async move { let _ = s.call(Request::PutRule(Box::new(r))).await; }); } }, "✕1h" }
                }
            }
        }
    }
}

#[component]
fn InsightsWidget() -> Element {
    let s = use_store();
    let t = now();
    let d = s.data();
    let recent: Vec<_> = d.recent.iter().filter(|c| c.ts + 600 >= t).collect();
    let denied = recent.iter().filter(|c| c.verdict == Verdict::Denied).count();
    let traffic: u64 = recent.iter().map(|c| c.bytes_in + c.bytes_out).sum();
    let dns = d.dns.iter().filter(|r| r.ts + 600 >= t).count();
    let mut top: Vec<(String, usize)> = Vec::new();
    for c in recent.iter().filter(|c| c.verdict == Verdict::Denied) {
        match top.iter_mut().find(|x| x.0 == c.app.name) {
            Some(x) => x.1 += 1,
            None => top.push((c.app.name.clone(), 1)),
        }
    }
    top.sort_by_key(|x| std::cmp::Reverse(x.1));
    rsx! {
        div { class: "small muted", "Last 10 minutes" }
        div { class: "row insights",
            div { class: "grow", div { class: "big v-denied", "{denied}" } div { class: "small muted", "denied" } }
            div { class: "grow", div { class: "big", {bytes(traffic)} } div { class: "small muted", "traffic" } }
            div { class: "grow", div { class: "big", "{dns}" } div { class: "small muted", "DNS lookups" } }
        }
        if let Some((app, n)) = top.first() { div { class: "small muted", {format!("Most denied: {app} ({n})")} } }
    }
}

#[component]
fn GraphWidget() -> Element {
    let s = use_store();
    let mut points = use_signal(Vec::<TrafficPoint>::new);
    let mut scrub = use_signal(|| None::<usize>);
    {
        let s = s.clone();
        use_future(move || {
            let s = s.clone();
            async move {
                loop {
                    let t = now();
                    let q = TrafficQuery { from: t - 1800, to: t + 1, resolution: Some(Resolution::Minute), app: None };
                    if let Response::Traffic(p) = s.call(Request::QueryTraffic(q)).await {
                        points.set(p);
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                }
            }
        });
    }
    let p = points();
    let max = p.iter().map(|x| x.bytes_in + x.bytes_out).max().unwrap_or(1).max(1);
    let selected = scrub().and_then(|i| p.get(i).copied());
    let at_minute: Vec<_> = selected
        .map(|sel| {
            s.data()
                .recent
                .iter()
                .filter(|c| c.ts / 60 * 60 == sel.ts)
                .map(|c| format!("{} → {}", c.app.name, c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string())))
                .take(6)
                .collect()
        })
        .unwrap_or_default();
    rsx! {
        div { class: "small muted", "Traffic, last 30 minutes" }
        div { class: "spark", onmouseleave: move |_| scrub.set(None),
            for (i, x) in p.iter().enumerate() {
                div { key: "{x.ts}", class: if scrub() == Some(i) { "spark-bar sel" } else { "spark-bar" }, onmouseenter: move |_| scrub.set(Some(i)),
                    style: "height:{((x.bytes_in + x.bytes_out) as f64 / max as f64 * 100.0).max(2.0):.0}%" }
            }
        }
        if let Some(sel) = selected {
            div { class: "small", {format!("{} · {} in · {} out · {} denied", &hush_core::time::format_utc(sel.ts)[11..16], bytes(sel.bytes_in), bytes(sel.bytes_out), sel.denied)} }
            for line in at_minute { div { class: "small muted ellipsis", "{line}" } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_bars() {
        assert_eq!(activity_levels(std::iter::empty(), 100), [0; 8]);
        let l = activity_levels([100, 100, 100, 99, 70, 50].into_iter(), 100);
        assert_eq!(l[7], 4, "busiest slice is full");
        assert_eq!(l[1], 1, "30 s ago: 1 against a busiest 4");
        assert_eq!(l[0], 0, "older than 40 s is gone");
        assert!(icon_with(Some(l)).is_some() && icon_with(None).is_some());
    }

    #[test]
    fn layout_moves_and_round_trips() {
        let mut l = Layout::default();
        let first = l.widgets[0].kind;
        move_widget(&mut l, 0, 1);
        assert_eq!(l.widgets[1].kind, first);
        move_widget(&mut l, 0, -1); // out of range: no change
        assert_eq!(l.widgets[1].kind, first);
        let back: Layout = serde_json::from_str(&serde_json::to_string(&l).unwrap()).unwrap();
        assert_eq!(back, l);
        assert!(icon().is_some());
    }
}
