//! Right-click menus and short confirmations ("Copied", "Rule created").
//!
//! The web view's own context menu is disabled (it only offers Reload and
//! Inspect), so every list row that has actions offers them here instead.

use std::rc::Rc;

use dioxus::prelude::*;
use hush_ipc::{Request, Response};

use crate::store::Store;

/// One menu line.
#[derive(Clone)]
pub enum Entry {
    /// A command.
    Item {
        /// Text.
        label: String,
        /// Shown in red (deletes or blocks).
        danger: bool,
        /// What it does.
        run: Rc<dyn Fn()>,
    },
    /// A divider.
    Sep,
}

impl Entry {
    /// A command.
    pub fn item(label: impl Into<String>, run: impl Fn() + 'static) -> Self {
        Self::Item { label: label.into(), danger: false, run: Rc::new(run) }
    }

    /// A command shown in red.
    pub fn danger(label: impl Into<String>, run: impl Fn() + 'static) -> Self {
        Self::Item { label: label.into(), danger: true, run: Rc::new(run) }
    }
}

#[derive(Clone)]
struct Open {
    x: f64,
    y: f64,
    entries: Vec<Entry>,
}

/// Handle to the window's menu and confirmation toast.
#[derive(Clone, Copy)]
pub struct Menu {
    open: Signal<Option<Open>>,
    toast: Signal<Option<(u64, String)>>,
}

impl Menu {
    /// Opens a menu at the mouse.
    pub fn show(mut self, e: &MouseEvent, entries: Vec<Entry>) {
        e.prevent_default();
        e.stop_propagation();
        let p = e.client_coordinates();
        self.open.set(Some(Open { x: p.x, y: p.y, entries }));
    }

    /// Shows a short confirmation at the bottom of the window.
    pub fn toast(mut self, text: impl Into<String>) {
        let id = self.toast.peek().as_ref().map_or(1, |(n, _)| n + 1);
        self.toast.set(Some((id, text.into())));
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            if self.toast.peek().as_ref().is_some_and(|(n, _)| *n == id) {
                self.toast.set(None);
            }
        });
    }

    /// Copies text to the clipboard and confirms.
    pub fn copy(self, text: &str) {
        match copy_to_clipboard(text) {
            Ok(()) => self.toast("Copied"),
            Err(e) => self.toast(format!("Could not copy: {e}")),
        }
    }

    /// Sends a request; confirms with `done` or shows the error.
    pub fn call(self, s: &Store, req: Request, done: impl Into<String>) {
        let s = s.clone();
        let done = done.into();
        spawn(async move {
            match s.call(req).await {
                Response::Error(e) => self.toast(e),
                _ => self.toast(done),
            }
        });
    }
}

/// Sets a signal from a menu command (commands are shared, so they cannot hold `&mut`).
pub fn set<T: 'static>(signal: Signal<T>, value: T) {
    let mut signal = signal;
    signal.set(value);
}

/// Puts text on the macOS clipboard.
pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut child = std::process::Command::new("/usr/bin/pbcopy").stdin(std::process::Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    child.stdin.take().ok_or("no input")?.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    child.wait().map_err(|e| e.to_string())?;
    Ok(())
}

/// Creates the menu for this window; call once, in the root component.
pub fn provide() -> Menu {
    use_context_provider(|| Menu { open: Signal::new(None), toast: Signal::new(None) })
}

/// The window's menu.
pub fn use_menu() -> Menu {
    use_context::<Menu>()
}

const WIDTH: f64 = 260.0;
const LINE: f64 = 24.0;

/// Where to draw a menu so it stays inside the window.
pub fn place(x: f64, y: f64, lines: usize, window: (f64, f64)) -> (f64, f64) {
    let height = lines as f64 * LINE + 10.0;
    let x = if x + WIDTH > window.0 - 4.0 { (x - WIDTH).max(4.0) } else { x };
    let y = if y + height > window.1 - 4.0 { (y - height).max(4.0) } else { y };
    (x, y)
}

/// Draws the open menu and the toast; place once, at the end of the root component.
#[component]
pub fn MenuLayer() -> Element {
    let mut m = use_menu();
    let toast = (m.toast)().map(|(_, t)| t);
    let open = (m.open)();
    let size = {
        let w = &dioxus::desktop::window().window;
        let s = w.inner_size().to_logical::<f64>(w.scale_factor());
        (s.width, s.height)
    };
    rsx! {
        if let Some(open) = open {
            div { class: "menu-bg",
                onclick: move |_| m.open.set(None),
                oncontextmenu: move |e| { e.prevent_default(); m.open.set(None); },
                {
                    let (x, y) = place(open.x, open.y, open.entries.len(), size);
                    rsx! {
                        div { class: "menu", style: "left:{x}px;top:{y}px", onclick: |e| e.stop_propagation(),
                            for (i, entry) in open.entries.into_iter().enumerate() {
                                match entry {
                                    Entry::Sep => rsx! { div { key: "{i}", class: "menu-sep" } },
                                    Entry::Item { label, danger, run } => rsx! {
                                        div { key: "{i}", class: if danger { "menu-item danger" } else { "menu-item" },
                                            onclick: move |_| { m.open.set(None); run(); },
                                            "{label}"
                                        }
                                    },
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(t) = toast { div { class: "toast", "{t}" } }
    }
}

#[cfg(test)]
mod tests {
    use super::place;

    #[test]
    fn menus_stay_inside_the_window() {
        assert_eq!(place(100.0, 100.0, 5, (1200.0, 800.0)), (100.0, 100.0));
        let (x, y) = place(1150.0, 780.0, 5, (1200.0, 800.0));
        assert!(x + 260.0 <= 1200.0 && y + 5.0 * 24.0 + 10.0 <= 800.0, "{x},{y}");
        assert_eq!(place(10.0, 10.0, 40, (1200.0, 300.0)).1, 4.0, "taller than the window: pinned to the top");
    }
}
