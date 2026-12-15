//! Preferences of the app itself (not the filter), kept in the user's
//! Application Support folder.

use serde::{Deserialize, Serialize};

/// App preferences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppPrefs {
    /// Show the Dock icon; off makes Hush a menu bar app.
    pub show_in_dock: bool,
    /// When the last weekly report notification was shown.
    pub last_weekly_report: u64,
    /// Show live activity in the menu bar icon.
    pub menu_bar_activity: bool,
    /// When the daily self-check last ran.
    pub last_self_check: u64,
    /// Problems the last self-check found.
    pub self_check_problems: Vec<String>,
    /// A short sidebar; the other pages under "More".
    pub simple_view: bool,
}

impl Default for AppPrefs {
    fn default() -> Self {
        AppPrefs {
            show_in_dock: true,
            last_weekly_report: 0,
            menu_bar_activity: true,
            last_self_check: 0,
            self_check_problems: Vec::new(),
            simple_view: false,
        }
    }
}

fn path() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Library/Application Support/Hush/app.json"))
}

/// Loads preferences, or defaults.
pub fn load() -> AppPrefs {
    path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Saves preferences.
pub fn save(p: &AppPrefs) {
    if let Some(file) = path() {
        if let Some(dir) = file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(file, serde_json::to_vec_pretty(p).unwrap_or_default());
    }
}

/// Shows or hides the Dock icon. Must run on the main thread.
#[cfg(target_os = "macos")]
pub fn apply_dock(show: bool) {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::MainThreadMarker;
    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        let policy = if show { NSApplicationActivationPolicy::Regular } else { NSApplicationActivationPolicy::Accessory };
        app.setActivationPolicy(policy);
    }
}

/// No-op elsewhere.
#[cfg(not(target_os = "macos"))]
pub fn apply_dock(_: bool) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_defaults() {
        let p: AppPrefs = serde_json::from_str("{}").unwrap();
        assert!(p.show_in_dock);
    }
}
