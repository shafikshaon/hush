//! The Hush desktop app.

pub mod browser;
pub mod explain;
pub mod export;
pub mod leak;
pub mod netwatch;
pub mod notify;
pub mod prefs;
pub mod search;
#[cfg(target_os = "macos")]
pub mod setup;
pub mod sites;
pub mod store;
pub mod tones;
pub mod urlcmd;
mod views;

/// Starts the app (blocks until it quits).
pub fn run() {
    views::launch();
}

/// Entry point for the app bundle's `main`.
// The bundle's C `main` calls this symbol; nothing else is exported.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn hush_app_main() -> i32 {
    run();
    0
}
