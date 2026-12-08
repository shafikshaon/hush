//! Product identity, kept in one place.

/// Reverse-DNS bundle ID of the macOS app.
///
/// Placeholder until the owner picks a domain (`docs/OPEN_QUESTIONS.md`, Q2).
/// `.invalid` is reserved by RFC 2606, so it cannot belong to anyone.
pub const BUNDLE_ID: &str = "invalid.example.hush";

/// Directory holding configuration.
#[cfg(target_os = "macos")]
pub const CONFIG_DIR: &str = "/Library/Application Support/Hush";
/// Directory holding the database and other state.
#[cfg(target_os = "macos")]
pub const DATA_DIR: &str = "/Library/Application Support/Hush";

/// Directory holding configuration.
#[cfg(target_os = "linux")]
pub const CONFIG_DIR: &str = "/etc/hush";
/// Directory holding the database and other state.
#[cfg(target_os = "linux")]
pub const DATA_DIR: &str = "/var/lib/hush";
