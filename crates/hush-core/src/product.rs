//! Product identity, kept in one place.

/// Reverse-DNS bundle ID of the macOS app.
///
/// Derived from the owner's domain, shafik.xyz (ADR 013).
pub const BUNDLE_ID: &str = "xyz.shafik.hush";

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
