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

/// Apple developer team that signs every component.
pub const TEAM_ID: &str = "773VX9J2VD";

/// Bundle ID of the system extension.
pub const EXTENSION_ID: &str = "xyz.shafik.hush.extension";

/// Launchd label of the daemon.
pub const DAEMON_LABEL: &str = "xyz.shafik.hush.daemon";

/// App group shared by the daemon and the system extension.
pub const APP_GROUP: &str = "773VX9J2VD.xyz.shafik.hush";

/// Socket the app and CLI use to reach the daemon.
#[cfg(target_os = "macos")]
pub const DAEMON_SOCKET: &str = "/Library/Application Support/Hush/run/hushd.sock";

/// Socket the system extension uses to reach the daemon. The extension is
/// sandboxed and runs as root, so this lives in root's app group container.
#[cfg(target_os = "macos")]
pub const EXTENSION_SOCKET: &str =
    "/private/var/root/Library/Group Containers/773VX9J2VD.xyz.shafik.hush/ext.sock";
