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
pub const EXTENSION_SOCKET: &str = "/private/var/root/Library/Group Containers/773VX9J2VD.xyz.shafik.hush/ext.sock";

/// Version of a bundled component, read from its Info.plist.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BuildInfo {
    /// Marketing version, e.g. "0.3.0".
    pub version: String,
    /// Build number (a UTC timestamp, YYYYMMDDHHMM), or "dev".
    pub build: String,
}

impl BuildInfo {
    /// "0.3.0 (build 202612151030)".
    pub fn display(&self) -> String {
        format!("{} (build {})", self.version, self.build)
    }

    /// The build time as "2026-12-15 10:30 UTC", when the build number is a timestamp.
    pub fn built_at(&self) -> Option<String> {
        let b = self.build.as_bytes();
        (b.len() == 12 && b.iter().all(u8::is_ascii_digit)).then(|| {
            format!("{}-{}-{} {}:{} UTC", &self.build[0..4], &self.build[4..6], &self.build[6..8], &self.build[8..10], &self.build[10..12])
        })
    }

    /// Whether two components come from the same build. Development builds
    /// (no bundle) always match, so tests and `cargo run` are not nagged.
    pub fn same_build(&self, other: &Self) -> bool {
        self.build == "dev" || other.build == "dev" || self.build == other.build
    }
}

/// The string value for `key` in an XML property list.
pub fn plist_string<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    let tag = format!("<key>{key}</key>");
    let after = &xml[xml.find(&tag)? + tag.len()..];
    let value = after.trim_start().strip_prefix("<string>")?;
    Some(value[..value.find("</string>")?].trim())
}

/// Reads the Info.plist of the bundle that contains `exe` (any depth below `Contents`).
pub fn bundle_build(exe: &std::path::Path) -> Option<BuildInfo> {
    let contents = exe.ancestors().find(|p| p.file_name().is_some_and(|n| n == "Contents"))?;
    let xml = std::fs::read_to_string(contents.join("Info.plist")).ok()?;
    Some(BuildInfo {
        version: plist_string(&xml, "CFBundleShortVersionString")?.to_owned(),
        build: plist_string(&xml, "CFBundleVersion")?.to_owned(),
    })
}

/// The build of the running program, read once at first use. A long-running
/// process keeps reporting the build it started as, even after its bundle is
/// replaced on disk; that is what lets the app spot an outdated service.
pub fn running_build() -> &'static BuildInfo {
    static CELL: std::sync::OnceLock<BuildInfo> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| bundle_build(&p))
            .unwrap_or_else(|| BuildInfo { version: env!("CARGO_PKG_VERSION").into(), build: "dev".into() })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_versions_from_info_plist() {
        let xml = "<dict>\n\t<key>CFBundleIdentifier</key>\n\t<string>xyz.shafik.hush</string>\n\t<key>CFBundleShortVersionString</key>\n\t<string>0.3.0</string>\n\t<key>CFBundleVersion</key>\n\t<string>202612151030</string>\n</dict>";
        assert_eq!(plist_string(xml, "CFBundleShortVersionString"), Some("0.3.0"));
        assert_eq!(plist_string(xml, "CFBundleVersion"), Some("202612151030"));
        assert_eq!(plist_string(xml, "Missing"), None);
        let b = BuildInfo { version: "0.3.0".into(), build: "202612151030".into() };
        assert_eq!(b.built_at().as_deref(), Some("2026-12-15 10:30 UTC"));
        assert!(!b.same_build(&BuildInfo { version: "0.2.0".into(), build: "202612152145".into() }));
        assert!(b.same_build(&BuildInfo { version: "0.1.0".into(), build: "dev".into() }));
    }

    #[test]
    fn reads_the_installed_app_when_present() {
        let exe = std::path::Path::new("/Applications/Hush.app/Contents/MacOS/hushd");
        if exe.exists() {
            let b = bundle_build(exe).unwrap();
            assert!(!b.version.is_empty() && !b.build.is_empty(), "{b:?}");
        }
    }
}
