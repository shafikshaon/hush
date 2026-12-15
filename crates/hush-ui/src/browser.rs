//! Installs the "Hush page labels" browser extension's files and registers
//! Hush's command-line tool as its native messaging host.

use std::path::{Path, PathBuf};

const MANIFEST: &str = include_str!("../assets/browser-helper/manifest.json");
const BACKGROUND: &str = include_str!("../assets/browser-helper/background.js");
const EXTENSION_ID: &str = include_str!("../assets/browser-helper/EXTENSION_ID");
/// Native messaging host name (must match background.js).
pub const HOST_NAME: &str = "xyz.shafik.hush";

/// Chromium browsers and their folders under ~/Library/Application Support.
pub const BROWSERS: &[(&str, &str)] = &[
    ("Google Chrome", "Google/Chrome"),
    ("Brave", "BraveSoftware/Brave-Browser"),
    ("Microsoft Edge", "Microsoft Edge"),
    ("Chromium", "Chromium"),
    ("Vivaldi", "Vivaldi"),
    ("Arc", "Arc/User Data"),
];

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Where the extension's files are written, for "Load unpacked".
pub fn extension_dir() -> Option<PathBuf> {
    home().map(|h| h.join("Library/Application Support/Hush/BrowserHelper"))
}

/// The native host manifest for `helper` (the `hush` tool inside Hush.app).
pub fn host_manifest(helper: &Path) -> String {
    serde_json::json!({
        "name": HOST_NAME,
        "description": "Hush page labels",
        "path": helper,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{}/", EXTENSION_ID.trim())],
    })
    .to_string()
}

/// The `hush` tool next to the running app.
pub fn helper_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().and_then(Path::parent).map(|c| c.join("Helpers/hush")))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("/Applications/Hush.app/Contents/Helpers/hush"))
}

/// Writes the extension and registers the host with every installed browser.
/// Returns the browsers registered.
pub fn install() -> Result<Vec<&'static str>, String> {
    let home = home().ok_or("no home folder")?;
    let dir = extension_dir().ok_or("no home folder")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("manifest.json"), MANIFEST).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("background.js"), BACKGROUND).map_err(|e| e.to_string())?;
    let manifest = host_manifest(&helper_path());
    let mut done = Vec::new();
    for (name, folder) in BROWSERS {
        let base = home.join("Library/Application Support").join(folder);
        if !base.exists() {
            continue;
        }
        let hosts = base.join("NativeMessagingHosts");
        std::fs::create_dir_all(&hosts).map_err(|e| e.to_string())?;
        std::fs::write(hosts.join(format!("{HOST_NAME}.json")), &manifest).map_err(|e| e.to_string())?;
        done.push(*name);
    }
    if done.is_empty() {
        return Err(
            "No Chromium browser found (Chrome, Brave, Edge, Chromium, Vivaldi or Arc). Safari and Firefox are not supported.".into()
        );
    }
    Ok(done)
}

/// Whether the host is registered with at least one browser.
pub fn installed() -> bool {
    let Some(home) = home() else { return false };
    BROWSERS
        .iter()
        .any(|(_, f)| home.join("Library/Application Support").join(f).join(format!("NativeMessagingHosts/{HOST_NAME}.json")).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_agree() {
        let ext: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!(ext["manifest_version"], 3);
        assert!(ext["key"].as_str().is_some_and(|k| k.len() > 300), "a stable key gives a stable ID");
        assert!(BACKGROUND.contains(&format!("\"{HOST_NAME}\"")), "background.js talks to the same host");
        let host: serde_json::Value =
            serde_json::from_str(&host_manifest(Path::new("/Applications/Hush.app/Contents/Helpers/hush"))).unwrap();
        assert_eq!(host["name"], HOST_NAME);
        assert_eq!(host["allowed_origins"][0], format!("chrome-extension://{}/", EXTENSION_ID.trim()));
        assert_eq!(EXTENSION_ID.trim().len(), 32);
        assert!(EXTENSION_ID.trim().bytes().all(|b| (b'a'..=b'p').contains(&b)));
    }
}
