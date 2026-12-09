//! Watches the current network for automatic profile switching.
//!
//! The Wi-Fi name needs Location permission, which only an app in the user's
//! session can hold, so the app reads it and tells the daemon. Without
//! permission, profiles can still match on the gateway's hardware address or
//! the DNS search domain.

use hush_ipc::NetworkInfo;

/// Reads the current network facts.
pub fn current() -> NetworkInfo {
    let gateway = default_gateway();
    NetworkInfo {
        ssid: wifi_ssid(),
        gateway_mac: gateway.as_deref().and_then(arp_mac),
        dns_domains: search_domains(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()),
    }
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn default_gateway() -> Option<String> {
    parse_route_gateway(&run("/sbin/route", &["-n", "get", "default"])?)
}

fn arp_mac(ip: &str) -> Option<String> {
    parse_arp_mac(&run("/usr/sbin/arp", &["-n", ip])?)
}

/// `gateway: 192.168.1.1` from `route -n get default`.
pub fn parse_route_gateway(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("gateway:")).map(|g| g.trim().to_owned()).filter(|g| !g.is_empty())
}

/// `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...` from `arp -n`.
pub fn parse_arp_mac(text: &str) -> Option<String> {
    let after = text.split(" at ").nth(1)?;
    let mac = after.split_whitespace().next()?;
    (mac.contains(':') && mac != "(incomplete)").then(|| mac.to_lowercase())
}

/// `search` and `domain` entries of resolv.conf.
pub fn search_domains(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("search").or_else(|| l.trim().strip_prefix("domain")))
        .flat_map(|rest| rest.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>())
        .collect();
    let mut seen = std::collections::HashSet::new();
    out.retain(|d| seen.insert(d.clone()));
    out
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn wifi_ssid() -> Option<String> {
    use objc2_core_wlan::CWWiFiClient;
    // SAFETY: plain getters on the shared client; nil results are handled.
    unsafe { CWWiFiClient::sharedWiFiClient().interface().and_then(|i| i.ssid()).map(|s| s.to_string()) }
}

#[cfg(not(target_os = "macos"))]
fn wifi_ssid() -> Option<String> {
    None
}

/// Asks for Location permission so the Wi-Fi name can be read. macOS shows
/// its prompt once; the answer is remembered.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn request_location_permission() {
    use objc2_core_location::CLLocationManager;
    thread_local! {
        static MANAGER: std::cell::OnceCell<objc2::rc::Retained<CLLocationManager>> = const { std::cell::OnceCell::new() };
    }
    MANAGER.with(|m| {
        let manager = m.get_or_init(|| {
            // SAFETY: plain constructor on the main thread.
            unsafe { CLLocationManager::new() }
        });
        // SAFETY: plain message send; the manager is kept alive for the process lifetime.
        unsafe { manager.requestWhenInUseAuthorization() };
    });
}

/// No-op elsewhere.
#[cfg(not(target_os = "macos"))]
pub fn request_location_permission() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_command_output() {
        let route = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(parse_route_gateway(route).as_deref(), Some("192.168.1.1"));
        assert_eq!(parse_arp_mac("? (192.168.1.1) at A4:2B:B0:11:22:33 on en0 ifscope [ethernet]\n").as_deref(), Some("a4:2b:b0:11:22:33"));
        assert_eq!(parse_arp_mac("? (192.168.1.1) at (incomplete) on en0\n"), None);
        assert_eq!(search_domains("search home.lan corp.example\nnameserver 1.1.1.1\ndomain home.lan\n"), ["home.lan", "corp.example"]);
    }
}
