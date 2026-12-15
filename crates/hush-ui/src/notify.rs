//! macOS notifications for notices from the service, and the text for each.

use hush_core::Notifications;
use hush_ipc::Notice;

/// Title and body for a notice, or None if the user turned that kind off.
/// `reputation` describes a new app's signature (first connections only).
pub fn text(n: &Notice, prefs: &Notifications, reputation: Option<&str>) -> Option<(String, String)> {
    Some(match n {
        Notice::FirstConnection { app, server } if prefs.first_connection => (
            format!("{} went online for the first time", app.name),
            format!("Connecting to {server}.{}", reputation.map(|r| format!(" {r}")).unwrap_or_default()),
        ),
        Notice::Upload { app, megabytes } if prefs.uploads => (
            format!("{} is uploading a lot", app.name),
            format!("{megabytes} MB sent in the last 10 minutes. Check it is something you expect."),
        ),
        Notice::DataLimit { app, megabytes, blocked } if prefs.uploads => (
            format!("{} reached its daily data limit", app.name),
            if *blocked { format!("{megabytes} MB today. It is blocked until midnight.") } else { format!("{megabytes} MB used today.") },
        ),
        Notice::Blocked { app, name, reason } if prefs.blocked_sites => (
            format!("Blocked {name}"),
            format!(
                "{}{reason}. Right-click it in DNS Protection → Lookups to see why or allow it.",
                app.as_ref().map(|a| format!("{a} · ")).unwrap_or_default()
            ),
        ),
        Notice::UntrustedNetwork { ssid, kill_switch } if prefs.networks => (
            format!("Untrusted network: {ssid}"),
            if *kill_switch {
                "The kill switch blocks the internet until your VPN connects. Trust this network in Hush → Network if it is yours.".into()
            } else {
                "Your traffic is visible to this network. Connect your VPN, or trust this network in Hush → Network if it is yours.".into()
            },
        ),
        Notice::KillSwitch { active } if prefs.networks => {
            if *active {
                ("Kill switch on: internet blocked".into(), "No VPN tunnel is up. Connect your VPN to continue.".into())
            } else {
                ("Kill switch off".into(), "Your VPN is connected (or you are on a trusted network).".into())
            }
        }
        Notice::TemporaryModeEnded { mode, recorded } => match mode.as_str() {
            "Learning" => (
                "Learning finished".into(),
                format!("{recorded} connections recorded. Review them in Alerts & Review to turn them into rules."),
            ),
            m => (format!("{m} ended"), "Hush is back to your chosen mode.".into()),
        },
        Notice::BackupFailed(e) => ("Daily rule backup failed".into(), e.clone()),
        Notice::Lookalike { name, imitates, app, blocked } if prefs.threats => (
            format!("Possible fake site: {name}"),
            format!(
                "{}It imitates {imitates}. {}",
                app.as_ref().map(|a| format!("{a} looked it up. ")).unwrap_or_default(),
                if *blocked { "Hush blocked it." } else { "Lookalike blocking is off: do not enter passwords there." }
            ),
        ),
        Notice::StartupItem(item) if prefs.threats => (
            format!("New startup item: {}", item.path.rsplit('/').next().unwrap_or(&item.path)),
            format!(
                "{}: runs {}.{} If you did not just install something, check it on the Threat Watch page.",
                item.kind,
                item.program,
                reputation.map(|r| format!(" {r}")).unwrap_or_default()
            ),
        ),
        Notice::Scan { address, country, attempts, blocked } if prefs.threats => (
            format!("{address} is probing this Mac"),
            format!(
                "{attempts} connection attempts in a minute{}. {}",
                country.as_ref().map(|c| format!(" from {c}")).unwrap_or_default(),
                if *blocked { "Blocked for 24 hours." } else { "Not blocked (Settings → block scanners)." }
            ),
        ),
        Notice::SensorWhileLocked { sensor, app } if prefs.sensors => {
            (format!("{sensor} used while the screen was locked"), format!("By {app}. See Threat Watch → Camera and microphone."))
        }
        Notice::NewDevice(d) if prefs.devices => (
            format!("New device on {}", d.network),
            format!(
                "{} at {}{}.",
                d.name.clone().or_else(|| d.vendor.clone()).unwrap_or_else(|| "An unknown device".into()),
                d.ip,
                d.vendor.as_ref().filter(|_| d.name.is_some()).map(|v| format!(" ({v})")).unwrap_or_default()
            ),
        ),
        Notice::Budget { name, used, limit } if prefs.time => {
            if used >= limit {
                (format!("{name}: time is up for today"), format!("{used} of {limit} minutes used. Blocked until midnight."))
            } else {
                (format!("{name}: {} minutes left today", limit - used), format!("{used} of {limit} minutes used."))
            }
        }
        Notice::ScheduleStarted(name) if prefs.time => {
            (format!("Schedule \"{name}\" started"), "Its sites are blocked until it ends.".into())
        }
        Notice::Interception { network, failures } if prefs.threats => (
            format!("{network} is intercepting encrypted traffic"),
            format!(
                "{} could not be verified ({}). Someone on this network may be reading your HTTPS connections. Use your VPN or leave this network.",
                failures.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>().join(", "),
                failures.first().map(|(_, e)| e.as_str()).unwrap_or("")
            ),
        ),
        Notice::CaptivePortal { network, paused_kill_switch } if prefs.networks => (
            format!("Sign-in page on {network}"),
            if *paused_kill_switch {
                "The kill switch is paused so you can sign in. It comes back as soon as you are online.".into()
            } else {
                "Sign in to the network to reach the internet.".into()
            },
        ),
        Notice::Metered { active, network } if prefs.networks => {
            if *active {
                (
                    format!("Metered network: {network}"),
                    "Background downloads are paused: macOS updates, iCloud sync, Time Machine, Dropbox and similar.".into(),
                )
            } else {
                ("Background downloads resumed".into(), "You are no longer on a metered network.".into())
            }
        }
        Notice::WhileAway(s) if prefs.away_summary => {
            let top: Vec<String> =
                s.apps.iter().take(3).map(|(n, c, up, _)| format!("{n} ({c} connections, {} MB sent)", up / 1_000_000)).collect();
            (format!("While you were away: {} apps connected", s.apps.len()), top.join(", "))
        }
        _ => return None,
    })
}

/// Text for macOS tamper notifications (raised by the app itself).
pub fn tamper_text(what: &str) -> (String, String) {
    (format!("{what} was switched off"), "Hush is no longer fully protecting this Mac. Open Hush to turn it back on.".into())
}

/// Describes an app's code signature, from `spctl --assess -vv` output.
pub fn reputation(signed: bool, spctl: &str, days_since_change: Option<u64>) -> String {
    let source = spctl.lines().find_map(|l| l.trim().strip_prefix("source=")).map(str::trim);
    let mut parts = Vec::new();
    if !signed {
        parts.push("It is not signed: its developer is unknown.".to_owned());
    } else {
        match source {
            Some("Apple System") => parts.push("Part of macOS.".to_owned()),
            Some("Mac App Store") => parts.push("From the Mac App Store.".to_owned()),
            Some("Notarized Developer ID") => parts.push("Signed and notarized by Apple.".to_owned()),
            Some(s) if spctl.contains("rejected") => parts.push(format!("Gatekeeper rejects it ({s}).")),
            Some(s) => parts.push(format!("Signed ({s}).")),
            None if spctl.contains("rejected") => parts.push("Gatekeeper rejects it.".to_owned()),
            None => {}
        }
    }
    if let Some(d) = days_since_change.filter(|d| *d < 7) {
        parts.push(if d == 0 { "Installed or changed today.".into() } else { format!("Installed or changed {d} days ago.") });
    }
    parts.join(" ")
}

/// Checks an app's signature with Gatekeeper (blocking; call off the UI thread).
pub fn assess(path: &str, signed: bool) -> String {
    let target = path.find(".app/").map_or(path, |i| &path[..i + 4]);
    let out = std::process::Command::new("/usr/sbin/spctl").args(["--assess", "--type", "execute", "-vv", target]).output();
    let text = out.map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    let days = std::fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).map(|e| e.as_secs() / 86_400);
    reputation(signed, &text, days)
}

/// Whether the screen is locked, from `ioreg -n Root -d1` output.
pub fn parse_locked(ioreg: &str) -> Option<bool> {
    let i = ioreg.find("\"IOConsoleLocked\"")?;
    let rest = ioreg[i + 17..].trim_start().trim_start_matches('=').trim_start();
    Some(rest.starts_with("Yes"))
}

/// Whether the screen is locked (blocking; about 10 ms).
pub fn screen_locked() -> Option<bool> {
    let out = std::process::Command::new("/usr/sbin/ioreg").args(["-n", "Root", "-d1"]).output().ok()?;
    parse_locked(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "macos")]
fn has_bundle() -> bool {
    objc2_foundation::NSBundle::mainBundle().bundleIdentifier().is_some()
}

/// Asks once for permission to show notifications.
#[cfg(target_os = "macos")]
pub fn request_permission() {
    use objc2_user_notifications::{UNAuthorizationOptions, UNUserNotificationCenter};
    if !has_bundle() {
        return;
    }
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let done = block2::RcBlock::new(|_granted: objc2::runtime::Bool, _err: *mut objc2_foundation::NSError| {});
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound, &done);
}

/// Shows a notification. Notifications with the same `id` replace each other.
#[cfg(target_os = "macos")]
pub fn post(id: &str, title: &str, body: &str) {
    use objc2_foundation::NSString;
    use objc2_user_notifications::{UNMutableNotificationContent, UNNotificationRequest, UNUserNotificationCenter};
    if !has_bundle() {
        tracing::info!(title, body, "notification (no app bundle, not shown)");
        return;
    }
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    content.setThreadIdentifier(&NSString::from_str("hush"));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(id), &content, None);
    UNUserNotificationCenter::currentNotificationCenter().addNotificationRequest_withCompletionHandler(&request, None);
}

#[cfg(not(target_os = "macos"))]
pub fn request_permission() {}

#[cfg(not(target_os = "macos"))]
pub fn post(_: &str, _: &str, _: &str) {}

#[cfg(test)]
mod tests {
    use hush_ipc::AppInfo;

    use super::*;

    fn app() -> AppInfo {
        AppInfo {
            name: "Zoom".into(),
            path: "/Applications/zoom.us.app/Contents/MacOS/zoom.us".into(),
            code_id: None,
            pid: 1,
            uid: 501,
            is_system: false,
        }
    }

    #[test]
    fn notices_respect_preferences() {
        let on = Notifications::default();
        let off = Notifications { uploads: false, ..Notifications::default() };
        let up = Notice::Upload { app: app(), megabytes: 300 };
        assert!(text(&up, &on, None).unwrap().1.contains("300 MB"));
        assert_eq!(text(&up, &off, None), None);
        let first = Notice::FirstConnection { app: app(), server: "zoom.us".into() };
        assert!(text(&first, &on, Some("It is not signed: its developer is unknown.")).unwrap().1.contains("not signed"));
        let ended = Notice::TemporaryModeEnded { mode: "Learning".into(), recorded: 12 };
        assert!(
            text(
                &ended,
                &Notifications {
                    first_connection: false,
                    uploads: false,
                    blocked_sites: false,
                    tamper: false,
                    networks: false,
                    weekly_report: false,
                    threats: false,
                    devices: false,
                    time: false,
                    away_summary: false,
                    sensors: false,
                },
                None
            )
            .is_some(),
            "always shown"
        );
    }

    #[test]
    fn lock_state() {
        assert_eq!(parse_locked("  | \"IOConsoleLocked\" = Yes\n"), Some(true));
        assert_eq!(parse_locked("{\"IOConsoleLocked\"=No,"), Some(false));
        assert_eq!(parse_locked("nothing"), None);
    }

    #[test]
    fn reputations() {
        assert_eq!(
            reputation(true, "/A.app: accepted\nsource=Notarized Developer ID\norigin=...", Some(30)),
            "Signed and notarized by Apple."
        );
        assert!(reputation(false, "", Some(0)).starts_with("It is not signed"));
        assert!(reputation(false, "", Some(0)).ends_with("today."));
        assert!(reputation(true, "/x: rejected\nsource=Unnotarized Developer ID", None).contains("rejects"));
        assert_eq!(reputation(true, "/usr/libexec/x: accepted\nsource=Apple System", None), "Part of macOS.");
    }
}
