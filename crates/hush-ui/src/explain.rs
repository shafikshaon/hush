//! Plain-English explanations: why a connection or lookup was allowed or blocked,
//! and what would change it.

use hush_core::{BlocklistInfo, RuleRecord, builtin};
use hush_ipc::{ConnectionEvent, DecidedBy, Verdict};

/// A suggested way to change the outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Remedy {
    /// Create an allow rule for this app and server.
    AllowThisApp,
    /// Always allow the site for every app (overrides blocklists).
    AllowSiteEverywhere(String),
    /// Edit or remove the rule that decided.
    EditRule(u64),
    /// Change a setting on a page.
    Setting {
        /// The page.
        page: &'static str,
        /// What to change there.
        what: &'static str,
    },
    /// Nothing to do (it is not blocked, or it is waiting for you).
    None,
}

/// An explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// One line: what happened.
    pub headline: String,
    /// Why, in a sentence or two.
    pub detail: String,
    /// What would change it.
    pub remedies: Vec<Remedy>,
}

fn site(c: &ConnectionEvent) -> Option<String> {
    c.hostname.as_deref().map(hush_core::name::registrable_domain)
}

/// Explains a connection's verdict. `rule` and `list` are the rule or list
/// that decided, when the caller could find them.
pub fn connection(c: &ConnectionEvent, rule: Option<&RuleRecord>, list: Option<&BlocklistInfo>) -> Explanation {
    let server = c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string());
    let blocked = c.verdict == Verdict::Denied;
    let headline = match c.verdict {
        Verdict::Allowed => format!("{} was allowed to connect to {server}", c.app.name),
        Verdict::Denied => format!("{} was blocked from connecting to {server}", c.app.name),
        Verdict::Pending => format!("{} is waiting for your answer about {server}", c.app.name),
    };
    let allow_fixes = |extra: Vec<Remedy>| if blocked { [vec![Remedy::AllowThisApp], extra].concat() } else { Vec::new() };
    let (detail, remedies) = match c.decided_by {
        DecidedBy::Rule(id) if builtin::is_builtin(id.0) => {
            let name = builtin::builtin_name(id.0).unwrap_or("A built-in rule");
            let (page, what) = match id.0 {
                x if x == builtin::ids::KILL_DENY => ("Network", "connect your VPN, pause the kill switch, or trust this network"),
                x if (builtin::ids::LOCK_LAST..=builtin::ids::LOCK_DENY).contains(&x) => ("Time", "End lockdown"),
                x if (builtin::ids::SCHEDULE_LAST..=builtin::ids::SCHEDULE_FIRST).contains(&x) => ("Time", "the schedule that is active"),
                x if (builtin::ids::BUDGET_LAST..=builtin::ids::BUDGET_FIRST).contains(&x) => ("Time", "raise or remove the time budget"),
                x if x == builtin::ids::QUIET => ("Settings", "Quiet macOS services"),
                x if x >= builtin::ids::BYPASS_DOH => ("DNS Protection", "Bypass protection, or add the app as a trusted network app"),
                x if (builtin::ids::PLAINTEXT_LAST..=builtin::ids::PLAINTEXT_FIRST).contains(&x) => {
                    ("Settings", "Block unencrypted connections (the site does not offer HTTPS)")
                }
                _ => ("Security Checkup", "Trusted network apps"),
            };
            let detail = format!("Decided by Hush's built-in rule \"{name}\".");
            let remedies = if blocked && x_is_high(id.0) {
                vec![Remedy::Setting { page, what }]
            } else if blocked {
                vec![Remedy::AllowThisApp, Remedy::Setting { page, what }]
            } else {
                Vec::new()
            };
            (detail, remedies)
        }
        DecidedBy::Rule(id) => {
            let what = rule.map(crate::views::rules_text).unwrap_or_else(|| format!("rule {}", id.0));
            let note = rule.filter(|r| !r.meta.notes.is_empty()).map(|r| format!(" Note: {}.", r.meta.notes)).unwrap_or_default();
            (format!("Your rule decided: {what}.{note}"), vec![Remedy::EditRule(id.0)])
        }
        DecidedBy::Blocklist(id) => {
            let name = list.map_or_else(|| format!("blocklist {}", id.0), |l| format!("\"{}\"", l.name));
            let category = list.filter(|l| !l.category.is_empty()).map(|l| format!(" ({})", l.category)).unwrap_or_default();
            let extra = site(c).map(Remedy::AllowSiteEverywhere).into_iter().collect();
            (format!("The server is on the blocklist {name}{category}. Your own allow rules take precedence over lists."), allow_fixes(extra))
        }
        DecidedBy::SilentMode => (
            if blocked {
                "No rule covers this, and the mode is \"Silent: deny\": new connections are blocked and listed for review.".into()
            } else {
                "No rule covers this, and the mode is \"Silent: allow\".".into()
            },
            allow_fixes(Vec::new()),
        ),
        DecidedBy::Away => (
            "The screen was locked and Away mode was on: only connections your rules allow may start.".into(),
            allow_fixes(vec![Remedy::Setting { page: "Network", what: "Away mode" }]),
        ),
        DecidedBy::Snooze => ("Hush was snoozed: everything not blocked by a rule or list was allowed.".into(), Vec::new()),
        DecidedBy::Learning => ("Learning mode allowed and recorded it for review.".into(), Vec::new()),
        DecidedBy::Smart => ("Smart alerts: you already allow this app to use the same site, so this server was allowed too.".into(), Vec::new()),
        DecidedBy::Alert => ("You answered an alert for this connection only.".into(), allow_fixes(Vec::new())),
        DecidedBy::Pending => ("Alert mode holds it until you answer, in the alert window or under Alerts & Review.".into(), vec![Remedy::None]),
        DecidedBy::Fallback => (
            "Hush could not ask you (no app window, or the service was restarting), so the fallback policy applied (Settings → When Hush is unavailable).".into(),
            allow_fixes(Vec::new()),
        ),
    };
    Explanation { headline, detail, remedies }
}

/// A few words for the log and the Inspector.
pub fn short(by: DecidedBy) -> String {
    match by {
        DecidedBy::Rule(r) => builtin::builtin_name(r.0).map_or_else(|| format!("rule {}", r.0), str::to_owned),
        DecidedBy::Blocklist(l) => format!("blocklist {}", l.0),
        DecidedBy::SilentMode => "Silent mode".into(),
        DecidedBy::Alert => "your answer".into(),
        DecidedBy::Pending => "nobody yet".into(),
        DecidedBy::Fallback => "the fallback policy".into(),
        DecidedBy::Smart => "smart alerts (same site)".into(),
        DecidedBy::Snooze => "snooze".into(),
        DecidedBy::Learning => "learning mode".into(),
        DecidedBy::Away => "Away mode (screen locked)".into(),
    }
}

/// High-priority built-in rules: an ordinary allow rule cannot override them.
fn x_is_high(id: u64) -> bool {
    (builtin::ids::KILL_LAST..=builtin::ids::KILL_DENY).contains(&id) || (builtin::ids::BUDGET_LAST..=builtin::ids::LOCK_DENY).contains(&id)
}

/// Explains a DNS answer from its "blocked" reason.
pub fn lookup(name: &str, app: Option<&str>, blocked: Option<&str>) -> Explanation {
    let who = app.unwrap_or("A program");
    let site = hush_core::name::registrable_domain(name.trim_end_matches('.'));
    match blocked {
        None => Explanation {
            headline: format!("{who} looked up {name}"),
            detail: "The lookup was answered normally.".into(),
            remedies: Vec::new(),
        },
        Some("SafeSearch") => Explanation {
            headline: format!("{name} was sent to its SafeSearch version"),
            detail: "SafeSearch is on in DNS Protection → Safe browsing.".into(),
            remedies: vec![Remedy::Setting { page: "DNS Protection", what: "SafeSearch" }],
        },
        Some("YouTube Restricted Mode") => Explanation {
            headline: format!("{name} was sent to YouTube Restricted Mode"),
            detail: "YouTube Restricted Mode is on in DNS Protection → Safe browsing.".into(),
            remedies: vec![Remedy::Setting { page: "DNS Protection", what: "YouTube Restricted Mode" }],
        },
        Some(r) if r.starts_with("Rule ") => Explanation {
            headline: format!("{name} was blocked by your rule"),
            detail: format!("{r} blocks this name for every port, so the lookup itself is blocked."),
            remedies: r[5..].parse().map(Remedy::EditRule).into_iter().collect(),
        },
        Some("Bypass protection") => Explanation {
            headline: format!("{name} was blocked by bypass protection"),
            detail: "Apps may not use their own DNS while bypass protection is on.".into(),
            remedies: vec![Remedy::Setting { page: "DNS Protection", what: "Bypass protection, or trust the app (Security Checkup)" }],
        },
        Some("Rebinding protection") => Explanation {
            headline: format!("{name} pointed at your local network"),
            detail: "Rebinding protection blocks public names that answer with local addresses.".into(),
            remedies: vec![Remedy::AllowSiteEverywhere(site)],
        },
        Some(category) => Explanation {
            headline: format!("{name} was blocked: {category}"),
            detail: format!("DNS filtering blocks the {category} category. {who} received 0.0.0.0, so no connection was made."),
            remedies: vec![Remedy::AllowSiteEverywhere(site), Remedy::Setting { page: "DNS Protection", what: "the categories" }],
        },
    }
}

#[cfg(test)]
mod tests {
    use hush_core::RuleId;
    use hush_ipc::{AppInfo, Location};

    use super::*;

    fn conn(verdict: Verdict, by: DecidedBy) -> ConnectionEvent {
        ConnectionEvent {
            id: 1,
            ts: 0,
            app: AppInfo { name: "Chrome".into(), path: "/x".into(), code_id: None, pid: 1, uid: 501, is_system: false },
            helper: None,
            direction: hush_core::Direction::Outgoing,
            protocol: 6,
            remote_ip: "1.2.3.4".parse().unwrap(),
            remote_port: 443,
            local_port: 5000,
            hostname: Some("i.ytimg.com".into()),
            hostname_source: None,
            verdict,
            decided_by: by,
            bytes_in: 0,
            bytes_out: 0,
            open: false,
            location: Location::default(),
            site: None,
        }
    }

    #[test]
    fn every_reason_has_an_explanation() {
        let all = [
            DecidedBy::Rule(RuleId(5)),
            DecidedBy::Rule(RuleId(builtin::ids::KILL_DENY)),
            DecidedBy::Rule(RuleId(builtin::ids::PLAINTEXT_FIRST)),
            DecidedBy::Blocklist(hush_core::ListId(3)),
            DecidedBy::SilentMode,
            DecidedBy::Alert,
            DecidedBy::Pending,
            DecidedBy::Fallback,
            DecidedBy::Smart,
            DecidedBy::Snooze,
            DecidedBy::Learning,
            DecidedBy::Away,
        ];
        for by in all {
            let e = connection(&conn(Verdict::Denied, by), None, None);
            assert!(!e.detail.is_empty(), "{by:?}");
        }
    }

    #[test]
    fn remedies_fit_the_cause() {
        let kill = connection(&conn(Verdict::Denied, DecidedBy::Rule(RuleId(builtin::ids::KILL_DENY))), None, None);
        assert!(!kill.remedies.contains(&Remedy::AllowThisApp), "an allow rule cannot beat the kill switch");
        let list = connection(&conn(Verdict::Denied, DecidedBy::Blocklist(hush_core::ListId(3))), None, None);
        assert!(list.remedies.contains(&Remedy::AllowSiteEverywhere("ytimg.com".into())));
        let ok = connection(&conn(Verdict::Allowed, DecidedBy::SilentMode), None, None);
        assert!(ok.remedies.is_empty());
        let dns = lookup("www.example.com", Some("Safari"), Some("Adult"));
        assert!(dns.headline.contains("Adult") && dns.remedies.contains(&Remedy::AllowSiteEverywhere("example.com".into())));
        assert_eq!(lookup("x.test", None, Some("Rule 12")).remedies, vec![Remedy::EditRule(12)]);
    }
}
