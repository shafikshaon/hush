//! `hush://` links, for Shortcuts and Focus automations.
//!
//! - `hush://mode/alert` · `hush://mode/deny` · `hush://mode/allow`
//! - `hush://profile/Work` · `hush://profile/none`
//! - `hush://snooze/15` (minutes; `0` resumes) · `hush://learn/1440`
//! - `hush://category/Social%20media/on` · `.../off`
//! - `hush://open/network` (any sidebar page)

use hush_core::FilterMode;

/// What a link asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlAction {
    /// Switch the filter mode.
    Mode(FilterMode),
    /// Switch to a profile by name, or to none.
    Profile(Option<String>),
    /// Snooze for minutes (0 resumes).
    Snooze(u64),
    /// Learn for minutes (0 stops).
    Learn(u64),
    /// Turn a blocklist category on or off (and DNS filtering on, when on).
    Category(String, bool),
    /// Show a page.
    Open(String),
    /// Lockdown on or off.
    Lockdown(bool),
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                    continue;
                }
                Err(_) => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a `hush://` link.
pub fn parse(url: &str) -> Result<UrlAction, String> {
    let rest = url.strip_prefix("hush://").ok_or("not a hush:// link")?;
    let parts: Vec<String> = rest.trim_end_matches('/').split('/').map(decode).collect();
    let arg = |i: usize| parts.get(i).map(String::as_str).unwrap_or("");
    let minutes = |s: &str| s.parse::<u64>().map(|m| m.min(7 * 24 * 60)).map_err(|_| format!("\"{s}\" is not a number of minutes"));
    Ok(match arg(0).to_ascii_lowercase().as_str() {
        "mode" => UrlAction::Mode(match arg(1).to_ascii_lowercase().as_str() {
            "alert" => FilterMode::Alert,
            "deny" | "silent-deny" => FilterMode::SilentDeny,
            "allow" | "silent-allow" => FilterMode::SilentAllow,
            m => return Err(format!("unknown mode \"{m}\" (alert, deny or allow)")),
        }),
        "profile" => match arg(1) {
            "" | "none" | "off" => UrlAction::Profile(None),
            name => UrlAction::Profile(Some(name.to_owned())),
        },
        "snooze" => UrlAction::Snooze(minutes(arg(1))?),
        "learn" => UrlAction::Learn(minutes(arg(1))?),
        "category" => {
            let on = match arg(2).to_ascii_lowercase().as_str() {
                "on" | "block" => true,
                "off" | "allow" => false,
                x => return Err(format!("\"{x}\": use on or off")),
            };
            if arg(1).is_empty() {
                return Err("which category?".into());
            }
            UrlAction::Category(arg(1).to_owned(), on)
        }
        "open" => UrlAction::Open(arg(1).to_ascii_lowercase()),
        "lockdown" => UrlAction::Lockdown(match arg(1).to_ascii_lowercase().as_str() {
            "on" | "" => true,
            "off" => false,
            x => return Err(format!("\"{x}\": use on or off")),
        }),
        other => return Err(format!("unknown action \"{other}\"")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links() {
        assert_eq!(parse("hush://mode/alert"), Ok(UrlAction::Mode(FilterMode::Alert)));
        assert_eq!(parse("hush://mode/deny/"), Ok(UrlAction::Mode(FilterMode::SilentDeny)));
        assert_eq!(parse("hush://profile/Deep%20Work"), Ok(UrlAction::Profile(Some("Deep Work".into()))));
        assert_eq!(parse("hush://profile/none"), Ok(UrlAction::Profile(None)));
        assert_eq!(parse("hush://snooze/15"), Ok(UrlAction::Snooze(15)));
        assert_eq!(parse("hush://learn/99999"), Ok(UrlAction::Learn(7 * 24 * 60)), "capped at a week");
        assert_eq!(parse("hush://category/Social%20media/on"), Ok(UrlAction::Category("Social media".into(), true)));
        assert_eq!(parse("hush://open/Network"), Ok(UrlAction::Open("network".into())));
        assert_eq!(parse("hush://lockdown/off"), Ok(UrlAction::Lockdown(false)));
        assert_eq!(parse("hush://lockdown"), Ok(UrlAction::Lockdown(true)));
        assert!(parse("hush://mode/maybe").is_err());
        assert!(parse("hush://snooze/soon").is_err());
        assert!(parse("http://mode/alert").is_err());
        assert!(parse("hush://category//on").is_err());
        assert_eq!(decode("a%2"), "a%2", "a broken escape is kept");
    }
}
