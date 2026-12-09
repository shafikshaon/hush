//! Display names and domain suggestions.

/// A readable name for an executable: the app bundle name, or the file name.
pub fn app_name(path: &str) -> String {
    // The outermost ".app" wins: helpers inside an app are shown as that app's part.
    if let Some(i) = path.find(".app/") {
        let before = &path[..i];
        return before.rsplit('/').next().unwrap_or(before).to_owned();
    }
    path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(path).to_owned()
}

/// Two-label public suffixes common enough to special-case (`example.co.uk`).
const SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"];

/// The registrable domain of a host, by a simple heuristic: two labels, or
/// three when the second-to-last is a common second-level label under a
/// country code.
pub fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_owned();
    }
    let n = labels.len();
    let take = if labels[n - 1].len() == 2 && SECOND_LEVEL.contains(&labels[n - 2]) { 3 } else { 2 };
    labels[n - take.min(n)..].join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_apps() {
        assert_eq!(app_name("/Applications/Safari.app/Contents/MacOS/Safari"), "Safari");
        assert_eq!(app_name("/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper"), "Slack");
        assert_eq!(app_name("/usr/bin/curl"), "curl");
    }

    #[test]
    fn suggests_domains() {
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("localhost"), "localhost");
    }
}
