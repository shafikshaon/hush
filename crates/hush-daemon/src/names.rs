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

pub use hush_core::name::registrable_domain;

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
