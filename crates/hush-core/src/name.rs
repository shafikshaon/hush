//! Host and domain names.
//!
//! The engine compares names byte for byte, so every name must first go
//! through [`normalize`]: ASCII lowercase, no trailing dot. International
//! names must already be in their `xn--` (punycode) form.

/// Why a name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// Empty, too long, an empty label, or a character outside `a-z 0-9 - _`.
    #[error("invalid host or domain name: {0:?}")]
    Invalid(String),
}

/// Lowercases and validates a host or domain name.
pub fn normalize(name: &str) -> Result<String, NameError> {
    let trimmed = name.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let lower = trimmed.to_ascii_lowercase();
    if is_normalized(&lower) { Ok(lower) } else { Err(NameError::Invalid(name.to_owned())) }
}

/// True if `name` is already in the form [`normalize`] produces.
pub fn is_normalized(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// The name itself, then each parent domain: `a.b.c`, `b.c`, `c`.
pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::once(name).chain(name.match_indices('.').map(move |(i, _)| &name[i + 1..]))
}

/// Number of labels: `example.com` has 2.
pub fn label_count(name: &str) -> u16 {
    u16::try_from(name.split('.').count()).unwrap_or(u16::MAX)
}

/// Whether `host` is `domain` or one of its subdomains.
pub fn in_domain(host: &str, domain: &str) -> bool {
    host == domain || (host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Two-label public suffixes common enough to special-case (`example.co.uk`).
const SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"];

/// The registrable domain of a host, by a simple heuristic: the last two
/// labels, or three when the second-to-last is a common second-level label
/// under a country code (`bbc.co.uk`).
pub fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_owned();
    }
    let take = if labels[n - 1].len() == 2 && SECOND_LEVEL.contains(&labels[n - 2]) { 3 } else { 2 };
    labels[n - take.min(n)..].join(".")
}

/// Domains an answer could cover, from the host itself up to the registrable domain.
pub fn domain_choices(host: &str) -> Vec<String> {
    let top = registrable_domain(host);
    suffixes(host).take_while(|s| s.len() >= top.len()).map(str::to_owned).collect()
}

/// Domains that belong to the same site. Sources: the sites' own
/// documentation of the domains they serve from (facts, not a copied list).
pub const SITE_FAMILIES: &[&[&str]] = &[
    &["youtube.com", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com", "youtu.be", "youtubei.googleapis.com"],
    &["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "google.co.uk", "withgoogle.com"],
    &["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com", "messenger.com"],
    &["instagram.com", "cdninstagram.com"],
    &["whatsapp.com", "whatsapp.net"],
    &["twitter.com", "x.com", "twimg.com", "t.co"],
    &[
        "apple.com",
        "icloud.com",
        "icloud-content.com",
        "apple-cloudkit.com",
        "mzstatic.com",
        "cdn-apple.com",
        "aaplimg.com",
        "apple-dns.net",
    ],
    &[
        "microsoft.com",
        "live.com",
        "microsoftonline.com",
        "office.com",
        "office.net",
        "msftauth.net",
        "msauth.net",
        "sharepoint.com",
        "onedrive.com",
    ],
    &["amazon.com", "media-amazon.com", "ssl-images-amazon.com", "amazon.co.uk"],
    &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
    &["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
    &["linkedin.com", "licdn.com"],
    &["reddit.com", "redditmedia.com", "redd.it", "redditstatic.com"],
    &["wikipedia.org", "wikimedia.org"],
    &["spotify.com", "scdn.co", "spotifycdn.com"],
    &["slack.com", "slack-edge.com", "slack-msgs.com"],
    &["zoom.us", "zoom.com"],
    &["dropbox.com", "dropboxusercontent.com", "dropboxstatic.com"],
    &["tiktok.com", "tiktokcdn.com", "tiktokv.com"],
    &["twitch.tv", "jtvnw.net", "ttvnw.net"],
    &["discord.com", "discord.gg", "discordapp.com", "discordapp.net"],
    &["anthropic.com", "claude.ai"],
];

/// A site's family key: the first domain of its family, or the domain itself.
pub fn family(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for fam in SITE_FAMILIES {
        if fam.iter().any(|d| host == *d || host.ends_with(&format!(".{d}"))) {
            return fam[0].to_owned();
        }
    }
    registrable_domain(&host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(normalize(" WWW.Example.COM. ").unwrap(), "www.example.com");
        assert_eq!(normalize("_dmarc.example.com").unwrap(), "_dmarc.example.com");
        for bad in ["", ".", "a..b", "exa mple.com", "ünicode.de", &"a".repeat(64)] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("localhost"), "localhost");
        assert_eq!(domain_choices("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"]);
        assert_eq!(domain_choices("example.com"), ["example.com"]);
    }

    #[test]
    fn walks_suffixes() {
        assert_eq!(suffixes("a.b.c").collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
        assert_eq!(suffixes("c").collect::<Vec<_>>(), ["c"]);
    }

    #[test]
    fn domain_membership_respects_label_boundaries() {
        assert!(in_domain("example.com", "example.com"));
        assert!(in_domain("ads.example.com", "example.com"));
        assert!(!in_domain("badexample.com", "example.com"));
        assert!(!in_domain("com", "example.com"));
        assert_eq!(label_count("a.b.c"), 3);
    }
}
