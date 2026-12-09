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
    if is_normalized(&lower) {
        Ok(lower)
    } else {
        Err(NameError::Invalid(name.to_owned()))
    }
}

/// True if `name` is already in the form [`normalize`] produces.
pub fn is_normalized(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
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
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(normalize(" WWW.Example.COM. ").unwrap(), "www.example.com");
        assert_eq!(
            normalize("_dmarc.example.com").unwrap(),
            "_dmarc.example.com"
        );
        for bad in [
            "",
            ".",
            "a..b",
            "exa mple.com",
            "ünicode.de",
            &"a".repeat(64),
        ] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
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
