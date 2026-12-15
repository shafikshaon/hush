//! Lookalike domains: names made to pass for a well-known site, such as
//! `paypa1.com`, `rnicrosoft.com`, `pаypal.com` (Cyrillic а) or
//! `paypal.com.secure-login.net`.

use crate::name::{family, registrable_domain};

/// Sites that phishing imitates, and whether the name is distinctive enough
/// to also flag one-letter typos (short or common words are not).
pub const BRANDS: &[(&str, bool)] = &[
    ("paypal.com", true),
    ("google.com", true),
    ("gmail.com", true),
    ("youtube.com", true),
    ("apple.com", false),
    ("icloud.com", true),
    ("microsoft.com", true),
    ("microsoftonline.com", true),
    ("live.com", false),
    ("outlook.com", false),
    ("office.com", false),
    ("amazon.com", true),
    ("facebook.com", true),
    ("instagram.com", true),
    ("whatsapp.com", true),
    ("netflix.com", true),
    ("linkedin.com", true),
    ("twitter.com", true),
    ("x.com", false),
    ("github.com", true),
    ("dropbox.com", true),
    ("yahoo.com", false),
    ("binance.com", true),
    ("coinbase.com", true),
    ("metamask.io", true),
    ("kraken.com", false),
    ("blockchain.com", false),
    ("steamcommunity.com", true),
    ("steampowered.com", true),
    ("discord.com", true),
    ("telegram.org", true),
    ("adobe.com", false),
    ("docusign.com", true),
    ("dhl.com", false),
    ("fedex.com", false),
    ("ups.com", false),
    ("usps.com", false),
    ("chase.com", false),
    ("wellsfargo.com", true),
    ("bankofamerica.com", true),
    ("citibank.com", true),
    ("hsbc.com", false),
    ("americanexpress.com", true),
    ("mastercard.com", true),
    ("visa.com", false),
    ("stripe.com", false),
    ("spotify.com", true),
    ("tiktok.com", true),
    ("anthropic.com", true),
    ("claude.ai", false),
    ("openai.com", true),
    ("chatgpt.com", true),
    ("bkash.com", false),
    ("nagad.com.bd", false),
    ("dutchbanglabank.com", true),
    ("bracbank.com", true),
    ("roblox.com", true),
    ("epicgames.com", true),
    ("ebay.com", false),
    ("walmart.com", true),
    ("aliexpress.com", true),
    ("booking.com", true),
    ("airbnb.com", true),
    ("shopify.com", true),
    ("cloudflare.com", true),
    ("godaddy.com", true),
    ("namecheap.com", true),
    ("protonmail.com", true),
    ("samsung.com", true),
];

/// CDN and traffic-routing services that put their customers' names inside
/// their own (`www.apple.com.akadns.net`): not imitation.
pub const CDN_SITES: &[&str] = &[
    "akadns.net",
    "akamaiedge.net",
    "akamai.net",
    "edgekey.net",
    "edgesuite.net",
    "akamaized.net",
    "cloudfront.net",
    "azureedge.net",
    "azurefd.net",
    "trafficmanager.net",
    "msedge.net",
    "cloudflare.net",
    "fastly.net",
    "fastlylb.net",
    "footprint.net",
    "llnwd.net",
    "edgecastcdn.net",
    "impervadns.net",
    "awsglobalaccelerator.com",
    "amazonaws.com",
    "apple-dns.net",
    "aaplimg.com",
    "cdn77.org",
    "b-cdn.net",
];

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;

fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + 38)
}

/// Decodes one Punycode label (without the `xn--` prefix), RFC 3492.
pub fn punycode_decode(input: &str) -> Option<String> {
    let (basic, rest) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let mut digits = rest.bytes().peekable();
    while digits.peek().is_some() {
        let old = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let c = digits.next()?;
            let d = u32::from(match c {
                b'a'..=b'z' => c - b'a',
                b'A'..=b'Z' => c - b'A',
                b'0'..=b'9' => c - b'0' + 26,
                _ => return None,
            });
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if d < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = u32::try_from(out.len()).ok()? + 1;
        bias = adapt(i - old, len, old == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

/// The ASCII letter a character is commonly mistaken for.
fn confusable(c: char) -> char {
    match c {
        'а' | 'ɑ' | 'α' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'Ь' | 'ƅ' => 'b',
        'с' | 'ϲ' | 'ç' => 'c',
        'ԁ' | 'ɗ' => 'd',
        'е' | 'ε' | 'è' | 'é' | 'ê' | 'ë' | 'ё' => 'e',
        'ɡ' => 'g',
        'һ' => 'h',
        'і' | 'ι' | 'ı' | 'ì' | 'í' | 'î' | 'ï' | 'ӏ' => 'i',
        'ј' => 'j',
        'κ' | 'к' => 'k',
        'ł' => 'l',
        'ո' | 'ñ' | 'η' => 'n',
        'о' | 'ο' | 'ᴏ' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ө' => 'o',
        'р' | 'ρ' => 'p',
        'ԛ' => 'q',
        'ѕ' => 's',
        'τ' | 'т' => 't',
        'υ' | 'ս' | 'ù' | 'ú' | 'û' | 'ü' => 'u',
        'ν' | 'ѵ' => 'v',
        'ԝ' | 'ѡ' => 'w',
        'х' | 'χ' => 'x',
        'у' | 'ý' | 'ÿ' => 'y',
        'ᴢ' => 'z',
        other => other,
    }
}

/// How a label looks at a glance: confusable letters, digits and letter
/// pairs folded together (`rn` reads as `m`, `1`/`i` as `l`).
pub fn skeleton(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| match confusable(c.to_lowercase().next().unwrap_or(c)) {
            '0' => 'o',
            '1' | 'i' | '|' => 'l',
            '3' => 'e',
            '5' => 's',
            c => c,
        })
        .collect();
    s.replace("rn", "m").replace("vv", "w")
}

/// Whether two labels differ by exactly one insertion, deletion, change, or
/// swap of neighbouring letters.
fn one_edit_apart(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let mut i = 0;
    while i < a.len().min(b.len()) && a[i] == b[i] {
        i += 1;
    }
    let tail = |x: &[char], y: &[char]| x == y;
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => {
            tail(&a[i + 1..], &b[i + 1..]) || (i + 1 < a.len() && a[i] == b[i + 1] && a[i + 1] == b[i] && tail(&a[i + 2..], &b[i + 2..]))
        }
        std::cmp::Ordering::Less => tail(&a[i..], &b[i + 1..]),
        std::cmp::Ordering::Greater => tail(&a[i + 1..], &b[i..]),
    }
}

/// Decodes `xn--` labels so the name reads as it is shown to people.
pub fn display_form(name: &str) -> String {
    name.split('.').map(|l| l.strip_prefix("xn--").and_then(punycode_decode).unwrap_or_else(|| l.to_owned())).collect::<Vec<_>>().join(".")
}

/// The well-known site `name` imitates, if any.
pub fn imitates(name: &str) -> Option<&'static str> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let site = registrable_domain(&name);
    let labels: Vec<&str> = name.split('.').collect();
    let shown_site = display_form(&site);
    let shown_label = shown_site.split('.').next().unwrap_or("");
    let raw_label = site.split('.').next().unwrap_or("");
    for (brand, distinctive) in BRANDS {
        if site == *brand || family(&site) == family(brand) {
            return None; // The real site, or part of it.
        }
        let brand_label = brand.split('.').next().unwrap_or(brand);
        // paypal.com.secure-login.net: the real name placed in front of another site.
        let brand_labels: Vec<&str> = brand.split('.').collect();
        // (google.com.bd is Google's own country site: its site name starts with the brand.)
        if raw_label != brand_label
            && !CDN_SITES.contains(&site.as_str())
            && labels.windows(brand_labels.len()).any(|w| w == brand_labels.as_slice())
            && !(name == *brand || name.ends_with(&format!(".{brand}")))
        {
            return Some(brand);
        }
        // pаypal.com, paypa1.com, rnicrosoft.com: the same at a glance.
        if shown_label != brand_label && skeleton(shown_label) == skeleton(brand_label) {
            return Some(brand);
        }
        // paypall.com, gooogle.com: one letter off.
        if *distinctive && brand_label.len() >= 6 && raw_label.is_ascii() && one_edit_apart(raw_label, brand_label) {
            return Some(brand);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punycode() {
        assert_eq!(punycode_decode("pypal-4ve").as_deref(), Some("pаypal"));
        assert_eq!(punycode_decode("pple-43d").as_deref(), Some("аpple"));
        assert_eq!(punycode_decode("ggle-55da").as_deref(), Some("gооgle"));
        assert_eq!(punycode_decode("mrosoft-yjg2q").as_deref(), Some("mісrosoft"));
        assert_eq!(punycode_decode("bcher-kva").as_deref(), Some("bücher"));
        assert_eq!(punycode_decode("!!"), None);
    }

    #[test]
    fn catches_lookalikes() {
        for (name, brand) in [
            ("xn--pypal-4ve.com", "paypal.com"),
            ("xn--pple-43d.com", "apple.com"),
            ("paypa1.com", "paypal.com"),
            ("rnicrosoft.com", "microsoft.com"),
            ("linkedln.com", "linkedin.com"),
            ("gooogle.com", "google.com"),
            ("paypall.net", "paypal.com"),
            ("netfilx.com", "netflix.com"),
            ("login.paypal.com.account-verify.net", "paypal.com"),
            ("www.amazon.com.deals.example", "amazon.com"),
        ] {
            assert_eq!(imitates(name), Some(brand), "{name}");
        }
    }

    #[test]
    fn leaves_real_sites_alone() {
        for name in [
            "www.paypal.com",
            "paypal-objects.com",
            "accounts.google.com",
            "i.ytimg.com",
            "www.apple.com",
            "appleid.apple.com",
            "s3.amazonaws.com",
            "facebook.net",
            "google.co.uk",
            "login.microsoftonline.com",
            "applet.example",
            "ups.co.uk",
            "modern.com",
            "example.com",
            "xn--bcher-kva.de",
            "githubusercontent.com",
            "offices.example",
            "google.com.bd",
            "www.amazon.com.au",
            "box.com",
            "mail.x.com",
            "radarsubmissions.apple.com.akadns.net",
            "www.paypal.com.edgekey.net",
        ] {
            assert_eq!(imitates(name), None, "{name}");
        }
    }
}

#[cfg(test)]
mod real_names {
    /// Run with HUSH_NAMES=<file of names> to list what would be flagged.
    #[test]
    #[ignore]
    fn flagged_in_a_real_log() {
        let Ok(path) = std::env::var("HUSH_NAMES") else { return };
        for name in std::fs::read_to_string(path).unwrap().lines() {
            if let Some(b) = super::imitates(name) {
                println!("FLAG {name} -> {b}");
            }
        }
    }
}
