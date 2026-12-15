//! Blocklists: parsing, downloading with HTTP validators, integrity checks and
//! atomic replacement of the stored copy.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hush_core::net::IpNet;
use hush_core::{BlocklistInfo, ListFormat, ListId, UpdateInterval, name};
use sha2::{Digest, Sha256};

/// Largest list accepted, in bytes.
pub const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;

/// Errors while updating a list.
#[derive(Debug, thiserror::Error)]
pub enum ListError {
    /// Network or HTTP failure.
    #[error("download failed: {0}")]
    Http(String),
    /// Only HTTPS sources are accepted.
    #[error("only https:// URLs are allowed")]
    NotHttps,
    /// The download parsed to nothing usable, which usually means an error page.
    #[error("the download contains no usable entries")]
    Empty,
    /// Saving failed.
    #[error("saving failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Entries of a parsed list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Exact hosts.
    pub hosts: Vec<String>,
    /// Domains with subdomains.
    pub domains: Vec<String>,
    /// Networks.
    pub networks: Vec<IpNet>,
    /// Lines that were not understood.
    pub invalid: usize,
}

impl Parsed {
    /// Number of usable entries.
    pub fn len(&self) -> usize {
        self.hosts.len() + self.domains.len() + self.networks.len()
    }

    /// No usable entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// As an engine blocklist.
    pub fn into_blocklist(self, id: ListId, enabled: bool) -> hush_core::Blocklist {
        hush_core::Blocklist { id, enabled, hosts: self.hosts, domains: self.domains, networks: self.networks }
    }
}

/// Names a hosts file maps to itself that must never be blocked.
const HOSTS_BOILERPLATE: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

fn strip_comment(line: &str) -> &str {
    let line = line.split('#').next().unwrap_or("");
    line.split(';').next().unwrap_or("").trim()
}

/// Parses list text in the given format.
pub fn parse(format: ListFormat, text: &str) -> Parsed {
    let mut p = Parsed::default();
    match format {
        ListFormat::Hosts => {
            for line in text.lines().map(strip_comment).filter(|l| !l.is_empty()) {
                let mut parts = line.split_whitespace();
                let Some(_addr) = parts.next() else { continue };
                for host in parts {
                    if HOSTS_BOILERPLATE.contains(&host) {
                        continue;
                    }
                    match name::normalize(host) {
                        Ok(h) => p.hosts.push(h),
                        Err(_) => p.invalid += 1,
                    }
                }
            }
        }
        ListFormat::Domains => {
            for line in text.lines().map(strip_comment).filter(|l| !l.is_empty()) {
                // Accept a leading "*." or "||domain^" from adblock-style lists.
                let d = line.trim_start_matches("*.").trim_start_matches("||").trim_end_matches('^');
                match name::normalize(d) {
                    Ok(d) => p.domains.push(d),
                    Err(_) => p.invalid += 1,
                }
            }
        }
        ListFormat::Addresses => {
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';')) {
                // JSON lines (Spamhaus DROP): {"cidr": "...", ...}; metadata lines have no cidr.
                if line.starts_with('{') {
                    if let Some(c) = serde_json::from_str::<serde_json::Value>(line)
                        .ok()
                        .and_then(|v| v.get("cidr").and_then(|c| c.as_str()).map(str::to_owned))
                    {
                        match c.parse() {
                            Ok(n) => p.networks.push(n),
                            Err(_) => p.invalid += 1,
                        }
                    }
                    continue;
                }
                let mut w = Vec::new();
                let nets = hush_core::lsrules::parse_addresses(&serde_json::Value::String(strip_comment(line).to_owned()), &mut w);
                p.invalid += w.len();
                p.networks.extend(nets);
            }
        }
        ListFormat::Adblock => {
            let mut allow = std::collections::HashSet::new();
            for line in
                text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('[') && !l.starts_with('#'))
            {
                let (exception, rule) = match line.strip_prefix("@@") {
                    Some(r) => (true, r),
                    None => (false, line),
                };
                // Only whole-domain rules fit a firewall: `||domain^` with optional modifiers.
                let Some(rest) = rule.strip_prefix("||") else { continue };
                let Some((domain, tail)) = rest.split_once('^') else { continue };
                if !(tail.is_empty() || tail.starts_with('$')) || tail.contains("badfilter") {
                    continue;
                }
                match name::normalize(domain) {
                    Ok(d) if exception => {
                        allow.insert(d);
                    }
                    Ok(d) => p.domains.push(d),
                    // Wildcards and paths are not domains; they are skipped, not errors.
                    Err(_) => {}
                }
            }
            p.domains.retain(|d| !allow.contains(d));
        }
        ListFormat::Lsrules => match hush_core::lsrules::parse(text) {
            Ok(f) => {
                p.domains = f.denied_domains.iter().filter_map(|d| name::normalize(d).ok()).collect();
                p.hosts = f.denied_hosts.iter().filter_map(|d| name::normalize(d).ok()).collect();
                p.networks = f.denied_networks;
                p.invalid = f.warnings.len() + (f.denied_domains.len() - p.domains.len()) + (f.denied_hosts.len() - p.hosts.len());
            }
            Err(_) => p.invalid += 1,
        },
    }
    p.hosts.sort_unstable();
    p.hosts.dedup();
    p.domains.sort_unstable();
    p.domains.dedup();
    p.networks.sort_unstable();
    p.networks.dedup();
    p
}

/// Result of a download attempt.
#[derive(Debug)]
pub enum Fetched {
    /// The server says our copy is current.
    NotModified,
    /// New contents.
    Updated {
        /// Body.
        text: String,
        /// `ETag` header.
        etag: Option<String>,
        /// `Last-Modified` header.
        last_modified: Option<String>,
        /// SHA-256 of the body, hex.
        sha256: String,
    },
}

/// Downloads a list, sending the stored validators so unchanged lists cost nothing.
pub fn fetch(url: &str, etag: Option<&str>, last_modified: Option<&str>) -> Result<Fetched, ListError> {
    if !url.starts_with("https://") {
        return Err(ListError::NotHttps);
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent("Hush blocklist updater")
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build()
        .into();
    let mut req = agent.get(url);
    if let Some(e) = etag {
        req = req.header("If-None-Match", e);
    }
    if let Some(m) = last_modified {
        req = req.header("If-Modified-Since", m);
    }
    let mut resp = req.call().map_err(|e| ListError::Http(e.to_string()))?;
    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(Fetched::NotModified);
    }
    if !(200..300).contains(&status) {
        return Err(ListError::Http(format!("HTTP status {status}")));
    }
    let header = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let (etag, last_modified) = (header("etag"), header("last-modified"));
    let bytes = resp.body_mut().with_config().limit(MAX_LIST_BYTES).read_to_vec().map_err(|e| ListError::Http(e.to_string()))?;
    let sha256 = hex(&Sha256::digest(&bytes));
    Ok(Fetched::Updated { text: String::from_utf8_lossy(&bytes).into_owned(), etag, last_modified, sha256 })
}

/// Downloads a binary file over HTTPS, up to `limit` bytes.
pub fn fetch_bytes(url: &str, limit: u64) -> Result<Vec<u8>, ListError> {
    if !url.starts_with("https://") {
        return Err(ListError::NotHttps);
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(600)))
        .user_agent("Hush")
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build()
        .into();
    let mut resp = agent.get(url).call().map_err(|e| ListError::Http(e.to_string()))?;
    resp.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| ListError::Http(e.to_string()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where a list's text is stored.
pub fn list_path(dir: &Path, id: ListId) -> PathBuf {
    dir.join(format!("{}.txt", id.0))
}

/// Writes a list atomically: temporary file, flush to disk, then rename.
pub fn save_atomically(dir: &Path, id: ListId, text: &str) -> Result<(), ListError> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", id.0));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, list_path(dir, id))?;
    Ok(())
}

/// Loads a stored list, if present.
pub fn load(dir: &Path, info: &BlocklistInfo) -> Option<Parsed> {
    std::fs::read_to_string(list_path(dir, info.id)).ok().map(|t| parse(info.format, &t))
}

/// Refreshes a list: download, check, save. Returns the parsed contents if they changed.
pub fn refresh(dir: &Path, info: &mut BlocklistInfo, now: u64) -> Result<Option<Parsed>, ListError> {
    let Some(url) = info.url.clone() else {
        return Ok(None);
    };
    let result = fetch(&url, info.etag.as_deref(), info.last_modified.as_deref());
    match result {
        Ok(Fetched::NotModified) => {
            info.last_update = Some(now);
            info.error = None;
            Ok(None)
        }
        Ok(Fetched::Updated { text, etag, last_modified, sha256: _ }) => {
            let parsed = parse(info.format, &text);
            // A download that parses to nothing, or mostly to garbage, is rejected and the old copy kept.
            if parsed.is_empty() || parsed.invalid > parsed.len() {
                info.error = Some(ListError::Empty.to_string());
                return Err(ListError::Empty);
            }
            save_atomically(dir, info.id, &text)?;
            info.etag = etag;
            info.last_modified = last_modified;
            info.last_update = Some(now);
            info.entries = parsed.len() as u64;
            info.error = None;
            Ok(Some(parsed))
        }
        Err(e) => {
            info.error = Some(e.to_string());
            Err(e)
        }
    }
}

/// Whether a list is due for a refresh.
pub fn is_due(info: &BlocklistInfo, now: u64) -> bool {
    match (info.url.as_ref(), info.interval.seconds(), info.last_update) {
        (None, _, _) | (_, None, _) => false,
        (Some(_), Some(_), None) => true,
        (Some(_), Some(every), Some(last)) => now.saturating_sub(last) >= every,
    }
}

/// The curated catalog. Licenses are recorded in `docs/THIRD_PARTY.md`.
pub fn catalog() -> Vec<BlocklistInfo> {
    let entry = |category: &str, name: &str, description: &str, url: &str, format, enabled, license: &str| BlocklistInfo {
        category: category.into(),
        id: ListId(0),
        name: name.into(),
        description: description.into(),
        url: Some(url.into()),
        format,
        interval: UpdateInterval::Daily,
        enabled,
        license: license.into(),
        etag: None,
        last_modified: None,
        last_update: None,
        entries: 0,
        error: None,
    };
    vec![
        entry(
            "Malware",
            "Spamhaus DROP (IPv4)",
            "Networks run by criminal operations: malware, botnet controllers, hijacked ranges.",
            "https://www.spamhaus.org/drop/drop_v4.json",
            ListFormat::Addresses,
            true,
            "Free of charge under the Spamhaus DROP terms (https://www.spamhaus.org/drop/terms/)",
        ),
        entry(
            "Malware",
            "Spamhaus DROP (IPv6)",
            "IPv6 networks run by criminal operations.",
            "https://www.spamhaus.org/drop/drop_v6.json",
            ListFormat::Addresses,
            true,
            "Free of charge under the Spamhaus DROP terms (https://www.spamhaus.org/drop/terms/)",
        ),
        entry(
            "Ads & malware",
            "StevenBlack Unified hosts",
            "Advertising and malware hosts merged from several sources. May break some sites.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            ListFormat::Hosts,
            false,
            "MIT (https://github.com/StevenBlack/hosts)",
        ),
        entry(
            "Ads & trackers",
            "AdGuard DNS filter",
            "Advertising, tracking and analytics domains, as used by AdGuard DNS.",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            ListFormat::Adblock,
            false,
            "GPL-3.0 (https://github.com/AdguardTeam/AdGuardSDNSFilter)",
        ),
        entry(
            "Adult",
            "StevenBlack adult content",
            "Pornography sites. Blocks whole domains for every app.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
            ListFormat::Hosts,
            false,
            "MIT (https://github.com/StevenBlack/hosts)",
        ),
        entry(
            "Gambling",
            "StevenBlack gambling",
            "Gambling sites.",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
            ListFormat::Hosts,
            false,
            "MIT (https://github.com/StevenBlack/hosts)",
        ),
        entry(
            "Social media",
            "StevenBlack social media",
            "Social networks (Facebook, Instagram, TikTok, X and others).",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
            ListFormat::Hosts,
            false,
            "MIT (https://github.com/StevenBlack/hosts)",
        ),
        entry(
            "Phishing",
            "Phishing Army",
            "Phishing domains aggregated from community sources.",
            "https://phishing.army/download/phishing_army_blocklist.txt",
            ListFormat::Domains,
            false,
            "See \"Usage & licensing\" at https://phishing.army",
        ),
        entry(
            "Malware",
            "HaGeZi Threat Intelligence Feeds (medium)",
            "Malware, command-and-control, cryptojacking, scam and phishing domains gathered from many threat feeds. About 290,000 entries.",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
            ListFormat::Domains,
            false,
            "GPL-3.0 (https://github.com/hagezi/dns-blocklists); downloaded, not bundled",
        ),
        entry(
            "New domains",
            "Newly registered domains (last 7 days)",
            "Domains registered in the past week. Scams and malware use them before other lists catch up. Large list; may block brand-new legitimate sites.",
            "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt",
            ListFormat::Domains,
            false,
            "GPL-3.0 (https://github.com/hagezi/nrd); downloaded, not bundled",
        ),
        entry(
            "New domains",
            "Newly registered domains (8 to 14 days old)",
            "Together with the 7-day list, covers the last two weeks.",
            "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd14-8.txt",
            ListFormat::Domains,
            false,
            "GPL-3.0 (https://github.com/hagezi/nrd); downloaded, not bundled",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_files() {
        let p = parse(
            ListFormat::Hosts,
            "# c\n127.0.0.1 localhost\n0.0.0.0 Ads.Example.com tracker.test # t\n::1 ip6-localhost\n0.0.0.0 bad_host!\n",
        );
        assert_eq!(p.hosts, ["ads.example.com", "tracker.test"]);
        assert_eq!(p.invalid, 1);
    }

    #[test]
    fn parses_domain_lists() {
        let p = parse(ListFormat::Domains, "# c\nexample.com\n*.wild.test\n||adblock.test^\nexample.com\n\nnot a domain\n");
        assert_eq!(p.domains, ["adblock.test", "example.com", "wild.test"]);
        assert_eq!(p.invalid, 1);
    }

    #[test]
    fn parses_address_lists_including_drop_json() {
        let text = "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\",\"records\":1}\n10.0.0.0/8 ; comment\n# x\n192.168.1.1-192.168.1.2\nnonsense\n";
        let p = parse(ListFormat::Addresses, text);
        let shown: Vec<String> = p.networks.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["1.10.16.0/20", "10.0.0.0/8", "192.168.1.1/32", "192.168.1.2/32"]);
        assert_eq!(p.invalid, 1);
    }

    #[test]
    fn parses_adblock_lists() {
        let text = "! Title: test\n[Adblock Plus 2.0]\n||ads.example.com^\n||tracker.test^$important\n||ok.example.com^\n@@||ok.example.com^\n||cdn.example.com/path^\n||*.wild.test^\n/regex/\n||x.test^$badfilter\nexample.org##.banner\n";
        let p = parse(ListFormat::Adblock, text);
        assert_eq!(p.domains, ["ads.example.com", "tracker.test"]);
        assert_eq!(p.invalid, 0, "unsupported rule types are skipped, not errors");
    }

    /// Downloads and parses the adult-content and AdGuard lists. `cargo test -- --ignored`.
    #[test]
    #[ignore = "needs network"]
    fn real_catalog_lists_parse() {
        for l in catalog().into_iter().filter(|l| l.name.starts_with("AdGuard") || l.name.contains("adult")) {
            let Fetched::Updated { text, .. } = fetch(l.url.as_deref().unwrap(), None, None).unwrap() else { panic!() };
            let p = parse(l.format, &text);
            assert!(p.len() > 10_000, "{}: {} entries", l.name, p.len());
            assert!(p.invalid < p.len() / 100, "{}: {} invalid of {}", l.name, p.invalid, p.len());
            eprintln!("{}: {} entries, {} invalid", l.name, p.len(), p.invalid);
        }
    }

    #[test]
    fn parses_lsrules_blocklists() {
        let p = parse(
            ListFormat::Lsrules,
            r#"{"name":"x","denied-remote-domains":["a.test","b.test"],"denied-remote-addresses":["10.0.0.0/8"]}"#,
        );
        assert_eq!((p.domains.len(), p.networks.len()), (2, 1));
    }

    #[test]
    fn saves_atomically_and_loads() {
        let dir = std::env::temp_dir().join(format!("hush-lists-{}", std::process::id()));
        let info = BlocklistInfo { id: ListId(4), format: ListFormat::Domains, ..catalog().remove(0) };
        save_atomically(&dir, info.id, "a.test\n").unwrap();
        save_atomically(&dir, info.id, "b.test\n").unwrap();
        assert_eq!(load(&dir, &info).unwrap().domains, ["b.test"]);
        assert!(!dir.join(".4.tmp").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn schedules_and_refuses_http() {
        let mut info = catalog().remove(0);
        assert!(is_due(&info, 100));
        info.last_update = Some(100);
        assert!(!is_due(&info, 100 + 3600));
        assert!(is_due(&info, 100 + 86_400));
        info.url = Some("http://example.com/list".into());
        assert!(matches!(fetch(info.url.as_deref().unwrap(), None, None), Err(ListError::NotHttps)));
    }

    /// Live download through the system trust store. Run with `cargo test -- --ignored`.
    #[test]
    #[ignore = "needs network"]
    fn downloads_a_real_list_and_honours_validators() {
        let url = "https://www.spamhaus.org/drop/drop_v4.json";
        let Fetched::Updated { text, etag, last_modified, .. } = fetch(url, None, None).unwrap() else { panic!("expected data") };
        let parsed = parse(ListFormat::Addresses, &text);
        assert!(parsed.networks.len() > 100, "{}", parsed.networks.len());
        if etag.is_some() || last_modified.is_some() {
            assert!(matches!(fetch(url, etag.as_deref(), last_modified.as_deref()).unwrap(), Fetched::NotModified));
        }
    }
}
