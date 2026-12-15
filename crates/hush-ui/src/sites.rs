//! Groups connections into "site visits": when an app opens a site, the page
//! pulls in many other domains within a few seconds (CDNs, ads, analytics).
//! Each burst of new connections from one app becomes one visit, labelled
//! with the site that started it.
//!
//! This is a heuristic: the browser does not say which tab made which
//! connection (that is inside encrypted traffic), so two sites loading in the
//! same second can end up in one visit.

use std::collections::BTreeMap;

use hush_ipc::{ConnectionEvent, Verdict};

/// Connections further apart than this start a new visit.
pub const GAP_SECS: u64 = 8;

/// One domain inside a visit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisitDomain {
    /// Registrable domain (`googlevideo.com`), or the address when no name is known.
    pub domain: String,
    /// Whether `domain` is a name (false: an IP address).
    pub is_name: bool,
    /// Hosts seen under it.
    pub hosts: Vec<String>,
    /// Connections.
    pub connections: Vec<u64>,
    /// Allowed connections.
    pub allowed: usize,
    /// Denied connections.
    pub denied: usize,
}

/// One site visit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Visit {
    /// App display name.
    pub app: String,
    /// App path (keys rules).
    pub app_path: String,
    /// The site that started the visit (registrable domain of the first connection).
    pub site: String,
    /// First connection time.
    pub start: u64,
    /// Last connection time.
    pub end: u64,
    /// Domains in order of first appearance; the site itself first.
    pub domains: Vec<VisitDomain>,
}

fn domain_of(c: &ConnectionEvent) -> (String, bool) {
    match &c.hostname {
        Some(h) => (hush_core::name::registrable_domain(h), true),
        None => (c.remote_ip.to_string(), false),
    }
}

/// Groups connections into visits, newest visit first.
pub fn visits(rows: &[ConnectionEvent], gap: u64) -> Vec<Visit> {
    // Connections the browser helper labelled with their tab's site group
    // exactly by that site; the rest by bursts in time.
    let mut by_app: BTreeMap<(&str, Option<&str>), Vec<&ConnectionEvent>> = BTreeMap::new();
    for c in rows {
        by_app.entry((c.app.path.as_str(), c.site.as_deref())).or_default().push(c);
    }
    let mut out = Vec::new();
    for ((_, exact), mut list) in by_app {
        list.sort_by_key(|c| (c.ts, c.id));
        let mut current: Option<Visit> = None;
        for c in list {
            // Exact visits still split when the page is opened again later.
            let starts_new = current.as_ref().is_none_or(|v| c.ts > v.end + if exact.is_some() { gap.max(60) } else { gap });
            if starts_new {
                if let Some(v) = current.take() {
                    out.push(v);
                }
                current = Some(Visit {
                    app: c.app.name.clone(),
                    app_path: c.app.path.clone(),
                    site: exact.map_or_else(|| domain_of(c).0, str::to_owned),
                    start: c.ts,
                    end: c.ts,
                    domains: Vec::new(),
                });
            }
            let Some(v) = current.as_mut() else { continue };
            v.end = v.end.max(c.ts);
            let (domain, is_name) = domain_of(c);
            let idx = match v.domains.iter().position(|d| d.domain == domain) {
                Some(i) => i,
                None => {
                    v.domains.push(VisitDomain { domain, is_name, hosts: Vec::new(), connections: Vec::new(), allowed: 0, denied: 0 });
                    v.domains.len() - 1
                }
            };
            let d = &mut v.domains[idx];
            if let Some(h) = &c.hostname
                && !d.hosts.contains(h)
            {
                d.hosts.push(h.clone());
            }
            d.connections.push(c.id);
            match c.verdict {
                Verdict::Allowed => d.allowed += 1,
                Verdict::Denied => d.denied += 1,
                Verdict::Pending => {}
            }
        }
        if let Some(v) = current {
            out.push(v);
        }
    }
    out.sort_by_key(|v| std::cmp::Reverse(v.start));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::Direction;
    use hush_ipc::{AppInfo, DecidedBy, Location};

    fn c(id: u64, ts: u64, app: &str, host: Option<&str>, verdict: Verdict) -> ConnectionEvent {
        ConnectionEvent {
            id,
            ts,
            app: AppInfo { name: app.into(), path: format!("/Applications/{app}.app"), code_id: None, pid: 1, uid: 501, is_system: false },
            helper: None,
            direction: Direction::Outgoing,
            protocol: 6,
            remote_ip: "203.0.113.9".parse().unwrap(),
            remote_port: 443,
            local_port: 0,
            hostname: host.map(str::to_owned),
            hostname_source: None,
            verdict,
            decided_by: DecidedBy::SilentMode,
            bytes_in: 0,
            bytes_out: 0,
            open: false,
            location: Location::default(),
            site: None,
        }
    }

    #[test]
    fn bursts_become_visits_labelled_by_the_first_site() {
        let rows = vec![
            c(1, 100, "Chrome", Some("www.youtube.com"), Verdict::Denied),
            c(2, 101, "Chrome", Some("i.ytimg.com"), Verdict::Denied),
            c(3, 102, "Chrome", Some("rr3.sn-abc.googlevideo.com"), Verdict::Denied),
            c(4, 103, "Chrome", Some("rr5.sn-xyz.googlevideo.com"), Verdict::Denied),
            c(5, 104, "Chrome", None, Verdict::Allowed),
            // Quiet for longer than the gap: a new visit.
            c(6, 140, "Chrome", Some("news.example.com"), Verdict::Denied),
            c(7, 141, "Chrome", Some("ads.doubleclick.net"), Verdict::Denied),
            // Another app at the same time is its own visit.
            c(8, 101, "Slack", Some("slack.com"), Verdict::Allowed),
        ];
        let v = visits(&rows, GAP_SECS);
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].app.as_str(), v[0].site.as_str()), ("Chrome", "example.com"), "newest first");
        let yt = v.iter().find(|x| x.site == "youtube.com").unwrap();
        let names: Vec<&str> = yt.domains.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(names, ["youtube.com", "ytimg.com", "googlevideo.com", "203.0.113.9"]);
        let gv = &yt.domains[2];
        assert_eq!((gv.hosts.len(), gv.connections.len(), gv.denied), (2, 2, 2));
        assert!(!yt.domains[3].is_name);
        assert_eq!((yt.start, yt.end), (100, 104));
    }

    #[test]
    fn browser_helper_sites_group_exactly_even_when_tabs_interleave() {
        let mut rows = Vec::new();
        for (i, (host, site)) in [
            ("www.youtube.com", "youtube.com"),
            ("www.bbc.co.uk", "bbc.co.uk"),
            ("i.ytimg.com", "youtube.com"),
            ("static.files.bbci.co.uk", "bbc.co.uk"),
        ]
        .iter()
        .enumerate()
        {
            let mut x = c(i as u64, 100 + i as u64, "Chrome", Some(host), Verdict::Allowed);
            x.site = Some((*site).into());
            rows.push(x);
        }
        let v = visits(&rows, GAP_SECS);
        assert_eq!(v.len(), 2, "two tabs, two visits");
        let yt = v.iter().find(|x| x.site == "youtube.com").unwrap();
        assert_eq!(yt.domains.iter().map(|d| d.domain.as_str()).collect::<Vec<_>>(), vec!["youtube.com", "ytimg.com"]);
    }
}
