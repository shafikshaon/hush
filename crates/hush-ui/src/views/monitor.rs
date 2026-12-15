//! Network Monitor: map, traffic chart, grouped connections, inspector.

use std::collections::BTreeMap;

use dioxus::prelude::*;
use hush_core::{Action, DirectionMatch, PortRange, ProcessKey, ProcessMatcher, RemoteMatcher, Rule, RuleMeta, RuleOrigin, RuleRecord};
use hush_ipc::{ConnectionEvent, DecidedBy, Request, Response, RuleMatch, TrafficPoint, TrafficQuery, Verdict};

use super::live::bytes;
use super::use_store;
use crate::search::Search;

const LAND: &str = include_str!("../../assets/land.path");

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// How connections are grouped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupBy {
    /// By app, then server.
    App,
    /// By domain, then app.
    Domain,
    /// By country, then server.
    Country,
    /// By site visit (app + the site that started a burst), then domain.
    Site,
}

/// One group in the hierarchy.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Group {
    /// Label.
    pub label: String,
    /// Connections.
    pub count: usize,
    /// Denied connections.
    pub denied: usize,
    /// Bytes in plus out.
    pub bytes: u64,
    /// Sub-groups.
    pub children: Vec<Group>,
    /// Connection IDs at the leaves (second level only).
    pub ids: Vec<u64>,
}

fn server(c: &ConnectionEvent) -> String {
    c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string())
}

fn domain(c: &ConnectionEvent) -> String {
    c.hostname.as_deref().map(hush_core::name::registrable_domain).unwrap_or_else(|| c.remote_ip.to_string())
}

/// Groups connections two levels deep.
pub fn group(rows: &[ConnectionEvent], by: GroupBy) -> Vec<Group> {
    if by == GroupBy::Site {
        return crate::sites::visits(rows, crate::sites::GAP_SECS)
            .into_iter()
            .map(|v| Group {
                label: format!("{} · {} · {}", v.app, v.site, &hush_core::time::format_utc(v.start)[11..]),
                count: v.domains.iter().map(|d| d.connections.len()).sum(),
                denied: v.domains.iter().map(|d| d.denied).sum(),
                bytes: 0,
                children: v
                    .domains
                    .iter()
                    .map(|d| Group {
                        label: d.domain.clone(),
                        count: d.connections.len(),
                        denied: d.denied,
                        bytes: 0,
                        children: Vec::new(),
                        ids: d.connections.clone(),
                    })
                    .collect(),
                ids: Vec::new(),
            })
            .collect();
    }
    let mut top: BTreeMap<String, BTreeMap<String, Group>> = BTreeMap::new();
    for c in rows {
        let (a, b) = match by {
            GroupBy::App => (c.app.name.clone(), server(c)),
            GroupBy::Domain => (domain(c), c.app.name.clone()),
            GroupBy::Country | GroupBy::Site => (c.location.country.clone().unwrap_or_else(|| "Unknown".into()), server(c)),
        };
        let leaf = top.entry(a).or_default().entry(b.clone()).or_insert_with(|| Group { label: b, ..Group::default() });
        leaf.count += 1;
        leaf.denied += usize::from(c.verdict == Verdict::Denied);
        leaf.bytes += c.bytes_in + c.bytes_out;
        leaf.ids.push(c.id);
    }
    let mut out: Vec<Group> = top
        .into_iter()
        .map(|(label, kids)| {
            let mut children: Vec<Group> = kids.into_values().collect();
            children.sort_by_key(|x| std::cmp::Reverse(x.count));
            Group {
                label,
                count: children.iter().map(|c| c.count).sum(),
                denied: children.iter().map(|c| c.denied).sum(),
                bytes: children.iter().map(|c| c.bytes).sum(),
                children,
                ids: Vec::new(),
            }
        })
        .collect();
    out.sort_by_key(|x| std::cmp::Reverse(x.count));
    out
}

/// A map marker: latitude, longitude, connections, denied, country code.
type MapPoint = (f32, f32, usize, usize, String);

/// Time ranges offered above the chart.
const RANGES: [(&str, u64); 6] =
    [("1 h", 3600), ("6 h", 6 * 3600), ("24 h", 86_400), ("7 d", 7 * 86_400), ("30 d", 30 * 86_400), ("12 mo", 365 * 86_400)];

#[component]
pub fn Monitor() -> Element {
    let s = use_store();
    let mut text = use_signal(String::new);
    let mut by = use_signal(|| GroupBy::App);
    let mut expanded = use_signal(std::collections::BTreeSet::<String>::new);
    let mut selected = use_signal(|| None::<u64>);
    // Chart window: (from, to). `to == None` follows the present.
    let mut window = use_signal(|| (now() - 3600, None::<u64>));
    let mut traffic = use_signal(Vec::<TrafficPoint>::new);
    let mut history = use_signal(|| None::<Vec<ConnectionEvent>>);

    let search = Search::parse(&text());
    let t = now();
    let (from, to) = window();
    let to_t = to.unwrap_or(t);

    // Traffic for the chart window; refreshed every 10 s while following the present.
    {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                loop {
                    let (from, to) = window();
                    let q = TrafficQuery { from, to: to.unwrap_or(now()) + 1, resolution: None, app: None };
                    if let Response::Traffic(p) = s.call(Request::QueryTraffic(q)).await {
                        traffic.set(p);
                    }
                    if to.is_some() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            }
        });
    }
    // History: when looking at the past, or further back than memory holds, ask the daemon.
    {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            let txt = text();
            async move {
                let (from, to) = window();
                let search = Search::parse(&txt);
                let oldest_live = s.data().recent.front().map_or(u64::MAX, |c| c.ts);
                if to.is_none() && from >= oldest_live {
                    history.set(None);
                    return;
                }
                let mut q = search.to_query(now(), 5000);
                q.since = Some(from.max(q.since.unwrap_or(0)));
                q.until = to.map(|t| t + 1);
                if let Response::Connections(rows) = s.call(Request::QueryConnections(q)).await {
                    history.set(Some(rows));
                }
            }
        });
    }

    let rows: Vec<ConnectionEvent> = match history() {
        Some(h) => h.into_iter().filter(|c| search.matches(c, t)).collect(),
        None => s.data().recent.iter().filter(|c| c.ts >= from && c.ts <= to_t && search.matches(c, t)).cloned().collect(),
    };
    let groups = group(&rows, by());
    let total_denied = rows.iter().filter(|c| c.verdict == Verdict::Denied).count();
    let total_bytes: u64 = rows.iter().map(|c| c.bytes_in + c.bytes_out).sum();
    let mut points: BTreeMap<(i32, i32), MapPoint> = BTreeMap::new();
    for c in &rows {
        if let (Some(lat), Some(lon)) = (c.location.lat, c.location.lon) {
            let key = ((lat * 2.0) as i32, (lon * 2.0) as i32);
            let e = points.entry(key).or_insert((lat, lon, 0, 0, c.location.country.clone().unwrap_or_default()));
            e.2 += 1;
            e.3 += usize::from(c.verdict == Verdict::Denied);
        }
    }
    let sel = selected().and_then(|id| rows.iter().find(|c| c.id == id).cloned());

    rsx! {
        div { class: "monitor",
            div { class: "row toolbar",
                input { r#type: "search", class: "grow", placeholder: "Search: app:safari host:apple country:DE city:berlin since:2h denied incoming",
                    value: "{text}", oninput: move |e| text.set(e.value()) }
                select { value: match by() { GroupBy::App => "app", GroupBy::Domain => "domain", GroupBy::Country => "country", GroupBy::Site => "site" },
                    onchange: move |e| by.set(match e.value().as_str() { "domain" => GroupBy::Domain, "country" => GroupBy::Country, "site" => GroupBy::Site, _ => GroupBy::App }),
                    option { value: "app", "By app" }
                    option { value: "domain", "By domain" }
                    option { value: "country", "By country" }
                    option { value: "site", "By site visit" }
                }
            }
            div { class: "row toolbar",
                for (label, secs) in RANGES {
                    button { class: if to.is_none() && to_t - from == secs { "btn primary" } else { "btn" },
                        onclick: move |_| window.set((now() - secs, None)), "{label}" }
                }
                if to.is_some() {
                    button { class: "btn", onclick: move |_| window.set((now() - 3600, None)), "Back to live" }
                }
                span { class: "muted small grow", style: "text-align:right",
                    {format!("{} connections · {} denied · {} · {} → {}", rows.len(), total_denied, bytes(total_bytes), hush_core::time::format_utc(from), if to.is_some() { hush_core::time::format_utc(to_t) } else { "now".into() })}
                }
            }
            Chart { points: traffic(), on_select: move |(a, b): (u64, u64)| window.set((a, Some(b))) }
            div { class: "monitor-body",
                div { class: "groups",
                    for g in groups {
                        div { key: "{g.label}",
                            div { class: "group-row", onclick: { let l = g.label.clone(); move |_| { let mut e = expanded.write(); if !e.remove(&l) { e.insert(l.clone()); } } },
                                span { class: "chev", if expanded().contains(&g.label) { "▾" } else { "▸" } }
                                span { class: "grow ellipsis", b { "{g.label}" } }
                                if g.denied > 0 { span { class: "v-denied small", "{g.denied} denied" } }
                                span { class: "muted small", {format!("{} · {}", g.count, bytes(g.bytes))} }
                            }
                            if expanded().contains(&g.label) {
                                for c in g.children.iter() {
                                    div { key: "{g.label}/{c.label}", class: "group-child",
                                        class: if c.ids.contains(&selected().unwrap_or(0)) { "sel" } else { "" },
                                        onclick: { let id = c.ids.last().copied(); move |_| selected.set(id) },
                                        span { class: "grow ellipsis", "{c.label}" }
                                        if c.denied > 0 { span { class: "v-denied small", "✕ {c.denied}" } }
                                        span { class: "muted small", {format!("{} · {}", c.count, bytes(c.bytes))} }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "side",
                    WorldMap { points: points.into_values().collect::<Vec<_>>(), on_country: move |cc: String| text.set(format!("country:{cc}")) }
                    if let Some(c) = sel { Inspector { conn: c } } else { p { class: "muted small", "Select a server to see details and the rules that apply." } }
                }
            }
        }
    }
}

#[component]
fn Chart(points: Vec<TrafficPoint>, on_select: EventHandler<(u64, u64)>) -> Element {
    let mut drag = use_signal(|| None::<(usize, usize)>);
    let mut hover = use_signal(|| None::<usize>);
    let max = points.iter().map(|p| p.bytes_in + p.bytes_out).max().unwrap_or(0).max(1);
    let n = points.len();
    let in_drag = |i: usize| drag().is_some_and(|(a, b)| (a.min(b)..=a.max(b)).contains(&i));
    let label = hover().and_then(|i| points.get(i)).map(|p| {
        format!(
            "{} · in {} · out {} · {} allowed · {} denied",
            hush_core::time::format_utc(p.ts),
            bytes(p.bytes_in),
            bytes(p.bytes_out),
            p.allowed,
            p.denied
        )
    });
    let pts = points.clone();
    rsx! {
        div { class: "chart",
            onmouseleave: move |_| { hover.set(None); drag.set(None); },
            if n == 0 { div { class: "muted small chart-empty", "No traffic recorded in this period." } }
            for (i, p) in points.iter().enumerate() {
                div { key: "{p.ts}", class: if in_drag(i) { "bar sel" } else { "bar" },
                    onmousedown: move |_| drag.set(Some((i, i))),
                    onmouseenter: move |_| { hover.set(Some(i)); if let Some((a, _)) = drag() { drag.set(Some((a, i))); } },
                    onmouseup: {
                        let pts = pts.clone();
                        move |_| {
                            if let Some((a, b)) = drag() {
                                let (lo, hi) = (a.min(b), a.max(b));
                                if hi > lo {
                                    let step = pts.get(1).map_or(60, |x| x.ts - pts[0].ts).max(60);
                                    on_select.call((pts[lo].ts, pts[hi].ts + step - 1));
                                }
                            }
                            drag.set(None);
                        }
                    },
                    div { class: "bar-in", style: "height:{(p.bytes_in as f64 / max as f64 * 100.0):.1}%" }
                    div { class: "bar-out", style: "height:{(p.bytes_out as f64 / max as f64 * 100.0):.1}%" }
                    if p.denied > 0 { div { class: "bar-deny" } }
                }
            }
        }
        div { class: "muted small chart-label", {label.unwrap_or_else(|| "Drag across the chart to zoom into a period.".into())} }
    }
}

#[component]
fn WorldMap(points: Vec<MapPoint>, on_country: EventHandler<String>) -> Element {
    let max = points.iter().map(|p| p.2).max().unwrap_or(1).max(1) as f32;
    rsx! {
        svg { class: "map", view_box: "0 0 3600 1800", preserve_aspect_ratio: "xMidYMid meet",
            path { class: "land", d: LAND }
            for (lat, lon, count, denied, cc) in points {
                circle {
                    key: "{lat}/{lon}",
                    class: if denied > 0 { "dot denied" } else { "dot" },
                    cx: "{(lon + 180.0) * 10.0}", cy: "{(90.0 - lat) * 10.0}",
                    r: "{12.0 + 38.0 * (count as f32 / max).sqrt()}",
                    onclick: { let cc = cc.clone(); move |_| on_country.call(cc.clone()) },
                    title { {format!("{cc}: {count} connections, {denied} denied")} }
                }
            }
        }
        div { class: "muted small", "Map: Natural Earth (public domain). Locations: IP Geolocation by DB-IP." }
    }
}

/// Builds a rule for "this app to this server".
pub fn quick_rule(c: &ConnectionEvent, action: Action, minutes: Option<u32>) -> RuleRecord {
    let remote = match &c.hostname {
        Some(h) if c.direction == hush_core::Direction::Outgoing => RemoteMatcher::Hosts(vec![h.clone()]),
        _ => RemoteMatcher::Addresses(vec![hush_core::net::IpNet::host(c.remote_ip)]),
    };
    let mut rule = Rule::new(0, action, remote);
    rule.process = ProcessMatcher::Key(match &c.app.code_id {
        Some(id) => ProcessKey::Code(id.clone()),
        None => ProcessKey::Path(c.app.path.clone().into()),
    });
    rule.direction = if c.direction == hush_core::Direction::Incoming { DirectionMatch::Incoming } else { DirectionMatch::Outgoing };
    rule.ports = PortRange::ANY;
    let mut meta = RuleMeta::new(RuleOrigin::User, now());
    if let Some(m) = minutes {
        let t = now() + u64::from(m) * 60;
        rule.expires_at = Some(t);
        meta.lifetime = hush_core::Lifetime::Until(t);
    }
    RuleRecord { rule, meta }
}

#[component]
fn Inspector(conn: ConnectionEvent) -> Element {
    let s = use_store();
    let id = conn.id;
    let mut matches = use_signal(Vec::<RuleMatch>::new);
    let mut note = use_signal(|| None::<String>);
    {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                // Re-run when rules change.
                let _ = s.data().rules_version;
                if let Response::Inspection(m) = s.call(Request::Inspect(id)).await {
                    matches.set(m);
                }
            }
        });
    }
    let c = conn.clone();
    let act = move |action: Action, minutes: Option<u32>| {
        let s = s.clone();
        let rec = quick_rule(&conn, action, minutes);
        move |_| {
            let s = s.clone();
            let rec = rec.clone();
            spawn(async move {
                match s.call(Request::PutRule(Box::new(rec))).await {
                    Response::Rule(r) => note.set(Some(format!("Created rule {}.", r.rule.id.0))),
                    Response::Error(e) => note.set(Some(e)),
                    _ => {}
                }
            });
        }
    };
    rsx! {
        div { class: "card inspector",
            div { class: "row",
                div { class: "grow",
                    b { "{c.app.name}" } span { class: "muted", " → " } b { {server(&c)} }
                    div { class: "muted small ellipsis", "{c.app.path}" }
                }
            }
            table { class: "kv",
                tr { td { "Signature" } td { {c.app.code_id.as_ref().map(|i| format!("{} ({})", i.signing_id, i.team.as_deref().unwrap_or("Apple"))).unwrap_or_else(|| "none (identified by path)".into())} } }
                tr { td { "Address" } td { {format!("{} port {} {}", c.remote_ip, c.remote_port, match c.protocol { 6 => "TCP", 17 => "UDP", 1 => "ICMP", _ => "other" })} } }
                tr { td { "Name from" } td { {c.hostname_source.map(|h| format!("{h:?}")).unwrap_or_else(|| "unknown".into())} } }
                tr { td { "Location" } td { {[c.location.city.clone(), c.location.country.clone()].into_iter().flatten().collect::<Vec<_>>().join(", ")} } }
                tr { td { "Data" } td { {format!("in {} · out {}", bytes(c.bytes_in), bytes(c.bytes_out))} } }
                tr { td { "Verdict" } td { {format!("{:?} by {}", c.verdict, match c.decided_by {
                    DecidedBy::Rule(r) => format!("rule {}", r.0), DecidedBy::Blocklist(l) => format!("blocklist {}", l.0),
                    DecidedBy::SilentMode => "Silent Mode".into(), DecidedBy::Alert => "your answer".into(),
                    DecidedBy::Pending => "nobody yet".into(), DecidedBy::Fallback => "the fallback policy".into() })} } }
            }
            div { class: "row", style: "margin:8px 0",
                button { class: "btn allow", onclick: act(Action::Allow, None), "Allow" }
                button { class: "btn deny", onclick: act(Action::Deny, None), "Deny" }
                button { class: "btn", onclick: act(Action::Allow, Some(60)), "Allow 1 h" }
                button { class: "btn", onclick: act(Action::Deny, Some(60)), "Deny 1 h" }
            }
            if let Some(n) = note() { div { class: "muted small", "{n}" } }
            h2 { "Rules that apply (strongest first)" }
            if matches().is_empty() { div { class: "muted small", "No rule matches; the filter mode decides." } }
            for m in matches() {
                div { class: "row small", class: if m.decides { "decides" } else { "" },
                    span { class: if m.action == Action::Deny { "v-denied" } else { "v-allowed" }, {format!("{:?}", m.action)} }
                    span { class: "grow ellipsis", {match (&m.rule, m.blocklist) {
                        (Some(r), _) => format!("Rule {}: {:?} → {:?}", r.rule.id.0, r.rule.process, r.rule.remote),
                        (None, Some(l)) => format!("Blocklist {}", l.0),
                        _ => String::new(),
                    }} }
                    if m.decides { span { class: "badge", "decides" } }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::Direction;
    use hush_ipc::{AppInfo, Location};

    fn c(id: u64, app: &str, host: &str, cc: &str, verdict: Verdict) -> ConnectionEvent {
        ConnectionEvent {
            id,
            ts: 0,
            app: AppInfo { name: app.into(), path: String::new(), code_id: None, pid: 0, uid: 0, is_system: false },
            helper: None,
            direction: Direction::Outgoing,
            protocol: 6,
            remote_ip: "203.0.113.1".parse().unwrap(),
            remote_port: 443,
            local_port: 0,
            hostname: Some(host.into()),
            hostname_source: None,
            verdict,
            decided_by: DecidedBy::Fallback,
            bytes_in: 10,
            bytes_out: 5,
            open: false,
            location: Location { country: Some(cc.into()), ..Location::default() },
        }
    }

    #[test]
    fn groups_two_levels() {
        let rows = vec![
            c(1, "Safari", "www.apple.com", "US", Verdict::Allowed),
            c(2, "Safari", "cdn.apple.com", "US", Verdict::Denied),
            c(3, "Slack", "slack.com", "DE", Verdict::Allowed),
            c(4, "Safari", "www.apple.com", "US", Verdict::Allowed),
        ];
        let by_app = group(&rows, GroupBy::App);
        assert_eq!(by_app[0].label, "Safari");
        assert_eq!((by_app[0].count, by_app[0].denied, by_app[0].bytes), (3, 1, 45));
        assert_eq!(by_app[0].children[0].label, "www.apple.com");
        assert_eq!(by_app[0].children[0].ids, vec![1, 4]);
        let by_domain = group(&rows, GroupBy::Domain);
        assert_eq!(by_domain[0].label, "apple.com");
        assert_eq!(by_domain[0].children[0].label, "Safari");
        let by_country = group(&rows, GroupBy::Country);
        assert_eq!(by_country.iter().map(|g| g.label.as_str()).collect::<Vec<_>>(), ["US", "DE"]);
    }

    #[test]
    fn quick_rules_target_the_app_and_server() {
        let mut x = c(1, "Safari", "www.apple.com", "US", Verdict::Allowed);
        x.app.code_id = Some(hush_core::CodeId { team: None, signing_id: "com.apple.Safari".into() });
        let r = quick_rule(&x, Action::Deny, Some(60));
        assert_eq!(r.rule.remote, RemoteMatcher::Hosts(vec!["www.apple.com".into()]));
        assert!(matches!(r.rule.process, ProcessMatcher::Key(ProcessKey::Code(_))));
        assert!(r.rule.expires_at.is_some());
        assert!(hush_core::engine::validate_rule(&r.rule).is_ok());
    }
}
