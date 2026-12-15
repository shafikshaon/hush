//! Privacy report: what apps did over a period, how much they track, which
//! apps are new, and how DNS protection performed.

use dioxus::prelude::*;
use hush_ipc::{AppReportRow, Request, Response};

use super::live::bytes;
use super::menu::use_menu;
use super::use_store;

/// Tracker score for an app: share of its lookups that went to advertising
/// and tracking names. None when there are too few lookups to judge.
pub fn grade(row: &AppReportRow) -> Option<(char, f64)> {
    if row.lookups < 20 {
        return None;
    }
    let share = row.tracker_lookups as f64 / row.lookups as f64;
    let g = match share {
        s if s < 0.02 => 'A',
        s if s < 0.05 => 'B',
        s if s < 0.10 => 'C',
        s if s < 0.20 => 'D',
        _ => 'F',
    };
    Some((g, share))
}

/// Report totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// Connections.
    pub connections: u64,
    /// Denied connections.
    pub denied: u64,
    /// Bytes in.
    pub bytes_in: u64,
    /// Bytes out.
    pub bytes_out: u64,
    /// DNS lookups.
    pub lookups: u64,
    /// Lookups of tracking names.
    pub trackers: u64,
}

/// Adds up a report.
pub fn totals(rows: &[AppReportRow]) -> Totals {
    rows.iter().fold(Totals::default(), |t, r| Totals {
        connections: t.connections + r.connections,
        denied: t.denied + r.denied,
        bytes_in: t.bytes_in + r.bytes_in,
        bytes_out: t.bytes_out + r.bytes_out,
        lookups: t.lookups + r.lookups,
        trackers: t.trackers + r.tracker_lookups,
    })
}

/// One line for the weekly notification.
pub fn weekly_summary(rows: &[AppReportRow]) -> String {
    let t = totals(rows);
    let worst = rows.iter().filter_map(|r| grade(r).map(|g| (r, g))).filter(|(_, (g, _))| *g >= 'D').max_by(|a, b| a.1.1.total_cmp(&b.1.1));
    let mut s = format!("{} connections, {} blocked, {} tracker lookups.", t.connections, t.denied, t.trackers);
    if let Some((r, (g, share))) = worst {
        s.push_str(&format!(" Most tracking: {} (score {g}, {:.0}% of its lookups).", r.app.name, share * 100.0));
    }
    s
}

/// A rule that blocks the tracking names an app used, for that app only.
pub fn tracker_rule(app: &hush_ipc::AppInfo, names: Vec<String>, now: u64) -> hush_core::RuleRecord {
    use hush_core::{Action, ProcessKey, ProcessMatcher, RemoteMatcher, Rule, RuleMeta, RuleOrigin};
    let mut rule = Rule::new(0, Action::Deny, RemoteMatcher::Hosts(names));
    rule.process = ProcessMatcher::Key(match &app.code_id {
        Some(id) => ProcessKey::Code(id.clone()),
        None => ProcessKey::Path(app.path.clone().into()),
    });
    let mut meta = RuleMeta::new(RuleOrigin::User, now);
    meta.notes = format!("Trackers of {}", app.name);
    hush_core::RuleRecord { rule, meta }
}

/// CSV of a report.
pub fn csv(rows: &[AppReportRow]) -> String {
    let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let mut out = String::from("app,path,connections,denied,bytes_in,bytes_out,lookups,tracker_lookups,tracker_score,first_seen\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            esc(&r.app.name),
            esc(&r.app.path),
            r.connections,
            r.denied,
            r.bytes_in,
            r.bytes_out,
            r.lookups,
            r.tracker_lookups,
            grade(r).map(|g| g.0.to_string()).unwrap_or_default(),
            hush_core::time::format_utc(r.first_seen)
        ));
    }
    out
}

const PERIODS: [(&str, u64); 3] = [("24 hours", 86_400), ("7 days", 7 * 86_400), ("30 days", 30 * 86_400)];

#[component]
pub fn Reports() -> Element {
    let s = use_store();
    let menu = use_menu();
    let mut period = use_signal(|| 7 * 86_400u64);
    let mut reputations = use_signal(std::collections::HashMap::<String, String>::new);
    let report = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            let p = period();
            async move {
                let since = super::now().saturating_sub(p);
                let rows = match s.call(Request::AppReport(since)).await {
                    Response::AppReport(r) => r,
                    _ => Vec::new(),
                };
                let dns = match s.call(Request::DnsStats(since)).await {
                    Response::DnsStats(d) => Some(*d),
                    _ => None,
                };
                let away = match s.call(Request::AwaySummary).await {
                    Response::AwaySummary(a) => a,
                    _ => None,
                };
                (rows, dns, since, away)
            }
        })
    };
    let Some((mut rows, dns, since, away)) = report.read().clone() else {
        return rsx! { h1 { "Privacy Report" } p { class: "muted", "Loading…" } };
    };
    rows.sort_by_key(|r| std::cmp::Reverse(r.bytes_in + r.bytes_out));
    let t = totals(&rows);
    let new_apps: Vec<AppReportRow> = rows.iter().filter(|r| r.first_seen >= since).cloned().collect();
    // Gatekeeper checks for new apps, once each.
    {
        let new_apps = new_apps.clone();
        use_effect(move || {
            for r in new_apps.clone() {
                if reputations.peek().contains_key(&r.app.path) {
                    continue;
                }
                spawn(async move {
                    let (path, signed) = (r.app.path.clone(), r.app.code_id.is_some());
                    if let Ok(text) = tokio::task::spawn_blocking(move || crate::notify::assess(&path, signed)).await {
                        reputations.write().insert(r.app.path.clone(), text);
                    }
                });
            }
        });
    }
    let mut scored: Vec<(AppReportRow, char, f64)> = rows.iter().filter_map(|r| grade(r).map(|(g, s)| (r.clone(), g, s))).collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2));
    let has_tracker_data = rows.iter().any(|r| r.tracker_lookups > 0);
    rsx! {
        div { class: "row",
            h1 { class: "grow", "Privacy Report" }
            for (label, secs) in PERIODS {
                button { class: if period() == secs { "btn primary" } else { "btn" }, onclick: move |_| period.set(secs), "{label}" }
            }
            button { class: "btn", onclick: { let rows = rows.clone(); move |_| { let text = csv(&rows); spawn(async move {
                if let Some(f) = rfd::AsyncFileDialog::new().set_file_name("Hush report.csv").save_file().await {
                    match f.write(text.as_bytes()).await { Ok(()) => menu.toast("Report saved"), Err(e) => menu.toast(e.to_string()) }
                }
            }); } }, "Export CSV…" }
        }
        div { class: "card row insights",
            div { class: "grow", div { class: "big", "{t.connections}" } div { class: "small muted", "connections" } }
            div { class: "grow", div { class: "big v-denied", "{t.denied}" } div { class: "small muted", "blocked" } }
            div { class: "grow", div { class: "big", {bytes(t.bytes_in)} } div { class: "small muted", "downloaded" } }
            div { class: "grow", div { class: "big", {bytes(t.bytes_out)} } div { class: "small muted", "uploaded" } }
            div { class: "grow", div { class: "big", "{t.trackers}" } div { class: "small muted", "tracker lookups" } }
            if let Some(d) = &dns { div { class: "grow", div { class: "big", "{d.blocked}" } div { class: "small muted", "lookups blocked" } } }
        }

        if let Some(a) = away.filter(|a| !a.apps.is_empty()) {
            h2 { "While you were away" }
            div { class: "card small",
                div { class: "muted", {format!("Screen locked {} to {} (local time).", super::local_clock(a.from), super::local_clock(a.to))} }
                table {
                    thead { tr { th { "App" } th { "Connections" } th { "Sent" } th { "Received" } } }
                    tbody {
                        for (name, conns, up, down) in a.apps.clone() {
                            tr { key: "{name}", td { "{name}" } td { "{conns}" } td { {bytes(up)} } td { {bytes(down)} } }
                        }
                    }
                }
            }
        }

        h2 { "Tracker score by app" }
        div { class: "card small",
            div { class: "muted", "Share of each app's DNS lookups that went to advertising and tracking names (A: under 2%, F: 20% or more). Apps with fewer than 20 lookups are not scored." }
            if !has_tracker_data { div { class: "status-warn", "No tracker names known yet: download an \"Ads & trackers\" list on the Blocklists page (it does not need to be switched on to score)." } }
            table {
                thead { tr { th { "Score" } th { "App" } th { "Tracker lookups" } th { "All lookups" } th { "" } } }
                tbody {
                    for (r, g, share) in scored.into_iter().take(25) {
                        tr { key: "{r.app.path}",
                            td { class: match g { 'A' | 'B' => "status-ok", 'C' => "status-warn", _ => "status-bad" }, b { "{g}" } }
                            td { "{r.app.name}" }
                            td { {format!("{} ({:.1}%)", r.tracker_lookups, share * 100.0)} }
                            td { "{r.lookups}" }
                            td { button { class: "btn tiny", title: "Blocks the tracking names this app used, for this app only", onclick: { let s = s.clone(); let app = r.app.clone(); move |_| {
                                let s = s.clone();
                                let app = app.clone();
                                spawn(async move {
                                    let since = super::now().saturating_sub(30 * 86_400);
                                    let Response::Names(names) = s.call(Request::AppTrackers { app: app.name.clone(), since }).await else { return };
                                    if names.is_empty() { menu.toast("No tracking names found for this app"); return; }
                                    let n = names.len();
                                    let rec = tracker_rule(&app, names, super::now());
                                    menu.call(&s, Request::PutRule(Box::new(rec)), format!("Blocked {n} tracking names for {}", app.name));
                                });
                            } }, "Block trackers" } }
                        }
                    }
                }
            }
        }

        h2 { "New apps" }
        div { class: "card small",
            if new_apps.is_empty() { div { class: "muted", "No app went online for the first time in this period." } }
            for r in new_apps.clone() {
                div { class: "row", key: "{r.app.path}",
                    div { class: "grow",
                        b { "{r.app.name}" }
                        div { class: "muted ellipsis", "{r.app.path}" }
                    }
                    span { class: "muted", {reputations().get(&r.app.path).cloned().unwrap_or_else(|| "Checking signature…".into())} }
                    span { class: "muted", {format!("first seen {}", hush_core::time::format_utc(r.first_seen))} }
                }
            }
        }

        h2 { "Apps by data" }
        table {
            thead { tr { th { "App" } th { "Connections" } th { "Blocked" } th { "Down" } th { "Up" } } }
            tbody {
                for r in rows.iter().take(40) {
                    tr { key: "{r.app.path}",
                        td { title: "{r.app.path}", "{r.app.name}" }
                        td { "{r.connections}" }
                        td { class: if r.denied > 0 { "v-denied" } else { "" }, "{r.denied}" }
                        td { {bytes(r.bytes_in)} }
                        td { {bytes(r.bytes_out)} }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hush_ipc::AppInfo;

    use super::*;

    fn row(name: &str, lookups: u64, trackers: u64) -> AppReportRow {
        AppReportRow {
            app: AppInfo {
                name: name.into(),
                path: format!("/Applications/{name}.app/Contents/MacOS/{name}"),
                code_id: None,
                pid: 0,
                uid: 0,
                is_system: false,
            },
            connections: 10,
            denied: 2,
            bytes_in: 1000,
            bytes_out: 100,
            lookups,
            tracker_lookups: trackers,
            first_seen: 5,
        }
    }

    #[test]
    fn grades_and_summary() {
        assert_eq!(grade(&row("A", 100, 1)).unwrap().0, 'A');
        assert_eq!(grade(&row("C", 100, 7)).unwrap().0, 'C');
        assert_eq!(grade(&row("F", 100, 40)).unwrap().0, 'F');
        assert_eq!(grade(&row("few", 5, 5)), None, "too few to judge");
        let rows = vec![row("Quiet", 100, 0), row("Noisy \"News\"", 100, 30)];
        let s = weekly_summary(&rows);
        assert!(s.contains("20 connections") && s.contains("Noisy") && s.contains("score F"), "{s}");
        let c = csv(&rows);
        assert!(c.lines().nth(2).unwrap().starts_with("\"Noisy \"\"News\"\"\""), "quotes escaped: {c}");
        assert_eq!(c.lines().count(), 3);
    }
}
