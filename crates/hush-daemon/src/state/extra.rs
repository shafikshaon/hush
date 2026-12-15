//! Undo, automatic backups, reports, data limits, upload warnings, country
//! blocking and notices. Part of [`Daemon`]; kept apart to keep `state.rs` readable.

use std::collections::{HashMap, HashSet};

use hush_core::net::IpNet;
use hush_core::{
    Action, BlocklistInfo, Lifetime, ListFormat, ListId, ProcessKey, ProcessMatcher, RemoteMatcher, Rule, RuleId, RuleMeta, RuleOrigin,
    RuleRecord, UnixTime, UpdateInterval,
};
use hush_ipc::{AppInfo, AppReportRow, BackupInfo, Event, Notice, Request, Response};

use super::{Daemon, Effect, MAX_BACKUPS, MAX_UNDO, UndoStep};

/// Category of the generated country list.
pub const COUNTRY_CATEGORY: &str = "Countries";
/// Blocklist categories that count as tracking for the tracker score.
pub const TRACKER_CATEGORIES: [&str; 2] = ["Ads & trackers", "Ads & malware"];
/// Notes on rules created by a data limit.
pub const DATA_LIMIT_NOTE: &str = "Data limit reached";

/// Start of the local day containing `now`.
pub fn local_midnight(now: UnixTime, utc_offset: i64) -> UnixTime {
    let local = i64::try_from(now).unwrap_or(0) + utc_offset;
    let midnight = local - local.rem_euclid(86_400) - utc_offset;
    u64::try_from(midnight).unwrap_or(0)
}

fn key_of_app(a: &AppInfo) -> ProcessKey {
    match &a.code_id {
        Some(c) => ProcessKey::Code(c.clone()),
        None => ProcessKey::Path(a.path.clone().into()),
    }
}

fn app_matches(a: &AppInfo, k: &ProcessKey) -> bool {
    match k {
        ProcessKey::Code(c) => a.code_id.as_ref() == Some(c),
        ProcessKey::Path(p) => *a.path == **p,
    }
}

impl Daemon {
    /// Applies the effective mode and kill switch after a settings change.
    pub(super) fn reapply(&mut self, now: UnixTime) -> Vec<Effect> {
        let mut out = self.refresh_guard(now);
        if out.is_empty() {
            out = self.config_effects();
            out.extend(self.settle_pending_for_mode(now));
        }
        out
    }

    // ---------- undo ----------

    pub(super) fn push_undo(&mut self, label: &str, before: Vec<(RuleId, Option<RuleRecord>)>) {
        if before.is_empty() {
            return;
        }
        self.undo.push(UndoStep { label: label.to_owned(), before });
        if self.undo.len() > MAX_UNDO {
            self.undo.remove(0);
        }
    }

    /// Label of the change [`Request::Undo`] would revert.
    pub(super) fn undo_label(&self) -> Option<String> {
        self.undo.last().map(|u| u.label.clone())
    }

    pub(super) fn undo(&mut self, now: UnixTime) -> (Response, Vec<Effect>) {
        let Some(step) = self.undo.pop() else { return (Response::Error("nothing to undo".into()), Vec::new()) };
        for (id, before) in &step.before {
            let result = match before {
                Some(rec) => {
                    let mut rec = rec.clone();
                    let r = self.store.put_rule(&mut rec);
                    match self.rules.iter_mut().find(|r| r.rule.id == *id) {
                        Some(x) => *x = rec,
                        None => self.rules.push(rec),
                    }
                    r
                }
                None => {
                    self.rules.retain(|r| r.rule.id != *id);
                    self.store.delete_rules(&[*id])
                }
            };
            if let Err(e) = result {
                return (Response::Error(format!("undo failed: {e}")), self.publish());
            }
        }
        let mut out = self.publish();
        out.extend(self.resettle_pending(now));
        out.push(Effect::Event(Event::Status(Box::new(self.status()))));
        (Response::Text(format!("Undid: {}", step.label)), out)
    }

    // ---------- automatic backups ----------

    /// Writes today's backup once a day and prunes old ones.
    pub(super) fn daily_backup(&mut self, now: UnixTime) -> Vec<Effect> {
        let day = now / 86_400;
        if day == self.last_backup_day {
            return Vec::new();
        }
        self.last_backup_day = day;
        let result = (|| -> Result<(), String> {
            let backup = self.store.backup().map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&backup).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&self.backups_dir).map_err(|e| e.to_string())?;
            let name = format!("rules-{}.json", &hush_core::time::format_utc(now)[..10]);
            let tmp = self.backups_dir.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, self.backups_dir.join(&name)).map_err(|e| e.to_string())?;
            let mut all = self.list_backups();
            all.sort_by(|a, b| b.name.cmp(&a.name));
            for old in all.iter().skip(MAX_BACKUPS) {
                let _ = std::fs::remove_file(self.backups_dir.join(&old.name));
            }
            Ok(())
        })();
        match result {
            Ok(()) => Vec::new(),
            Err(e) => {
                tracing::warn!(%e, "daily backup failed");
                vec![Effect::Event(Event::Notice(Box::new(Notice::BackupFailed(e))))]
            }
        }
    }

    pub(super) fn list_backups(&self) -> Vec<BackupInfo> {
        let Ok(dir) = std::fs::read_dir(&self.backups_dir) else { return Vec::new() };
        let mut out: Vec<BackupInfo> = dir
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with("rules-") || !name.ends_with(".json") {
                    return None;
                }
                let ts = e.metadata().ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
                let text = std::fs::read_to_string(e.path()).ok()?;
                let b: hush_store::Backup = serde_json::from_str(&text).ok()?;
                Some(BackupInfo { name, ts, rules: b.rules.len() })
            })
            .collect();
        out.sort_by(|a, b| b.name.cmp(&a.name));
        out
    }

    // ---------- reports ----------

    /// Per-app traffic plus DNS lookups and tracker lookups since `since`.
    pub(super) fn app_report(&self, since: UnixTime, now: UnixTime) -> Result<Vec<AppReportRow>, hush_store::StoreError> {
        let traffic = self.store.app_traffic(since, now)?;
        let names = self.store.dns_names_by_app(since)?;
        let (hosts, domains) = self.tracker_sets();
        let is_tracker = |name: &str| {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            hosts.contains(name.as_str()) || hush_core::name::suffixes(&name).any(|s| domains.contains(s))
        };
        let mut dns: HashMap<String, (u64, u64)> = HashMap::new();
        for (app, name, n) in names {
            let e = dns.entry(app.unwrap_or_default()).or_default();
            e.0 += n;
            if is_tracker(&name) {
                e.1 += n;
            }
        }
        Ok(traffic
            .into_iter()
            .map(|(app, first_seen, bytes_in, bytes_out, allowed, denied)| {
                let (lookups, tracker_lookups) = dns.get(&app.name).copied().unwrap_or_default();
                AppReportRow { app, connections: allowed + denied, denied, bytes_in, bytes_out, lookups, tracker_lookups, first_seen }
            })
            .collect())
    }

    /// Names in the advertising and tracking lists, whether or not they are switched on.
    pub(super) fn tracker_sets(&self) -> (HashSet<&str>, HashSet<&str>) {
        let mut hosts = HashSet::new();
        let mut domains = HashSet::new();
        for l in self.lists.iter().filter(|l| TRACKER_CATEGORIES.contains(&l.category.as_str())) {
            if let Some((_, p)) = self.list_data.get(&l.id) {
                hosts.extend(p.hosts.iter().map(String::as_str));
                domains.extend(p.domains.iter().map(String::as_str));
            }
        }
        (hosts, domains)
    }

    // ---------- data limits and uploads ----------

    /// Once a minute: upload warnings and daily data limits.
    pub(super) fn check_usage(&mut self, now: UnixTime) -> Vec<Effect> {
        if now.saturating_sub(self.last_usage_check) < 60 {
            return Vec::new();
        }
        self.last_usage_check = now;
        let mut out = Vec::new();
        const MB: u64 = 1_000_000;
        if self.settings.upload_alert_mb > 0 {
            match self.store.app_traffic(now.saturating_sub(600), now) {
                Ok(rows) => {
                    for (app, _, _, bytes_out, _, _) in rows {
                        if bytes_out >= u64::from(self.settings.upload_alert_mb) * MB {
                            let key = format!("upload:{}", app.path);
                            out.extend(self.notice_once(&key, now, 3600, Notice::Upload { megabytes: bytes_out / MB, app }));
                        }
                    }
                }
                Err(e) => tracing::warn!(%e, "upload check failed"),
            }
        }
        // Time budgets: minutes of real traffic to the sites since local midnight.
        if !self.settings.budgets.is_empty() {
            let midnight = local_midnight(now, self.platform.utc_offset);
            let mut usage = Vec::new();
            let mut exhausted = Vec::new();
            for (i, b) in self.settings.budgets.clone().iter().enumerate() {
                let used = self.store.active_minutes(midnight, &crate::guard::expand_domains(&b.domains)).unwrap_or(0);
                usage.push((b.name.clone(), used, b.minutes));
                if used >= b.minutes {
                    exhausted.push(i);
                    out.extend(self.notice_once(
                        &format!("budget:{}:{midnight}", b.name),
                        now,
                        86_400,
                        Notice::Budget { name: b.name.clone(), used, limit: b.minutes },
                    ));
                } else if used * 5 >= b.minutes * 4 {
                    out.extend(self.notice_once(
                        &format!("budget80:{}:{midnight}", b.name),
                        now,
                        86_400,
                        Notice::Budget { name: b.name.clone(), used, limit: b.minutes },
                    ));
                }
            }
            self.budget_usage = usage;
            if exhausted != self.budget_exhausted {
                self.budget_exhausted = exhausted;
                out.extend(self.publish());
            }
        } else if !self.budget_exhausted.is_empty() {
            self.budget_exhausted.clear();
            self.budget_usage.clear();
            out.extend(self.publish());
        }
        if !self.settings.data_limits.is_empty() {
            let midnight = local_midnight(now, self.platform.utc_offset);
            let rows = match self.store.app_traffic(midnight, now) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(%e, "data limit check failed");
                    return out;
                }
            };
            for limit in self.settings.data_limits.clone() {
                let used: u64 = rows.iter().filter(|(a, ..)| app_matches(a, &limit.app)).map(|(_, _, i, o, _, _)| i + o).sum();
                if used < u64::from(limit.daily_mb) * MB {
                    continue;
                }
                let Some(app) = rows.iter().find(|(a, ..)| app_matches(a, &limit.app)).map(|(a, ..)| a.clone()) else { continue };
                let key = format!("limit:{}:{midnight}", limit.name);
                let fresh = out.len();
                out.extend(self.notice_once(
                    &key,
                    now,
                    86_400,
                    Notice::DataLimit { app: app.clone(), megabytes: used / MB, blocked: limit.block },
                ));
                if limit.block && out.len() > fresh {
                    out.extend(self.block_until_midnight(&app, midnight + 86_400, now));
                }
            }
        }
        out
    }

    fn block_until_midnight(&mut self, app: &AppInfo, until: UnixTime, now: UnixTime) -> Vec<Effect> {
        let mut rule = Rule::new(0, Action::Deny, RemoteMatcher::Any);
        rule.process = ProcessMatcher::Key(key_of_app(app));
        rule.expires_at = Some(until);
        let mut meta = RuleMeta::new(RuleOrigin::User, now);
        meta.notes = DATA_LIMIT_NOTE.into();
        meta.lifetime = Lifetime::Until(until);
        let mut rec = RuleRecord { rule, meta };
        if let Err(e) = self.store.put_rule(&mut rec) {
            tracing::warn!(%e, "could not save the data limit rule");
            return Vec::new();
        }
        self.rules.push(rec);
        self.publish()
    }

    /// A notice, unless the same key was sent within `ttl` seconds.
    pub(super) fn notice_once(&mut self, key: &str, now: UnixTime, ttl: u64, notice: Notice) -> Option<Effect> {
        if self.noticed.get(key).is_some_and(|t| now.saturating_sub(*t) < ttl) {
            return None;
        }
        if self.noticed.len() > 5_000 {
            self.noticed.retain(|_, t| now.saturating_sub(*t) < 86_400);
        }
        self.noticed.insert(key.to_owned(), now);
        Some(Effect::Event(Event::Notice(Box::new(notice))))
    }

    // ---------- country blocking ----------

    /// Asks the runtime to compute networks for the blocked countries.
    pub(super) fn country_effects(&self) -> Vec<Effect> {
        vec![Effect::BuildCountries(self.settings.blocked_countries.clone())]
    }

    /// The country networks were computed: update the generated list.
    pub fn countries_built(&mut self, codes: Vec<String>, result: Result<Vec<IpNet>, String>, now: UnixTime) -> Vec<Effect> {
        if codes != self.settings.blocked_countries {
            return Vec::new(); // Settings changed meanwhile; a newer build is on its way.
        }
        let nets = match result {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(%e, "country list failed");
                return Vec::new();
            }
        };
        let existing = self.lists.iter().find(|l| l.category == COUNTRY_CATEGORY && l.url.is_none()).cloned();
        if codes.is_empty() {
            return match existing {
                Some(l) => self.handle_request(Request::DeleteBlocklist(l.id), now).1,
                None => Vec::new(),
            };
        }
        let id = match existing {
            Some(mut l) => {
                l.name = format!("Blocked countries: {}", codes.join(", "));
                l.enabled = true;
                let _ = self.store.put_blocklist(&mut l);
                if let Some(x) = self.lists.iter_mut().find(|x| x.id == l.id) {
                    *x = l.clone();
                }
                l.id
            }
            None => {
                let mut l = BlocklistInfo {
                    id: ListId(0),
                    name: format!("Blocked countries: {}", codes.join(", ")),
                    description: "Generated from the location database by Settings → Country blocking.".into(),
                    url: None,
                    format: ListFormat::Addresses,
                    interval: UpdateInterval::Manual,
                    enabled: true,
                    license: hush_geoip::ATTRIBUTION.into(),
                    etag: None,
                    last_modified: None,
                    last_update: None,
                    entries: 0,
                    error: None,
                    category: COUNTRY_CATEGORY.into(),
                };
                if let Err(e) = self.store.put_blocklist(&mut l) {
                    tracing::warn!(%e, "could not save the country list");
                    return Vec::new();
                }
                self.lists.push(l.clone());
                l.id
            }
        };
        let text: String = nets.iter().map(|n| format!("{n}\n")).collect();
        self.handle_request(Request::SetBlocklistText { id, text }, now).1
    }
}

#[cfg(test)]
mod tests {
    use super::local_midnight;

    #[test]
    fn local_days() {
        // 2026-12-15 20:00 UTC is 2026-12-16 02:00 in UTC+6: the local day began at 18:00 UTC.
        let t = 1_797_364_800; // 2026-12-15T20:00:00Z
        assert_eq!(local_midnight(t, 6 * 3600), 1_797_357_600);
        assert_eq!(local_midnight(t, 0), 1_797_292_800);
        assert_eq!(local_midnight(t, -5 * 3600), 1_797_310_800);
    }
}
