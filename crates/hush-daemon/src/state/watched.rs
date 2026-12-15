//! Results of watching the Mac (startup items, open ports, sensors, devices),
//! incoming scans, and the summary of what connected while the screen was locked.

use std::collections::BTreeSet;

use hush_core::{Action, DirectionMatch, Lifetime, RemoteMatcher, Rule, RuleMeta, RuleOrigin, RuleRecord, UnixTime};
use hush_ipc::{AwaySummary, Device, Event, ListeningPort, Notice, StartupItem};

use super::{Daemon, Effect};

/// Notes on rules that block a scanning address.
pub const SCANNER_NOTE: &str = "Scanned this Mac";
/// Locks shorter than this get no summary.
pub const AWAY_SUMMARY_MIN_SECS: u64 = 600;

impl Daemon {
    fn startup_file(&self) -> std::path::PathBuf {
        self.backups_dir.with_file_name("startup-items.json")
    }

    /// A startup scan finished. The first scan (or the saved one) is the
    /// baseline; later scans report what is new or changed.
    pub fn startup_scanned(&mut self, items: Vec<StartupItem>, now: UnixTime) -> Vec<Effect> {
        if self.startup.is_none() {
            self.startup = std::fs::read(self.startup_file()).ok().and_then(|b| serde_json::from_slice(&b).ok());
        }
        let mut out = Vec::new();
        match &self.startup {
            None => {}
            Some(before) => {
                for item in crate::watch::startup_changes(before, &items) {
                    if self.settings.watch_startup_items {
                        out.extend(self.notice_once(
                            &format!("startup:{}:{}", item.path, item.program),
                            now,
                            86_400,
                            Notice::StartupItem(item),
                        ));
                    }
                }
            }
        }
        if self.startup.as_ref() != Some(&items) {
            if let Ok(bytes) = serde_json::to_vec(&items) {
                let _ = std::fs::write(self.startup_file(), bytes);
            }
            self.startup = Some(items);
        }
        out
    }

    /// The latest list of programs accepting connections.
    pub fn listening_scanned(&mut self, ports: Vec<ListeningPort>) {
        self.listening = ports;
    }

    /// Control Center reported which apps use the camera, microphone or screen.
    pub fn sensors_changed(&mut self, now_using: Vec<(String, String)>, now: UnixTime) -> Vec<Effect> {
        if !self.settings.record_sensors {
            return Vec::new();
        }
        let now_set: BTreeSet<(String, String)> = now_using.into_iter().collect();
        let mut out = Vec::new();
        for (sensor, app) in now_set.difference(&self.sensors_active.clone()) {
            if let Err(e) = self.store.sensor_started(sensor, app, now) {
                tracing::warn!(%e, "sensor log write failed");
            }
            if self.locked {
                out.extend(self.notice_once(
                    &format!("sensor:{sensor}:{app}"),
                    now,
                    600,
                    Notice::SensorWhileLocked { sensor: sensor.clone(), app: app.clone() },
                ));
            }
        }
        for (sensor, app) in self.sensors_active.difference(&now_set) {
            if let Err(e) = self.store.sensor_stopped(sensor, app, now) {
                tracing::warn!(%e, "sensor log write failed");
            }
        }
        self.sensors_active = now_set;
        out
    }

    /// The key a network's devices are filed under: the Wi-Fi name, or the router.
    pub fn network_key(&self, gateway_mac: Option<&str>) -> Option<String> {
        self.ssid.clone().or_else(|| gateway_mac.map(|m| format!("Router {m}")))
    }

    /// A device sweep finished. The first sweep of a network is its baseline.
    pub fn devices_scanned(&mut self, gateway_mac: Option<String>, seen: Vec<Device>, now: UnixTime) -> Vec<Effect> {
        self.devices_gateway.clone_from(&gateway_mac);
        let Some(network) = self.network_key(gateway_mac.as_deref()) else { return Vec::new() };
        let known = self.store.network_known(&network).unwrap_or(false);
        let new = match self.store.upsert_devices(&network, &seen, now) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(%e, "device list write failed");
                return Vec::new();
            }
        };
        if !known {
            return Vec::new();
        }
        let mut out = Vec::new();
        for d in new {
            out.extend(self.notice_once(&format!("device:{}:{}", d.network, d.mac), now, 86_400, Notice::NewDevice(d)));
        }
        out
    }

    /// An incoming connection attempt: watch for scans and password guessing.
    pub(super) fn incoming_attempt(&mut self, ip: std::net::IpAddr, port: u16, now: UnixTime) -> Vec<Effect> {
        if self.network.is_local_network(ip) || ip.is_loopback() {
            return Vec::new();
        }
        let Some(attempts) = self.scans.record(ip, port, now) else { return Vec::new() };
        let mut out = Vec::new();
        let blocked = self.settings.block_scanners;
        if blocked
            && !self
                .rules
                .iter()
                .any(|r| r.meta.notes == SCANNER_NOTE && r.rule.remote == RemoteMatcher::Addresses(vec![hush_core::net::IpNet::host(ip)]))
        {
            let until = now + 86_400;
            let mut rule = Rule::new(0, Action::Deny, RemoteMatcher::Addresses(vec![hush_core::net::IpNet::host(ip)]));
            rule.direction = DirectionMatch::Both;
            rule.expires_at = Some(until);
            let mut meta = RuleMeta::new(RuleOrigin::User, now);
            meta.notes = SCANNER_NOTE.into();
            meta.lifetime = Lifetime::Until(until);
            let mut rec = RuleRecord { rule, meta };
            match self.store.put_rule(&mut rec) {
                Ok(()) => {
                    self.rules.push(rec);
                    out.extend(self.publish());
                }
                Err(e) => tracing::warn!(%e, "could not save the scanner rule"),
            }
        }
        let country = self.geo.lookup(ip).country;
        out.extend(self.notice_once(
            &format!("scan:{ip}"),
            now,
            3600,
            Notice::Scan { address: ip.to_string(), country, attempts, blocked },
        ));
        out
    }

    /// The screen locked or unlocked: keep the lock time; on unlock after a
    /// while, summarise what connected meanwhile.
    pub(super) fn lock_changed(&mut self, locked: bool, now: UnixTime) -> Vec<Effect> {
        let mut out = Vec::new();
        if locked {
            self.locked_since.get_or_insert(now);
        } else if let Some(from) = self.locked_since.take()
            && now.saturating_sub(from) >= AWAY_SUMMARY_MIN_SECS
        {
            match self.store.app_traffic(from, now) {
                Ok(rows) => {
                    let mut apps: Vec<(String, u64, u64, u64)> = rows
                        .into_iter()
                        .map(|(a, _, bytes_in, bytes_out, allowed, denied)| (a.name, allowed + denied, bytes_out, bytes_in))
                        .collect();
                    apps.sort_by_key(|a| std::cmp::Reverse(a.2 + a.3));
                    apps.truncate(20);
                    let summary = AwaySummary { from, to: now, apps };
                    self.away_summary = Some(summary.clone());
                    if !summary.apps.is_empty() {
                        out.push(Effect::Event(Event::Notice(Box::new(Notice::WhileAway(summary)))));
                    }
                }
                Err(e) => tracing::warn!(%e, "away summary failed"),
            }
        }
        out
    }

    /// Advertising and tracking names an app looked up.
    pub(super) fn app_trackers(&self, app: &str, since: UnixTime) -> Vec<String> {
        let Ok(names) = self.store.dns_names_by_app(since) else { return Vec::new() };
        let (hosts, domains) = self.tracker_sets();
        let mut out: Vec<String> = names
            .into_iter()
            .filter(|(a, _, _)| a.as_deref() == Some(app))
            .map(|(_, n, _)| n.trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| hosts.contains(n.as_str()) || hush_core::name::suffixes(n).any(|s| domains.contains(s)))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The device list for the current network (all networks when unknown).
    pub(super) fn device_list(&self) -> Vec<Device> {
        let gateway = self.devices_gateway.clone();
        let key = self.network_key(gateway.as_deref());
        self.store.devices(key.as_deref()).unwrap_or_default()
    }
}

impl Daemon {
    /// A network check finished: warn about interception; while a sign-in page
    /// blocks the internet, pause the kill switch and check again until it is gone.
    pub fn network_checked(&mut self, check: hush_dns::probe::NetworkCheck, now: UnixTime) -> Vec<Effect> {
        let network = self.ssid.clone().unwrap_or_else(|| "this network".into());
        let mut out = Vec::new();
        if check.captive {
            self.net_check_due = Some(now + 30);
            let pause = self.settings.captive_helper && self.applied.2;
            if pause {
                self.settings.kill_switch_paused_until = Some(now + 300);
                self.auto_paused = true;
                if let Err(e) = self.store.put_settings(&self.settings) {
                    tracing::warn!(%e, "could not save settings");
                }
            }
            out.extend(self.notice_once(
                &format!("captive:{network}"),
                now,
                1800,
                Notice::CaptivePortal { network: network.clone(), paused_kill_switch: pause },
            ));
        } else if self.auto_paused {
            // Signed in: the kill switch comes back at once.
            self.auto_paused = false;
            self.settings.kill_switch_paused_until = None;
            if let Err(e) = self.store.put_settings(&self.settings) {
                tracing::warn!(%e, "could not save settings");
            }
            // The internet works now; check for interception too.
            self.net_check_due = Some(now + 5);
        }
        if check.intercepting() {
            out.extend(self.notice_once(
                &format!("intercept:{network}"),
                now,
                86_400,
                Notice::Interception { network, failures: check.intercepted.clone() },
            ));
        }
        self.net_check = Some(check);
        out.extend(self.refresh_guard(now));
        out.push(Effect::Event(Event::Status(Box::new(self.status()))));
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn notes_are_stable() {
        assert_eq!(super::SCANNER_NOTE, "Scanned this Mac");
    }
}
