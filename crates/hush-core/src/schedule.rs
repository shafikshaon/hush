//! Schedules ("block social media 9:00–17:00 on weekdays") and daily time
//! budgets ("YouTube for an hour a day"), in local time.

use serde::{Deserialize, Serialize};

use crate::model::{ProcessKey, UnixTime};

/// What a schedule or lockdown blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockTarget {
    /// Every blocklist of a category (for example "Social media").
    Category(String),
    /// These sites, with their subdomains.
    Domains(Vec<String>),
    /// Everything except these apps (and the local network and trusted network apps).
    EverythingExcept(Vec<ProcessKey>),
}

/// A recurring block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// Name.
    pub name: String,
    /// On or off.
    pub enabled: bool,
    /// Days it starts on, Monday first.
    pub days: [bool; 7],
    /// Start, minutes after local midnight.
    pub start: u16,
    /// End, minutes after local midnight; earlier than `start` means it ends the next day.
    pub end: u16,
    /// What it blocks.
    pub block: BlockTarget,
}

/// A daily time allowance for some sites.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    /// Name.
    pub name: String,
    /// Sites counted (subdomains and same-site domains included).
    pub domains: Vec<String>,
    /// Minutes a day; once used, the sites are blocked until midnight.
    pub minutes: u32,
}

/// Local weekday (Monday = 0) and minute of the day.
pub fn local_parts(now: UnixTime, utc_offset: i64) -> (usize, u16) {
    let local = i64::try_from(now).unwrap_or(0) + utc_offset;
    let days = local.div_euclid(86_400);
    // 1970-01-01 was a Thursday.
    let weekday = (days + 3).rem_euclid(7) as usize;
    let minute = (local.rem_euclid(86_400) / 60) as u16;
    (weekday, minute)
}

impl Schedule {
    /// Whether the schedule blocks at `now`.
    pub fn active_at(&self, now: UnixTime, utc_offset: i64) -> bool {
        if !self.enabled || self.start == self.end {
            return false;
        }
        let (day, minute) = local_parts(now, utc_offset);
        if self.start < self.end {
            self.days[day] && minute >= self.start && minute < self.end
        } else {
            // Overnight: the evening part on a scheduled day, the morning part the day after one.
            (self.days[day] && minute >= self.start) || (self.days[(day + 6) % 7] && minute < self.end)
        }
    }
}

/// "09:00" for a minute of the day.
pub fn clock(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

/// Parses "9:00" or "21:30" into minutes after midnight.
pub fn parse_clock(text: &str) -> Option<u16> {
    let (h, m) = text.trim().split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-14 was a Monday; 2026-12-14T00:00:00Z.
    const MONDAY_UTC: u64 = 1_797_206_400;

    fn sched(days: [bool; 7], start: &str, end: &str) -> Schedule {
        Schedule {
            name: "t".into(),
            enabled: true,
            days,
            start: parse_clock(start).unwrap(),
            end: parse_clock(end).unwrap(),
            block: BlockTarget::Domains(vec![]),
        }
    }

    #[test]
    fn local_time() {
        assert_eq!(local_parts(MONDAY_UTC, 0), (0, 0));
        assert_eq!(local_parts(MONDAY_UTC + 10 * 3600, 6 * 3600), (0, 16 * 60), "10:00 UTC is 16:00 in UTC+6");
        assert_eq!(local_parts(MONDAY_UTC - 3600, 0), (6, 23 * 60), "Sunday 23:00");
    }

    #[test]
    fn windows() {
        let weekdays = [true, true, true, true, true, false, false];
        let work = sched(weekdays, "9:00", "17:00");
        let off = 6 * 3600; // UTC+6
        let at = |day: u64, h: u64, m: u64| MONDAY_UTC + day * 86_400 + h * 3600 + m * 60 - off as u64;
        assert!(work.active_at(at(0, 9, 0), off));
        assert!(!work.active_at(at(0, 17, 0), off), "ends at 17:00");
        assert!(!work.active_at(at(5, 10, 0), off), "not on Saturday");
        let night = sched([false, false, false, false, true, false, false], "23:00", "6:00");
        assert!(night.active_at(at(4, 23, 30), off), "Friday night");
        assert!(night.active_at(at(5, 5, 59), off), "Saturday morning, from Friday");
        assert!(!night.active_at(at(5, 23, 30), off), "not Saturday night");
        assert!(!Schedule { enabled: false, ..work }.active_at(at(0, 10, 0), off));
        assert_eq!(parse_clock("25:00"), None);
        assert_eq!(clock(545), "09:05");
    }
}
