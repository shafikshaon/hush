//! Rules Hush adds itself (bypass protection, unencrypted block, kill switch,
//! quiet services, trusted apps): their IDs and what they are called.

/// Rule IDs at or above this are built in (not stored, not editable).
pub const FIRST: u64 = u64::MAX - 1000;

/// Whether a rule ID is built in.
pub fn is_builtin(id: u64) -> bool {
    id >= FIRST
}

/// Built-in rule IDs, counted down from the top of the ID space.
pub mod ids {
    /// Bypass protection: port 853.
    pub const BYPASS_DOT: u64 = u64::MAX;
    /// Bypass protection: HTTPS to public resolvers.
    pub const BYPASS_DOH: u64 = u64::MAX - 1;
    /// First of the unencrypted-traffic rules (they count down to `PLAINTEXT_LAST`).
    pub const PLAINTEXT_FIRST: u64 = u64::MAX - 10;
    /// Last of the unencrypted-traffic rules.
    pub const PLAINTEXT_LAST: u64 = u64::MAX - 39;
    /// Kill switch: deny everything.
    pub const KILL_DENY: u64 = u64::MAX - 100;
    /// Kill switch: the local network stays reachable.
    pub const KILL_LOCAL: u64 = u64::MAX - 101;
    /// Kill switch: first trusted-app exemption (counting down to `KILL_LAST`).
    pub const KILL_TRUSTED: u64 = u64::MAX - 102;
    /// Last kill switch rule.
    pub const KILL_LAST: u64 = u64::MAX - 199;
    /// Quiet macOS services.
    pub const QUIET: u64 = u64::MAX - 200;
    /// First trusted-app mirror rule (counting down to `TRUSTED_LAST`).
    pub const TRUSTED_FIRST: u64 = u64::MAX - 300;
    /// Last trusted-app mirror rule.
    pub const TRUSTED_LAST: u64 = u64::MAX - 399;
    /// Lockdown: deny everything (exemptions count down to `LOCK_LAST`).
    pub const LOCK_DENY: u64 = u64::MAX - 400;
    /// Last lockdown rule.
    pub const LOCK_LAST: u64 = u64::MAX - 499;
    /// First schedule rule (counting down to `SCHEDULE_LAST`).
    pub const SCHEDULE_FIRST: u64 = u64::MAX - 500;
    /// Last schedule rule.
    pub const SCHEDULE_LAST: u64 = u64::MAX - 699;
    /// First time-budget rule (counting down to `BUDGET_LAST`).
    pub const BUDGET_FIRST: u64 = u64::MAX - 700;
    /// Last time-budget rule.
    pub const BUDGET_LAST: u64 = u64::MAX - 799;
    /// Metered network: macOS's background downloads.
    pub const METERED_APPLE: u64 = u64::MAX - 800;
    /// Metered network: other apps' background sync.
    pub const METERED_APPS: u64 = u64::MAX - 801;
}

/// What a built-in rule is, for "why was this blocked?".
pub fn builtin_name(id: u64) -> Option<&'static str> {
    Some(match id {
        ids::BYPASS_DOT | ids::BYPASS_DOH => "Bypass protection (apps may not use their own DNS)",
        x if (ids::PLAINTEXT_LAST..=ids::PLAINTEXT_FIRST).contains(&x) => "Block unencrypted connections",
        ids::KILL_DENY => "VPN kill switch (no VPN tunnel is up)",
        x if (ids::KILL_LAST..=ids::KILL_LOCAL).contains(&x) => "VPN kill switch exemption",
        ids::QUIET => "Quiet macOS services",
        x if (ids::TRUSTED_LAST..=ids::TRUSTED_FIRST).contains(&x) => "Trusted network app",
        ids::LOCK_DENY => "Lockdown (only essential connections)",
        x if (ids::LOCK_LAST..ids::LOCK_DENY).contains(&x) => "Lockdown exemption",
        x if (ids::SCHEDULE_LAST..=ids::SCHEDULE_FIRST).contains(&x) => "Schedule",
        x if (ids::BUDGET_LAST..=ids::BUDGET_FIRST).contains(&x) => "Daily time budget used up",
        ids::METERED_APPLE | ids::METERED_APPS => "Metered network: background downloads paused",
        _ => return None,
    })
}
