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
    /// First trusted-app mirror rule (counting down to the end of the built-in range).
    pub const TRUSTED_FIRST: u64 = u64::MAX - 300;
}

/// What a built-in rule is, for "why was this blocked?".
pub fn builtin_name(id: u64) -> Option<&'static str> {
    Some(match id {
        ids::BYPASS_DOT | ids::BYPASS_DOH => "Bypass protection (apps may not use their own DNS)",
        x if (ids::PLAINTEXT_LAST..=ids::PLAINTEXT_FIRST).contains(&x) => "Block unencrypted connections",
        ids::KILL_DENY => "VPN kill switch (no VPN tunnel is up)",
        x if (ids::KILL_LAST..=ids::KILL_LOCAL).contains(&x) => "VPN kill switch exemption",
        ids::QUIET => "Quiet macOS services",
        x if (FIRST..=ids::TRUSTED_FIRST).contains(&x) => "Trusted network app",
        _ => return None,
    })
}
