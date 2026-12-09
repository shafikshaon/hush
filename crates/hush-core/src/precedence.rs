//! Rule precedence (`docs/DESIGN.md` section 8).
//!
//! [`Specificity`] is compared field by field in declaration order, and the
//! greater value wins. Each field is oriented so that "more specific" is greater.

use std::cmp::Reverse;

use crate::model::{Action, DirectionMatch, OwnerMatch, PortRange, Priority, ProcessMatcher};

/// The precedence key of one rule matching one connection.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Specificity {
    /// 1. High priority beats regular.
    pub priority: u8,
    /// 2a. Remote kind, see [`crate::model::RemoteMatcher::rank`].
    pub remote_rank: u8,
    /// 2b. Within a kind: prefix length or domain depth of the element that matched.
    pub remote_precision: u16,
    /// 3a. Narrower port range.
    pub port_narrowness: u32,
    /// 3b. Equal width: the range starting lower.
    pub port_low_start: u16,
    /// 4. Specific protocol over any.
    pub protocol: u8,
    /// 5. Program over group over any.
    pub process: u8,
    /// 6. A `via` pair over a single program.
    pub via: u8,
    /// 7. Specific owner over any.
    pub owner: u8,
    /// 8. One direction over both.
    pub direction: u8,
    /// 9. User rule over blocklist entry.
    pub user_rule: u8,
    /// 10. Deny over allow over ask.
    pub action: u8,
    /// 11. Lower rule ID (or list position), for repeatable results.
    pub tie: Reverse<u64>,
}

/// Inputs that are fixed per rule; the remote part depends on what matched.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RuleTraits {
    pub priority: u8,
    pub port_narrowness: u32,
    pub port_low_start: u16,
    pub protocol: u8,
    pub process: u8,
    pub via: u8,
    pub owner: u8,
    pub direction: u8,
    pub user_rule: u8,
    pub action: u8,
    pub tie: u64,
}

impl RuleTraits {
    pub(crate) fn with_remote(self, remote_rank: u8, remote_precision: u16) -> Specificity {
        Specificity {
            priority: self.priority,
            remote_rank,
            remote_precision,
            port_narrowness: self.port_narrowness,
            port_low_start: self.port_low_start,
            protocol: self.protocol,
            process: self.process,
            via: self.via,
            owner: self.owner,
            direction: self.direction,
            user_rule: self.user_rule,
            action: self.action,
            tie: Reverse(self.tie),
        }
    }
}

pub(crate) fn port_traits(p: PortRange) -> (u32, u16) {
    (65536 - p.width(), u16::MAX - p.first)
}

pub(crate) fn action_rank(a: Action) -> u8 {
    match a {
        Action::Deny => 2,
        Action::Allow => 1,
        Action::Ask => 0,
    }
}

pub(crate) fn process_rank(p: &ProcessMatcher) -> u8 {
    match p {
        ProcessMatcher::Any => 0,
        ProcessMatcher::Group(_) => 1,
        ProcessMatcher::Key(_) => 2,
    }
}

pub(crate) fn rule_traits(r: &crate::model::Rule) -> RuleTraits {
    let (port_narrowness, port_low_start) = port_traits(r.ports);
    RuleTraits {
        priority: u8::from(r.priority == Priority::High),
        port_narrowness,
        port_low_start,
        protocol: u8::from(r.protocol.is_some()),
        process: process_rank(&r.process),
        via: u8::from(r.via.is_some()),
        owner: u8::from(r.owner != OwnerMatch::Any),
        direction: u8::from(r.direction != DirectionMatch::Both),
        user_rule: 1,
        action: action_rank(r.action),
        tie: r.id.0,
    }
}

/// A blocklist entry behaves like a regular, any-program, any-port deny rule.
/// It ranks as bidirectional (though it only matches outgoing connections) so
/// that a user's bidirectional allow rule for the same remote still wins at step 9.
pub(crate) fn list_traits(position: usize) -> RuleTraits {
    let (port_narrowness, port_low_start) = port_traits(PortRange::ANY);
    RuleTraits {
        priority: 0,
        port_narrowness,
        port_low_start,
        protocol: 0,
        process: 0,
        via: 0,
        owner: 0,
        direction: 0,
        user_rule: 0,
        action: action_rank(Action::Deny),
        tie: position as u64,
    }
}
