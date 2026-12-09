//! `Engine::decide` must not allocate (DESIGN.md: hot path).
//!
//! A counting global allocator records allocations made on this thread while
//! the check is armed.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]
#![allow(unsafe_code)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::*;
use hush_core::net::{IpNet, NetworkContext};
use hush_core::{
    Action, AppGroup, Blocklist, Engine, GroupId, GroupMembers, ListId, ProcessMatcher,
    RemoteMatcher, Rule, RuleSet,
};

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: forwards every call unchanged to the system allocator, which upholds
// the GlobalAlloc contract; the thread-local counters use const initializers
// and do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            COUNT.with(|c| c.set(c.get() + 1));
        }
        // SAFETY: same layout the caller passed us.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr came from System.alloc with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ARMED.with(Cell::get) {
            COUNT.with(|c| c.set(c.get() + 1));
        }
        // SAFETY: ptr came from System.alloc with this layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

#[test]
fn decide_does_not_allocate() {
    let a = signed("/Applications/A.app/Contents/MacOS/A", "T1", "com.a");
    let b = proc("/usr/bin/b");
    let mut rules = vec![
        Rule::new(
            1,
            Action::Allow,
            RemoteMatcher::Domains(vec!["example.com".into()]),
        ),
        Rule::new(
            2,
            Action::Deny,
            RemoteMatcher::Hosts(vec!["ads.example.com".into()]),
        ),
        Rule::new(
            3,
            Action::Deny,
            RemoteMatcher::Addresses(vec!["10.0.0.0/8".parse::<IpNet>().unwrap()]),
        ),
        Rule::new(4, Action::Allow, RemoteMatcher::LocalNetwork),
        Rule::new(5, Action::Ask, RemoteMatcher::Any),
    ];
    rules[0].process = ProcessMatcher::Key(key(&a));
    rules[4].process = ProcessMatcher::Group(GroupId(1));
    let set = RuleSet {
        rules,
        app_groups: vec![AppGroup {
            id: GroupId(1),
            members: GroupMembers::PathPrefix("/Applications/".into()),
        }],
        blocklists: vec![Blocklist {
            id: ListId(1),
            enabled: true,
            domains: vec!["tracker.test".into()],
            ..Blocklist::default()
        }],
        network: NetworkContext {
            dns_servers: vec![ip("9.9.9.9")],
            local_networks: vec!["192.168.1.0/24".parse().unwrap()],
        },
        ..RuleSet::default()
    };
    let (engine, _) = Engine::build(&set).unwrap();
    let mut conns = vec![
        out(&a, Some("www.example.com"), "203.0.113.1", 443),
        out(&a, Some("ads.example.com"), "203.0.113.1", 443),
        out(&b, Some("x.tracker.test"), "203.0.113.1", 443),
        out(&b, None, "10.2.3.4", 22),
        out(&b, None, "192.168.1.255", 137),
        out(&a, None, "2001:db8::1", 443),
    ];
    let mut with_helper = out(&a, Some("nothing.test"), "203.0.113.1", 443);
    with_helper.helper = Some(&b);
    conns.push(with_helper);

    let mut results = Vec::with_capacity(conns.len());
    ARMED.with(|x| x.set(true));
    for c in &conns {
        results.push(engine.decide(c, 0));
    }
    ARMED.with(|x| x.set(false));
    assert_eq!(COUNT.with(Cell::get), 0, "decide allocated");
    assert!(results.iter().all(Option::is_some));
}
