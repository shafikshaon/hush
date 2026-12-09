//! Rule matching benchmarks: 10k and 100k rules, with and without 1M blocklist entries.
//!
//! Run with `cargo bench -p hush-core`. Results go in `docs/DESIGN.md` section 8.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use hush_core::{
    Action, Blocklist, CodeId, Connection, Direction, Engine, ListId, PortRange, ProcessIdentity,
    ProcessKey, ProcessMatcher, RemoteMatcher, Rule, RuleSet, net::IpNet, protocol,
};

/// Small deterministic generator so runs are comparable.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const APPS: u64 = 500;

fn app(i: u64) -> ProcessIdentity {
    ProcessIdentity {
        path: format!("/Applications/App{i}.app/Contents/MacOS/App{i}").into(),
        code_id: Some(CodeId {
            team: Some("TEAM000001".into()),
            signing_id: format!("com.example.app{i}").into(),
        }),
        uid: 501,
        is_system: false,
    }
}

fn host(i: u64) -> String {
    format!("api{}.service{}.example{}.com", i % 7, i, i % 1000)
}

/// 70% domain rules, 20% host rules, 10% CIDR rules; mostly per-app, some for any app.
fn rules(n: u64, rng: &mut Lcg) -> Vec<Rule> {
    (0..n)
        .map(|i| {
            let remote = match rng.below(10) {
                0..=6 => RemoteMatcher::Domains(vec![format!(
                    "service{}.example{}.com",
                    rng.below(n),
                    rng.below(1000)
                )]),
                7 | 8 => RemoteMatcher::Hosts(vec![host(rng.below(n))]),
                _ => RemoteMatcher::Addresses(vec![
                    IpNet::new(
                        IpAddr::V4(Ipv4Addr::from(rng.next() as u32)),
                        16 + rng.below(17) as u8,
                    )
                    .unwrap_or(IpNet::host(IpAddr::V4(Ipv4Addr::LOCALHOST))),
                ]),
            };
            let mut r = Rule::new(
                i,
                if rng.below(3) == 0 {
                    Action::Deny
                } else {
                    Action::Allow
                },
                remote,
            );
            if rng.below(5) != 0 {
                let a = app(rng.below(APPS));
                r.process = ProcessMatcher::Key(ProcessKey::Code(a.code_id.unwrap_or(CodeId {
                    team: None,
                    signing_id: "x".into(),
                })));
            }
            if rng.below(4) == 0 {
                r.ports = PortRange::single(443);
                r.protocol = Some(protocol::TCP);
            }
            r
        })
        .collect()
}

fn blocklist(n: u64) -> Blocklist {
    Blocklist {
        id: ListId(1),
        enabled: true,
        domains: (0..n)
            .map(|i| format!("tracker{i}.ads{}.net", i % 5000))
            .collect(),
        ..Blocklist::default()
    }
}

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("decide");
    for (rule_count, list_entries) in [(10_000u64, 0u64), (100_000, 0), (10_000, 1_000_000)] {
        let mut rng = Lcg(42);
        let set = RuleSet {
            rules: rules(rule_count, &mut rng),
            blocklists: if list_entries > 0 {
                vec![blocklist(list_entries)]
            } else {
                vec![]
            },
            ..RuleSet::default()
        };
        let Ok((engine, _)) = Engine::build(&set) else {
            panic!("build failed")
        };
        let apps: Vec<_> = (0..APPS).map(app).collect();
        // A fixed batch of 1000 connections: hosts drawn from the rule space, so some match and some do not.
        let conns: Vec<(usize, String, IpAddr)> = (0..1000)
            .map(|_| {
                (
                    rng.below(APPS) as usize,
                    host(rng.below(rule_count)),
                    IpAddr::V4(Ipv4Addr::from(rng.next() as u32)),
                )
            })
            .collect();
        let label = format!("{rule_count}_rules_{list_entries}_list");
        group.bench_with_input(
            BenchmarkId::new("batch_of_1000", &label),
            &conns,
            |b, conns| {
                b.iter(|| {
                    for (a, h, ip) in conns {
                        let conn = Connection {
                            app: &apps[*a],
                            helper: None,
                            direction: Direction::Outgoing,
                            protocol: protocol::TCP,
                            remote_ip: *ip,
                            port: 443,
                            hostname: Some(h),
                        };
                        black_box(engine.decide(black_box(&conn), 0));
                    }
                })
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
