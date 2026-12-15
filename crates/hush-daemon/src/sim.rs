//! A stand-in for the system extension.
//!
//! It connects to the extension socket like the real one, runs the same
//! [`DataPlane`], and invents plausible traffic. Used for development of the
//! app without the extension, and for end-to-end tests of the daemon.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hush_core::{CodeId, Direction, ProcessIdentity};
use hush_ipc::codec::nonblocking::{read_frame, write_frame};
use hush_ipc::ext::{DaemonToExt, ExtToDaemon, FlowInfo, FlowProcess, HostnameSource};
use hush_ipc::{ClientKind, DnsRecord, Hello, HelloReply, VERSION};
use hush_platform_macos::dataplane::{DataPlane, Verdict};
use tokio::net::UnixStream;

use crate::runtime::now;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next() as usize) % v.len()]
    }
}

fn app(path: &str, team: Option<&str>, id: Option<&str>, uid: u32) -> FlowProcess {
    FlowProcess {
        identity: ProcessIdentity {
            path: path.into(),
            code_id: id.map(|i| CodeId { team: team.map(Into::into), signing_id: i.into() }),
            uid,
            is_system: uid < 500,
        },
        pid: 1000 + (path.len() as u32),
    }
}

/// A remote endpoint in the sample data: host, address, port, protocol.
type Endpoint = (&'static str, &'static str, u16, u8);

/// A simulated live flow: ID, bytes in, bytes out, ticks left.
type LiveFlow = (u64, u64, u64, u32);

/// Sample apps and the hosts they talk to.
fn catalog() -> Vec<(FlowProcess, Vec<Endpoint>)> {
    vec![
        (
            app("/Applications/Safari.app/Contents/MacOS/Safari", None, Some("com.apple.Safari"), 501),
            vec![
                ("www.apple.com", "17.253.144.10", 443, 6),
                ("en.wikipedia.org", "185.15.59.224", 443, 6),
                ("ads.doubleclick.net", "142.250.72.14", 443, 6),
            ],
        ),
        (
            app("/Applications/Slack.app/Contents/MacOS/Slack", Some("BQR82RBBHL"), Some("com.tinyspeck.slackmacgap"), 501),
            vec![("slack.com", "3.5.140.2", 443, 6), ("edgeapi.slack.com", "3.5.140.3", 443, 6), ("sentry.io", "35.186.247.156", 443, 6)],
        ),
        (
            app("/Applications/Spotify.app/Contents/MacOS/Spotify", Some("2FNC3A47ZF"), Some("com.spotify.client"), 501),
            vec![
                ("apresolve.spotify.com", "35.186.224.25", 443, 6),
                ("audio-ak.spotifycdn.com", "151.101.1.69", 443, 6),
                ("analytics.spotify.com", "35.186.224.26", 443, 17),
            ],
        ),
        (
            app("/usr/bin/curl", None, Some("com.apple.curl"), 501),
            vec![("github.com", "140.82.121.3", 443, 6), ("example.com", "93.184.215.14", 80, 6)],
        ),
        (
            app("/usr/libexec/softwareupdated", None, Some("com.apple.softwareupdated"), 0),
            vec![("swscan.apple.com", "17.253.144.12", 443, 6), ("mesu.apple.com", "17.253.144.13", 443, 6)],
        ),
        (
            app("/Users/me/bin/unsigned-tool", None, None, 501),
            vec![("telemetry.vendor.example", "203.0.113.50", 443, 6), ("updates.vendor.example", "203.0.113.51", 443, 6)],
        ),
    ]
}

/// Connects to the daemon's extension socket and plays fake traffic until the connection drops.
pub async fn run(ext_socket: &Path, interval: Duration) -> anyhow::Result<()> {
    let s = UnixStream::connect(ext_socket).await?;
    let (mut r, mut w) = s.into_split();
    write_frame(&mut w, &Hello { kind: ClientKind::Extension, version: VERSION }).await?;
    let reply: HelloReply = read_frame(&mut r).await?;
    if let HelloReply::Refused(why) = reply {
        anyhow::bail!("daemon refused the simulator: {why}");
    }
    let dp = Arc::new(Mutex::new(DataPlane::new(true)));
    dp.lock().map_err(|_| anyhow::anyhow!("poisoned"))?.daemon_connected();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<ExtToDaemon>();
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if write_frame(&mut w, &m).await.is_err() {
                break;
            }
        }
    });
    // Live flows: id -> (bytes_in, bytes_out, remaining ticks)
    let live: Arc<Mutex<Vec<LiveFlow>>> = Arc::default();
    let reader = {
        let dp = dp.clone();
        let live = live.clone();
        let out_tx = out_tx.clone();
        tokio::spawn(async move {
            loop {
                let Ok(m) = read_frame::<_, DaemonToExt>(&mut r).await else { break };
                let Ok(mut d) = dp.lock() else { break };
                for resume in d.handle(m) {
                    if resume.allow {
                        if let Ok(mut l) = live.lock() {
                            l.push((resume.flow_id, 0, 0, 5));
                        }
                    } else {
                        d.flow_closed(resume.flow_id, 0, 0);
                    }
                }
                for m in d.outbox.drain(..) {
                    let _ = out_tx.send(m);
                }
            }
        })
    };

    let mut rng = Lcg(now());
    let apps = catalog();
    let mut next_id = 1u64;
    let mut every = tokio::time::interval(interval);
    loop {
        every.tick().await;
        if reader.is_finished() {
            break;
        }
        let t = now();
        let Ok(mut d) = dp.lock() else { break };
        // A new connection.
        let (proc_, hosts) = rng.pick(&apps);
        let (host, ip, port, proto) = *rng.pick(hosts);
        let id = next_id;
        next_id += 1;
        let remote: SocketAddr = format!("{ip}:{port}").parse()?;
        // Sometimes the name only comes from DNS, as in real life.
        let named = !rng.next().is_multiple_of(3);
        if !named {
            let msg = dns_response(host, ip);
            if let Some(a) = d.observe_dns_response(&msg, t) {
                let _ = out_tx.send(ExtToDaemon::Dns(DnsRecord {
                    ts: t,
                    app: Some(crate::names::app_name(&proc_.identity.path)),
                    name: a.name,
                    qtype: a.qtype,
                    rcode: a.rcode,
                    answers: a.addresses.iter().map(|x| x.0).collect(),
                    resolver: "Simulated".into(),
                    millis: (rng.next() % 40) as u32 + 5,
                    blocked: None,
                }));
            }
        }
        let mut info = FlowInfo {
            flow_id: id,
            ts: t,
            app: proc_.clone(),
            helper: None,
            direction: Direction::Outgoing,
            protocol: proto,
            local: Some(format!("192.168.1.20:{}", 49_152 + rng.next() % 16_000).parse()?),
            remote,
            hostname: named.then(|| host.to_owned()),
            hostname_source: named.then_some(HostnameSource::System),
        };
        match d.new_flow(&mut info, false, t) {
            Verdict::Allow => {
                if let Ok(mut l) = live.lock() {
                    l.push((id, 0, 0, 3 + (rng.next() % 8) as u32));
                }
            }
            Verdict::Deny => d.flow_closed(id, 0, 0),
            // Paused flows continue when the daemon resolves them.
            Verdict::Pause | Verdict::PeekOutbound => {}
        }
        // Progress live flows.
        if let Ok(mut l) = live.lock() {
            for f in l.iter_mut() {
                f.1 += rng.next() % 200_000;
                f.2 += rng.next() % 20_000;
                f.3 = f.3.saturating_sub(1);
                d.flow_stats(f.0, f.1, f.2);
            }
            for f in l.iter().filter(|f| f.3 == 0) {
                d.flow_closed(f.0, f.1, f.2);
            }
            l.retain(|f| f.3 > 0);
        }
        for r in d.tick(t) {
            if !r.allow {
                d.flow_closed(r.flow_id, 0, 0);
            }
        }
        for m in d.outbox.drain(..) {
            let _ = out_tx.send(m);
        }
    }
    writer.abort();
    Ok(())
}

/// A DNS response for `host` -> `ip`, as the wire would carry it.
fn dns_response(host: &str, ip: &str) -> Vec<u8> {
    hush_platform_macos::dnsparse::build_response(host, ip.parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)), 300)
}
