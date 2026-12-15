//! Watching the Mac: startup items, open ports, port scans, camera and
//! microphone use, and devices on the network. Parsers and detectors are pure;
//! the runtime feeds them command output.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use hush_core::UnixTime;
use hush_ipc::{ListeningPort, StartupItem};

// ---------- startup items ----------

/// Folders of launch items, with a description of each.
pub fn startup_folders() -> Vec<(PathBuf, String)> {
    let mut out = vec![
        (PathBuf::from("/Library/LaunchDaemons"), "Launch daemon (runs as root)".to_owned()),
        (PathBuf::from("/Library/LaunchAgents"), "Launch agent for all users".to_owned()),
    ];
    if let Ok(users) = std::fs::read_dir("/Users") {
        for u in users.flatten() {
            let name = u.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name == "Shared" {
                continue;
            }
            out.push((u.path().join("Library/LaunchAgents"), format!("Launch agent for {name}")));
        }
    }
    out
}

/// The program a launch plist runs.
pub fn launch_program(path: &Path) -> Option<String> {
    let v = plist::Value::from_file(path).ok()?;
    let d = v.as_dictionary()?;
    for key in ["Program", "BundleProgram"] {
        if let Some(p) = d.get(key).and_then(plist::Value::as_string) {
            return Some(p.to_owned());
        }
    }
    let args = d.get("ProgramArguments")?.as_array()?;
    Some(args.iter().filter_map(plist::Value::as_string).collect::<Vec<_>>().join(" "))
}

/// Launch items in `folders`.
pub fn scan_launch_items(folders: &[(PathBuf, String)]) -> Vec<StartupItem> {
    let mut out = Vec::new();
    for (dir, kind) in folders {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().is_none_or(|x| x != "plist") {
                continue;
            }
            let modified = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            out.push(StartupItem {
                kind: kind.clone(),
                path: path.to_string_lossy().into_owned(),
                program: launch_program(&path).unwrap_or_else(|| "(no program)".into()),
                team: None,
                modified,
            });
        }
    }
    out
}

/// Active system extensions from `systemextensionsctl list`.
pub fn parse_system_extensions(text: &str) -> Vec<StartupItem> {
    text.lines()
        .filter(|l| l.contains("[activated enabled]"))
        .filter_map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            let team = cols.get(2)?.trim();
            let id = cols.get(3)?.split(" (").next()?.trim();
            let name = cols.get(4).map_or("", |n| n.trim());
            Some(StartupItem {
                kind: "System extension".into(),
                path: id.to_owned(),
                program: name.to_owned(),
                team: (!team.is_empty() && team != "-").then(|| team.to_owned()),
                modified: 0,
            })
        })
        .collect()
}

/// Items in `now` that are new or run a different program than in `before`.
pub fn startup_changes(before: &[StartupItem], now: &[StartupItem]) -> Vec<StartupItem> {
    now.iter().filter(|n| !before.iter().any(|b| b.path == n.path && b.program == n.program)).cloned().collect()
}

// ---------- open ports ----------

/// Parses `lsof -nP -iTCP -sTCP:LISTEN -iUDP -F pcLPn`.
pub fn parse_lsof(text: &str) -> Vec<ListeningPort> {
    let (mut pid, mut command, mut user, mut proto) = (0u32, String::new(), String::new(), String::new());
    let mut out: Vec<ListeningPort> = Vec::new();
    for line in text.lines() {
        let (tag, value) = line.split_at(line.len().min(1));
        match tag {
            "p" => pid = value.parse().unwrap_or(0),
            "c" => command = value.to_owned(),
            "L" => user = value.to_owned(),
            "P" => proto = value.to_owned(),
            "n" => {
                if value.contains("->") {
                    continue; // A connected socket, not a listener.
                }
                let Some((addr, port)) = value.rsplit_once(':') else { continue };
                let Ok(port) = port.parse::<u16>() else { continue };
                let addr = addr.trim_start_matches('[').trim_end_matches(']').to_owned();
                let exposed = match addr.as_str() {
                    "*" | "0.0.0.0" | "::" => true,
                    a => a.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback()),
                };
                let p = ListeningPort {
                    command: command.clone(),
                    pid,
                    user: user.clone(),
                    protocol: proto.clone(),
                    address: addr,
                    port,
                    exposed,
                };
                if !out.iter().any(|x| x.pid == p.pid && x.port == p.port && x.protocol == p.protocol && x.exposed == p.exposed) {
                    out.push(p);
                }
            }
            _ => {}
        }
    }
    out.sort_by(|a, b| b.exposed.cmp(&a.exposed).then(a.command.cmp(&b.command)).then(a.port.cmp(&b.port)));
    out
}

// ---------- scans ----------

/// Counts incoming connection attempts per address and reports addresses that
/// make many within a minute (a scan, or a password-guessing attack).
#[derive(Debug, Default)]
pub struct ScanDetector {
    seen: HashMap<IpAddr, (UnixTime, u32, BTreeSet<u16>)>,
}

/// Attempts within a minute that count as an attack.
pub const SCAN_ATTEMPTS: u32 = 30;
/// Distinct ports within a minute that count as a scan.
pub const SCAN_PORTS: usize = 8;

impl ScanDetector {
    /// Records an incoming attempt; returns the attempt count when the address crosses the threshold.
    pub fn record(&mut self, ip: IpAddr, port: u16, now: UnixTime) -> Option<u32> {
        if self.seen.len() > 10_000 {
            self.seen.retain(|_, (t, _, _)| now.saturating_sub(*t) < 60);
        }
        let e = self.seen.entry(ip).or_insert((now, 0, BTreeSet::new()));
        if now.saturating_sub(e.0) >= 60 {
            *e = (now, 0, BTreeSet::new());
        }
        e.1 += 1;
        e.2.insert(port);
        let crossed = e.1 == SCAN_ATTEMPTS || (e.2.len() == SCAN_PORTS && e.1 < SCAN_ATTEMPTS);
        crossed.then_some(e.1)
    }
}

// ---------- camera, microphone, screen ----------

/// Parses a Control Center sensor line: `... Active activity attributions changed to ["mic:net.whatsapp.WhatsApp", "cam:us.zoom.xos"]`.
pub fn parse_sensors(line: &str) -> Option<Vec<(String, String)>> {
    let list = line.split("Active activity attributions changed to ").nth(1)?;
    let inner = list.trim().strip_prefix('[')?.strip_suffix(']')?;
    Some(
        inner
            .split(',')
            .filter_map(|item| {
                let item = item.trim().trim_matches('"');
                let (kind, app) = item.split_once(':')?;
                let sensor = match kind {
                    "mic" => "Microphone",
                    "cam" => "Camera",
                    "scr" => "Screen recording",
                    _ => return None,
                };
                Some((sensor.to_owned(), app.to_owned()))
            })
            .collect(),
    )
}

// ---------- devices ----------

/// Parses `arp -a`: (address, hardware address, name), complete entries only.
pub fn parse_arp(text: &str) -> Vec<(IpAddr, String, Option<String>)> {
    text.lines()
        .filter_map(|l| {
            let name = l.split(" (").next().map(str::trim).filter(|n| *n != "?" && !n.is_empty()).map(str::to_owned);
            let ip = l.split('(').nth(1)?.split(')').next()?.parse::<IpAddr>().ok()?;
            let mac = l.split(" at ").nth(1)?.split_whitespace().next()?;
            if mac.contains("incomplete") || !mac.contains(':') {
                return None;
            }
            let mac = normalize_mac(mac)?;
            let multicast = u8::from_str_radix(&mac[..2], 16).is_ok_and(|b| b & 1 == 1);
            (!multicast && mac != "ff:ff:ff:ff:ff:ff").then_some((ip, mac, name))
        })
        .collect()
}

/// "8e:e:f8:43:3a:1a" → "8e:0e:f8:43:3a:1a".
pub fn normalize_mac(mac: &str) -> Option<String> {
    let parts: Vec<String> = mac.split(':').map(|p| format!("{:0>2}", p.to_ascii_lowercase())).collect();
    (parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))).then(|| parts.join(":"))
}

/// Whether a hardware address is randomly generated (Private Wi-Fi Address).
pub fn is_private_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0b10 != 0)
}

/// Parses the IEEE MA-L registry CSV (`Registry,Assignment,Organization Name,…`) into prefix → maker.
pub fn parse_oui(csv: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in csv.lines().skip(1) {
        let mut fields = Vec::new();
        let (mut cur, mut quoted) = (String::new(), false);
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                ',' if !quoted => fields.push(std::mem::take(&mut cur)),
                c => cur.push(c),
            }
        }
        fields.push(cur);
        if let (Some(hex), Some(org)) = (fields.get(1), fields.get(2))
            && hex.len() == 6
        {
            out.insert(hex.to_ascii_lowercase(), org.trim().to_owned());
        }
    }
    out
}

/// The maker for a hardware address, or a note for private addresses.
pub fn vendor(oui: &HashMap<String, String>, mac: &str) -> Option<String> {
    if is_private_mac(mac) {
        return Some("Private address (phone, tablet or computer)".into());
    }
    oui.get(&mac.replace(':', "")[..6]).cloned()
}

/// Addresses to probe on a local IPv4 network (at most a /22), skipping our own.
pub fn sweep_targets(net: &hush_core::net::IpNet, own: &[IpAddr]) -> Vec<std::net::Ipv4Addr> {
    let IpAddr::V4(base) = net.network() else { return Vec::new() };
    let len = net.prefix_len();
    if !(22..=30).contains(&len) {
        return Vec::new();
    }
    let start = u32::from(base);
    let count = 1u32 << (32 - len);
    (1..count - 1).map(|i| std::net::Ipv4Addr::from(start + i)).filter(|a| !own.contains(&IpAddr::V4(*a))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsof_output() {
        let text = "p716\ncControlCenter\nLshafik\nf9\nPTCP\nn*:7000\nf10\nPTCP\nn*:7000\np88\ncmDNSResponder\nL_mdnsresponder\nf5\nPUDP\nn*:*\nf6\nPUDP\nn*:5353\np200\ncpostgres\nLshafik\nf7\nPTCP\nn127.0.0.1:5432\nf8\nPTCP\nn[::1]:5432\np300\ncsshd\nLroot\nf3\nPTCP\nn192.168.1.5:22\nf4\nPTCP\nn192.168.1.5:22->192.168.1.9:50000\n";
        let p = parse_lsof(text);
        assert_eq!(p.iter().filter(|x| x.command == "ControlCenter").count(), 1, "IPv4 and IPv6 listeners merge");
        assert!(p.iter().any(|x| x.command == "mDNSResponder" && x.port == 5353 && x.exposed));
        assert!(p.iter().filter(|x| x.command == "postgres").all(|x| !x.exposed), "loopback only");
        assert!(p.iter().any(|x| x.command == "sshd" && x.exposed && x.port == 22));
        assert!(p[0].exposed, "exposed first");
    }

    #[test]
    fn scans_and_attacks() {
        let mut d = ScanDetector::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let hits: Vec<_> = (0..8).filter_map(|p| d.record(ip, 1000 + p, 100)).collect();
        assert_eq!(hits, vec![8], "eight ports in a minute is a scan");
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let hits: Vec<_> = (0..40).filter_map(|_| d.record(other, 22, 100)).collect();
        assert_eq!(hits, vec![30], "thirty tries at one port");
        assert_eq!(d.record(other, 22, 200), None, "a new minute starts over");
    }

    #[test]
    fn sensor_lines() {
        let l = r#"2026-12-15 22:10:32.670 Df ControlCenter[716:362922] [com.apple.controlcenter:sensor-indicators] Active activity attributions changed to ["mic:net.whatsapp.WhatsApp", "scr:com.apple.systemuiserver"]"#;
        assert_eq!(
            parse_sensors(l).unwrap(),
            vec![("Microphone".into(), "net.whatsapp.WhatsApp".into()), ("Screen recording".into(), "com.apple.systemuiserver".into())]
        );
        assert_eq!(parse_sensors("... Active activity attributions changed to []").unwrap(), vec![]);
        assert_eq!(parse_sensors("Sorted active attributions from SystemStatus update: []"), None);
    }

    #[test]
    fn arp_and_vendors() {
        let text = "router.lan (192.168.68.1) at 28:87:ba:3d:86:c on en0 ifscope [ethernet]\n? (192.168.68.101) at 8e:e:f8:43:3a:1a on en0 ifscope [ethernet]\n? (192.168.68.7) at (incomplete) on en0 ifscope [ethernet]\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
        let a = parse_arp(text);
        assert_eq!(a.len(), 2, "incomplete and multicast entries are skipped");
        assert_eq!(a[0].1, "28:87:ba:3d:86:0c");
        assert_eq!((a[0].2.as_deref(), a[1].2.as_deref()), (Some("router.lan"), None));
        assert!(is_private_mac(&a[1].1), "8e: has the locally administered bit");
        let oui = parse_oui("Registry,Assignment,Organization Name,Organization Address\nMA-L,2887BA,\"TP-Link Systems Inc.\",\"x, y\"\n");
        assert_eq!(vendor(&oui, &a[0].1).as_deref(), Some("TP-Link Systems Inc."));
        assert!(vendor(&oui, &a[1].1).unwrap().starts_with("Private"));
        let net: hush_core::net::IpNet = "192.168.68.0/24".parse().unwrap();
        let t = sweep_targets(&net, &["192.168.68.102".parse().unwrap()]);
        assert_eq!(t.len(), 253);
        assert!(sweep_targets(&"10.0.0.0/8".parse().unwrap(), &[]).is_empty(), "large networks are not swept");
    }

    #[test]
    fn startup_items() {
        let dir = std::env::temp_dir().join(format!("hush-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("com.example.agent.plist"), r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.example.agent</string><key>ProgramArguments</key><array><string>/opt/example/agent</string><string>--quiet</string></array></dict></plist>"#).unwrap();
        let folders = vec![(dir.clone(), "Launch agent for test".to_owned())];
        let first = scan_launch_items(&folders);
        assert_eq!(first[0].program, "/opt/example/agent --quiet");
        assert!(startup_changes(&first, &first).is_empty());
        std::fs::write(
            dir.join("evil.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>/tmp/.x</string></dict></plist>"#,
        )
        .unwrap();
        let second = scan_launch_items(&folders);
        let changes = startup_changes(&first, &second);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].program, "/tmp/.x");
        let ext = parse_system_extensions(
            "*\t*\t773VX9J2VD\txyz.shafik.hush.extension (0.4.0/1)\tHush Network Filter\t[activated enabled]\n\t\t773VX9J2VD\txyz.shafik.hush.extension (0.3.0/1)\tHush Network Filter\t[terminated waiting to uninstall on reboot]\n",
        );
        assert_eq!(ext.len(), 1);
        assert_eq!((ext[0].path.as_str(), ext[0].team.as_deref()), ("xyz.shafik.hush.extension", Some("773VX9J2VD")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod live {
    /// Runs the real scans on this Mac (no root needed): `cargo test -p hush-daemon live_scans -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_scans() {
        let items = super::scan_launch_items(&super::startup_folders());
        for i in &items {
            println!("STARTUP {} | {} | {}", i.kind, i.path, i.program);
        }
        let out =
            std::process::Command::new("/usr/sbin/lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcLPn"]).output().unwrap();
        for p in super::parse_lsof(&String::from_utf8_lossy(&out.stdout)).iter().filter(|p| p.exposed) {
            println!("EXPOSED {} {} {}:{}", p.command, p.protocol, p.address, p.port);
        }
        let arp = std::process::Command::new("/usr/sbin/arp").args(["-a"]).output().unwrap();
        for (ip, mac, name) in super::parse_arp(&String::from_utf8_lossy(&arp.stdout)) {
            println!("DEVICE {ip} {mac} {name:?} private={}", super::is_private_mac(&mac));
        }
    }
}
