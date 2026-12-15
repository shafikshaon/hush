//! `hush`: command line access to the Hush daemon.

use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use hush_core::{Action, FilterMode, ProfileId, Resolver, RuleGroupId, RuleId};
use hush_ipc::client::Client;
use hush_ipc::{
    AlertAnswer, ClientKind, ConnectionEvent, ConnectionQuery, DnsQuery, Duration, Event, ProcessScope, RemoteScope, Request, Response,
    Verdict,
};

#[derive(Parser)]
#[command(name = "hush", version, about = "Control the Hush network monitor")]
struct Cli {
    /// Daemon socket (default: $HUSH_SOCKET or the system socket).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon and extension status.
    Status,
    /// What the service watches: startup, ports, devices, sensors, budgets, away.
    Watch {
        /// startup | ports | devices | sensors | budgets | away
        what: String,
    },
    /// Internal counters.
    Metrics,
    /// Read or change settings.
    #[command(subcommand)]
    Settings(SettingsCmd),
    /// Set the filter mode.
    Mode {
        /// alert, silent-allow or silent-deny.
        mode: ModeArg,
    },
    /// Profiles.
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Rules.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Pending connection alerts.
    #[command(subcommand)]
    Alerts(AlertsCmd),
    /// Connection log (times in UTC). With --follow, streams allow/deny decisions as JSON lines.
    Log {
        /// Keep running and print new connections as they happen.
        #[arg(long)]
        follow: bool,
        /// Only denied connections.
        #[arg(long)]
        denied: bool,
        /// App name or path contains.
        #[arg(long)]
        app: Option<String>,
        /// Host or address contains.
        #[arg(long)]
        host: Option<String>,
        /// Most rows (history only).
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// DNS lookup log.
    Dns {
        /// Name or app contains.
        #[arg(long)]
        search: Option<String>,
        /// Most rows.
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Blocklists.
    #[command(subcommand)]
    Blocklists(ListCmd),
    /// Write all settings, rules, groups, profiles and list sources to stdout as JSON.
    Backup,
    /// Replace everything with a backup file.
    Restore {
        /// Backup file.
        file: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Alert,
    SilentAllow,
    SilentDeny,
}

impl From<ModeArg> for FilterMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Alert => FilterMode::Alert,
            ModeArg::SilentAllow => FilterMode::SilentAllow,
            ModeArg::SilentDeny => FilterMode::SilentDeny,
        }
    }
}

#[derive(Subcommand)]
enum SettingsCmd {
    /// Show settings.
    Get,
    /// Change one setting. Keys: fail-open, log-retention-days, traffic-retention-months,
    /// sounds, auto-switch-profiles, approve-subscription-allows, block-unencrypted, dns.enabled, dns.filtering, dns.safe-search, dns.block-bypass, dns.rebinding-protection, dns.primary,
    /// dns.fallback (a preset name, or "none").
    Set {
        /// Key.
        key: String,
        /// Value.
        value: String,
    },
    /// List DNS resolver presets.
    Resolvers,
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// List profiles.
    List,
    /// Activate a profile by name or ID, or "none".
    Use {
        /// Name, ID or "none".
        profile: String,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List rules.
    List,
    /// Export rules as .lsrules JSON.
    Export {
        /// Only this rule group.
        #[arg(long)]
        group: Option<u32>,
    },
    /// Import an .lsrules file into a new rule group.
    Import {
        /// File.
        file: PathBuf,
        /// Group name (default: from the file).
        #[arg(long, default_value = "")]
        name: String,
    },
    /// Delete rules.
    Delete {
        /// Rule IDs.
        ids: Vec<u64>,
    },
    /// Find invalid, redundant, shadowed and unused rules.
    Tidy,
    /// List rule groups.
    Groups,
}

#[derive(Subcommand)]
enum AlertsCmd {
    /// List open alerts and review items.
    List,
    /// Answer an alert.
    Answer {
        /// Alert ID.
        id: u64,
        /// allow or deny.
        action: ActionArg,
        /// Programs: app, any, or group:<id>.
        #[arg(long, default_value = "app")]
        process: String,
        /// Remote: host, address, any, or domain:<name>.
        #[arg(long, default_value = "host")]
        remote: String,
        /// Only this port.
        #[arg(long)]
        port: bool,
        /// Only this protocol.
        #[arg(long)]
        protocol: bool,
        /// once, quit, restart, <N>m, or forever.
        #[arg(long = "for", default_value = "forever")]
        duration: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ActionArg {
    Allow,
    Deny,
}

#[derive(Subcommand)]
enum ListCmd {
    /// List blocklists.
    List,
    /// Download a list now.
    Refresh {
        /// List ID.
        id: u32,
    },
    /// Turn a list on.
    Enable {
        /// List ID.
        id: u32,
    },
    /// Turn a list off.
    Disable {
        /// List ID.
        id: u32,
    },
}

fn socket_path(arg: Option<PathBuf>) -> PathBuf {
    arg.or_else(|| std::env::var_os("HUSH_SOCKET").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from(hush_core::product::DAEMON_SOCKET))
}

async fn call(c: &Client, req: Request) -> anyhow::Result<Response> {
    match c.call(req).await? {
        Response::Error(e) => bail!("{e}"),
        Response::Unsupported => bail!("the daemon does not support this command; is it older than this tool?"),
        r => Ok(r),
    }
}

fn print_json<T: serde::Serialize>(v: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn conn_line(c: &ConnectionEvent) -> String {
    let verdict = match c.verdict {
        Verdict::Allowed => "allow",
        Verdict::Denied => "DENY ",
        Verdict::Pending => "wait ",
    };
    let remote = c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string());
    format!("{} {verdict} {:<18} -> {remote}:{} ({:?})", hush_core::time::format_utc(c.ts), c.app.name, c.remote_port, c.decided_by)
}

fn parse_answer(action: ActionArg, process: &str, remote: &str, port: bool, protocol: bool, duration: &str) -> anyhow::Result<AlertAnswer> {
    let process = match process {
        "app" => ProcessScope::ThisApp,
        "any" => ProcessScope::Any,
        g => ProcessScope::Group(hush_core::GroupId(g.strip_prefix("group:").context("process must be app, any or group:<id>")?.parse()?)),
    };
    let remote = match remote {
        "host" => RemoteScope::Host,
        "address" => RemoteScope::Address,
        "any" => RemoteScope::Any,
        d => RemoteScope::Domain(d.strip_prefix("domain:").context("remote must be host, address, any or domain:<name>")?.to_owned()),
    };
    let duration = match duration {
        "once" => Duration::Once,
        "quit" => Duration::UntilQuit,
        "restart" => Duration::UntilRestart,
        "forever" => Duration::Forever,
        m => Duration::Minutes(m.strip_suffix('m').context("duration must be once, quit, restart, <N>m or forever")?.parse()?),
    };
    let action = match action {
        ActionArg::Allow => Action::Allow,
        ActionArg::Deny => Action::Deny,
    };
    Ok(AlertAnswer { action, process, remote, this_port: port, this_protocol: protocol, duration })
}

fn parse_bool(v: &str) -> anyhow::Result<bool> {
    match v {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => bail!("expected on or off"),
    }
}

fn preset(name: &str) -> anyhow::Result<Resolver> {
    Resolver::presets()
        .into_iter()
        .find(|r| r.name.eq_ignore_ascii_case(name))
        .with_context(|| format!("unknown resolver {name:?}; see `hush settings resolvers`"))
}

/// Parses arguments and runs one command.
pub fn main_from_args() -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    // Chrome starts native messaging hosts with the extension's origin as the first argument.
    if std::env::args().nth(1).is_some_and(|a| a.starts_with("chrome-extension://")) {
        return rt.block_on(native_host());
    }
    rt.block_on(run(Cli::parse()))
}

/// Entry point for the bundled `hush` tool's C `main`.
// The bundle's C `main` calls this symbol; nothing else is exported.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn hush_cli_main() -> i32 {
    match main_from_args() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hush: {e:#}");
            1
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let path = socket_path(cli.socket);
    let mut c =
        Client::connect(&path, ClientKind::Cli).await.with_context(|| format!("cannot reach the Hush daemon at {}", path.display()))?;
    let json = cli.json;
    match cli.cmd {
        Cmd::Watch { what } => {
            let req = match what.as_str() {
                "startup" => Request::StartupItems,
                "ports" => Request::ListeningPorts,
                "devices" => Request::Devices,
                "sensors" => Request::SensorLog(0),
                "budgets" => Request::BudgetUsage,
                "away" => Request::AwaySummary,
                other => bail!("unknown: {other} (startup, ports, devices, sensors, budgets, away)"),
            };
            let resp = call(&c, req).await?;
            if json {
                print_json(&resp)?;
            } else {
                match resp {
                    Response::StartupItems(items) => {
                        for i in items {
                            println!("{:<34} {}  →  {}", i.kind, i.path, i.program);
                        }
                    }
                    Response::ListeningPorts(ports) => {
                        for p in ports {
                            println!(
                                "{:<6} {:<28} {} {}:{}",
                                if p.exposed { "OPEN" } else { "local" },
                                p.command,
                                p.protocol,
                                p.address,
                                p.port
                            );
                        }
                    }
                    Response::Devices(devs) => {
                        for d in devs {
                            println!("{:<16} {}  {:<24} {}", d.ip, d.mac, d.name.unwrap_or_default(), d.vendor.unwrap_or_default());
                        }
                    }
                    Response::SensorLog(log) => {
                        for u in log {
                            println!(
                                "{} {:<17} {} {}",
                                hush_core::time::format_utc(u.start),
                                u.sensor,
                                u.app,
                                u.end.map_or("in use".into(), |e| format!("{} s", e - u.start))
                            );
                        }
                    }
                    Response::BudgetUsage(b) => {
                        for (n, used, limit) in b {
                            println!("{n}: {used} of {limit} minutes");
                        }
                    }
                    Response::AwaySummary(a) => println!("{a:?}"),
                    other => println!("{other:?}"),
                }
            }
        }
        Cmd::Status => {
            let Response::Status(s) = call(&c, Request::Status).await? else { bail!("unexpected answer") };
            if json {
                print_json(&s)?;
            } else {
                let me = hush_core::product::running_build();
                println!(
                    "Hush {} (build {})  service build: {}  extension: {:?}  mode: {:?}  profile: {:?}",
                    me.version,
                    me.build,
                    if s.build.is_empty() { "older than 0.3" } else { &s.build },
                    s.extension,
                    s.mode,
                    s.profile.map(|p| p.0)
                );
                println!(
                    "{} rules, {} blocklist entries, {} alerts waiting, encrypted DNS {}",
                    s.active_rules,
                    s.blocklist_entries,
                    s.pending_alerts,
                    if s.dns_enabled { "on" } else { "off" }
                );
                for r in s.resolvers {
                    println!("  resolver {}: {} ok, {} failed, {} ms average", r.name, r.ok, r.failed, r.avg_millis);
                }
            }
        }
        Cmd::Metrics => {
            let Response::Metrics(m) = call(&c, Request::Metrics).await? else { bail!("unexpected answer") };
            print_json(&m)?;
        }
        Cmd::Settings(SettingsCmd::Get) => {
            let Response::Settings(s) = call(&c, Request::GetSettings).await? else { bail!("unexpected answer") };
            print_json(&s)?;
        }
        Cmd::Settings(SettingsCmd::Resolvers) => {
            for r in Resolver::presets() {
                println!("{:<20} {:?} {}:{}", r.name, r.protocol, r.server_name, r.port);
            }
        }
        Cmd::Settings(SettingsCmd::Set { key, value }) => {
            let Response::Settings(s) = call(&c, Request::GetSettings).await? else { bail!("unexpected answer") };
            let mut s = *s;
            match key.as_str() {
                "fail-open" => s.fail_open = parse_bool(&value)?,
                "log-retention-days" => s.log_retention_days = value.parse()?,
                "traffic-retention-months" => s.traffic_retention_months = value.parse()?,
                "sounds" => s.sounds = parse_bool(&value)?,
                "auto-switch-profiles" => s.auto_switch_profiles = parse_bool(&value)?,
                "approve-subscription-allows" => s.approve_subscription_allows = parse_bool(&value)?,
                "dns.enabled" => s.dns.enabled = parse_bool(&value)?,
                "dns.filtering" => s.dns.filtering = parse_bool(&value)?,
                "dns.safe-search" => s.dns.safe_search = parse_bool(&value)?,
                "dns.block-bypass" => s.dns.block_bypass = parse_bool(&value)?,
                "dns.rebinding-protection" => s.dns.rebinding_protection = parse_bool(&value)?,
                "block-unencrypted" => s.block_unencrypted = parse_bool(&value)?,
                "dns.primary" => s.dns.primary = preset(&value)?,
                "dns.fallback" => s.dns.fallback = if value == "none" { None } else { Some(preset(&value)?) },
                other => bail!("unknown setting {other:?}"),
            }
            call(&c, Request::SetSettings(Box::new(s))).await?;
        }
        Cmd::Mode { mode } => {
            call(&c, Request::SetMode(mode.into())).await?;
        }
        Cmd::Profile(ProfileCmd::List) => {
            let Response::Profiles(p) = call(&c, Request::ListProfiles).await? else { bail!("unexpected answer") };
            if json {
                print_json(&p)?;
            } else {
                for p in p {
                    println!("{:>4}  {}", p.id.0, p.name);
                }
            }
        }
        Cmd::Profile(ProfileCmd::Use { profile }) => {
            let target = if profile == "none" {
                None
            } else {
                let Response::Profiles(all) = call(&c, Request::ListProfiles).await? else { bail!("unexpected answer") };
                let p = all
                    .iter()
                    .find(|p| p.name.eq_ignore_ascii_case(&profile) || p.id.0.to_string() == profile)
                    .with_context(|| format!("no profile {profile:?}"))?;
                Some(ProfileId(p.id.0))
            };
            call(&c, Request::SetProfile(target)).await?;
        }
        Cmd::Rules(RulesCmd::List) => {
            let Response::Rules(r) = call(&c, Request::ListRules).await? else { bail!("unexpected answer") };
            if json {
                print_json(&r)?;
            } else {
                for r in r {
                    println!(
                        "{:>5} {:<6} {:?} -> {:?} hits={} {}",
                        r.rule.id.0,
                        format!("{:?}", r.rule.action),
                        r.rule.process,
                        r.rule.remote,
                        r.meta.hit_count,
                        if r.rule.enabled { "" } else { "(off)" }
                    );
                }
            }
        }
        Cmd::Rules(RulesCmd::Export { group }) => {
            let Response::Text(t) = call(&c, Request::ExportRules(group.map(RuleGroupId))).await? else { bail!("unexpected answer") };
            println!("{t}");
        }
        Cmd::Rules(RulesCmd::Import { file, name }) => {
            let json_text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let Response::RuleGroup(g) = call(&c, Request::ImportRules { name, json: json_text }).await? else {
                bail!("unexpected answer")
            };
            println!("imported into group {} ({})", g.id.0, g.name);
        }
        Cmd::Rules(RulesCmd::Delete { ids }) => {
            call(&c, Request::DeleteRules(ids.into_iter().map(RuleId).collect())).await?;
        }
        Cmd::Rules(RulesCmd::Tidy) => {
            let Response::Findings(f) = call(&c, Request::TidyUp).await? else { bail!("unexpected answer") };
            if json {
                print_json(&f)?;
            } else if f.is_empty() {
                println!("no problems found");
            } else {
                for f in f {
                    println!("{:?} {:?}: {}", f.kind, f.rules.iter().map(|r| r.0).collect::<Vec<_>>(), f.message);
                }
            }
        }
        Cmd::Rules(RulesCmd::Groups) => {
            let Response::RuleGroups(g) = call(&c, Request::ListRuleGroups).await? else { bail!("unexpected answer") };
            print_json(&g)?;
        }
        Cmd::Alerts(AlertsCmd::List) => {
            let Response::Alerts(a) = call(&c, Request::ListAlerts).await? else { bail!("unexpected answer") };
            if json {
                print_json(&a)?;
            } else {
                for a in a {
                    println!("{:>5} {} x{} {}", a.id, if a.pending { "WAITING" } else { "review " }, a.attempts, conn_line(&a.connection));
                }
            }
        }
        Cmd::Alerts(AlertsCmd::Answer { id, action, process, remote, port, protocol, duration }) => {
            let answer = parse_answer(action, &process, &remote, port, protocol, &duration)?;
            match call(&c, Request::AnswerAlert { alert: id, answer }).await? {
                Response::Rule(r) => println!("created rule {}", r.rule.id.0),
                _ => println!("answered"),
            }
        }
        Cmd::Log { follow, denied, app, host, limit } => {
            if follow {
                call(&c, Request::Subscribe).await?;
                let mut events = c.take_events().context("no event stream")?;
                // Report each connection's decision once (later events only update byte counts).
                let mut reported = std::collections::HashSet::new();
                while let Some(ev) = events.recv().await {
                    if let Event::Connection(conn) = ev {
                        if conn.verdict == Verdict::Pending || (denied && conn.verdict != Verdict::Denied) || !reported.insert(conn.id) {
                            continue;
                        }
                        if reported.len() > 100_000 {
                            reported.clear();
                        }
                        if app.as_deref().is_some_and(|a| !conn.app.name.to_lowercase().contains(&a.to_lowercase())) {
                            continue;
                        }
                        if host.as_deref().is_some_and(|h| !conn.hostname.as_deref().unwrap_or("").contains(h)) {
                            continue;
                        }
                        println!("{}", serde_json::to_string(&conn)?);
                    }
                }
            } else {
                let q = ConnectionQuery { denied_only: denied, app, host, limit, ..ConnectionQuery::default() };
                let Response::Connections(rows) = call(&c, Request::QueryConnections(q)).await? else { bail!("unexpected answer") };
                if json {
                    print_json(&rows)?;
                } else {
                    for r in rows.iter().rev() {
                        println!("{}", conn_line(r));
                    }
                }
            }
        }
        Cmd::Dns { search, limit } => {
            let Response::Dns(rows) = call(&c, Request::QueryDns(DnsQuery { since: None, search, limit, blocked_only: false })).await?
            else {
                bail!("unexpected answer")
            };
            if json {
                print_json(&rows)?;
            } else {
                for r in rows.iter().rev() {
                    println!(
                        "{} {:<5} {:<40} {:<10} {} ms  {}",
                        hush_core::time::format_utc(r.ts),
                        r.qtype,
                        r.name,
                        r.rcode,
                        r.millis,
                        r.app.clone().unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Blocklists(ListCmd::List) => {
            let Response::Blocklists(l) = call(&c, Request::ListBlocklists).await? else { bail!("unexpected answer") };
            if json {
                print_json(&l)?;
            } else {
                for l in l {
                    println!(
                        "{:>4} {:<3} {:<28} {:>8} entries  {}",
                        l.id.0,
                        if l.enabled { "on" } else { "off" },
                        l.name,
                        l.entries,
                        l.error.unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Blocklists(ListCmd::Refresh { id }) => {
            call(&c, Request::RefreshBlocklist(hush_core::ListId(id))).await?;
        }
        Cmd::Blocklists(cmd @ (ListCmd::Enable { .. } | ListCmd::Disable { .. })) => {
            let (id, enable) = match cmd {
                ListCmd::Enable { id } => (id, true),
                ListCmd::Disable { id } => (id, false),
                _ => unreachable!("matched above"),
            };
            let Response::Blocklists(all) = call(&c, Request::ListBlocklists).await? else { bail!("unexpected answer") };
            let mut l = all.into_iter().find(|l| l.id.0 == id).with_context(|| format!("no blocklist {id}"))?;
            l.enabled = enable;
            call(&c, Request::PutBlocklist(l)).await?;
        }
        Cmd::Backup => {
            let Response::Text(t) = call(&c, Request::Backup).await? else { bail!("unexpected answer") };
            println!("{t}");
        }
        Cmd::Restore { file } => {
            let t = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            call(&c, Request::Restore(t)).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_answers() {
        let a = parse_answer(ActionArg::Deny, "group:3", "domain:example.com", true, false, "15m").unwrap();
        assert_eq!(a.process, ProcessScope::Group(hush_core::GroupId(3)));
        assert_eq!(a.remote, RemoteScope::Domain("example.com".into()));
        assert_eq!(a.duration, Duration::Minutes(15));
        assert!(a.this_port);
        assert!(parse_answer(ActionArg::Allow, "bogus", "host", false, false, "forever").is_err());
        assert!(parse_answer(ActionArg::Allow, "app", "host", false, false, "soon").is_err());
        assert!(parse_bool("maybe").is_err());
        assert!(preset("quad9 (doh)").is_ok());
        Cli::command_for_tests();
    }

    impl Cli {
        fn command_for_tests() {
            use clap::CommandFactory;
            Cli::command().debug_assert();
        }
    }
}

/// Reads one native-messaging message: a 32-bit length in native byte order, then JSON.
pub fn read_native_message(input: &mut impl std::io::Read) -> std::io::Result<Option<serde_json::Value>> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > 1 << 20 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message too large"));
    }
    let mut body = vec![0u8; n];
    input.read_exact(&mut body)?;
    serde_json::from_slice(&body).map(Some).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Turns a message from the browser helper into visits (tab sites reduced to their site).
pub fn visits_from(msg: &serde_json::Value, now: u64) -> Vec<hush_ipc::BrowserVisit> {
    let Some(list) = msg.get("visits").and_then(|v| v.as_array()) else { return Vec::new() };
    list.iter()
        .take(500)
        .filter_map(|v| {
            let site = v.get("site")?.as_str()?;
            let host = v.get("host")?.as_str()?;
            let ok = |h: &str| !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !ok(site) || !ok(host) {
                return None;
            }
            Some(hush_ipc::BrowserVisit {
                browser: v.get("browser").and_then(|b| b.as_str()).unwrap_or("chrome").chars().take(20).collect(),
                site: hush_core::name::registrable_domain(site),
                host: host.to_ascii_lowercase(),
                ts: v.get("ts").and_then(serde_json::Value::as_u64).unwrap_or(now).min(now),
            })
        })
        .collect()
}

/// Native messaging host for the "Hush page labels" browser extension: relays
/// which page each server was loaded for to the Hush service.
async fn native_host() -> anyhow::Result<()> {
    let path = socket_path(None);
    let mut client = None;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        while let Ok(Some(msg)) = read_native_message(&mut stdin) {
            if tx.send(msg).is_err() {
                break;
            }
        }
    });
    while let Some(msg) = rx.recv().await {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let visits = visits_from(&msg, now);
        if visits.is_empty() {
            continue;
        }
        if client.is_none() {
            client = Client::connect(&path, ClientKind::Cli).await.ok();
        }
        if let Some(c) = &client
            && c.call(Request::BrowserVisits(visits)).await.is_err()
        {
            client = None;
        }
    }
    Ok(())
}

#[cfg(test)]
mod native_tests {
    use super::*;

    #[test]
    fn native_messages() {
        let body =
            br#"{"visits":[{"browser":"chrome","site":"www.youtube.com","host":"I.YTIMG.com","ts":5},{"site":"bad site","host":"x.com"}]}"#;
        let mut framed = (body.len() as u32).to_ne_bytes().to_vec();
        framed.extend_from_slice(body);
        let mut r = &framed[..];
        let msg = read_native_message(&mut r).unwrap().unwrap();
        assert!(read_native_message(&mut r).unwrap().is_none(), "end of input");
        let v = visits_from(&msg, 100);
        assert_eq!(v.len(), 1, "malformed names are dropped");
        assert_eq!((v[0].site.as_str(), v[0].host.as_str(), v[0].ts), ("youtube.com", "i.ytimg.com", 5));
    }
}
