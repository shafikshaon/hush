//! Sockets, timers and background work around [`Daemon`].
//!
//! The daemon state lives on one dedicated thread and processes messages in
//! order, so no locks are needed. Client and extension connections are tokio
//! tasks that talk to it through channels.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use hush_core::{BlocklistInfo, RuleGroupId, RuleGroupInfo, UnixTime};
use hush_geoip::{GeoLookup, MmdbGeo, NoGeo};
use hush_ipc::codec::nonblocking::{read_frame, read_raw, write_frame};
use hush_ipc::ext::{DaemonToExt, ExtToDaemon};
use hush_ipc::{ClientKind, Event, Hello, HelloReply, Request, RequestFrame, Response, ServerFrame, negotiate};
use hush_store::Store;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::state::{Daemon, Effect, Platform, is_mutating};

/// How the daemon is set up.
#[derive(Clone, Debug)]
pub struct Config {
    /// Database, lists and the location database.
    pub data_dir: PathBuf,
    /// Socket for the app and CLI.
    pub socket: PathBuf,
    /// Socket for the system extension.
    pub ext_socket: PathBuf,
    /// Check the extension's code signature and clients' admin rights.
    pub check_peers: bool,
    /// Download the location database if missing.
    pub download_geo: bool,
    /// Encrypt the database with a key kept in the System keychain.
    pub encrypt_database: bool,
    /// Watch the system: startup items, open ports, devices, sensors.
    pub watch_system: bool,
}

/// Keychain item holding the database key.
const KEY_SERVICE: &str = "xyz.shafik.hush.database";
const KEY_ACCOUNT: &str = "hushd";

/// The database key: read from the keychain, or made and stored there.
#[cfg(target_os = "macos")]
fn database_key() -> anyhow::Result<[u8; 32]> {
    use security_framework::passwords::{get_generic_password, set_generic_password};
    if let Ok(k) = get_generic_password(KEY_SERVICE, KEY_ACCOUNT)
        && let Ok(key) = <[u8; 32]>::try_from(k.as_slice())
    {
        return Ok(key);
    }
    let mut key = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut key)?;
    set_generic_password(KEY_SERVICE, KEY_ACCOUNT, &key).context("storing the database key in the keychain")?;
    let back = get_generic_password(KEY_SERVICE, KEY_ACCOUNT).context("reading the database key back")?;
    anyhow::ensure!(back == key, "the keychain returned a different key");
    tracing::info!("created the database encryption key in the keychain");
    Ok(key)
}

#[cfg(not(target_os = "macos"))]
fn database_key() -> anyhow::Result<[u8; 32]> {
    anyhow::bail!("no keychain on this platform")
}

/// Opens the database, encrypted when possible. If the key no longer opens it
/// (the keychain was reset), the file is set aside, a new one is started and
/// the newest daily backup restores rules and settings.
fn open_store(data_dir: &Path, encrypt: bool) -> anyhow::Result<Store> {
    let path = data_dir.join("hush.sqlite");
    if !encrypt {
        return Store::open(&path).context("opening the database");
    }
    let key = match database_key() {
        Ok(k) => k,
        Err(e) if hush_store::is_plaintext(&path) || !path.exists() => {
            tracing::warn!(%e, "keychain unavailable; the database stays unencrypted for now");
            return Store::open(&path).context("opening the database");
        }
        Err(e) => return Err(e.context("the database is encrypted but its key is unavailable")),
    };
    match Store::open_encrypted(&path, &key) {
        Ok(s) => Ok(s),
        Err(hush_store::StoreError::WrongKey) => {
            let aside = data_dir.join(format!("hush.sqlite.unreadable-{}", now()));
            std::fs::rename(&path, &aside).context("setting the unreadable database aside")?;
            tracing::error!(path = %aside.display(), "the database key does not match; starting a new database");
            let mut store = Store::open_encrypted(&path, &key).context("creating a new database")?;
            if let Some(b) = newest_backup(&data_dir.join("backups")) {
                store.restore(&b).context("restoring the newest backup")?;
                tracing::info!("rules and settings restored from the newest daily backup");
            }
            Ok(store)
        }
        Err(e) => Err(anyhow::Error::new(e).context("opening the database")),
    }
}

/// The newest automatic backup, if any.
fn newest_backup(dir: &Path) -> Option<hush_store::Backup> {
    let mut names: Vec<_> =
        std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    names.sort();
    names.iter().rev().find_map(|p| serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok())
}

enum CoreMsg {
    Request { req: Request, admin: bool, reply: oneshot::Sender<Response> },
    Ext(ExtToDaemon),
    ExtConnected(mpsc::UnboundedSender<DaemonToExt>),
    ExtDisconnected,
    AppClients(isize),
    Tick,
    ListDone(Box<BlocklistInfo>, Result<Option<hush_blocklists::Parsed>, String>),
    GroupDone(RuleGroupId, Result<Option<(String, Option<String>)>, String>),
    Geo(Box<dyn GeoLookup>),
    CountriesDone(Vec<String>, Result<Vec<hush_core::net::IpNet>, String>),
    StartupDone(Vec<hush_ipc::StartupItem>),
    PortsDone(Vec<hush_ipc::ListeningPort>),
    DevicesDone(Option<String>, Vec<hush_ipc::Device>),
    Sensors(Vec<(String, String)>),
    NetworkChecked(hush_dns::probe::NetworkCheck),
    Shutdown(oneshot::Sender<()>),
}

/// Current Unix time.
pub fn now() -> UnixTime {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Gregorian year and month for a Unix time (UTC).
pub fn year_month(ts: UnixTime) -> (i32, u32) {
    let (y, m, _) = hush_core::time::civil_from_days(i64::try_from(ts / 86_400).unwrap_or(0));
    (i32::try_from(y).unwrap_or(1970), m)
}

fn platform() -> Platform {
    #[cfg(target_os = "macos")]
    {
        use hush_platform_macos::sys;
        Platform {
            boot_time: sys::boot_time().unwrap_or(0),
            process_alive: Box::new(sys::process_alive),
            network: Box::new(|| hush_core::net::NetworkContext {
                dns_servers: sys::dns_servers(),
                local_networks: sys::local_networks(),
                tunnel: sys::default_tunnel(),
            }),
            utc_offset: utc_offset(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Platform {
            boot_time: 0,
            process_alive: Box::new(|_| true),
            network: Box::new(hush_core::net::NetworkContext::default),
            utc_offset: 0,
        }
    }
}

/// Seconds east of UTC for local time, from `date +%z` (e.g. "+0600").
fn utc_offset() -> i64 {
    let out = std::process::Command::new("/bin/date").arg("+%z").output().ok();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default();
    parse_utc_offset(&text)
}

/// Parses "+0600" / "-0330".
pub fn parse_utc_offset(text: &str) -> i64 {
    let (sign, digits) = match text.as_bytes().first() {
        Some(b'-') => (-1, &text[1..]),
        Some(b'+') => (1, &text[1..]),
        _ => return 0,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let h: i64 = digits[..2].parse().unwrap_or(0);
    let m: i64 = digits[2..].parse().unwrap_or(0);
    sign * (h * 3600 + m * 60)
}

#[cfg(test)]
mod offset_tests {
    #[test]
    fn parses_offsets() {
        assert_eq!(super::parse_utc_offset("+0600"), 6 * 3600);
        assert_eq!(super::parse_utc_offset("-0330"), -(3 * 3600 + 1800));
        assert_eq!(super::parse_utc_offset("garbage"), 0);
    }
}

fn geo_path(data_dir: &Path) -> PathBuf {
    data_dir.join("geo").join("dbip-city-lite.mmdb")
}

/// Downloads this month's (or last month's) DB-IP City Lite database.
fn download_geo(data_dir: &Path) -> anyhow::Result<MmdbGeo> {
    use std::io::Read;
    let (y, m) = year_month(now());
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    let mut last_err = anyhow::anyhow!("no download attempted");
    for (y, m) in [(y, m), (py, pm)] {
        let url = hush_geoip::dbip_city_lite_url(y, m);
        match hush_blocklists::fetch_bytes(&url, 256 * 1024 * 1024) {
            Ok(gz) => {
                let mut bytes = Vec::new();
                flate2::read::GzDecoder::new(gz.as_slice()).read_to_end(&mut bytes).context("decompressing location database")?;
                let geo = MmdbGeo::from_bytes(bytes.clone()).map_err(|e| anyhow::anyhow!(e))?;
                let path = geo_path(data_dir);
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let tmp = path.with_extension("tmp");
                std::fs::write(&tmp, &bytes)?;
                std::fs::rename(&tmp, &path)?;
                tracing::info!(%url, "location database installed");
                return Ok(geo);
            }
            Err(e) => last_err = anyhow::anyhow!("{url}: {e}"),
        }
    }
    Err(last_err)
}

/// Runs the daemon until SIGTERM or SIGINT.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.data_dir).with_context(|| format!("creating {}", cfg.data_dir.display()))?;
    let store = open_store(&cfg.data_dir, cfg.encrypt_database)?;
    let geo_file = geo_path(&cfg.data_dir);
    let geo: Box<dyn GeoLookup> = match MmdbGeo::open(&geo_file) {
        Ok(g) => Box::new(g),
        Err(_) => Box::new(NoGeo),
    };
    let daemon = Daemon::new(store, cfg.data_dir.join("lists"), geo, platform(), now()).map_err(|e| anyhow::anyhow!(e))?;

    let (core_tx, core_rx) = mpsc::unbounded_channel::<CoreMsg>();
    let (events, _) = broadcast::channel::<Event>(4096);
    let handle = tokio::runtime::Handle::current();
    let core = {
        let events = events.clone();
        let core_tx = core_tx.clone();
        let lists_dir = cfg.data_dir.join("lists");
        std::thread::Builder::new().name("hushd-core".into()).spawn({
            let watch = cfg.watch_system;
            move || core_loop(daemon, core_rx, core_tx, events, handle, lists_dir, watch)
        })?
    };

    if cfg.watch_system {
        follow_sensor_log(core_tx.clone());
    }

    let client_listener = bind(&cfg.socket, 0o666)?;
    let ext_listener = bind(&cfg.ext_socket, 0o600)?;
    tracing::info!(socket = %cfg.socket.display(), ext_socket = %cfg.ext_socket.display(), "listening");

    tokio::spawn(accept_clients(client_listener, core_tx.clone(), events.clone(), cfg.check_peers));
    tokio::spawn(accept_extension(ext_listener, core_tx.clone(), cfg.check_peers));
    {
        let tx = core_tx.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            loop {
                every.tick().await;
                if tx.send(CoreMsg::Tick).is_err() {
                    break;
                }
            }
        });
    }
    let stale = std::fs::metadata(&geo_file)
        .and_then(|m| m.modified())
        .map(|t| t.elapsed().unwrap_or_default() > Duration::from_secs(40 * 86_400))
        .unwrap_or(true);
    if cfg.download_geo && stale {
        let tx = core_tx.clone();
        let dir = cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || match download_geo(&dir) {
            Ok(g) => {
                let _ = tx.send(CoreMsg::Geo(Box::new(g)));
            }
            Err(e) => tracing::warn!(%e, "location database download failed; locations unavailable"),
        });
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = binary_replaced() => tracing::info!("hushd was updated; restarting"),
    }
    tracing::info!("shutting down");
    let (done_tx, done_rx) = oneshot::channel();
    let _ = core_tx.send(CoreMsg::Shutdown(done_tx));
    let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await;
    let _ = core.join();
    let _ = std::fs::remove_file(&cfg.socket);
    let _ = std::fs::remove_file(&cfg.ext_socket);
    Ok(())
}

/// Resolves when this executable is replaced on disk (an app update), so
/// launchd restarts the new version.
async fn binary_replaced() {
    let Ok(exe) = std::env::current_exe() else { return std::future::pending().await };
    let stamp = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let original = stamp(&exe);
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let now = stamp(&exe);
        if now.is_some() && now != original {
            return;
        }
    }
}

fn bind(path: &Path, mode: u32) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // A stale socket from a previous run would make bind fail.
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

fn core_loop(
    mut d: Daemon,
    mut rx: mpsc::UnboundedReceiver<CoreMsg>,
    tx: mpsc::UnboundedSender<CoreMsg>,
    events: broadcast::Sender<Event>,
    handle: tokio::runtime::Handle,
    lists_dir: PathBuf,
    watch: bool,
) {
    let mut ext: Option<mpsc::UnboundedSender<DaemonToExt>> = None;
    let mut app_clients: isize = 0;
    while let Some(msg) = rx.blocking_recv() {
        let t = now();
        let effects = match msg {
            CoreMsg::Request { req, admin, reply } => {
                let (resp, effects) = if is_mutating(&req) && !admin {
                    (Response::Error("this needs administrator rights".into()), Vec::new())
                } else {
                    d.handle_request(req, t)
                };
                let _ = reply.send(resp);
                effects
            }
            CoreMsg::Ext(m) => d.handle_ext(m, t),
            CoreMsg::ExtConnected(sender) => {
                ext = Some(sender);
                d.extension_connected()
            }
            CoreMsg::ExtDisconnected => {
                ext = None;
                d.extension_disconnected()
            }
            CoreMsg::AppClients(delta) => {
                app_clients = (app_clients + delta).max(0);
                d.set_app_clients(usize::try_from(app_clients).unwrap_or(0));
                Vec::new()
            }
            CoreMsg::Tick => d.tick(t),
            CoreMsg::ListDone(info, result) => d.list_refreshed(*info, result),
            CoreMsg::GroupDone(id, result) => d.group_refreshed(id, result, t),
            CoreMsg::Geo(g) => {
                d.set_geo(g);
                Vec::new()
            }
            CoreMsg::CountriesDone(codes, result) => d.countries_built(codes, result, t),
            CoreMsg::StartupDone(items) => d.startup_scanned(items, t),
            CoreMsg::PortsDone(ports) => {
                d.listening_scanned(ports);
                Vec::new()
            }
            CoreMsg::DevicesDone(gateway, devices) => d.devices_scanned(gateway, devices, t),
            CoreMsg::Sensors(list) => d.sensors_changed(list, t),
            CoreMsg::NetworkChecked(c) => d.network_checked(c, t),
            CoreMsg::Shutdown(done) => {
                d.flush(t);
                let _ = done.send(());
                return;
            }
        };
        for e in effects {
            match e {
                Effect::ToExt(m) => {
                    if let Some(s) = &ext {
                        let _ = s.send(m);
                    }
                }
                Effect::Event(ev) => {
                    let _ = events.send(ev);
                }
                Effect::RefreshList(info) => {
                    let tx = tx.clone();
                    let dir = lists_dir.clone();
                    handle.spawn_blocking(move || {
                        let mut info = info;
                        let result = hush_blocklists::refresh(&dir, &mut info, now()).map_err(|e| e.to_string());
                        let _ = tx.send(CoreMsg::ListDone(Box::new(info), result));
                    });
                }
                Effect::ScanStartup | Effect::ScanPorts | Effect::SweepDevices(_) | Effect::CheckNetwork if !watch => {}
                Effect::CheckNetwork => {
                    let tx = tx.clone();
                    handle.spawn_blocking(move || {
                        let _ = tx.send(CoreMsg::NetworkChecked(hush_dns::probe::check_network()));
                    });
                }
                Effect::ScanStartup => {
                    let tx = tx.clone();
                    handle.spawn_blocking(move || {
                        let mut items = crate::watch::scan_launch_items(&crate::watch::startup_folders());
                        if let Some(text) = command_output("/usr/bin/systemextensionsctl", &["list"]) {
                            items.extend(crate::watch::parse_system_extensions(&text));
                        }
                        let _ = tx.send(CoreMsg::StartupDone(items));
                    });
                }
                Effect::ScanPorts => {
                    let tx = tx.clone();
                    handle.spawn_blocking(move || {
                        if let Some(text) = command_output("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcLPn"]) {
                            let _ = tx.send(CoreMsg::PortsDone(crate::watch::parse_lsof(&text)));
                        }
                    });
                }
                Effect::SweepDevices(nets) => {
                    let tx = tx.clone();
                    let data_dir = lists_dir.parent().map(Path::to_path_buf).unwrap_or_default();
                    handle.spawn_blocking(move || {
                        let (gateway, devices) = sweep_devices(&nets, &data_dir);
                        let _ = tx.send(CoreMsg::DevicesDone(gateway, devices));
                    });
                }
                Effect::BuildCountries(codes) => {
                    let tx = tx.clone();
                    let geo = lists_dir.parent().map(geo_path).unwrap_or_default();
                    handle.spawn_blocking(move || {
                        let result = if codes.is_empty() {
                            Ok(Vec::new())
                        } else {
                            hush_geoip::MmdbGeo::open(&geo)
                                .map_err(|e| format!("the location database is not available yet ({e})"))
                                .and_then(|g| g.networks_in(&codes))
                        };
                        let _ = tx.send(CoreMsg::CountriesDone(codes, result));
                    });
                }
                Effect::RefreshGroup(g) => {
                    let tx = tx.clone();
                    handle.spawn_blocking(move || {
                        let _ = tx.send(CoreMsg::GroupDone(g.id, fetch_group(&g)));
                    });
                }
            }
        }
    }
}

/// Output of a command, if it ran.
fn command_output(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Follows Control Center's record of which apps use the camera, microphone
/// and screen, for the sensor log.
fn follow_sensor_log(tx: mpsc::UnboundedSender<CoreMsg>) {
    std::thread::Builder::new()
        .name("hushd-sensors".into())
        .spawn(move || {
            use std::io::BufRead;
            loop {
                let child = std::process::Command::new("/usr/bin/log")
                    .args([
                        "stream",
                        "--style",
                        "compact",
                        "--predicate",
                        "subsystem == \"com.apple.controlcenter\" AND category == \"sensor-indicators\"",
                    ])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn();
                let Ok(mut child) = child else { return };
                if let Some(out) = child.stdout.take() {
                    for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                        if let Some(list) = crate::watch::parse_sensors(&line)
                            && tx.send(CoreMsg::Sensors(list)).is_err()
                        {
                            let _ = child.kill();
                            return;
                        }
                    }
                }
                let _ = child.wait();
                std::thread::sleep(Duration::from_secs(30));
            }
        })
        .ok();
}

/// The IEEE registry of hardware address prefixes, downloaded every few months.
fn oui_table(data_dir: &Path) -> std::collections::HashMap<String, String> {
    let path = data_dir.join("oui.csv");
    let stale = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .map(|t| t.elapsed().unwrap_or_default() > Duration::from_secs(90 * 86_400))
        .unwrap_or(true);
    if stale {
        match hush_blocklists::fetch_bytes("https://standards-oui.ieee.org/oui/oui.csv", 20 << 20) {
            Ok(bytes) => {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, &bytes).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
            Err(e) => tracing::warn!(%e, "hardware maker list download failed"),
        }
    }
    std::fs::read_to_string(&path).map(|t| crate::watch::parse_oui(&t)).unwrap_or_default()
}

/// Probes the local networks so their devices answer, then reads the ARP
/// table. A one-byte UDP packet to the discard port of each address is
/// enough for the Mac to learn the device's hardware address.
fn sweep_devices(nets: &[hush_core::net::IpNet], data_dir: &Path) -> (Option<String>, Vec<hush_ipc::Device>) {
    let targets: Vec<std::net::Ipv4Addr> = nets.iter().flat_map(|n| crate::watch::sweep_targets(n, &[])).take(1024).collect();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        for t in &targets {
            let _ = sock.send_to(&[0], (*t, 9));
        }
    }
    std::thread::sleep(Duration::from_secs(3));
    let arp = command_output("/usr/sbin/arp", &["-a"]).unwrap_or_default();
    let entries = crate::watch::parse_arp(&arp);
    let gateway_ip = command_output("/sbin/route", &["-n", "get", "default"])
        .and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("gateway:").map(|g| g.trim().to_owned())))
        .and_then(|g| g.parse::<std::net::IpAddr>().ok());
    let gateway = gateway_ip.and_then(|g| entries.iter().find(|(ip, _, _)| *ip == g).map(|(_, m, _)| m.clone()));
    let oui = oui_table(data_dir);
    let devices = entries
        .into_iter()
        .filter(|(ip, _, _)| nets.iter().any(|n| n.contains(*ip)))
        .map(|(ip, mac, name)| hush_ipc::Device {
            network: String::new(),
            vendor: crate::watch::vendor(&oui, &mac),
            mac,
            ip: ip.to_string(),
            name,
            first_seen: 0,
            last_seen: 0,
        })
        .collect();
    (gateway, devices)
}

fn fetch_group(g: &RuleGroupInfo) -> Result<Option<(String, Option<String>)>, String> {
    let hush_core::GroupSource::Subscription { url, etag, .. } = &g.source else { return Err("not a subscription".into()) };
    match hush_blocklists::fetch(url, etag.as_deref(), None) {
        Ok(hush_blocklists::Fetched::NotModified) => Ok(None),
        Ok(hush_blocklists::Fetched::Updated { text, etag, .. }) => Ok(Some((text, etag))),
        Err(e) => Err(e.to_string()),
    }
}

async fn accept_clients(l: UnixListener, core: mpsc::UnboundedSender<CoreMsg>, events: broadcast::Sender<Event>, check: bool) {
    loop {
        match l.accept().await {
            Ok((s, _)) => {
                let core = core.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_client(s, core, events, check).await
                        && !e.to_string().contains("early eof")
                    {
                        tracing::debug!(%e, "client ended");
                    }
                });
            }
            Err(e) => {
                tracing::error!(%e, "accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn peer_is_admin(s: &UnixStream, check: bool) -> bool {
    if !check {
        return true;
    }
    match s.peer_cred() {
        #[cfg(target_os = "macos")]
        Ok(c) => hush_platform_macos::sys::is_admin(c.uid()),
        #[cfg(not(target_os = "macos"))]
        Ok(c) => c.uid() == 0,
        Err(_) => false,
    }
}

async fn serve_client(
    s: UnixStream,
    core: mpsc::UnboundedSender<CoreMsg>,
    events: broadcast::Sender<Event>,
    check: bool,
) -> anyhow::Result<()> {
    let admin = peer_is_admin(&s, check);
    let (mut r, mut w) = s.into_split();
    let hello: Hello = read_frame(&mut r).await?;
    let reply = negotiate(hello.version);
    write_frame(&mut w, &reply).await?;
    if matches!(reply, HelloReply::Refused(_)) || hello.kind == ClientKind::Extension {
        return Ok(());
    }
    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(1024);
    let writer = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            if write_frame(&mut w, &f).await.is_err() {
                break;
            }
        }
    });
    let mut subscribed = false;
    let result = async {
        loop {
            let raw = read_raw(&mut r).await?;
            let frame: RequestFrame = hush_ipc::codec::decode(&raw)?;
            let Some(req) = frame.request() else {
                out_tx.send(ServerFrame::Response { id: frame.id, body: Box::new(Response::Unsupported) }).await.ok();
                continue;
            };
            if matches!(req, Request::Subscribe) && !subscribed {
                subscribed = true;
                if hello.kind == ClientKind::App {
                    let _ = core.send(CoreMsg::AppClients(1));
                }
                let mut rx = events.subscribe();
                let tx = out_tx.clone();
                tokio::spawn(async move {
                    loop {
                        let ev = match rx.recv().await {
                            Ok(ev) => ev,
                            Err(broadcast::error::RecvError::Lagged(_)) => Event::Gap,
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        if tx.send(ServerFrame::Event(ev)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            core.send(CoreMsg::Request { req, admin, reply: reply_tx }).map_err(|_| anyhow::anyhow!("daemon stopping"))?;
            let body = reply_rx.await.unwrap_or(Response::Error("daemon stopping".into()));
            out_tx.send(ServerFrame::Response { id: frame.id, body: Box::new(body) }).await.map_err(|_| anyhow::anyhow!("client gone"))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if subscribed && hello.kind == ClientKind::App {
        let _ = core.send(CoreMsg::AppClients(-1));
    }
    writer.abort();
    result
}

fn extension_is_ours(s: &UnixStream, check: bool) -> bool {
    if !check {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use hush_platform_macos::{codesign, sys};
        let fd = std::os::fd::AsRawFd::as_raw_fd(s);
        let Some(token) = sys::peer_audit_token(fd) else { return false };
        let Some(code) = codesign::Code::for_audit_token(&token) else { return false };
        let req = format!(
            "identifier \"{}\" and {}",
            hush_core::product::EXTENSION_ID,
            codesign::own_component_requirement(hush_core::product::TEAM_ID)
        );
        code.satisfies(&req)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = s;
        false
    }
}

async fn accept_extension(l: UnixListener, core: mpsc::UnboundedSender<CoreMsg>, check: bool) {
    // One extension at a time; a new connection replaces the old one.
    let mut current: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        let Ok((s, _)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if !extension_is_ours(&s, check) {
            tracing::warn!("refused an extension connection that is not signed by us");
            continue;
        }
        if let Some(old) = current.take() {
            old.abort();
            let _ = core.send(CoreMsg::ExtDisconnected);
        }
        let core = core.clone();
        current = Some(tokio::spawn(async move {
            if let Err(e) = serve_extension(s, core.clone()).await {
                tracing::info!(%e, "extension disconnected");
            }
            let _ = core.send(CoreMsg::ExtDisconnected);
        }));
    }
}

async fn serve_extension(s: UnixStream, core: mpsc::UnboundedSender<CoreMsg>) -> anyhow::Result<()> {
    let (mut r, mut w) = s.into_split();
    let hello: Hello = read_frame(&mut r).await?;
    let reply = negotiate(hello.version);
    write_frame(&mut w, &reply).await?;
    if matches!(reply, HelloReply::Refused(_)) || hello.kind != ClientKind::Extension {
        anyhow::bail!("not an extension, or incompatible");
    }
    tracing::info!("extension connected");
    let (tx, mut rx) = mpsc::unbounded_channel::<DaemonToExt>();
    core.send(CoreMsg::ExtConnected(tx)).map_err(|_| anyhow::anyhow!("daemon stopping"))?;
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if write_frame(&mut w, &m).await.is_err() {
                break;
            }
        }
    });
    let result = async {
        loop {
            let m: ExtToDaemon = read_frame(&mut r).await?;
            core.send(CoreMsg::Ext(m)).map_err(|_| anyhow::anyhow!("daemon stopping"))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    }
    .await;
    writer.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(1_796_822_804), (2026, 12));
        assert_eq!(year_month(951_782_400), (2000, 2)); // 2000-02-29
        assert_eq!(year_month(1_709_251_199), (2024, 2)); // 2024-02-29 23:59:59
    }
}
