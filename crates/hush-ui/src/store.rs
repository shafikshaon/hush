//! Shared app state, fed by one connection to the daemon.
//!
//! Every window reads from the same [`Store`] and re-renders when its
//! version changes, so alerts, logs and settings stay in sync across the main
//! window, alert windows and the Control Center.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hush_ipc::client::Client;
use hush_ipc::{Alert, ClientKind, ConnectionEvent, DnsRecord, Event, Request, Response, Status};
use tokio::sync::watch;

/// Most live connections kept in memory.
pub const RECENT_MAX: usize = 5000;

/// Everything the windows show.
#[derive(Default)]
pub struct Data {
    /// Connected to the daemon.
    pub connected: bool,
    /// Last connection error.
    pub error: Option<String>,
    /// Daemon status.
    pub status: Option<Status>,
    /// Open alerts and review items.
    pub alerts: BTreeMap<u64, Alert>,
    /// Recent connections, newest last.
    pub recent: VecDeque<ConnectionEvent>,
    /// Recent DNS lookups, newest last.
    pub dns: VecDeque<DnsRecord>,
    /// Rules, groups, lists, profiles or settings changed since last read.
    pub rules_version: u64,
    /// Sounds requested by the daemon, drained by the sound player.
    pub sounds: Vec<(hush_core::Tone, u64)>,
    /// Notices from the daemon, drained by the notifier.
    pub notices: Vec<hush_ipc::Notice>,
}

/// Handle to the shared state.
#[derive(Clone)]
pub struct Store {
    data: Arc<Mutex<Data>>,
    client: Arc<Mutex<Option<Arc<Client>>>>,
    version: Arc<watch::Sender<u64>>,
}

impl Store {
    fn new() -> Self {
        let (tx, _) = watch::channel(0);
        Store { data: Arc::default(), client: Arc::default(), version: Arc::new(tx) }
    }

    /// Locks the data for reading or writing.
    pub fn data(&self) -> MutexGuard<'_, Data> {
        match self.data.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Wakes every window.
    pub fn changed(&self) {
        self.version.send_modify(|v| *v += 1);
    }

    /// Change notifications.
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    /// Sends a request; errors come back as `Response::Error`.
    pub async fn call(&self, req: Request) -> Response {
        let client = self.client.lock().ok().and_then(|c| c.clone());
        match client {
            Some(c) => c.call(req).await.unwrap_or_else(|e| Response::Error(e.to_string())),
            None => Response::Error("not connected to the Hush daemon".into()),
        }
    }
}

static STORE: std::sync::OnceLock<Store> = std::sync::OnceLock::new();

/// The process-wide store; starts the daemon connection on first use.
pub fn store() -> Store {
    STORE
        .get_or_init(|| {
            let s = Store::new();
            let s2 = s.clone();
            tokio::spawn(async move { connection_loop(s2).await });
            s
        })
        .clone()
}

fn socket_path() -> PathBuf {
    std::env::var_os("HUSH_SOCKET").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(hush_core::product::DAEMON_SOCKET))
}

async fn connection_loop(s: Store) {
    loop {
        match Client::connect(&socket_path(), ClientKind::App).await {
            Ok(mut c) => {
                let events = match c.call(Request::Subscribe).await {
                    Ok(_) => c.take_events(),
                    Err(_) => None,
                };
                let c = Arc::new(c);
                if let Ok(mut slot) = s.client.lock() {
                    *slot = Some(c.clone());
                }
                load_initial(&s, &c).await;
                if let Some(mut events) = events {
                    while let Some(ev) = events.recv().await {
                        apply(&s, ev);
                        if s.data().status.is_none() {
                            load_initial(&s, &c).await;
                        }
                    }
                }
                if let Ok(mut slot) = s.client.lock() {
                    *slot = None;
                }
                {
                    let mut d = s.data();
                    d.connected = false;
                    d.error = Some("lost the connection to the Hush daemon".into());
                }
                s.changed();
            }
            Err(e) => {
                let changed = {
                    let mut d = s.data();
                    let msg = e.to_string();
                    let changed = d.error.as_deref() != Some(msg.as_str()) || d.connected;
                    d.connected = false;
                    d.error = Some(msg);
                    changed
                };
                if changed {
                    s.changed();
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn load_initial(s: &Store, c: &Client) {
    let status = match c.call(Request::Status).await {
        Ok(Response::Status(st)) => Some(*st),
        _ => None,
    };
    let alerts = match c.call(Request::ListAlerts).await {
        Ok(Response::Alerts(a)) => a,
        _ => Vec::new(),
    };
    let recent = match c.call(Request::QueryConnections(hush_ipc::ConnectionQuery { limit: 500, ..Default::default() })).await {
        Ok(Response::Connections(mut r)) => {
            r.reverse();
            r
        }
        _ => Vec::new(),
    };
    {
        let mut d = s.data();
        d.connected = true;
        d.error = None;
        d.status = status;
        d.alerts = alerts.into_iter().map(|a| (a.id, a)).collect();
        d.recent = recent.into();
        d.rules_version += 1;
    }
    s.changed();
}

fn apply(s: &Store, ev: Event) {
    {
        let mut d = s.data();
        match ev {
            Event::Connection(c) => {
                // Updates replace the existing entry; new connections are appended.
                if let Some(pos) = d.recent.iter().rposition(|x| x.id == c.id) {
                    d.recent[pos] = *c;
                } else {
                    d.recent.push_back(*c);
                    while d.recent.len() > RECENT_MAX {
                        d.recent.pop_front();
                    }
                }
            }
            Event::Alert(a) => {
                d.alerts.insert(a.id, *a);
            }
            Event::AlertClosed(id) => {
                d.alerts.remove(&id);
            }
            Event::Dns(r) => {
                d.dns.push_back(*r);
                while d.dns.len() > RECENT_MAX {
                    d.dns.pop_front();
                }
            }
            Event::Status(st) => d.status = Some(*st),
            Event::RulesChanged => d.rules_version += 1,
            Event::Sound { tone, bytes } => d.sounds.push((tone, bytes)),
            Event::Gap => d.status = None,
            Event::Notice(n) => {
                if d.notices.len() < 50 {
                    d.notices.push(*n);
                }
            }
        }
    }
    s.changed();
}
