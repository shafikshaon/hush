//! Runs the real daemon runtime with the simulated extension and talks to it
//! through the real client: handshake, events, alerts, answers, rules, logs.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::path::PathBuf;
use std::time::Duration;

use hush_core::FilterMode;
use hush_ipc::client::Client;
use hush_ipc::{AlertAnswer, ClientKind, ConnectionQuery, Duration as Lifetime, Event, ProcessScope, RemoteScope, Request, Response};

fn temp_dir() -> PathBuf {
    // Short path: Unix socket paths are limited to 104 bytes on macOS.
    let d = PathBuf::from(format!("/tmp/hush-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_simulator_and_client_work_together() {
    let dir = temp_dir();
    let cfg = hush_daemon::runtime::Config {
        data_dir: dir.join("data"),
        socket: dir.join("d.sock"),
        ext_socket: dir.join("e.sock"),
        check_peers: false,
        download_geo: false,
        encrypt_database: false,
        watch_system: false,
    };
    let daemon = tokio::spawn(hush_daemon::runtime::run(cfg.clone()));
    // Wait for the sockets.
    for _ in 0..100 {
        if cfg.socket.exists() && cfg.ext_socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut app = Client::connect(&cfg.socket, ClientKind::App).await.unwrap();
    assert_eq!(app.call(Request::Subscribe).await.unwrap(), Response::Ok);
    let mut events = app.take_events().unwrap();
    let Response::Status(st) = app.call(Request::Status).await.unwrap() else { panic!() };
    assert_eq!(st.mode, FilterMode::Alert);

    let sim_socket = cfg.ext_socket.clone();
    let sim = tokio::spawn(async move { hush_daemon::sim::run(&sim_socket, Duration::from_millis(30)).await });

    // With no rules, the first connection pauses and raises an alert.
    let alert = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match events.recv().await {
                Some(Event::Alert(a)) if a.pending => break a,
                Some(_) => {}
                None => panic!("event stream ended"),
            }
        }
    })
    .await
    .expect("an alert within 20 s");
    let host = alert.connection.hostname.clone();

    // Deny it forever for this app: a rule appears, the alert closes.
    let answer = AlertAnswer {
        action: hush_core::Action::Deny,
        process: ProcessScope::ThisApp,
        remote: RemoteScope::Host,
        this_port: false,
        this_protocol: false,
        duration: Lifetime::Forever,
    };
    let Response::Rule(rule) = app.call(Request::AnswerAlert { alert: alert.id, answer }).await.unwrap() else { panic!() };
    assert_eq!(rule.meta.origin, hush_core::RuleOrigin::Alert);
    let Response::Alerts(open) = app.call(Request::ListAlerts).await.unwrap() else { panic!() };
    assert!(open.iter().all(|a| a.id != alert.id));

    // Let traffic flow, then check the log has entries and the rule shows hits.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let Response::Connections(log) =
        app.call(Request::QueryConnections(ConnectionQuery { limit: 500, ..ConnectionQuery::default() })).await.unwrap()
    else {
        panic!()
    };
    assert!(log.len() > 5, "log has {} rows", log.len());
    if let Some(h) = host {
        assert!(log.iter().any(|c| c.hostname.as_deref() == Some(h.as_str())));
    }

    // A CLI client cannot answer as an unprivileged user only when checks are on; here they are off.
    let cli = Client::connect(&cfg.socket, ClientKind::Cli).await.unwrap();
    assert_eq!(cli.call(Request::SetMode(FilterMode::SilentAllow)).await.unwrap(), Response::Ok);
    let Response::Settings(s) = cli.call(Request::GetSettings).await.unwrap() else { panic!() };
    assert_eq!(s.mode, FilterMode::SilentAllow);
    let Response::Metrics(m) = cli.call(Request::Metrics).await.unwrap() else { panic!() };
    assert!(m.get("flows").copied().unwrap_or(0) > 5);

    sim.abort();
    daemon.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
