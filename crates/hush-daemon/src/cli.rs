//! Command line entry for `hushd`.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use hush_core::product;

#[derive(Parser, Debug)]
#[command(name = "hushd", version, about = "Hush network monitor daemon")]
struct Args {
    /// Data directory (database, lists, location database).
    #[arg(long, default_value = product::DATA_DIR)]
    data_dir: PathBuf,
    /// Socket for the app and the command line tool.
    #[arg(long, default_value = product::DAEMON_SOCKET)]
    socket: PathBuf,
    /// Socket for the system extension.
    #[arg(long, default_value = product::EXTENSION_SOCKET)]
    ext_socket: PathBuf,
    /// Development: also run a simulated extension that makes up traffic.
    #[arg(long)]
    simulate: bool,
    /// Development: skip code-signature and admin checks on connecting peers.
    #[arg(long)]
    no_peer_checks: bool,
    /// Do not download the location database.
    #[arg(long)]
    no_geo_download: bool,
}

/// Parses arguments and runs the daemon.
pub fn main_from_args() -> anyhow::Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("HUSH_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let cfg = crate::runtime::Config {
            data_dir: args.data_dir,
            socket: args.socket,
            ext_socket: args.ext_socket.clone(),
            check_peers: !args.no_peer_checks,
            download_geo: !args.no_geo_download,
            encrypt_database: !args.no_peer_checks,
            watch_system: !args.no_peer_checks,
        };
        if args.simulate {
            let ext = args.ext_socket;
            tokio::spawn(async move {
                // Give the daemon a moment to bind, then keep a simulator attached.
                loop {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if let Err(e) = crate::sim::run(&ext, Duration::from_millis(1500)).await {
                        tracing::debug!(%e, "simulator stopped");
                    }
                }
            });
        }
        crate::runtime::run(cfg).await
    })
}
