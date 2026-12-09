//! `hushd`: the Hush daemon.

fn main() -> anyhow::Result<()> {
    hush_daemon::cli::main_from_args()
}
