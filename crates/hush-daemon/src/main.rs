//! `hushd`: the Hush daemon.

fn main() -> anyhow::Result<()> {
    // Pin the build this process started as, before an update replaces the bundle.
    let _ = hush_core::product::running_build();
    hush_daemon::cli::main_from_args()
}
