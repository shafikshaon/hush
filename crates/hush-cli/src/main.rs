//! `hush`: command line access to the Hush daemon.

fn main() -> anyhow::Result<()> {
    hush_cli::main_from_args()
}
