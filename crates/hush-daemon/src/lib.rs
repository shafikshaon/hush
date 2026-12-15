//! `hushd`: the control plane.
//!
//! [`state::Daemon`] holds all logic as a synchronous state machine: messages
//! in, [`state::Effect`]s out. [`runtime`] wires it to sockets, timers and the
//! network. [`sim`] is a stand-in extension for development and tests.

pub mod cli;
pub mod guard;
pub mod names;
pub mod runtime;
pub mod sim;
pub mod state;
pub mod watch;

/// Entry point for the bundled `hushd` tool's C `main`.
// The bundle's C `main` calls this symbol; nothing else is exported.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn hushd_main() -> i32 {
    match cli::main_from_args() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hushd: {e:#}");
            1
        }
    }
}
