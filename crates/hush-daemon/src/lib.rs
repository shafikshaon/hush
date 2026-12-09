//! `hushd`: the control plane.
//!
//! [`state::Daemon`] holds all logic as a synchronous state machine: messages
//! in, [`state::Effect`]s out. [`runtime`] wires it to sockets, timers and the
//! network. [`sim`] is a stand-in extension for development and tests.

pub mod names;
pub mod runtime;
pub mod sim;
pub mod state;
