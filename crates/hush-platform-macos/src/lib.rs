//! The data plane (what the system extension decides per flow) and the macOS
//! system interfaces Hush needs.
//!
//! [`dataplane`], [`sni`] and [`dnsparse`] are platform-neutral so the daemon's
//! simulator and the tests run them anywhere. The `macos` modules hold all
//! FFI; each `unsafe` block has a `SAFETY` comment.

pub mod dataplane;
pub mod dnsparse;
pub mod sni;

#[cfg(target_os = "macos")]
pub mod codesign;
#[cfg(target_os = "macos")]
pub mod sys;
