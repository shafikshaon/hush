//! Domain model and rule engine. No OS code, no I/O.
//!
//! The flow is: build an [`Engine`] from a [`RuleSet`], then ask it for a
//! [`Decision`] per [`Connection`]. Precedence is documented in
//! `docs/DESIGN.md` section 8 and implemented in [`precedence`].

pub mod builtin;
pub mod engine;
pub mod lookalike;
pub mod lsrules;
pub mod model;
pub mod name;
pub mod net;
pub mod precedence;
pub mod product;
pub mod records;
pub mod reference;
pub mod schedule;
pub mod tidy;
pub mod time;

pub use engine::{BuildReport, Engine};
pub use model::*;
pub use precedence::Specificity;
pub use records::*;
