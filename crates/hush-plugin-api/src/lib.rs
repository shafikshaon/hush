//! Extension point for a future "research assistant": something that explains
//! what a connection is for (for example, "this is the app's crash reporter").
//!
//! Deferred by design: only the interface exists. The daemon answers
//! [`hush_ipc::Request::Explain`] with "no plugin installed" until an
//! implementation is registered.

use hush_ipc::ConnectionEvent;
use serde::{Deserialize, Serialize};

/// What a plugin receives: the connection as the user sees it. Nothing else
/// (no payload data) is ever passed.
pub type ConnectionMetadata = ConnectionEvent;

/// A plugin's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    /// Plain-language summary for the user.
    pub summary: String,
    /// Suggested action, if any.
    pub suggestion: Option<Suggestion>,
    /// Where the information came from (shown to the user).
    pub sources: Vec<String>,
}

/// What a plugin may recommend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Suggestion {
    /// Probably needed for the app to work.
    Allow,
    /// Probably tracking, advertising or telemetry.
    Deny,
}

/// Errors a plugin can report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExplainError {
    /// The plugin has nothing useful to say.
    Unknown,
    /// The plugin is temporarily unavailable.
    Unavailable(String),
}

/// A connection explainer. Implementations must not block for long: the
/// daemon calls them off its main loop with a timeout.
pub trait ConnectionExplainer: Send + Sync {
    /// A short name for the UI.
    fn name(&self) -> &str;
    /// Explains one connection.
    fn explain(&self, connection: &ConnectionMetadata) -> Result<Explanation, ExplainError>;
}

/// The default: no plugin installed.
#[derive(Debug, Default)]
pub struct NoExplainer;

impl ConnectionExplainer for NoExplainer {
    fn name(&self) -> &str {
        "none"
    }
    fn explain(&self, _: &ConnectionMetadata) -> Result<Explanation, ExplainError> {
        Err(ExplainError::Unavailable("no research assistant is installed".into()))
    }
}
