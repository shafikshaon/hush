//! Protocol between `hushd`, the app, the CLI and the system extension.
//!
//! Transport: Unix domain sockets carrying frames of a 4-byte big-endian
//! length followed by a CBOR body, at most [`MAX_FRAME`] bytes.
//!
//! Every connection starts with a [`Hello`] from the client and a
//! [`HelloReply`] from the daemon. A different major version is refused.
//! Within a major version, new request kinds may appear: the daemon decodes
//! request bodies separately, so an unknown request gets
//! [`Response::Unsupported`] instead of a dropped connection.

pub mod codec;
pub mod ext;
pub mod proto;

pub use codec::{IpcError, MAX_FRAME};
pub use proto::*;

/// Protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Version {
    /// Incompatible changes.
    pub major: u16,
    /// Compatible additions.
    pub minor: u16,
}

/// The version this build speaks.
pub const VERSION: Version = Version { major: 1, minor: 0 };

/// What kind of client is connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ClientKind {
    /// The desktop app; may answer alerts and change settings.
    App,
    /// The command line tool.
    Cli,
    /// The system extension (data plane).
    Extension,
}

/// First frame from a client.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hello {
    /// Client kind.
    pub kind: ClientKind,
    /// Client's protocol version.
    pub version: Version,
}

/// Daemon's answer to [`Hello`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HelloReply {
    /// Accepted; the daemon's version.
    Accepted(Version),
    /// Refused, with a reason fit to show the user.
    Refused(String),
}

/// Checks a client's version against ours.
pub fn negotiate(client: Version) -> HelloReply {
    if client.major == VERSION.major {
        HelloReply::Accepted(VERSION)
    } else {
        HelloReply::Refused(format!(
            "protocol {}.x is not supported; this daemon speaks {}.{}",
            client.major, VERSION.major, VERSION.minor
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_major_is_accepted() {
        assert_eq!(
            negotiate(Version { major: 1, minor: 7 }),
            HelloReply::Accepted(VERSION)
        );
        assert!(matches!(
            negotiate(Version { major: 2, minor: 0 }),
            HelloReply::Refused(_)
        ));
    }
}
