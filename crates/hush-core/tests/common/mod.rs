//! Helpers shared by the integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]
#![allow(dead_code)]

use std::net::IpAddr;

use hush_core::{CodeId, Connection, Direction, ProcessIdentity, ProcessKey, protocol};

pub fn proc(path: &str) -> ProcessIdentity {
    ProcessIdentity {
        path: path.into(),
        code_id: None,
        uid: 501,
        is_system: false,
    }
}

pub fn signed(path: &str, team: &str, id: &str) -> ProcessIdentity {
    ProcessIdentity {
        path: path.into(),
        code_id: Some(CodeId {
            team: Some(team.into()),
            signing_id: id.into(),
        }),
        uid: 501,
        is_system: false,
    }
}

pub fn key(p: &ProcessIdentity) -> ProcessKey {
    match &p.code_id {
        Some(c) => ProcessKey::Code(c.clone()),
        None => ProcessKey::Path(p.path.clone()),
    }
}

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

pub fn out<'a>(
    app: &'a ProcessIdentity,
    host: Option<&'a str>,
    addr: &str,
    port: u16,
) -> Connection<'a> {
    Connection {
        app,
        helper: None,
        direction: Direction::Outgoing,
        protocol: protocol::TCP,
        remote_ip: ip(addr),
        port,
        hostname: host,
    }
}
