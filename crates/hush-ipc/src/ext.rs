//! Messages between the daemon and the system extension (data plane).

use std::net::SocketAddr;

#[cfg(test)]
use hush_core::RuleSet;
use hush_core::{Action, Direction, FilterMode, Matched, ProcessIdentity, UnixTime};
use serde::{Deserialize, Serialize};

/// Where a connection's host name came from, most to least trustworthy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostnameSource {
    /// The OS reported the name the app asked for.
    System,
    /// Read from the TLS handshake (SNI).
    Tls,
    /// A recent DNS answer for this address.
    Dns,
}

/// A process with its runtime details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowProcess {
    /// Identity used for matching.
    pub identity: ProcessIdentity,
    /// Process ID.
    pub pid: u32,
}

/// A new flow seen by the extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowInfo {
    /// Unique per extension run.
    pub flow_id: u64,
    /// When it was seen.
    pub ts: UnixTime,
    /// Responsible app.
    pub app: FlowProcess,
    /// Process that opened the socket, when different.
    pub helper: Option<FlowProcess>,
    /// Direction.
    pub direction: Direction,
    /// IANA protocol number.
    pub protocol: u8,
    /// Local endpoint, if known.
    pub local: Option<SocketAddr>,
    /// Remote endpoint.
    pub remote: SocketAddr,
    /// Remote host name, normalized.
    pub hostname: Option<String>,
    /// Where the name came from.
    pub hostname_source: Option<HostnameSource>,
}

/// What the extension did with a new flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowOutcome {
    /// Allowed by a rule or list.
    Allowed(Matched),
    /// Denied by a rule or list.
    Denied(Matched),
    /// No rule matched; Silent Mode applied.
    Silent(Action),
    /// Held until the user answers.
    Paused,
    /// The daemon is unreachable or Hush is not ready; fail-open or fail-closed applied.
    Fallback(Action),
}

/// Extension to daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtToDaemon {
    /// A new flow and what happened to it.
    Flow {
        /// Details.
        info: FlowInfo,
        /// Outcome.
        outcome: FlowOutcome,
    },
    /// Cumulative byte counts of a live flow.
    Stats {
        /// Flow.
        flow_id: u64,
        /// Received.
        bytes_in: u64,
        /// Sent.
        bytes_out: u64,
    },
    /// A flow ended.
    Closed {
        /// Flow.
        flow_id: u64,
        /// Received.
        bytes_in: u64,
        /// Sent.
        bytes_out: u64,
    },
    /// A paused flow was settled without the daemon (UDP timeout, or it closed).
    PauseEnded {
        /// Flow.
        flow_id: u64,
        /// What was applied.
        action: Action,
    },
    /// A DNS query answered through the DNS proxy.
    Dns(crate::proto::DnsRecord),
    /// Resolver health.
    ResolverMetrics(Vec<crate::proto::ResolverMetrics>),
}

/// Daemon to extension.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum DaemonToExt {
    /// Filtering configuration without the (possibly large) rule set.
    Config {
        /// Unmatched connections.
        mode: FilterMode,
        /// Behaviour when the daemon is unreachable.
        fail_open: bool,
    },
    /// Part of a large value (a rule set or a blocklist's entries), as CBOR.
    /// Parts are concatenated until `last`.
    Chunk {
        /// What the value is.
        kind: BlobKind,
        /// Bytes.
        bytes: Vec<u8>,
        /// Final chunk.
        last: bool,
    },
    /// Settle a paused flow.
    Resolve {
        /// Flow.
        flow_id: u64,
        /// Allow or deny.
        action: Action,
    },
    /// Encrypted DNS configuration.
    Dns(hush_core::DnsSettings),
}

/// Identifies a value sent in chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlobKind {
    /// A [`RuleSet`] whose blocklists carry no entries; entries come as [`BlobKind::List`].
    RuleSet {
        /// Increases with every change.
        generation: u64,
    },
    /// Entries of one blocklist, as a [`hush_core::Blocklist`].
    List {
        /// List.
        id: hush_core::ListId,
        /// Changes whenever the entries change.
        version: u64,
    },
}

/// Splits a value into chunks that fit in frames.
pub fn chunks<T: Serialize>(value: &T, kind: BlobKind) -> Result<Vec<DaemonToExt>, crate::IpcError> {
    chunks_sized(value, kind, crate::MAX_FRAME / 2)
}

fn chunks_sized<T: Serialize>(value: &T, kind: BlobKind, size: usize) -> Result<Vec<DaemonToExt>, crate::IpcError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).map_err(|e| crate::IpcError::Encode(e.to_string()))?;
    let mut out: Vec<DaemonToExt> = bytes.chunks(size).map(|c| DaemonToExt::Chunk { kind, bytes: c.to_vec(), last: false }).collect();
    match out.last_mut() {
        Some(DaemonToExt::Chunk { last, .. }) => *last = true,
        _ => out.push(DaemonToExt::Chunk { kind, bytes: Vec::new(), last: true }),
    }
    Ok(out)
}

/// Reassembles chunks produced by [`chunks`]. Chunks of different kinds may interleave.
#[derive(Debug, Default)]
pub struct Assembler {
    parts: std::collections::HashMap<BlobKind, Vec<u8>>,
}

impl Assembler {
    /// Adds a chunk; returns the complete bytes when `last` is set.
    pub fn push(&mut self, kind: BlobKind, bytes: &[u8], last: bool) -> Option<Vec<u8>> {
        // A newer generation or version of the same thing discards older partial data.
        self.parts.retain(|k, _| match (k, kind) {
            (BlobKind::RuleSet { generation: a }, BlobKind::RuleSet { generation: b }) => *a == b,
            (BlobKind::List { id: a, version: va }, BlobKind::List { id: b, version: vb }) => *a != b || *va == vb,
            _ => true,
        });
        self.parts.entry(kind).or_default().extend_from_slice(bytes);
        if last { self.parts.remove(&kind) } else { None }
    }
}

/// Decodes assembled bytes.
pub fn decode_blob<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, crate::IpcError> {
    ciborium::from_reader(bytes).map_err(|e| crate::IpcError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::{Blocklist, ListId};

    #[test]
    fn values_survive_chunking_and_interleaving() {
        let list = Blocklist {
            id: ListId(1),
            enabled: true,
            domains: (0..50_000).map(|i| format!("d{i}.example.com")).collect(),
            ..Blocklist::default()
        };
        let set = RuleSet::default();
        let lk = BlobKind::List { id: ListId(1), version: 7 };
        let rk = BlobKind::RuleSet { generation: 3 };
        let list_chunks = chunks_sized(&list, lk, 64 * 1024).unwrap();
        let set_chunks = chunks_sized(&set, rk, 64 * 1024).unwrap();
        assert!(list_chunks.len() > 1);
        let mut asm = Assembler::default();
        let mut done = Vec::new();
        // Interleave: first list chunk, then the whole rule set, then the rest of the list.
        let order = list_chunks.iter().take(1).chain(set_chunks.iter()).chain(list_chunks.iter().skip(1));
        for c in order {
            let DaemonToExt::Chunk { kind, bytes, last } = c else { panic!() };
            assert!(crate::codec::encode(c).is_ok());
            if let Some(b) = asm.push(*kind, bytes, *last) {
                done.push((*kind, b));
            }
        }
        assert_eq!(done.len(), 2);
        let back: Blocklist = decode_blob(&done[1].1).unwrap();
        assert_eq!(back.domains.len(), 50_000);
        let _: RuleSet = decode_blob(&done[0].1).unwrap();
    }
}
