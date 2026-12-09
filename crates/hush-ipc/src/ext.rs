//! Messages between the daemon and the system extension (data plane).

use std::net::SocketAddr;

use hush_core::{Action, Direction, FilterMode, Matched, ProcessIdentity, RuleSet, UnixTime};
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
    /// Part of a rule set, as CBOR bytes of [`RuleSet`]; parts are concatenated
    /// until `last`, then the extension rebuilds its engine.
    RuleSetChunk {
        /// Generation the chunk belongs to.
        generation: u64,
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

/// Splits a rule set into chunks that fit in frames.
pub fn rule_set_chunks(
    set: &RuleSet,
    generation: u64,
) -> Result<Vec<DaemonToExt>, crate::IpcError> {
    rule_set_chunks_sized(set, generation, crate::MAX_FRAME / 2)
}

fn rule_set_chunks_sized(
    set: &RuleSet,
    generation: u64,
    size: usize,
) -> Result<Vec<DaemonToExt>, crate::IpcError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(set, &mut bytes).map_err(|e| crate::IpcError::Encode(e.to_string()))?;
    let mut out: Vec<DaemonToExt> = bytes
        .chunks(size)
        .map(|c| DaemonToExt::RuleSetChunk {
            generation,
            bytes: c.to_vec(),
            last: false,
        })
        .collect();
    match out.last_mut() {
        Some(DaemonToExt::RuleSetChunk { last, .. }) => *last = true,
        _ => out.push(DaemonToExt::RuleSetChunk {
            generation,
            bytes: Vec::new(),
            last: true,
        }),
    }
    Ok(out)
}

/// Reassembles chunks produced by [`rule_set_chunks`].
#[derive(Debug, Default)]
pub struct RuleSetAssembler {
    generation: u64,
    buf: Vec<u8>,
}

impl RuleSetAssembler {
    /// Adds a chunk; returns the rule set when complete. A new generation discards older parts.
    pub fn push(
        &mut self,
        generation: u64,
        bytes: &[u8],
        last: bool,
    ) -> Option<Result<RuleSet, crate::IpcError>> {
        if generation != self.generation {
            self.generation = generation;
            self.buf.clear();
        }
        self.buf.extend_from_slice(bytes);
        if !last {
            return None;
        }
        let out = ciborium::from_reader(self.buf.as_slice())
            .map_err(|e| crate::IpcError::Decode(e.to_string()));
        self.buf.clear();
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hush_core::{Blocklist, ListId};

    #[test]
    fn rule_sets_survive_chunking() {
        let set = RuleSet {
            blocklists: vec![Blocklist {
                id: ListId(1),
                enabled: true,
                domains: (0..50_000).map(|i| format!("d{i}.example.com")).collect(),
                ..Blocklist::default()
            }],
            ..RuleSet::default()
        };
        let chunks = rule_set_chunks_sized(&set, 3, 64 * 1024).unwrap();
        assert!(chunks.len() > 1);
        let mut asm = RuleSetAssembler::default();
        let mut result = None;
        for c in &chunks {
            let DaemonToExt::RuleSetChunk {
                generation,
                bytes,
                last,
            } = c
            else {
                panic!()
            };
            assert!(crate::codec::encode(c).is_ok());
            result = asm.push(*generation, bytes, *last);
        }
        assert_eq!(result.unwrap().unwrap().blocklists[0].domains.len(), 50_000);
    }
}
