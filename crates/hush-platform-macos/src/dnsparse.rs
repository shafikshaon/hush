//! Reads address answers from DNS responses, to attribute host names to IPs.

use std::net::IpAddr;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;

/// A DNS response's question name and the addresses it resolved to, with TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    /// The name the app asked for (normalized).
    pub name: String,
    /// Record type asked for, e.g. "A".
    pub qtype: String,
    /// Response code, e.g. "NOERROR".
    pub rcode: String,
    /// Addresses (following CNAMEs) with their TTLs in seconds.
    pub addresses: Vec<(IpAddr, u32)>,
}

/// Parses a DNS response message. Returns `None` for queries or malformed data.
pub fn parse_response(bytes: &[u8]) -> Option<Answers> {
    let msg = Message::from_vec(bytes).ok()?;
    if msg.metadata.message_type != hickory_proto::op::MessageType::Response {
        return None;
    }
    let q = msg.queries.first()?;
    let name = hush_core::name::normalize(&q.name().to_ascii()).ok()?;
    let addresses = msg
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some((IpAddr::V4(a.0), r.ttl)),
            RData::AAAA(a) => Some((IpAddr::V6(a.0), r.ttl)),
            _ => None,
        })
        .collect();
    Some(Answers {
        name,
        qtype: q.query_type().to_string(),
        rcode: msg.metadata.response_code.to_string(),
        addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(parse_response(&[1, 2, 3]).is_none());
        let mut x = 99u32;
        for _ in 0..2000 {
            let bytes: Vec<u8> = (0..48)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = parse_response(&bytes);
        }
    }
}
