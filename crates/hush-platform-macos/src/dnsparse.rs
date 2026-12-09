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
    Some(Answers { name, qtype: q.query_type().to_string(), rcode: rcode_name(u16::from(msg.metadata.response_code)), addresses })
}

/// Standard mnemonic of a DNS response code (RFC 6895 registry names).
pub fn rcode_name(code: u16) -> String {
    match code {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        n => format!("RCODE{n}"),
    }
}

/// Builds a DNS response answering `name` with one address (for tests and the simulator).
pub fn build_response(name: &str, ip: IpAddr, ttl: u32) -> Vec<u8> {
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{Name, Record, RecordType};
    let Ok(n) = Name::from_ascii(format!("{name}.")) else { return Vec::new() };
    let mut m = Message::query();
    m.metadata.message_type = MessageType::Response;
    let (qtype, data) = match ip {
        IpAddr::V4(a) => (RecordType::A, RData::A(A(a))),
        IpAddr::V6(a) => (RecordType::AAAA, RData::AAAA(AAAA(a))),
    };
    m.add_query(Query::query(n.clone(), qtype));
    m.add_answer(Record::from_rdata(n, ttl, data));
    m.to_vec().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_built_responses() {
        let a = parse_response(&build_response("Example.com", "2001:db8::1".parse().unwrap(), 60)).unwrap();
        assert_eq!((a.name.as_str(), a.qtype.as_str(), a.rcode.as_str()), ("example.com", "AAAA", "NOERROR"));
        assert_eq!(a.addresses, vec![("2001:db8::1".parse().unwrap(), 60)]);
    }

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
