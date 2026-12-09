//! IP networks and address classification.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IPv4 or IPv6 network in CIDR form. Host bits are always zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpNet {
    /// IPv4 network.
    V4 {
        /// Network address as a big-endian integer.
        addr: u32,
        /// Prefix length, 0..=32.
        len: u8,
    },
    /// IPv6 network.
    V6 {
        /// Network address as a big-endian integer.
        addr: u128,
        /// Prefix length, 0..=128.
        len: u8,
    },
}

/// Why an address or network could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    /// The text is not an IP address.
    #[error("not an IP address: {0:?}")]
    BadAddress(String),
    /// The prefix length is not a number or is too long for the family.
    #[error("bad prefix length in {0:?}")]
    BadPrefix(String),
}

pub(crate) fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

pub(crate) fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

impl IpNet {
    /// Builds a network, clearing host bits. Fails if `len` is too long.
    pub fn new(ip: IpAddr, len: u8) -> Result<Self, NetError> {
        match canonical(ip) {
            IpAddr::V4(a) if len <= 32 => Ok(IpNet::V4 {
                addr: u32::from(a) & mask4(len),
                len,
            }),
            IpAddr::V6(a) if len <= 128 => Ok(IpNet::V6 {
                addr: u128::from(a) & mask6(len),
                len,
            }),
            _ => Err(NetError::BadPrefix(format!("{ip}/{len}"))),
        }
    }

    /// A network holding exactly one address.
    pub fn host(ip: IpAddr) -> Self {
        match canonical(ip) {
            IpAddr::V4(a) => IpNet::V4 {
                addr: u32::from(a),
                len: 32,
            },
            IpAddr::V6(a) => IpNet::V6 {
                addr: u128::from(a),
                len: 128,
            },
        }
    }

    /// Prefix length.
    pub fn prefix_len(&self) -> u8 {
        match *self {
            IpNet::V4 { len, .. } | IpNet::V6 { len, .. } => len,
        }
    }

    /// The network address.
    pub fn network(&self) -> IpAddr {
        match *self {
            IpNet::V4 { addr, .. } => IpAddr::V4(addr.into()),
            IpNet::V6 { addr, .. } => IpAddr::V6(addr.into()),
        }
    }

    /// True for `0.0.0.0/0` and `::/0`, which mean "any address".
    pub fn is_any(&self) -> bool {
        self.prefix_len() == 0
    }

    /// Whether `ip` is inside this network. IPv4-mapped IPv6 addresses count as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, canonical(ip)) {
            (IpNet::V4 { addr, len }, IpAddr::V4(a)) => u32::from(a) & mask4(len) == addr,
            (IpNet::V6 { addr, len }, IpAddr::V6(a)) => u128::from(a) & mask6(len) == addr,
            _ => false,
        }
    }

    /// Precision used for rule precedence: prefix length, with IPv4 shifted so
    /// that a single IPv4 host and a single IPv6 host rank the same.
    pub fn precision(&self) -> u16 {
        match *self {
            IpNet::V4 { len, .. } => u16::from(len) + 96,
            IpNet::V6 { len, .. } => u16::from(len),
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            IpNet::V4 { addr, len } => write!(f, "{}/{len}", Ipv4Addr::from(addr)),
            IpNet::V6 { addr, len } => write!(f, "{}/{len}", Ipv6Addr::from(addr)),
        }
    }
}

impl FromStr for IpNet {
    type Err = NetError;

    /// Parses `1.2.3.4`, `10.0.0.0/8`, `::1` or `fe80::/10`.
    fn from_str(s: &str) -> Result<Self, NetError> {
        let s = s.trim();
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => (ip, Some(len)),
            None => (s, None),
        };
        let ip: IpAddr = ip.parse().map_err(|_| NetError::BadAddress(s.to_owned()))?;
        match len {
            None => Ok(IpNet::host(ip)),
            Some(len) => {
                let len: u8 = len.parse().map_err(|_| NetError::BadPrefix(s.to_owned()))?;
                IpNet::new(ip, len)
            }
        }
    }
}

/// The smallest set of CIDR networks covering exactly `first..=last`.
/// Returns an empty list if the addresses are of different families or reversed.
pub fn range_to_nets(first: IpAddr, last: IpAddr) -> Vec<IpNet> {
    fn split(mut lo: u128, hi: u128, bits: u32) -> Vec<(u128, u8)> {
        let mut out = Vec::new();
        while lo <= hi {
            // Largest block aligned at `lo` that does not pass `hi`.
            let mut size = if lo == 0 {
                bits
            } else {
                lo.trailing_zeros().min(bits)
            };
            while size > 0 && (size >= 128 || lo + ((1u128 << size) - 1) > hi) {
                size -= 1;
            }
            out.push((lo, u8::try_from(bits - size).unwrap_or(0)));
            let step = if size >= 128 { break } else { 1u128 << size };
            match lo.checked_add(step) {
                Some(n) => lo = n,
                None => break,
            }
        }
        out
    }
    match (canonical(first), canonical(last)) {
        (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => {
            split(u128::from(u32::from(a)), u128::from(u32::from(b)), 32)
                .into_iter()
                .map(|(n, len)| IpNet::V4 {
                    addr: u32::try_from(n).unwrap_or(0),
                    len,
                })
                .collect()
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => {
            let (a, b) = (u128::from(a), u128::from(b));
            if a == 0 && b == u128::MAX {
                return vec![IpNet::V6 { addr: 0, len: 0 }];
            }
            split(a, b, 128)
                .into_iter()
                .map(|(n, len)| IpNet::V6 { addr: n, len })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Turns IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// Facts about the machine's current network that some remote kinds depend on.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetworkContext {
    /// Resolvers currently configured on the system.
    pub dns_servers: Vec<IpAddr>,
    /// Networks the machine's interfaces are attached to.
    pub local_networks: Vec<IpNet>,
}

impl NetworkContext {
    /// mDNS group addresses used by Bonjour.
    pub fn is_bonjour(ip: IpAddr) -> bool {
        match canonical(ip) {
            IpAddr::V4(a) => a == Ipv4Addr::new(224, 0, 0, 251),
            IpAddr::V6(a) => a == Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb),
        }
    }

    /// Any multicast address.
    pub fn is_multicast(ip: IpAddr) -> bool {
        canonical(ip).is_multicast()
    }

    /// The limited broadcast address, or the directed broadcast address of an attached IPv4 network.
    pub fn is_broadcast(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(a) = canonical(ip) else {
            return false;
        };
        let a = u32::from(a);
        a == u32::MAX
            || self.local_networks.iter().any(|n| match *n {
                IpNet::V4 { addr, len } if len < 31 => a == addr | !mask4(len),
                _ => false,
            })
    }

    /// Whether `ip` is one of the configured resolvers.
    pub fn is_dns_server(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.dns_servers.iter().any(|d| canonical(*d) == ip)
    }

    /// Private, link-local or attached networks, plus Bonjour and broadcast addresses.
    pub fn is_local_network(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        let private = match ip {
            IpAddr::V4(a) => a.is_private() || a.is_link_local(),
            // fc00::/7 unique local, fe80::/10 link local.
            IpAddr::V6(a) => {
                let x = u128::from(a);
                x & mask6(7) == 0xfc00 << 112 || x & mask6(10) == 0xfe80 << 112
            }
        };
        private
            || self.local_networks.iter().any(|n| n.contains(ip))
            || Self::is_bonjour(ip)
            || self.is_broadcast(ip)
    }
}

impl serde::Serialize for IpNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for IpNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_masks() {
        assert_eq!(
            "10.1.2.3/8".parse::<IpNet>().unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!("::1".parse::<IpNet>().unwrap().prefix_len(), 128);
        assert!("10.0.0.0/33".parse::<IpNet>().is_err());
        assert!("10.0.0.0/x".parse::<IpNet>().is_err());
        assert!("nope".parse::<IpNet>().is_err());
        assert!("0.0.0.0/0".parse::<IpNet>().unwrap().is_any());
    }

    #[test]
    fn contains_handles_mapped_addresses() {
        let n: IpNet = "192.168.1.0/24".parse().unwrap();
        assert!(n.contains(ip("192.168.1.77")));
        assert!(n.contains(ip("::ffff:192.168.1.77")));
        assert!(!n.contains(ip("192.168.2.1")));
        assert!(!n.contains(ip("fe80::1")));
        assert_eq!(
            "::ffff:10.0.0.1".parse::<IpNet>().unwrap(),
            "10.0.0.1".parse().unwrap()
        );
    }

    #[test]
    fn ranges_become_minimal_cidrs() {
        let show = |a: &str, b: &str| {
            range_to_nets(ip(a), ip(b))
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(show("10.0.0.0", "10.0.0.255"), ["10.0.0.0/24"]);
        assert_eq!(
            show("10.0.0.1", "10.0.0.6"),
            ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]
        );
        assert_eq!(show("0.0.0.0", "255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(
            show("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ["::/0"]
        );
        assert_eq!(show("2001:db8::", "2001:db8::ffff"), ["2001:db8::/112"]);
        assert!(show("10.0.0.9", "10.0.0.1").is_empty());
        assert!(show("10.0.0.1", "::1").is_empty());
    }

    #[test]
    fn classifies_special_addresses() {
        let ctx = NetworkContext {
            dns_servers: vec![ip("9.9.9.9")],
            local_networks: vec!["100.64.5.0/24".parse().unwrap()],
        };
        assert!(NetworkContext::is_bonjour(ip("224.0.0.251")));
        assert!(NetworkContext::is_bonjour(ip("ff02::fb")));
        assert!(NetworkContext::is_multicast(ip("239.1.1.1")));
        assert!(ctx.is_broadcast(ip("255.255.255.255")));
        assert!(ctx.is_broadcast(ip("100.64.5.255")));
        assert!(!ctx.is_broadcast(ip("100.64.6.255")));
        assert!(ctx.is_dns_server(ip("9.9.9.9")));
        for local in [
            "10.1.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "100.64.5.9",
            "224.0.0.251",
        ] {
            assert!(ctx.is_local_network(ip(local)), "{local}");
        }
        for remote in ["8.8.8.8", "2001:db8::1", "100.64.6.1", "239.1.1.1"] {
            assert!(!ctx.is_local_network(ip(remote)), "{remote}");
        }
    }
}
