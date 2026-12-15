//! IP address to approximate location.
//!
//! Reads MaxMind-format (`.mmdb`) databases. The default source is DB-IP
//! "IP to City Lite", licensed CC BY 4.0, which requires attribution
//! ("IP Geolocation by DB-IP", <https://db-ip.com>); the app shows it in About.
//! Without a database every lookup returns an empty [`Location`].

use std::net::IpAddr;
use std::path::Path;

use hush_ipc::Location;

/// Attribution text the license requires.
pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0";

/// Monthly download URL of DB-IP City Lite for a given year and month.
pub fn dbip_city_lite_url(year: i32, month: u32) -> String {
    format!("https://download.db-ip.com/free/dbip-city-lite-{year:04}-{month:02}.mmdb.gz")
}

/// A location source.
pub trait GeoLookup: Send + Sync {
    /// Location of `ip`; empty if unknown.
    fn lookup(&self, ip: IpAddr) -> Location;
}

/// Looks nothing up.
#[derive(Debug, Default)]
pub struct NoGeo;

impl GeoLookup for NoGeo {
    fn lookup(&self, _: IpAddr) -> Location {
        Location::default()
    }
}

/// A MaxMind-format database held in memory.
pub struct MmdbGeo {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl std::fmt::Debug for MmdbGeo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmdbGeo").finish_non_exhaustive()
    }
}

impl MmdbGeo {
    /// Opens a database file.
    pub fn open(path: &Path) -> Result<Self, String> {
        maxminddb::Reader::open_readfile(path).map(|reader| MmdbGeo { reader }).map_err(|e| e.to_string())
    }

    /// Loads a database from bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        maxminddb::Reader::from_source(bytes).map(|reader| MmdbGeo { reader }).map_err(|e| e.to_string())
    }
}

/// Whether an address can have a public location at all.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified())
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            !(a.is_loopback() || a.is_multicast() || a.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
    }
}

impl MmdbGeo {
    /// Every network the database places in one of `countries` (ISO codes),
    /// for country blocking. Takes a few seconds on the full database.
    pub fn networks_in(&self, countries: &[String]) -> Result<Vec<hush_core::net::IpNet>, String> {
        use maxminddb::PathElement;
        let want: std::collections::HashSet<String> = countries.iter().map(|c| c.to_ascii_uppercase()).collect();
        let mut out = Vec::new();
        if want.is_empty() {
            return Ok(out);
        }
        for (cidr, v6) in [("0.0.0.0/0", false), ("::/0", true)] {
            let net: ipnetwork::IpNetwork = cidr.parse().map_err(|e: ipnetwork::IpNetworkError| e.to_string())?;
            let Ok(items) = self.reader.within(net, maxminddb::WithinOptions::default()) else { continue };
            for item in items {
                let item = item.map_err(|e| e.to_string())?;
                let cc: Option<&str> =
                    item.decode_path(&[PathElement::Key("country"), PathElement::Key("iso_code")]).map_err(|e| e.to_string())?;
                if !cc.is_some_and(|c| want.contains(c)) {
                    continue;
                }
                let n = item.network().map_err(|e| e.to_string())?;
                // IPv4 also appears inside the IPv6 tree; keep it once.
                if v6
                    && let IpAddr::V6(a) = n.ip()
                    && (a.segments()[..5].iter().all(|s| *s == 0) || a.segments()[0] == 0x2002)
                {
                    continue;
                }
                if let Ok(x) = hush_core::net::IpNet::new(n.ip(), n.prefix()) {
                    out.push(x);
                }
            }
        }
        Ok(out)
    }
}

impl GeoLookup for MmdbGeo {
    fn lookup(&self, ip: IpAddr) -> Location {
        if !is_public(ip) {
            return Location::default();
        }
        let Ok(result) = self.reader.lookup(ip) else {
            return Location::default();
        };
        let Ok(Some(city)) = result.decode::<maxminddb::geoip2::City<'_>>() else {
            return Location::default();
        };
        Location {
            country: city.country.iso_code.map(str::to_owned),
            city: city.city.names.english.map(str::to_owned),
            #[allow(clippy::cast_possible_truncation)]
            lat: city.location.latitude.map(|v| v as f32),
            #[allow(clippy::cast_possible_truncation)]
            lon: city.location.longitude.map(|v| v as f32),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_have_no_location() {
        for ip in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "fe80::1", "fd00::1", "::1", "224.0.0.251"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public("9.9.9.9".parse().unwrap()));
        assert!(is_public("2620:fe::fe".parse().unwrap()));
        assert_eq!(NoGeo.lookup("9.9.9.9".parse().unwrap()), Location::default());
    }

    #[test]
    fn country_networks_from_the_installed_database() {
        let path = Path::new("/Library/Application Support/Hush/geo/dbip-city-lite.mmdb");
        let Ok(geo) = MmdbGeo::open(path) else { return };
        let t = std::time::Instant::now();
        let nets = geo.networks_in(&["LU".into()]).unwrap();
        assert!(!nets.is_empty());
        for n in nets.iter().step_by((nets.len() / 20).max(1)) {
            assert_eq!(geo.lookup(n.network()).country.as_deref(), Some("LU"), "{n:?}");
        }
        assert!(nets.iter().any(|n| n.network().is_ipv6()), "IPv6 too");
        eprintln!("{} networks in {:?}", nets.len(), t.elapsed());
        assert!(geo.networks_in(&[]).unwrap().is_empty());
    }

    #[test]
    fn bad_database_is_an_error() {
        assert!(MmdbGeo::from_bytes(vec![1, 2, 3]).is_err());
        assert_eq!(dbip_city_lite_url(2026, 12), "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz");
    }
}
