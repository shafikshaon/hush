//! Extracts the server name (SNI) from a TLS ClientHello.
//!
//! Input is untrusted; every length is bounds-checked and parsing stops at
//! the first inconsistency.

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u16(&mut self) -> Option<usize> {
        Some(usize::from(self.u8()?) << 8 | usize::from(self.u8()?))
    }
    fn u24(&mut self) -> Option<usize> {
        Some(usize::from(self.u8()?) << 16 | self.u16()?)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

/// Returns the normalized host name from a ClientHello, if the bytes hold one.
pub fn server_name(record: &[u8]) -> Option<String> {
    let mut r = Reader {
        buf: record,
        pos: 0,
    };
    // TLS record header: handshake (22), version, length.
    if r.u8()? != 22 {
        return None;
    }
    r.take(2)?;
    let len = r.u16()?;
    let body = r.take(len.min(record.len().saturating_sub(5)))?;
    let mut h = Reader { buf: body, pos: 0 };
    if h.u8()? != 1 {
        return None; // not a ClientHello
    }
    h.u24()?;
    h.take(2 + 32)?; // version, random
    let sid = usize::from(h.u8()?);
    h.take(sid)?;
    let suites = h.u16()?;
    h.take(suites)?;
    let comp = usize::from(h.u8()?);
    h.take(comp)?;
    let ext_len = h.u16()?;
    let mut e = Reader {
        buf: h.take(ext_len.min(body.len().saturating_sub(h.pos)))?,
        pos: 0,
    };
    while let (Some(kind), Some(len)) = (e.u16(), e.u16()) {
        let data = e.take(len)?;
        if kind != 0 {
            continue;
        }
        let mut s = Reader { buf: data, pos: 0 };
        let list = s.u16()?;
        let mut l = Reader {
            buf: s.take(list)?,
            pos: 0,
        };
        while let Some(name_type) = l.u8() {
            let n = l.u16()?;
            let name = l.take(n)?;
            if name_type == 0 {
                return hush_core::name::normalize(std::str::from_utf8(name).ok()?).ok();
            }
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a minimal ClientHello carrying `host` and one other extension.
    pub(crate) fn client_hello(host: &str) -> Vec<u8> {
        let mut sni = Vec::new();
        let name = host.as_bytes();
        let entry_len = 3 + name.len();
        sni.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // ec_point_formats
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[7; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one suite
        hello.extend_from_slice(&[0x01, 0x00]); // null compression
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);
        let mut hs = vec![1];
        hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&hello);
        let mut rec = vec![22, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_server_name() {
        assert_eq!(
            server_name(&client_hello("API.Example.com")).as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn survives_truncation_and_garbage() {
        let full = client_hello("example.com");
        for cut in 0..full.len() {
            let _ = server_name(&full[..cut]);
        }
        assert_eq!(server_name(b"GET / HTTP/1.1\r\n"), None);
        let mut x = 0x12345678u32;
        for _ in 0..2000 {
            let bytes: Vec<u8> = (0..64)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = server_name(&bytes);
        }
    }
}
