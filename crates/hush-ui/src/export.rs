//! Exports the connection log and DNS log as CSV or JSON.

use hush_ipc::{ConnectionEvent, DnsRecord};

fn esc(s: &str) -> String {
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_owned() }
}

/// Connections as CSV (UTC times).
pub fn connections_csv(rows: &[ConnectionEvent]) -> String {
    let mut out =
        String::from("time_utc,app,app_path,direction,protocol,server,address,port,country,verdict,decided_by,bytes_in,bytes_out,site\n");
    for c in rows {
        out.push_str(&format!(
            "{},{},{},{:?},{},{},{},{},{},{:?},{},{},{},{}\n",
            hush_core::time::format_utc(c.ts),
            esc(&c.app.name),
            esc(&c.app.path),
            c.direction,
            c.protocol,
            esc(c.hostname.as_deref().unwrap_or("")),
            c.remote_ip,
            c.remote_port,
            c.location.country.as_deref().unwrap_or(""),
            c.verdict,
            esc(&crate::explain::short(c.decided_by)),
            c.bytes_in,
            c.bytes_out,
            esc(c.site.as_deref().unwrap_or(""))
        ));
    }
    out
}

/// DNS lookups as CSV (UTC times).
pub fn dns_csv(rows: &[DnsRecord]) -> String {
    let mut out = String::from("time_utc,app,name,type,result,blocked,answers,resolver,millis\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            hush_core::time::format_utc(r.ts),
            esc(r.app.as_deref().unwrap_or("")),
            esc(&r.name),
            r.qtype,
            r.rcode,
            esc(r.blocked.as_deref().unwrap_or("")),
            esc(&r.answers.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ")),
            esc(&r.resolver),
            r.millis
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_what_needs_it() {
        let r = DnsRecord {
            ts: 0,
            app: Some("Chrome, Helper".into()),
            name: "example.com".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            answers: vec!["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap()],
            resolver: "Quad9 \"DoH\"".into(),
            millis: 12,
            blocked: None,
        };
        let csv = dns_csv(&[r]);
        let line = csv.lines().nth(1).unwrap();
        assert_eq!(line, "1970-01-01 00:00:00,\"Chrome, Helper\",example.com,A,NOERROR,,1.2.3.4 5.6.7.8,\"Quad9 \"\"DoH\"\"\",12");
        assert_eq!(connections_csv(&[]).lines().count(), 1, "header only");
    }
}
