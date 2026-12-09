//! Import and export of the public `.lsrules` JSON format, as published at
//! <https://help.obdev.at/littlesnitch6/adv-lsrules-file-format>.
//!
//! Differences that cannot be represented are reported as warnings rather
//! than silently dropped: the `bpf` remote, and Hush's process owner and
//! application groups, which the format lacks.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::model::{
    Action, CodeId, DirectionMatch, OwnerMatch, PortRange, Priority, ProcessKey, ProcessMatcher,
    RemoteMatcher, Rule, RuleId, protocol,
};
use crate::net::{IpNet, range_to_nets};

/// Parsed file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsrulesFile {
    /// Group name.
    pub name: String,
    /// Group description.
    pub description: String,
    /// Rules (IDs are 0; the caller assigns them). Notes are in `notes`.
    pub rules: Vec<(Rule, String)>,
    /// `denied-remote-domains`.
    pub denied_domains: Vec<String>,
    /// `denied-remote-hosts`.
    pub denied_hosts: Vec<String>,
    /// `denied-remote-addresses`, as networks.
    pub denied_networks: Vec<IpNet>,
    /// Things that could not be imported.
    pub warnings: Vec<String>,
}

/// Why a file could not be read at all.
#[derive(Debug, thiserror::Error)]
pub enum LsrulesError {
    /// Not JSON.
    #[error("not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// JSON, but not an object at the top level.
    #[error("the top level must be a JSON object")]
    NotObject,
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// Parses `"1.2.3.4, 10.0.0.0/8, 1.1.1.1-1.1.1.9"` (or an array of such strings).
pub fn parse_addresses(v: &Value, warnings: &mut Vec<String>) -> Vec<IpNet> {
    let mut out = Vec::new();
    for s in strings(v) {
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((a, b)) = part.split_once('-') {
                match (a.trim().parse(), b.trim().parse()) {
                    (Ok(a), Ok(b)) => {
                        let nets = range_to_nets(a, b);
                        if nets.is_empty() {
                            warnings.push(format!(
                                "address range {part:?} is reversed or mixes IPv4 and IPv6"
                            ));
                        }
                        out.extend(nets);
                    }
                    _ => warnings.push(format!("bad address range {part:?}")),
                }
            } else {
                match part.parse::<IpNet>() {
                    Ok(n) => out.push(n),
                    Err(e) => warnings.push(e.to_string()),
                }
            }
        }
    }
    out
}

fn parse_process(s: &str) -> ProcessMatcher {
    if s == "any" {
        return ProcessMatcher::Any;
    }
    ProcessMatcher::Key(parse_key(s))
}

fn parse_key(s: &str) -> ProcessKey {
    match s.strip_prefix("identifier.") {
        Some(rest) => match rest.split_once('/') {
            Some((team, id)) => ProcessKey::Code(CodeId {
                team: Some(team.into()),
                signing_id: id.into(),
            }),
            None => ProcessKey::Code(CodeId {
                team: None,
                signing_id: rest.into(),
            }),
        },
        None => ProcessKey::Path(s.into()),
    }
}

fn key_text(k: &ProcessKey) -> String {
    match k {
        ProcessKey::Path(p) => p.to_string(),
        ProcessKey::Code(CodeId {
            team: Some(t),
            signing_id,
        }) => format!("identifier.{t}/{signing_id}"),
        ProcessKey::Code(CodeId {
            team: None,
            signing_id,
        }) => format!("identifier.{signing_id}"),
    }
}

fn parse_ports(s: &str) -> Option<PortRange> {
    let s = s.trim();
    if s == "any" || s.is_empty() {
        return Some(PortRange::ANY);
    }
    match s.split_once('-') {
        Some((a, b)) => Some(PortRange {
            first: a.trim().parse().ok()?,
            last: b.trim().parse().ok()?,
        }),
        None => s.parse().ok().map(PortRange::single),
    }
}

fn parse_protocol(v: &Value) -> Option<u8> {
    let s = match v {
        Value::Number(n) => return n.as_u64().and_then(|n| u8::try_from(n).ok()),
        Value::String(s) => s.trim().to_ascii_lowercase(),
        _ => return None,
    };
    if let Ok(n) = s.parse() {
        return Some(n);
    }
    match s.as_str() {
        "icmp" => Some(protocol::ICMP),
        "tcp" => Some(protocol::TCP),
        "udp" => Some(protocol::UDP),
        "icmpv6" | "ipv6-icmp" => Some(protocol::ICMPV6),
        _ => None,
    }
}

fn parse_rule(
    obj: &Map<String, Value>,
    index: usize,
    warnings: &mut Vec<String>,
) -> Option<(Rule, String)> {
    let at = |m: String| format!("rule {}: {m}", index + 1);
    let remote = if let Some(v) = obj.get("remote-addresses") {
        let nets = parse_addresses(v, warnings);
        if nets.is_empty() {
            warnings.push(at("no usable addresses".into()));
            return None;
        }
        RemoteMatcher::Addresses(nets)
    } else if let Some(v) = obj.get("remote-hosts") {
        RemoteMatcher::Hosts(strings(v))
    } else if let Some(v) = obj.get("remote-domains") {
        RemoteMatcher::Domains(strings(v))
    } else {
        match obj.get("remote").and_then(Value::as_str).unwrap_or("any") {
            "any" => RemoteMatcher::Any,
            "local-net" => RemoteMatcher::LocalNetwork,
            "multicast" => RemoteMatcher::Multicast,
            "broadcast" => RemoteMatcher::Broadcast,
            "bonjour" => RemoteMatcher::Bonjour,
            "dns-servers" => RemoteMatcher::DnsServers,
            other => {
                warnings.push(at(format!("remote {other:?} is not supported")));
                return None;
            }
        }
    };
    let action = match obj.get("action").and_then(Value::as_str).unwrap_or("ask") {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        "ask" => Action::Ask,
        other => {
            warnings.push(at(format!("unknown action {other:?}")));
            return None;
        }
    };
    let direction = match obj
        .get("direction")
        .and_then(Value::as_str)
        .unwrap_or("outgoing")
    {
        "incoming" => DirectionMatch::Incoming,
        "outgoing" => DirectionMatch::Outgoing,
        other => {
            warnings.push(at(format!("unknown direction {other:?}")));
            return None;
        }
    };
    let ports = match obj.get("ports") {
        None => PortRange::ANY,
        Some(v) => match v
            .as_str()
            .map(str::to_owned)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
            .and_then(|s| parse_ports(&s))
        {
            Some(p) => p,
            None => {
                warnings.push(at(format!("bad ports {v}")));
                return None;
            }
        },
    };
    let protocol = match obj.get("protocol") {
        None => None,
        Some(v) => match parse_protocol(v) {
            Some(p) => Some(p),
            None => {
                warnings.push(at(format!("unknown protocol {v}")));
                return None;
            }
        },
    };
    let rule = Rule {
        id: RuleId(0),
        enabled: !obj
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        group: None,
        profile: None,
        process: parse_process(obj.get("process").and_then(Value::as_str).unwrap_or("any")),
        via: obj.get("via").and_then(Value::as_str).map(parse_key),
        owner: OwnerMatch::Any,
        direction,
        remote,
        ports,
        protocol,
        action,
        priority: if obj.get("priority").and_then(Value::as_str) == Some("high") {
            Priority::High
        } else {
            Priority::Regular
        },
        expires_at: None,
    };
    Some((
        rule,
        obj.get("notes")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    ))
}

/// Parses an `.lsrules` document.
pub fn parse(text: &str) -> Result<LsrulesFile, LsrulesError> {
    let v: Value = serde_json::from_str(text)?;
    let Value::Object(top) = v else {
        return Err(LsrulesError::NotObject);
    };
    let mut f = LsrulesFile {
        name: top
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        description: top
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        ..LsrulesFile::default()
    };
    if let Some(Value::Array(rules)) = top.get("rules") {
        for (i, r) in rules.iter().enumerate() {
            match r {
                Value::Object(o) => {
                    if let Some(r) = parse_rule(o, i, &mut f.warnings) {
                        f.rules.push(r);
                    }
                }
                _ => f.warnings.push(format!("rule {}: not an object", i + 1)),
            }
        }
    }
    f.denied_domains = top
        .get("denied-remote-domains")
        .map(strings)
        .unwrap_or_default();
    f.denied_hosts = top
        .get("denied-remote-hosts")
        .map(strings)
        .unwrap_or_default();
    if let Some(v) = top.get("denied-remote-addresses") {
        let mut w = Vec::new();
        f.denied_networks = parse_addresses(v, &mut w);
        f.warnings.extend(w);
    }
    Ok(f)
}

/// Writes rules as an `.lsrules` document. Rules that the format cannot
/// express exactly are listed in the returned warnings.
pub fn export(name: &str, description: &str, rules: &[(Rule, String)]) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let mut out = Vec::new();
    for (r, notes) in rules {
        let process = match &r.process {
            ProcessMatcher::Any => "any".to_owned(),
            ProcessMatcher::Key(k) => key_text(k),
            ProcessMatcher::Group(g) => {
                warnings.push(format!(
                    "rule {}: application group {} exported as \"any\"",
                    r.id.0, g.0
                ));
                "any".to_owned()
            }
        };
        if r.owner != OwnerMatch::Any {
            warnings.push(format!(
                "rule {}: process owner is not part of the format",
                r.id.0
            ));
        }
        if r.expires_at.is_some() {
            warnings.push(format!("rule {}: expiry is not part of the format", r.id.0));
        }
        let mut o = Map::new();
        o.insert("process".into(), json!(process));
        if let Some(v) = &r.via {
            o.insert("via".into(), json!(key_text(v)));
        }
        match &r.remote {
            RemoteMatcher::Any => {
                o.insert("remote".into(), json!("any"));
            }
            RemoteMatcher::LocalNetwork => {
                o.insert("remote".into(), json!("local-net"));
            }
            RemoteMatcher::Bonjour => {
                o.insert("remote".into(), json!("bonjour"));
            }
            RemoteMatcher::Multicast => {
                o.insert("remote".into(), json!("multicast"));
            }
            RemoteMatcher::Broadcast => {
                o.insert("remote".into(), json!("broadcast"));
            }
            RemoteMatcher::DnsServers => {
                o.insert("remote".into(), json!("dns-servers"));
            }
            RemoteMatcher::Domains(d) => {
                o.insert("remote-domains".into(), json!(d));
            }
            RemoteMatcher::Hosts(h) => {
                o.insert("remote-hosts".into(), json!(h));
            }
            RemoteMatcher::Addresses(a) => {
                o.insert(
                    "remote-addresses".into(),
                    json!(
                        a.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
        }
        o.insert(
            "action".into(),
            json!(match r.action {
                Action::Allow => "allow",
                Action::Deny => "deny",
                Action::Ask => "ask",
            }),
        );
        if r.priority == Priority::High {
            o.insert("priority".into(), json!("high"));
        }
        if !r.enabled {
            o.insert("disabled".into(), json!(true));
        }
        if r.ports != PortRange::ANY {
            let p = if r.ports.first == r.ports.last {
                r.ports.first.to_string()
            } else {
                format!("{}-{}", r.ports.first, r.ports.last)
            };
            o.insert("ports".into(), json!(p));
        }
        if let Some(p) = r.protocol {
            o.insert("protocol".into(), json!(p.to_string()));
        }
        if !notes.is_empty() {
            o.insert("notes".into(), json!(notes));
        }
        // The format has no "both directions": write one rule per direction.
        let dirs: &[&str] = match r.direction {
            DirectionMatch::Outgoing => &["outgoing"],
            DirectionMatch::Incoming => &["incoming"],
            DirectionMatch::Both => &["outgoing", "incoming"],
        };
        for d in dirs {
            let mut o = o.clone();
            o.insert("direction".into(), json!(d));
            out.push(Value::Object(o));
        }
    }
    let doc = json!({ "name": name, "description": description, "rules": out });
    (
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
        warnings,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_published_example() {
        let f = parse(
            r#"{ "name": "LaunchBar Software Update",
                 "description": "This rule allows LaunchBar to check for updates.",
                 "rules": [ { "action": "allow", "process": "/Applications/LaunchBar.app/Contents/MacOS/LaunchBar",
                              "remote-hosts": "sw-update.obdev.at" } ] }"#,
        )
        .unwrap();
        assert_eq!(f.name, "LaunchBar Software Update");
        let (r, _) = &f.rules[0];
        assert_eq!(r.action, Action::Allow);
        assert_eq!(r.direction, DirectionMatch::Outgoing);
        assert_eq!(
            r.remote,
            RemoteMatcher::Hosts(vec!["sw-update.obdev.at".into()])
        );
        assert_eq!(
            r.process,
            ProcessMatcher::Key(ProcessKey::Path(
                "/Applications/LaunchBar.app/Contents/MacOS/LaunchBar".into()
            ))
        );
    }

    #[test]
    fn parses_blocklist_keys_and_details() {
        let f = parse(
            r#"{ "name": "x", "denied-remote-domains": ["facebook.com", "twitter.com"],
                 "denied-remote-addresses": ["10.0.0.0/8", "1.1.1.1-1.1.1.2"],
                 "rules": [
                   { "process": "identifier.TEAM123/com.example.app", "via": "/sbin/ping", "remote": "local-net",
                     "action": "deny", "ports": "100-200", "protocol": "udp", "priority": "high", "disabled": true, "direction": "incoming" },
                   { "process": "any", "remote": "bpf", "action": "deny" },
                   { "remote-addresses": "2001:db8::1, 192.168.0.0/16", "action": "allow", "protocol": 6, "ports": "443" } ] }"#,
        )
        .unwrap();
        assert_eq!(f.denied_domains.len(), 2);
        assert_eq!(
            f.denied_networks.len(),
            3,
            "an unaligned two-address range is two /32s"
        );
        assert_eq!(f.rules.len(), 2);
        assert_eq!(f.warnings.len(), 1, "bpf is reported: {:?}", f.warnings);
        let (r, _) = &f.rules[0];
        assert_eq!(
            r.process,
            ProcessMatcher::Key(ProcessKey::Code(CodeId {
                team: Some("TEAM123".into()),
                signing_id: "com.example.app".into()
            }))
        );
        assert_eq!(r.via, Some(ProcessKey::Path("/sbin/ping".into())));
        assert_eq!(
            (r.ports, r.protocol, r.priority, r.enabled, r.direction),
            (
                PortRange {
                    first: 100,
                    last: 200
                },
                Some(17),
                Priority::High,
                false,
                DirectionMatch::Incoming
            )
        );
        assert_eq!(f.rules[1].0.action, Action::Allow);
        assert_eq!(f.rules[1].0.ports, PortRange::single(443));
        assert_eq!(f.rules[0].0.action, Action::Deny);
    }

    #[test]
    fn export_then_import_round_trips() {
        let mut both = Rule::new(
            1,
            Action::Deny,
            RemoteMatcher::Domains(vec!["example.com".into()]),
        );
        both.direction = DirectionMatch::Both;
        both.ports = PortRange {
            first: 1,
            last: 1024,
        };
        both.protocol = Some(protocol::TCP);
        let mut app = Rule::new(
            2,
            Action::Allow,
            RemoteMatcher::Addresses(vec!["10.0.0.0/8".parse().unwrap()]),
        );
        app.process = ProcessMatcher::Key(ProcessKey::Code(CodeId {
            team: Some("T".into()),
            signing_id: "com.x".into(),
        }));
        let (text, warnings) = export(
            "n",
            "d",
            &[(both, "note".into()), (app.clone(), String::new())],
        );
        assert!(warnings.is_empty());
        let back = parse(&text).unwrap();
        assert_eq!(back.rules.len(), 3, "the bidirectional rule becomes two");
        assert_eq!(back.rules[0].1, "note");
        let mut app_back = back.rules[2].0.clone();
        app_back.id = app.id;
        assert_eq!(app_back, app);
    }

    #[test]
    fn rejects_non_objects() {
        assert!(parse("[]").is_err());
        assert!(parse("{").is_err());
    }
}
