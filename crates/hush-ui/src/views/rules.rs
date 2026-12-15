//! Rules: list, quick filters, groups, editor, import/export, tidy-up.

use dioxus::prelude::*;
use hush_core::tidy::{Finding, FindingKind};
use hush_core::{
    Action, CodeId, DirectionMatch, GroupId, GroupSource, Lifetime, OwnerMatch, PortRange, Priority, ProcessKey, ProcessMatcher, ProfileId,
    RemoteMatcher, Rule, RuleGroupId, RuleGroupInfo, RuleMeta, RuleOrigin, RuleRecord, Tone, UpdateInterval,
};
use hush_ipc::{AppGroupInfo, Request, Response};

use super::use_store;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Quick filters above the list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Quick {
    /// Everything.
    All,
    /// Edited in the last 7 days.
    Modified,
    /// Matched in the last 7 days.
    Used,
    /// Never matched.
    Unused,
    /// Deny rules.
    Deny,
}

/// Whether a rule passes a quick filter.
pub fn quick_matches(q: Quick, r: &RuleRecord, now: u64) -> bool {
    let week = 7 * 86_400;
    match q {
        Quick::All => true,
        Quick::Modified => now.saturating_sub(r.meta.modified) <= week,
        Quick::Used => r.meta.last_hit.is_some_and(|t| now.saturating_sub(t) <= week),
        Quick::Unused => r.meta.hit_count == 0,
        Quick::Deny => r.rule.action == Action::Deny,
    }
}

/// One-line description of who a rule applies to.
pub fn describe_process(p: &ProcessMatcher, groups: &[AppGroupInfo]) -> String {
    match p {
        ProcessMatcher::Any => "Any process".into(),
        ProcessMatcher::Group(g) => groups.iter().find(|x| x.group.id == *g).map_or_else(|| format!("Group {}", g.0), |x| x.name.clone()),
        ProcessMatcher::Key(ProcessKey::Path(p)) => p.rsplit('/').next().unwrap_or(p).to_owned(),
        ProcessMatcher::Key(ProcessKey::Code(c)) => c.signing_id.to_string(),
    }
}

/// One-line description of a rule's remote end.
pub fn describe_remote(r: &RemoteMatcher) -> String {
    match r {
        RemoteMatcher::Any => "anywhere".into(),
        RemoteMatcher::LocalNetwork => "local network".into(),
        RemoteMatcher::Bonjour => "Bonjour".into(),
        RemoteMatcher::Multicast => "multicast".into(),
        RemoteMatcher::Broadcast => "broadcast".into(),
        RemoteMatcher::DnsServers => "DNS servers".into(),
        RemoteMatcher::Domains(d) => format!("domain {}", d.join(", ")),
        RemoteMatcher::Hosts(h) => h.join(", "),
        RemoteMatcher::Addresses(a) => a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
    }
}

#[derive(Clone, Default, PartialEq)]
struct Lists {
    rules: Vec<RuleRecord>,
    groups: Vec<RuleGroupInfo>,
    app_groups: Vec<AppGroupInfo>,
    profiles: Vec<hush_core::Profile>,
}

#[component]
pub fn Rules() -> Element {
    let menu = super::menu::use_menu();
    let s = use_store();
    let mut quick = use_signal(|| Quick::All);
    let mut filter = use_signal(|| super::take_prefill(super::Page::Rules).unwrap_or_default());
    let mut group_filter = use_signal(|| None::<RuleGroupId>);
    let mut editing = use_signal(|| None::<RuleRecord>);
    let mut findings = use_signal(|| None::<Vec<Finding>>);
    let mut note = use_signal(|| None::<String>);
    let mut sub_url = use_signal(String::new);
    let version = s.data().rules_version;
    let lists = {
        let s = s.clone();
        use_resource(move || {
            let s = s.clone();
            async move {
                let _ = version;
                let mut l = Lists::default();
                if let Response::Rules(r) = s.call(Request::ListRules).await {
                    l.rules = r;
                }
                if let Response::RuleGroups(g) = s.call(Request::ListRuleGroups).await {
                    l.groups = g;
                }
                if let Response::AppGroups(g) = s.call(Request::ListAppGroups).await {
                    l.app_groups = g;
                }
                if let Response::Profiles(p) = s.call(Request::ListProfiles).await {
                    l.profiles = p;
                }
                l
            }
        })
    };
    let l = lists.read().clone().unwrap_or_default();
    let t = now();
    let needle = filter().to_lowercase();
    let shown: Vec<RuleRecord> = l
        .rules
        .iter()
        .filter(|r| quick_matches(quick(), r, t))
        .filter(|r| group_filter().is_none_or(|g| r.rule.group == Some(g)))
        .filter(|r| {
            needle.is_empty()
                || describe_process(&r.rule.process, &l.app_groups).to_lowercase().contains(&needle)
                || describe_remote(&r.rule.remote).to_lowercase().contains(&needle)
                || r.meta.notes.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect();

    let call = {
        let s = s.clone();
        move |req: Request| {
            let s = s.clone();
            spawn(async move {
                if let Response::Error(e) = s.call(req).await {
                    note.set(Some(e));
                }
            });
        }
    };

    rsx! {
        div { class: "row",
            h1 { class: "grow", "Rules" }
            if let Some(label) = s.data().status.as_ref().and_then(|st| st.undo.clone()) {
                button { class: "btn", title: "Reverts the last rule change", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move {
                    match s.call(Request::Undo).await { Response::Text(t) => menu.toast(t), Response::Error(e) => menu.toast(e), _ => {} }
                }); } }, "Undo: {label}" }
            }
            button { class: "btn", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move { if let Response::Findings(f) = s.call(Request::TidyUp).await { findings.set(Some(f)); } }); } }, "Tidy up…" }
            button { class: "btn", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move { import_file(&s, note).await; }); } }, "Import…" }
            button { class: "btn", onclick: { let s = s.clone(); move |_| { let s = s.clone(); spawn(async move { export_file(&s, group_filter(), note).await; }); } }, "Export…" }
            button { class: "btn primary", onclick: move |_| editing.set(Some(RuleRecord { rule: Rule::new(0, Action::Deny, RemoteMatcher::Any), meta: RuleMeta::new(RuleOrigin::User, now()) })), "New rule" }
        }
        if let Some(n) = note() { div { class: "banner", onclick: move |_| note.set(None), "{n}" } }
        div { class: "rules-layout",
            div { class: "rule-groups",
                div { class: if group_filter().is_none() { "nav active" } else { "nav" }, onclick: move |_| group_filter.set(None), "All rules" }
                for g in l.groups.clone() {
                    div { key: "{g.id.0}", class: if group_filter() == Some(g.id) { "nav active" } else { "nav" },
                        onclick: move |_| group_filter.set(Some(g.id)),
                        input { r#type: "checkbox", checked: g.enabled,
                            onclick: |e| e.stop_propagation(),
                            onchange: { let call = call.clone(); let g = g.clone(); move |e: FormEvent| { let mut g = g.clone(); g.enabled = e.checked(); call(Request::PutRuleGroup(g)); } } }
                        span { class: "grow ellipsis", "{g.name}" }
                        if matches!(g.source, GroupSource::Subscription { .. }) { span { class: "small muted", "⟳" } }
                    }
                }
                div { class: "small muted", style: "margin-top:12px", "Subscribe to a rule group (.lsrules over HTTPS)" }
                input { r#type: "text", placeholder: "https://…", value: "{sub_url}", oninput: move |e| sub_url.set(e.value()) }
                button { class: "btn", onclick: { let call = call.clone(); move |_| {
                    let url = sub_url();
                    if !url.is_empty() {
                        call(Request::PutRuleGroup(RuleGroupInfo { id: RuleGroupId(0), name: url.rsplit('/').next().unwrap_or(&url).trim_end_matches(".lsrules").to_owned(), description: String::new(), enabled: true,
                            source: GroupSource::Subscription { url, interval: UpdateInterval::Daily, last_update: None, etag: None, error: None } }));
                        sub_url.set(String::new());
                    }
                } }, "Subscribe" }
                if let Some(g) = group_filter().and_then(|id| l.groups.iter().find(|g| g.id == id).cloned()) {
                    div { class: "card small", style: "margin-top:12px",
                        b { "{g.name}" }
                        if !g.description.is_empty() { div { class: "muted", "{g.description}" } }
                        if let GroupSource::Subscription { url, last_update, error, .. } = &g.source {
                            div { class: "muted ellipsis", "{url}" }
                            div { class: "muted", {last_update.map(|t| format!("Updated {}", hush_core::time::format_utc(t))).unwrap_or_else(|| "Not downloaded yet".into())} }
                            if let Some(e) = error { div { class: "v-denied", "{e}" } }
                            button { class: "btn", onclick: { let call = call.clone(); move |_| call(Request::RefreshRuleGroup(g.id)) }, "Update now" }
                        }
                        button { class: "btn deny", onclick: { let call = call.clone(); move |_| { call(Request::DeleteRuleGroup(g.id)); group_filter.set(None); } }, "Delete group" }
                    }
                }
            }
            div { class: "grow",
                div { class: "row toolbar",
                    for (q, label) in [(Quick::All, "All"), (Quick::Modified, "Recently modified"), (Quick::Used, "Recently used"), (Quick::Unused, "Unused"), (Quick::Deny, "Deny rules")] {
                        button { class: if quick() == q { "btn primary" } else { "btn" }, onclick: move |_| quick.set(q), "{label}" }
                    }
                    input { r#type: "search", class: "grow", placeholder: "Filter rules", value: "{filter}", oninput: move |e| filter.set(e.value()) }
                }
                if let Some(f) = findings() {
                    Findings { findings: f, rules: l.rules.clone(), on_close: move |_| findings.set(None), on_delete: { let call = call.clone(); move |ids: Vec<hush_core::RuleId>| call(Request::DeleteRules(ids)) } }
                }
                table {
                    thead { tr { th { "" } th { "Action" } th { "Process" } th { "Server" } th { "Port" } th { "Dir" } th { "Hits" } th { "Last used" } } }
                    tbody {
                        for r in shown {
                            tr { key: "{r.rule.id.0}", "data-menu": "1", onclick: { let r = r.clone(); move |_| editing.set(Some(r.clone())) },
                                oncontextmenu: {
                                    let s = s.clone();
                                    let r = r.clone();
                                    let text = format!("{:?} {} → {}", r.rule.action, describe_process(&r.rule.process, &l.app_groups), describe_remote(&r.rule.remote));
                                    move |e: MouseEvent| menu.show(&e, rule_menu(&s, menu, &r, text.clone(), editing))
                                },
                                td { input { r#type: "checkbox", checked: r.rule.enabled, onclick: |e| e.stop_propagation(),
                                    onchange: { let call = call.clone(); let r = r.clone(); move |e: FormEvent| { let mut r = r.clone(); r.rule.enabled = e.checked(); call(Request::PutRule(Box::new(r))); } } } }
                                td { class: if r.rule.action == Action::Deny { "v-denied" } else if r.rule.action == Action::Allow { "v-allowed" } else { "v-pending" },
                                    {format!("{:?}{}", r.rule.action, if r.rule.priority == Priority::High { " !" } else { "" })} }
                                td { {describe_process(&r.rule.process, &l.app_groups)} }
                                td { title: "{r.meta.notes}", {describe_remote(&r.rule.remote)} }
                                td { {if r.rule.ports == PortRange::ANY { "any".into() } else if r.rule.ports.first == r.rule.ports.last { r.rule.ports.first.to_string() } else { format!("{}-{}", r.rule.ports.first, r.rule.ports.last) }} }
                                td { {match r.rule.direction { DirectionMatch::Outgoing => "out", DirectionMatch::Incoming => "in", DirectionMatch::Both => "both" }} }
                                td { "{r.meta.hit_count}" }
                                td { class: "muted", {r.meta.last_hit.map(hush_core::time::format_utc).unwrap_or_else(|| "never".into())} }
                            }
                        }
                    }
                }
            }
        }
        if let Some(r) = editing() {
            Editor { rule: r, groups: l.groups.clone(), app_groups: l.app_groups.clone(), profiles: l.profiles.clone(),
                on_close: move |_| editing.set(None),
                on_save: { let call = call.clone(); move |r: RuleRecord| { call(Request::PutRule(Box::new(r))); editing.set(None); } },
                on_delete: { let call = call.clone(); move |id| { call(Request::DeleteRules(vec![id])); editing.set(None); } } }
        }
    }
}

fn rule_menu(
    s: &crate::store::Store,
    menu: super::menu::Menu,
    r: &RuleRecord,
    text: String,
    editing: Signal<Option<RuleRecord>>,
) -> Vec<super::menu::Entry> {
    use super::menu::Entry;
    let mut v = Vec::new();
    v.push(Entry::item("Edit…", {
        let r = r.clone();
        move || super::menu::set(editing, Some(r.clone()))
    }));
    let mut toggled = r.clone();
    toggled.rule.enabled = !r.rule.enabled;
    v.push(Entry::item(if r.rule.enabled { "Turn off" } else { "Turn on" }, {
        let s = s.clone();
        let done = if toggled.rule.enabled { "Rule turned on" } else { "Rule turned off" };
        move || menu.call(&s, Request::PutRule(Box::new(toggled.clone())), done)
    }));
    let mut copy = r.clone();
    copy.rule.id = hush_core::RuleId(0);
    copy.meta = RuleMeta { notes: r.meta.notes.clone(), ..RuleMeta::new(RuleOrigin::User, now()) };
    v.push(Entry::item("Duplicate…", move || super::menu::set(editing, Some(copy.clone()))));
    let mut flipped = r.clone();
    if matches!(r.rule.action, Action::Allow | Action::Deny) {
        flipped.rule.action = if r.rule.action == Action::Allow { Action::Deny } else { Action::Allow };
        let label = if flipped.rule.action == Action::Deny { "Change to Deny" } else { "Change to Allow" };
        let s = s.clone();
        v.push(Entry::item(label, move || menu.call(&s, Request::PutRule(Box::new(flipped.clone())), "Rule changed")));
    }
    v.push(Entry::Sep);
    v.push(Entry::item("Copy description", move || menu.copy(&text)));
    v.push(Entry::Sep);
    let id = r.rule.id;
    let s = s.clone();
    v.push(Entry::danger("Delete rule", move || menu.call(&s, Request::DeleteRules(vec![id]), "Rule deleted")));
    v
}

#[component]
fn Findings(
    findings: Vec<Finding>,
    rules: Vec<RuleRecord>,
    on_close: EventHandler<()>,
    on_delete: EventHandler<Vec<hush_core::RuleId>>,
) -> Element {
    rsx! {
        div { class: "card",
            div { class: "row", b { class: "grow", "Tidy-up" } button { class: "btn", onclick: move |_| on_close.call(()), "Close" } }
            if findings.is_empty() { div { class: "muted", "No problems found." } }
            for f in findings {
                div { class: "row small",
                    span { class: match f.kind { FindingKind::Invalid | FindingKind::Shadowed => "v-denied", FindingKind::Merge => "muted", _ => "v-pending" }, {format!("{:?}", f.kind)} }
                    span { class: "grow", {format!("Rule {}: {}", f.rules.iter().map(|r| r.0.to_string()).collect::<Vec<_>>().join(", "), f.message)} }
                    if matches!(f.kind, FindingKind::Redundant | FindingKind::Shadowed | FindingKind::Unused | FindingKind::Invalid) {
                        button { class: "btn", onclick: { let id = f.rules[0]; move |_| on_delete.call(vec![id]) }, "Delete" }
                    }
                    if f.kind == FindingKind::Merge && f.rules.iter().all(|id| rules.iter().any(|r| r.rule.id == *id)) {
                        span { class: "muted", "Edit one rule to list all servers, then delete the others." }
                    }
                }
            }
        }
    }
}

fn process_text(p: &ProcessMatcher) -> String {
    match p {
        ProcessMatcher::Key(ProcessKey::Path(p)) => p.to_string(),
        ProcessMatcher::Key(ProcessKey::Code(CodeId { team, signing_id })) => {
            format!("{}/{}", team.as_deref().unwrap_or("apple"), signing_id)
        }
        _ => String::new(),
    }
}

fn parse_process(kind: &str, text: &str, group: u32) -> ProcessMatcher {
    match kind {
        "group" => ProcessMatcher::Group(GroupId(group)),
        "path" => ProcessMatcher::Key(ProcessKey::Path(text.trim().into())),
        "code" => {
            let (team, id) = text.trim().split_once('/').unwrap_or(("apple", text.trim()));
            ProcessMatcher::Key(ProcessKey::Code(CodeId { team: (team != "apple").then(|| team.into()), signing_id: id.into() }))
        }
        _ => ProcessMatcher::Any,
    }
}

fn remote_kind(r: &RemoteMatcher) -> &'static str {
    match r {
        RemoteMatcher::Any => "any",
        RemoteMatcher::LocalNetwork => "local",
        RemoteMatcher::Bonjour => "bonjour",
        RemoteMatcher::Multicast => "multicast",
        RemoteMatcher::Broadcast => "broadcast",
        RemoteMatcher::DnsServers => "dns",
        RemoteMatcher::Domains(_) => "domains",
        RemoteMatcher::Hosts(_) => "hosts",
        RemoteMatcher::Addresses(_) => "addresses",
    }
}

fn remote_values(r: &RemoteMatcher) -> String {
    match r {
        RemoteMatcher::Domains(v) | RemoteMatcher::Hosts(v) => v.join(", "),
        RemoteMatcher::Addresses(a) => a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        _ => String::new(),
    }
}

/// Builds a remote matcher from the editor's fields.
pub fn parse_remote(kind: &str, values: &str) -> Result<RemoteMatcher, String> {
    let items: Vec<String> = values.split([',', '\n', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    Ok(match kind {
        "local" => RemoteMatcher::LocalNetwork,
        "bonjour" => RemoteMatcher::Bonjour,
        "multicast" => RemoteMatcher::Multicast,
        "broadcast" => RemoteMatcher::Broadcast,
        "dns" => RemoteMatcher::DnsServers,
        "domains" => RemoteMatcher::Domains(items),
        "hosts" => RemoteMatcher::Hosts(items),
        "addresses" => {
            let mut w = Vec::new();
            let nets = hush_core::lsrules::parse_addresses(&serde_json::Value::String(items.join(",")), &mut w);
            if let Some(e) = w.first() {
                return Err(e.clone());
            }
            RemoteMatcher::Addresses(nets)
        }
        _ => RemoteMatcher::Any,
    })
}

/// Parses "any", "443" or "100-200".
pub fn parse_ports(s: &str) -> Result<PortRange, String> {
    let s = s.trim();
    if s.is_empty() || s == "any" {
        return Ok(PortRange::ANY);
    }
    let bad = || format!("ports must be \"any\", a number, or a range like 100-200 (got {s:?})");
    match s.split_once('-') {
        Some((a, b)) => Ok(PortRange { first: a.trim().parse().map_err(|_| bad())?, last: b.trim().parse().map_err(|_| bad())? }),
        None => s.parse().map(PortRange::single).map_err(|_| bad()),
    }
}

#[component]
fn Editor(
    rule: RuleRecord,
    groups: Vec<RuleGroupInfo>,
    app_groups: Vec<AppGroupInfo>,
    profiles: Vec<hush_core::Profile>,
    on_close: EventHandler<()>,
    on_save: EventHandler<RuleRecord>,
    on_delete: EventHandler<hush_core::RuleId>,
) -> Element {
    let r0 = rule.clone();
    let mut action = use_signal(|| r0.rule.action);
    let mut pkind = use_signal(|| match &r0.rule.process {
        ProcessMatcher::Any => "any",
        ProcessMatcher::Group(_) => "group",
        ProcessMatcher::Key(ProcessKey::Path(_)) => "path",
        ProcessMatcher::Key(ProcessKey::Code(_)) => "code",
    });
    let mut ptext = use_signal(|| process_text(&r0.rule.process));
    let mut pgroup =
        use_signal(|| if let ProcessMatcher::Group(g) = r0.rule.process { g.0 } else { app_groups.first().map_or(1, |g| g.group.id.0) });
    let mut via = use_signal(|| match &r0.rule.via {
        Some(ProcessKey::Path(p)) => p.to_string(),
        _ => String::new(),
    });
    let mut owner = use_signal(|| match r0.rule.owner {
        OwnerMatch::Any => "any".to_string(),
        OwnerMatch::System => "system".into(),
        OwnerMatch::User(u) => u.to_string(),
    });
    let mut direction = use_signal(|| r0.rule.direction);
    let mut rkind = use_signal(|| remote_kind(&r0.rule.remote));
    let mut rvalues = use_signal(|| remote_values(&r0.rule.remote));
    let mut ports = use_signal(|| {
        if r0.rule.ports == PortRange::ANY {
            "any".to_string()
        } else if r0.rule.ports.first == r0.rule.ports.last {
            r0.rule.ports.first.to_string()
        } else {
            format!("{}-{}", r0.rule.ports.first, r0.rule.ports.last)
        }
    });
    let mut proto = use_signal(|| r0.rule.protocol.map_or("any".to_string(), |p| p.to_string()));
    let mut priority = use_signal(|| r0.rule.priority == Priority::High);
    let mut group = use_signal(|| r0.rule.group.map(|g| g.0));
    let mut profile = use_signal(|| r0.rule.profile.map(|p| p.0));
    let mut sound = use_signal(|| r0.meta.sound);
    let mut notes = use_signal(|| r0.meta.notes.clone());
    let mut expiry_minutes = use_signal(|| match r0.meta.lifetime {
        Lifetime::Until(t) => (t.saturating_sub(now()) / 60).to_string(),
        _ => String::new(),
    });
    let mut error = use_signal(|| None::<String>);

    let id = rule.rule.id;
    let save = move |_| {
        let mut rec = rule.clone();
        let result: Result<(), String> = (|| {
            rec.rule.action = action();
            rec.rule.process = parse_process(pkind(), &ptext(), pgroup());
            rec.rule.via = (!via().trim().is_empty()).then(|| ProcessKey::Path(via().trim().into()));
            rec.rule.owner = match owner().as_str() {
                "any" => OwnerMatch::Any,
                "system" => OwnerMatch::System,
                u => OwnerMatch::User(u.parse().map_err(|_| "owner must be any, system or a user ID".to_string())?),
            };
            rec.rule.direction = direction();
            rec.rule.remote = parse_remote(rkind(), &rvalues())?;
            rec.rule.ports = parse_ports(&ports())?;
            rec.rule.protocol = match proto().as_str() {
                "any" => None,
                "tcp" => Some(6),
                "udp" => Some(17),
                "icmp" => Some(1),
                n => Some(n.parse().map_err(|_| "unknown protocol".to_string())?),
            };
            rec.rule.priority = if priority() { Priority::High } else { Priority::Regular };
            rec.rule.group = group().map(RuleGroupId);
            rec.rule.profile = profile().map(ProfileId);
            rec.meta.sound = sound();
            rec.meta.notes = notes();
            match expiry_minutes().trim() {
                "" => {
                    rec.rule.expires_at = None;
                    if matches!(rec.meta.lifetime, Lifetime::Until(_)) {
                        rec.meta.lifetime = Lifetime::Forever;
                    }
                }
                m => {
                    let m: u64 = m.parse().map_err(|_| "expiry must be a number of minutes".to_string())?;
                    let t = now() + m * 60;
                    rec.rule.expires_at = Some(t);
                    rec.meta.lifetime = Lifetime::Until(t);
                }
            }
            hush_core::engine::validate_rule(&rec.rule).map_err(|e| e.to_string())
        })();
        match result {
            Ok(()) => on_save.call(rec),
            Err(e) => error.set(Some(e)),
        }
    };
    rsx! {
        div { class: "modal-bg",
            div { class: "modal",
                h1 { if id.0 == 0 { "New rule" } else { {format!("Rule {}", id.0)} } }
                if let Some(e) = error() { div { class: "banner", "{e}" } }
                div { class: "form",
                    label { "Action" }
                    select { onchange: move |e| action.set(match e.value().as_str() { "allow" => Action::Allow, "ask" => Action::Ask, _ => Action::Deny }),
                        option { value: "deny", selected: action() == Action::Deny, "Deny" }
                        option { value: "allow", selected: action() == Action::Allow, "Allow" }
                        option { value: "ask", selected: action() == Action::Ask, "Ask" }
                    }
                    label { "Process" }
                    div { class: "row",
                        select { onchange: move |e| pkind.set(match e.value().as_str() { "group" => "group", "path" => "path", "code" => "code", _ => "any" }),
                            option { value: "any", selected: pkind() == "any", "Any process" }
                            option { value: "path", selected: pkind() == "path", "Executable path" }
                            option { value: "code", selected: pkind() == "code", "Code signature (TEAM/identifier)" }
                            option { value: "group", selected: pkind() == "group", "Application group" }
                        }
                        if pkind() == "group" {
                            select { onchange: move |e| pgroup.set(e.value().parse().unwrap_or(1)),
                                for g in app_groups.clone() { option { value: "{g.group.id.0}", selected: pgroup() == g.group.id.0, "{g.name}" } }
                            }
                        } else if pkind() != "any" {
                            input { r#type: "text", class: "grow", value: "{ptext}", oninput: move |e| ptext.set(e.value()) }
                        }
                    }
                    label { "Via helper (path, optional)" }
                    input { r#type: "text", value: "{via}", placeholder: "/sbin/ping", oninput: move |e| via.set(e.value()) }
                    label { "Owner" }
                    input { r#type: "text", value: "{owner}", placeholder: "any, system or a user ID", oninput: move |e| owner.set(e.value()) }
                    label { "Direction" }
                    select { onchange: move |e| direction.set(match e.value().as_str() { "in" => DirectionMatch::Incoming, "both" => DirectionMatch::Both, _ => DirectionMatch::Outgoing }),
                        option { value: "out", selected: direction() == DirectionMatch::Outgoing, "Outgoing" }
                        option { value: "in", selected: direction() == DirectionMatch::Incoming, "Incoming" }
                        option { value: "both", selected: direction() == DirectionMatch::Both, "Both" }
                    }
                    label { "Server" }
                    div { class: "row",
                        select { onchange: move |e| rkind.set(match e.value().as_str() { "local" => "local", "bonjour" => "bonjour", "multicast" => "multicast", "broadcast" => "broadcast", "dns" => "dns", "domains" => "domains", "hosts" => "hosts", "addresses" => "addresses", _ => "any" }),
                            for (v, l) in [("any", "Anywhere"), ("hosts", "Host names"), ("domains", "Domains (with subdomains)"), ("addresses", "Addresses / networks / ranges"), ("local", "Local network"), ("dns", "DNS servers"), ("broadcast", "Broadcast"), ("multicast", "Multicast"), ("bonjour", "Bonjour")] {
                                option { value: v, selected: rkind() == v, "{l}" }
                            }
                        }
                        if matches!(rkind(), "hosts" | "domains" | "addresses") {
                            input { r#type: "text", class: "grow", value: "{rvalues}", placeholder: "comma separated", oninput: move |e| rvalues.set(e.value()) }
                        }
                    }
                    label { "Ports" }
                    input { r#type: "text", value: "{ports}", oninput: move |e| ports.set(e.value()) }
                    label { "Protocol" }
                    input { r#type: "text", value: "{proto}", placeholder: "any, tcp, udp, icmp or a number", oninput: move |e| proto.set(e.value()) }
                    label { "High priority" }
                    input { r#type: "checkbox", checked: priority(), onchange: move |e| priority.set(e.checked()) }
                    label { "Rule group" }
                    select { onchange: move |e| group.set(e.value().parse().ok()),
                        option { value: "", selected: group().is_none(), "None" }
                        for g in groups.clone() { option { value: "{g.id.0}", selected: group() == Some(g.id.0), "{g.name}" } }
                    }
                    label { "Profile" }
                    select { onchange: move |e| profile.set(e.value().parse().ok()),
                        option { value: "", selected: profile().is_none(), "All profiles" }
                        for p in profiles.clone() { option { value: "{p.id.0}", selected: profile() == Some(p.id.0), "{p.name}" } }
                    }
                    label { "Sound" }
                    div { class: "row",
                        select { onchange: move |e| sound.set(Tone::ALL.into_iter().find(|t| format!("{t:?}") == e.value())),
                            option { value: "", selected: sound().is_none(), "None" }
                            for t in Tone::ALL { option { value: "{t:?}", selected: sound() == Some(t), {format!("{t:?}{}", if t.scales_with_volume() { " (scales with data)" } else { "" })} } }
                        }
                        if let Some(t) = sound() { button { class: "btn", onclick: move |_| crate::tones::play(t, 5_000_000), "Play" } }
                    }
                    label { "Expires in (minutes)" }
                    input { r#type: "text", value: "{expiry_minutes}", placeholder: "never", oninput: move |e| expiry_minutes.set(e.value()) }
                    label { "Notes" }
                    input { r#type: "text", value: "{notes}", oninput: move |e| notes.set(e.value()) }
                }
                div { class: "row", style: "margin-top:14px",
                    if id.0 != 0 { button { class: "btn deny", onclick: move |_| on_delete.call(id), "Delete" } }
                    span { class: "grow" }
                    button { class: "btn", onclick: move |_| on_close.call(()), "Cancel" }
                    button { class: "btn primary", onclick: save, "Save" }
                }
            }
        }
    }
}

async fn import_file(s: &crate::store::Store, mut note: Signal<Option<String>>) {
    let Some(file) = rfd::AsyncFileDialog::new().add_filter("Rule groups", &["lsrules", "json"]).pick_file().await else { return };
    let text = String::from_utf8_lossy(&file.read().await).into_owned();
    let name = file.file_name().trim_end_matches(".lsrules").trim_end_matches(".json").to_owned();
    match s.call(Request::ImportRules { name, json: text }).await {
        Response::RuleGroup(g) => note.set(Some(format!("Imported into rule group \"{}\".", g.name))),
        Response::Error(e) => note.set(Some(e)),
        _ => {}
    }
}

async fn export_file(s: &crate::store::Store, group: Option<RuleGroupId>, mut note: Signal<Option<String>>) {
    let Response::Text(text) = s.call(Request::ExportRules(group)).await else { return };
    let Some(file) = rfd::AsyncFileDialog::new().set_file_name("Hush rules.lsrules").save_file().await else { return };
    match file.write(text.as_bytes()).await {
        Ok(()) => note.set(Some("Exported.".into())),
        Err(e) => note.set(Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_parsers() {
        assert_eq!(parse_ports("any").unwrap(), PortRange::ANY);
        assert_eq!(parse_ports("443").unwrap(), PortRange::single(443));
        assert_eq!(parse_ports("1-1024").unwrap(), PortRange { first: 1, last: 1024 });
        assert!(parse_ports("http").is_err());
        assert_eq!(parse_remote("hosts", "a.test, b.test").unwrap(), RemoteMatcher::Hosts(vec!["a.test".into(), "b.test".into()]));
        assert!(matches!(parse_remote("addresses", "10.0.0.0/8, 1.1.1.1-1.1.1.2").unwrap(), RemoteMatcher::Addresses(v) if v.len() == 3));
        assert!(parse_remote("addresses", "nope").is_err());
        assert_eq!(
            parse_process("code", "T1/com.x", 0),
            ProcessMatcher::Key(ProcessKey::Code(CodeId { team: Some("T1".into()), signing_id: "com.x".into() }))
        );
        assert_eq!(
            parse_process("code", "apple/com.apple.Safari", 0),
            ProcessMatcher::Key(ProcessKey::Code(CodeId { team: None, signing_id: "com.apple.Safari".into() }))
        );
        assert_eq!(process_text(&parse_process("code", "T1/com.x", 0)), "T1/com.x");
    }

    #[test]
    fn quick_filters() {
        let mut r = RuleRecord { rule: Rule::new(1, Action::Deny, RemoteMatcher::Any), meta: RuleMeta::new(RuleOrigin::User, 0) };
        let now = 30 * 86_400;
        assert!(quick_matches(Quick::Deny, &r, now));
        assert!(quick_matches(Quick::Unused, &r, now));
        assert!(!quick_matches(Quick::Modified, &r, now));
        r.meta.hit_count = 3;
        r.meta.last_hit = Some(now - 60);
        assert!(quick_matches(Quick::Used, &r, now));
        assert!(!quick_matches(Quick::Unused, &r, now));
    }
}
