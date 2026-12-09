# Feature parity

Status values: `todo`, `in-progress`, `done`, `n/a`. A row is `done` only with a linked test.

Scope is macOS only and personal use (ADR 011, 012), so the Linux column is `n/a: out of scope` throughout.

## 3.1 Interception and identity

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.1.1 | Outgoing TCP per process, IPv4 + IPv6 | todo | n/a: out of scope | — |
| 3.1.2 | Outgoing UDP per process, IPv4 + IPv6 | todo | n/a: out of scope | — |
| 3.1.3 | Incoming TCP per process, IPv4 + IPv6 | todo | n/a: out of scope | — |
| 3.1.4 | Incoming UDP per process, IPv4 + IPv6 | todo | n/a: out of scope | — |
| 3.1.5 | Code-signature identity (team ID + signing ID) | todo | n/a: out of scope | — |
| 3.1.6 | Executable path fallback | todo | n/a: out of scope | — |
| 3.1.7 | Path + SHA-256 identity | n/a: Linux-specific identity | n/a: out of scope | — |
| 3.1.8 | Package identity (dpkg/rpm) | n/a: Linux-specific identity | n/a: out of scope | — |
| 3.1.9 | All-system-processes group | todo | n/a: out of scope | — |
| 3.1.10 | User-defined application groups | todo | n/a: out of scope | — |
| 3.1.11 | Simulator group | todo | n/a: out of scope | — |
| 3.1.12 | Hostname from DNS observation | todo | n/a: out of scope | — |
| 3.1.13 | Hostname from extension | todo | n/a: out of scope | — |

## 3.2 Alerts and modes

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.2.1 | Alert for unmatched connections | todo | n/a: out of scope | — |
| 3.2.2 | Process scope: process or group | todo | n/a: out of scope | — |
| 3.2.3 | Destination scope: host, domain, any, port, protocol | todo | n/a: out of scope | — |
| 3.2.4 | Duration: once, until quit, until restart, N minutes, forever | todo | n/a: out of scope | — |
| 3.2.5 | Pending-connection handling | todo | n/a: out of scope | — |
| 3.2.6 | Silent Mode: allow unmatched | todo | n/a: out of scope | — |
| 3.2.7 | Silent Mode: deny unmatched | todo | n/a: out of scope | — |
| 3.2.8 | Review queue | todo | n/a: out of scope | — |
| 3.2.9 | Sound alerts per connection or rule | todo | n/a: out of scope | — |
| 3.2.10 | Built-in tones, some scaling with data volume | todo | n/a: out of scope | — |

## 3.3 Rules

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.3.1 | Match process/group and direction | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.2 | Match host, domain, IP/CIDR | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.3 | Match port, port range, protocol | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.4 | Via pairs, owner and ask action (interop) | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.5 | Documented, tested precedence | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.6 | Bidirectional rules | in-progress: engine done, not yet wired to interception | n/a: out of scope | `crates/hush-core/tests/precedence.rs`, `tests/properties.rs` |
| 3.3.7 | Local rule groups with one-click toggle | todo | n/a: out of scope | — |
| 3.3.8 | Remote rule-group subscriptions | todo | n/a: out of scope | — |
| 3.3.9 | .lsrules import | todo | n/a: out of scope | — |
| 3.3.10 | .lsrules export | todo | n/a: out of scope | — |
| 3.3.11 | Profiles | todo | n/a: out of scope | — |
| 3.3.12 | Automatic profile switching | todo | n/a: out of scope | — |
| 3.3.13 | Tidy-up: invalid, redundant, shadowed, unused | todo | n/a: out of scope | — |
| 3.3.14 | Tidy-up: merge suggestions | todo | n/a: out of scope | — |
| 3.3.15 | Quick filters | todo | n/a: out of scope | — |
| 3.3.16 | Per-rule hit count and last hit | todo | n/a: out of scope | — |

## 3.4 Network Monitor

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.4.1 | Offline world map | todo | n/a: out of scope | — |
| 3.4.2 | Connection details: volume, location, port, protocol | todo | n/a: out of scope | — |
| 3.4.3 | Real-time activity with one-click allow/deny | todo | n/a: out of scope | — |
| 3.4.4 | Rule inspector | todo | n/a: out of scope | — |
| 3.4.5 | Live connection log | todo | n/a: out of scope | — |
| 3.4.6 | Grouping by app, domain, country | todo | n/a: out of scope | — |
| 3.4.7 | 12-month traffic chart with zoom and range | todo | n/a: out of scope | — |
| 3.4.8 | Token search | todo | n/a: out of scope | — |

## 3.5 Control Center

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.5.1 | Silent Mode and profile toggles | todo | n/a: out of scope | — |
| 3.5.2 | Recent activity including denied | todo | n/a: out of scope | — |
| 3.5.3 | Insights: denied, traffic, DNS | todo | n/a: out of scope | — |
| 3.5.4 | Scrubbable graph | todo | n/a: out of scope | — |
| 3.5.5 | Temporary allow/deny | todo | n/a: out of scope | — |
| 3.5.6 | Customizable, resizable widgets | todo | n/a: out of scope | — |
| 3.5.7 | Detachable always-on-top window | todo | n/a: out of scope | — |

## 3.6 Blocklists

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.6.1 | Curated catalog with recorded licenses | todo | n/a: out of scope | — |
| 3.6.2 | Hosts format | todo | n/a: out of scope | — |
| 3.6.3 | Domain-list format | todo | n/a: out of scope | — |
| 3.6.4 | IP/CIDR format | todo | n/a: out of scope | — |
| 3.6.5 | Hourly, daily, weekly updates | todo | n/a: out of scope | — |
| 3.6.6 | ETag / If-Modified-Since | todo | n/a: out of scope | — |
| 3.6.7 | Integrity check and atomic swap | todo | n/a: out of scope | — |
| 3.6.8 | Custom lists: local, self-hosted, import | todo | n/a: out of scope | — |

## 3.7 DNS encryption

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.7.1 | DoH | todo | n/a: out of scope | — |
| 3.7.2 | DoT | todo | n/a: out of scope | — |
| 3.7.3 | DoQ | todo | n/a: out of scope | — |
| 3.7.4 | Resolver presets | todo | n/a: out of scope | — |
| 3.7.5 | Fallback resolver | todo | n/a: out of scope | — |
| 3.7.6 | Per-resolver metrics | todo | n/a: out of scope | — |
| 3.7.7 | Searchable lookup log linked to processes | todo | n/a: out of scope | — |
| 3.7.8 | System DNS integration | todo | n/a: out of scope | — |

## 3.8 CLI

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.8.1 | Read and change settings | todo | n/a: out of scope | — |
| 3.8.2 | Export and import rules and groups | todo | n/a: out of scope | — |
| 3.8.3 | List and answer pending alerts | todo | n/a: out of scope | — |
| 3.8.4 | Stream events as JSON lines | todo | n/a: out of scope | — |
| 3.8.5 | Silent Mode and profile switching | todo | n/a: out of scope | — |

## 3.9 Product

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.9.1 | License keys | n/a: personal use (ADR 012) | n/a: out of scope | — |
| 3.9.2 | Trial | n/a: personal use (ADR 012) | n/a: out of scope | — |
| 3.9.3 | Demo mode | n/a: personal use (ADR 012) | n/a: out of scope | — |
| 3.9.4 | Settings backup and restore | todo | n/a: out of scope | — |
| 3.9.5 | Auto-update design (document only) | n/a: personal use (ADR 012) | n/a: out of scope | — |
| 3.9.6 | Install on owner's Mac (signed .app + extension) | todo | n/a: out of scope | — |

## 3.10 Deferred

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.10.1 | Research Assistant trait and IPC message only | todo | n/a: out of scope | — |
