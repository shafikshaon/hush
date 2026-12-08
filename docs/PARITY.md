# Feature parity

Status values: `todo`, `in-progress`, `done`, `n/a`. A row is `done` only with a linked test.

macOS rows come first. Known Linux risk: always-on-top windows are unsupported on Wayland (DESIGN.md, decision 8).

## 3.1 Interception and identity

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.1.1 | Outgoing TCP per process, IPv4 + IPv6 | todo | todo | — |
| 3.1.2 | Outgoing UDP per process, IPv4 + IPv6 | todo | todo | — |
| 3.1.3 | Incoming TCP per process, IPv4 + IPv6 | todo | todo | — |
| 3.1.4 | Incoming UDP per process, IPv4 + IPv6 | todo | todo | — |
| 3.1.5 | Code-signature identity (team ID + signing ID) | todo | n/a: macOS-only concept | — |
| 3.1.6 | Executable path fallback | todo | n/a: macOS-only concept | — |
| 3.1.7 | Path + SHA-256 identity | n/a: Linux-specific identity | todo | — |
| 3.1.8 | Package identity (dpkg/rpm) | n/a: Linux-specific identity | todo | — |
| 3.1.9 | All-system-processes group | todo | todo | — |
| 3.1.10 | User-defined application groups | todo | todo | — |
| 3.1.11 | Simulator group | todo | n/a: macOS-only concept | — |
| 3.1.12 | Hostname from DNS observation | todo | todo | — |
| 3.1.13 | Hostname from extension | todo | n/a: macOS-only concept | — |

## 3.2 Alerts and modes

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.2.1 | Alert for unmatched connections | todo | todo | — |
| 3.2.2 | Process scope: process or group | todo | todo | — |
| 3.2.3 | Destination scope: host, domain, any, port, protocol | todo | todo | — |
| 3.2.4 | Duration: once, until quit, until restart, N minutes, forever | todo | todo | — |
| 3.2.5 | Pending-connection handling | todo | todo | — |
| 3.2.6 | Silent Mode: allow unmatched | todo | todo | — |
| 3.2.7 | Silent Mode: deny unmatched | todo | todo | — |
| 3.2.8 | Review queue | todo | todo | — |
| 3.2.9 | Sound alerts per connection or rule | todo | todo | — |
| 3.2.10 | Built-in tones, some scaling with data volume | todo | todo | — |

## 3.3 Rules

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.3.1 | Match process/group and direction | todo | todo | — |
| 3.3.2 | Match host, domain, IP/CIDR | todo | todo | — |
| 3.3.3 | Match port, port range, protocol | todo | todo | — |
| 3.3.4 | Via pairs, owner and ask action (interop) | todo | todo | — |
| 3.3.5 | Documented, tested precedence | todo | todo | — |
| 3.3.6 | Bidirectional rules | todo | todo | — |
| 3.3.7 | Local rule groups with one-click toggle | todo | todo | — |
| 3.3.8 | Remote rule-group subscriptions | todo | todo | — |
| 3.3.9 | .lsrules import | todo | todo | — |
| 3.3.10 | .lsrules export | todo | todo | — |
| 3.3.11 | Profiles | todo | todo | — |
| 3.3.12 | Automatic profile switching | todo | todo | — |
| 3.3.13 | Tidy-up: invalid, redundant, shadowed, unused | todo | todo | — |
| 3.3.14 | Tidy-up: merge suggestions | todo | todo | — |
| 3.3.15 | Quick filters | todo | todo | — |
| 3.3.16 | Per-rule hit count and last hit | todo | todo | — |

## 3.4 Network Monitor

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.4.1 | Offline world map | todo | todo | — |
| 3.4.2 | Connection details: volume, location, port, protocol | todo | todo | — |
| 3.4.3 | Real-time activity with one-click allow/deny | todo | todo | — |
| 3.4.4 | Rule inspector | todo | todo | — |
| 3.4.5 | Live connection log | todo | todo | — |
| 3.4.6 | Grouping by app, domain, country | todo | todo | — |
| 3.4.7 | 12-month traffic chart with zoom and range | todo | todo | — |
| 3.4.8 | Token search | todo | todo | — |

## 3.5 Control Center

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.5.1 | Silent Mode and profile toggles | todo | todo | — |
| 3.5.2 | Recent activity including denied | todo | todo | — |
| 3.5.3 | Insights: denied, traffic, DNS | todo | todo | — |
| 3.5.4 | Scrubbable graph | todo | todo | — |
| 3.5.5 | Temporary allow/deny | todo | todo | — |
| 3.5.6 | Customizable, resizable widgets | todo | todo | — |
| 3.5.7 | Detachable always-on-top window | todo | todo | — |

## 3.6 Blocklists

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.6.1 | Curated catalog with recorded licenses | todo | todo | — |
| 3.6.2 | Hosts format | todo | todo | — |
| 3.6.3 | Domain-list format | todo | todo | — |
| 3.6.4 | IP/CIDR format | todo | todo | — |
| 3.6.5 | Hourly, daily, weekly updates | todo | todo | — |
| 3.6.6 | ETag / If-Modified-Since | todo | todo | — |
| 3.6.7 | Integrity check and atomic swap | todo | todo | — |
| 3.6.8 | Custom lists: local, self-hosted, import | todo | todo | — |

## 3.7 DNS encryption

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.7.1 | DoH | todo | todo | — |
| 3.7.2 | DoT | todo | todo | — |
| 3.7.3 | DoQ | todo | todo | — |
| 3.7.4 | Resolver presets | todo | todo | — |
| 3.7.5 | Fallback resolver | todo | todo | — |
| 3.7.6 | Per-resolver metrics | todo | todo | — |
| 3.7.7 | Searchable lookup log linked to processes | todo | todo | — |
| 3.7.8 | System DNS integration | todo | todo | — |

## 3.8 CLI

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.8.1 | Read and change settings | todo | todo | — |
| 3.8.2 | Export and import rules and groups | todo | todo | — |
| 3.8.3 | List and answer pending alerts | todo | todo | — |
| 3.8.4 | Stream events as JSON lines | todo | todo | — |
| 3.8.5 | Silent Mode and profile switching | todo | todo | — |

## 3.9 Product

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.9.1 | License keys | todo | todo | — |
| 3.9.2 | Trial | todo | todo | — |
| 3.9.3 | Demo mode | todo | todo | — |
| 3.9.4 | Settings backup and restore | todo | todo | — |
| 3.9.5 | Auto-update design (document only) | done | done | Document: DESIGN.md section 16 |
| 3.9.6 | Packaging | todo | todo | — |

## 3.10 Deferred

| ID | Feature | macOS | Linux | Test |
|---|---|---|---|---|
| 3.10.1 | Research Assistant trait and IPC message only | todo | todo | — |
