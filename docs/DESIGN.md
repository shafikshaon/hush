# Hush design

Status: built and running on macOS 27.2 (2026-12-10). **Scope: macOS only, personal use** (ADR 011, 012).

Statements are tagged:
- **[F]** Fact: checked against the linked source, the named SDK header (macOS 27.2 SDK), or measured on this Mac.
- **[A]** Assumption.

Untagged text is a design choice.

## 1. What Hush is

A per-application network monitor and firewall. It shows which app talks to which server and lets the user stop it. It is a privacy tool for legitimate software that phones home, not a defence against malware ([THREAT_MODEL.md](THREAT_MODEL.md)).

## 2. Architecture

```
 Hush.app (user, Rust + Dioxus)          hush CLI
   windows, alerts, menu bar panel           |
   installs extension, daemon, filter        |
              \______ Unix socket, CBOR ____/      /Library/Application Support/Hush/run/hushd.sock
                              |
                       hushd (root)                control plane: rules, SQLite, alerts,
                              |                    blocklists, subscriptions, profiles, geo
                 Unix socket in the app group      /private/var/root/Library/Group Containers/
                              |                    773VX9J2VD.xyz.shafik.hush/ext.sock
      system extension (root, sandboxed)           data plane
        Swift: NEFilterDataProvider, NEDNSProxyProvider (marshalling only)
        Rust staticlib: DataPlane (engine, pauses, DNS cache, SNI), identity, DNS resolver chain
```

| Crate | Role |
|---|---|
| hush-core | Model, rule engine, precedence, tidy-up, `.lsrules`, names, networks |
| hush-ipc | Protocol, codec, async client |
| hush-store | SQLite: configuration, logs, rollups, retention, backup |
| hush-daemon | State machine (`state.rs`), runtime, simulator, `hushd` |
| hush-platform-macos | DataPlane, SNI and DNS parsers, code signatures, macOS system calls |
| hush-extension | C ABI for the Swift shim |
| hush-dns | DoH (HTTP/2), DoT, DoQ, fallback, split-DNS routing, metrics |
| hush-blocklists | Parsers, conditional downloads, atomic saves, catalog |
| hush-geoip | MaxMind-format lookup (DB-IP City Lite) |
| hush-ui | Dioxus app, setup, Control Center, sounds, network watcher |
| hush-cli | `hush` |
| hush-plugin-api | Research assistant interface (deferred) |

The **data plane decides, the control plane remembers.** The daemon compiles a rule set and sends it to the extension, which builds its own engine and keeps deciding if the daemon dies.

## 3. macOS interception

Minimum macOS 15 **[F: NEFilterFlow.h]** (`remoteFlowEndpoint`; `sourceProcessAuditToken` needs 13).

| Need | Mechanism | Evidence |
|---|---|---|
| See flows | `NEFilterDataProvider`, `NEFilterSettings(rules: [], defaultAction: .filterData)` | **[F]** live: all non-loopback flows arrive |
| App and helper | `sourceAppAuditToken`, `sourceProcessAuditToken` | **[F]** [docs](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken) |
| Identity | `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)`; team trusted only with `anchor apple generic` | **[F]** works inside the sandboxed extension (S3) |
| Hold for alerts | `pause()` / `resumeFlow`; TCP indefinitely, UDP ≤ 10 s | **[F]** [docs](https://developer.apple.com/documentation/networkextension/nefilternewflowverdict/pause()); live |
| Host names | `remoteHostname`; else TLS SNI from the first 2 KB outbound (peek verdict); else DNS answers peeked on port 53 flows | **[F]** live sample of 257 flows: System 69, DNS 70, TLS 25, none 93 (mostly ICMP and local) |
| Bytes | `shouldReport` + `statisticsReportFrequency = .low`; `handle(report)` | **[F: NEFilterProvider.h]** |
| Loopback | Not filtered (OS default) | **[F: NEFilterSettings.h]** |
| Max OS rules | 1000, so lists are matched in Rust | **[F: NEFilterSettings.h]** |

Flows without a remote endpoint at first (unconnected UDP) are decided on their first outbound data.

### Pending connections

- **TCP:** paused until answered.
- **UDP:** denied at 9 s; the alert stays.
- **Repeat attempts:** the same app, server, port, protocol and direction join one alert.
- **No app window open:** the fail-open policy settles the connection, and it is queued for review.
- **Switching to Silent Mode:** settles everything waiting.
- **Daemon gone for 30 s:** the extension settles by its own fallback.

## 4. Spike results

| ID | Question | Result |
|---|---|---|
| S1 | Install and enable everything from Rust (`objc2`) | **[F]** yes: extension activation, filter and DNS proxy configuration, daemon registration |
| Q9 | Is development signing enough on the owner's Mac? | **[F]** yes, after Xcode registered the Mac |
| S2 | Extension → daemon over a Unix socket in the app group container | **[F]** works |
| S3 | Code signatures inside the sandbox | **[F]** works |
| S4 | Pause behaviour, reports, extension updates | **[F]** TCP/UDP pause as documented; byte reports arrive for allowed flows; a higher build number replaces the running extension without a new approval |
| S5 | Filter and DNS proxy in one extension | **[F]** builds and activates; live DNS proxy use not yet verified on this Mac |
| S8 | Menu bar panel, always-on-top alerts | **[F]** works (tao `always_on_top`, `visible_on_all_workspaces`) |
| — | SMAppService daemon approval | **[F]** stayed "disallowed" after approval on macOS 27.2; the classic LaunchDaemon fallback works (MACOS_BUILD.md) |

## 5. IPC (decision 2)

Unix sockets carrying a 4-byte length and CBOR, at most 16 MiB per frame.

- **Handshake:** `Hello` / `HelloReply` with a version; a different major version is refused.
- **Unknown requests:** bodies are decoded separately, so an unknown request gets `Unsupported` instead of a dropped connection.
- **Large values:** rule sets and blocklist entries go in chunks (`BlobKind::RuleSet{generation}`, `BlobKind::List{id, version}`). The extension caches lists, so a rule edit does not resend a million entries.
- **Authentication:** clients need admin rights to change anything (peer uid → admin group). The extension link checks the peer's audit token against `identifier "xyz.shafik.hush.extension" and anchor apple generic and certificate leaf[subject.OU] = "773VX9J2VD"`.
- **Slow subscribers:** they get `Gap` events instead of blocking the daemon.

## 6. Storage (decision 3)

SQLite in WAL mode with one writer thread.

```
app(id, identity, name, path)          remote(id, host, ip, country, city)
rule, rule_group, profile, blocklist, setting
connection(id, ts, app_id, remote_id, dir, proto, port, verdict, rule_id, bytes_in, bytes_out)
dns_lookup(id, ts, app_id?, name, qtype, rcode, resolver, ms)
traffic_minute | traffic_hour | traffic_day
   (bucket, app_id, remote_id, bytes_in, bytes_out, allowed, denied)
   PRIMARY KEY (bucket, app_id, remote_id) WITHOUT ROWID
```

| Table | Kept | Estimated rows | Estimated size |
|---|---|---|---|
| traffic_minute | 48 h | 115k | 7 MB |
| traffic_hour | 30 days | 288k | 17 MB |
| traffic_day | 12 months | 548k | 33 MB |
| connection | 30 days, adjustable to 12 months | 600k | 90 MB plus indexes |

These are estimates, not measurements. Inputs: 40 active app/server pairs per minute, 400 per hour, 1500 per day; 60 bytes per traffic row; 20k connections per day at 150 bytes.

**Write amplification (estimate):** one transaction per minute inserts 40 rows (2.4 KB). With the time bucket first in the key they are adjacent, so about 4 pages of 4 KiB change, each written twice (WAL, then checkpoint): 32 KiB per minute, 46 MB per day, about 13x. Indexing by app first could touch 40 pages and cost about 10 times more. Rollups run once when a bucket closes and are idempotent. Stage 3 measures this.

A crash loses at most the current minute of traffic counts. Rule changes commit immediately.

## 7. Rule precedence (decision 4)

Compare matching rules step by step; the first difference wins.

1. High priority beats regular.
2. Remote: IP/CIDR > exact host > domain > DNS servers > broadcast > multicast > Bonjour > local network > any. Within CIDR the longer prefix wins; within domains, the deeper one.
3. Narrower port range.
4. Specific protocol over any.
5. Specific process > group > any.
6. `via` pair over a single process.
7. Specific owner over any.
8. One direction over both.
9. A user's rule over a blocklist entry.
10. Deny > allow > ask.
11. Lower rule ID, only to make results repeatable.

`0.0.0.0/0` and `::/0` rank as "any" but cover only their own address family. Disabled, expired and other-profile rules are excluded before comparison.

| Connection | Rules | Result |
|---|---|---|
| Browser → ads.example.com | allow Browser → any; deny any → example.com | Deny (step 2) |
| Browser → ads.example.com | deny any → example.com; allow any → ads.example.com (domain) | Allow (step 2, deeper) |
| Mail → example.com:443 | deny any → example.com; allow Mail → example.com | Allow (step 5) |
| any → tracker.test | blocklist deny; user allow, same domain | Allow (step 9) |
| App → 10.0.0.5 | allow App → 10.0.0.0/8; deny App → 10.0.0.0/24 | Deny (longer prefix) |
| App → x.test | allow App → x.test; deny App → x.test | Deny (step 10) |

This follows the reference product's [published order](https://help.obdev.at/littlesnitch6/concepts-rules) so imported rules behave as expected, with two deliberate differences. It ranks shorter lists above longer ones; we compare only the element that matched, so merging rules never changes a verdict. It says domains with fewer labels win; we prefer the deeper domain. Import warns when either could change a result.

**Matching** (`crates/hush-core/src/engine.rs`): one hash index keyed by (remote slot, process selector). A remote slot is an exact host, one domain suffix, one CIDR prefix, one special kind, or "any". A decision walks the slots that apply, from most to least specific, and stops at the first slot with a match. That is safe because remote kind and precision come right after priority in the order. High-priority rules have their own index, searched first. Blocklists use separate hash maps with a 64-bit list mask per entry, so at most 64 lists can be enabled.

**Verification:**

- A naive linear-scan implementation (`reference.rs`) is the oracle. Property tests check the engine against it on random rule sets, and check that rule order and splitting multi-remote rules never change the outcome. Runs: 2,000 cases per property in CI, and once with 50,000. The oracle found one real bug: `0.0.0.0/0` was matching IPv6.
- A counting global allocator proves `decide` makes zero heap allocations (`tests/no_alloc.rs`).

**Benchmarks** (`cargo bench -p hush-core`). Measured 2026-12-09 on an Apple M1 with 16 GB, release build, criterion with 100 samples. Each iteration decides a batch of 1,000 outgoing IPv4 connections from 500 apps. Rules are 70% domain, 20% host and 10% CIDR (/16–/32), mostly per app.

| Rules | Blocklist entries | Time per 1,000 decisions | Per decision |
|---|---|---|---|
| 10,000 | 0 | 733.8 µs | 0.73 µs |
| 100,000 | 0 | 1,031 µs | 1.03 µs |
| 10,000 | 1,000,000 domains | 734.1 µs | 0.73 µs |

Most of the time goes to probing the 17 distinct CIDR prefix lengths for each address. Memory use and build time for large lists were not measured.

## 8. Process identity (decision 5)

Team ID + signing identifier survives moves, renames and updates. Apple platform code is matched by signing identifier. Anything else is matched by path. UIDs below 500 except 201 count as system processes, the same convention the reference product documents.

## 9. DNS (decision 6)

- **Hostname attribution** works without the proxy, from DNS answers peeked on port 53 flows.
- **Encrypted DNS** uses the DNS proxy provider in the same extension, because the DNS settings API has no DoQ, metrics or log **[F: NEDNSSettings.h]**.
- **Transports:** DoH over HTTP/2 (Quad9 refuses HTTP/1.1 with 505 **[F]** measured), DoT, DoQ (RFC 9250, ALPN `doq`, port 853). Each resolver has a pool of 4 connections, and resolvers are dialled by IP address so the proxy never resolves its own server.
- **Routing:** split-DNS domains from `systemDNSSettings` (VPNs, company networks), `.local`, `home.arpa`, single-label and private reverse names go plainly to the network resolver. Everything else goes encrypted: primary, then fallback, then the network resolver if allowed (captive portals).
- **Verified live [F]:** Quad9 and AdGuard over DoH, DoT and DoQ; AdGuard Family over DoQ; AdGuard blocks `doubleclick.net` (0.0.0.0); fallback to Cloudflare when the primary is unreachable.

### DNS protection

The DNS proxy is on whenever any DNS feature is (`DnsSettings::needs_proxy`); encryption is one feature among several. For each lookup, in order:

1. If DNS filtering is on, rules and blocklists are checked for the asking app (`DataPlane::dns_block`). Only host and domain rules that apply to every port and protocol count, so "deny app → example.com port 443" does not stop lookups. A block answers 0.0.0.0 / :: with TTL 60 (no data for other record types).
2. Special names (`hush-dns/src/policy.rs`, sources in its header):
   - Bypass protection: NXDOMAIN for Firefox's canary domain and iCloud Private Relay; block for known DoH services.
   - SafeSearch: CNAME rewrite to `forcesafesearch.google.com` or `strict.bing.com`.
   - YouTube Restricted Mode: rewrite to `restrict` or `restrictmoderate.youtube.com`.
3. Resolution: local and split names go to the network resolver; others go encrypted, or pass through unchanged when encryption is off.
4. Rebinding protection: public names answering with private addresses are blocked.

Trusted network apps (VPN clients) skip step 2's bypass checks. While bypass protection is on, built-in firewall rules deny port 853 everywhere and HTTPS to public resolvers' addresses. For trusted apps, mirrored allow rules with the same server and port win by process specificity.

"Block unencrypted connections" adds built-in deny rules for ports 80, 21, 23, 110 and 143. Allow rules keep the local network on those ports (Local network ranks above Any) and `captive.apple.com` on port 80 (host ranks above both).

**Honest limits.** Hush cannot hide which servers you reach from your network or provider; that needs a VPN tunnel. The Security Checkup says so and detects one. Hush's own data relies on root-only files plus FileVault, which the checkup verifies.

### Temporary modes, kill switch and notices

`hush-daemon/src/guard.rs` turns settings plus the moment (screen lock, Wi-Fi name, VPN tunnel from `route get default`) into:
- the **effective mode**: snooze and learning act as *Silent: allow*, Away as *Silent: deny*, and the extension is told only the effective mode;
- **built-in rules**: the high-priority kill switch with its exemptions, and quiet macOS services (an allow rule for the `macOS services` app group: Apple-signed programs in SIP-protected folders).

The service re-evaluates both every 10 seconds and on lock or network changes, and sends what changed.

Decisions made in a temporary mode are logged with their own reason (`Snooze`, `Learning`, `Away`, `Smart`), so "Why was this blocked?" can name it.

**Notices** (`Event::Notice`) carry first connections, uploads, data limits, blocked sites, untrusted networks, the kill switch and the end of temporary modes. Each key is throttled. The app turns them into macOS notifications, according to the user's notification settings.

**Usage** is read once a minute from the per-minute traffic table:
- upload in the last 10 minutes;
- use since local midnight, using the UTC offset from `date +%z`.

**Undo** keeps the previous version of each rule touched by the last 50 changes. A daily JSON backup is written to `backups/`, and the newest 14 are kept.

### Watching the Mac

`hush-daemon/src/watch.rs` holds the parsers and detectors. The runtime feeds them command output.

| What | Source | How often |
|---|---|---|
| Startup items | launch plists (`plist` crate) and `systemextensionsctl` | Every minute; the baseline is saved in `startup-items.json` |
| Open ports | `lsof -F` | Every minute |
| Devices | One-byte UDP probe per address (networks up to /22), then `arp -a` | Every 10 minutes |
| Sensors | `log stream` of Control Center's sensor indicators | Continuous |

- Incoming flows feed a per-address counter. 30 attempts, or 8 distinct ports, within a minute produce a notice and a 24-hour deny rule.
- Lockdown, schedules and exhausted budgets are high-priority built-in rules (`guard.rs`).
- Schedule categories switch the matching blocklists on in the rule set while active.
- Budgets use `Store::active_minutes`: minutes since local midnight in which the sites moved more than 20 KB.

### Encryption at rest

The database uses SQLCipher with Apple's CommonCrypto.
- At start the service reads a 32-byte key from the System keychain (`xyz.shafik.hush.database`), or creates one there.
- A plain database is encrypted once: export with `sqlcipher_export`, check the copy, replace the original.
- If the key no longer opens the file, the file is renamed `hush.sqlite.unreadable-<time>`, a new database is created, and the newest daily backup is restored.

## 10. Fail-open (decision 7)

Default **fail-open**: the extension allows when it has no rules yet, or the daemon has been gone for 30 s. Configurable.

## 11. Desktop UI (decision 8)

- **Main window:** Dioxus 0.7 desktop (WKWebView). It hides on close, so Hush stays in the menu bar.
- **Other windows:** the alert window and Control Center are separate windows sharing one store; each re-renders on a watch channel.
- **Menu bar:** tray-icon (Dioxus re-export) with a template icon drawn in code.
- **Maps and charts:** the map is an SVG from Natural Earth 110m land, pre-projected (27 KB). Charts are HTML bars with index-based drag selection.
- **macOS integration:** sounds are synthesized WAV through `NSSound`; the Dock icon uses `NSApplication.activationPolicy`; open-at-login uses `SMAppService.mainApp`.

## 12. Product features

- **Licensing, trial, demo mode, auto-update:** dropped (ADR 012).
- **Distribution:** a Developer ID, notarized, stapled `.dmg` from `macos/release.sh`.
- **Backup:** one JSON document; `Restore` replaces configuration, keeps history.
- **Research assistant:** trait and `Request::Explain` only (hush-plugin-api).
