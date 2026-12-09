# Hush design

Status: approved by the owner, 2026-12-09. **Scope: macOS only, personal use** (ADR 011, 012). Linux sections are kept as a record, not as plans.

Every platform statement is tagged:

- **[F]** Fact: checked against the linked source, or the named header in the macOS 27.2 SDK (`NetworkExtension.framework/Headers`).
- **[A]** Assumption: believed, not proven. Each risky one has a spike (S1–S8, section 12).
- **[Q]** Open question: see `OPEN_QUESTIONS.md`.

Untagged text is a design choice.

## 1. What Hush is

A per-application network monitor and firewall. It shows which app talks to which server and lets the user stop it. It is a privacy tool for legitimate software that phones home, not a defence against malware.

## 2. Architecture

```
 Hush.app (user session, Rust + Dioxus)      hush (CLI)
   alerts, rules, monitor, tray                  |
   activates the extension, reads SSID           |
              \                                  /
               \____ Unix socket, hush-ipc _____/
                              |
                        hushd (root)            control plane
              rules, SQLite, blocklists, alert queue, profiles
                              |
                  hush-ipc: snapshots down, events up
                              |
      macOS system extension             Linux eBPF (GPL-2.0)
      Swift shim -> Rust staticlib       + Aya loader in hushd
      filter provider + DNS proxy        data plane
```

The **data plane** decides, the **control plane** remembers. `hushd` compiles rules into an immutable snapshot. The data plane swaps it in atomically and can keep deciding if `hushd` dies.

Why not put everything in the macOS extension? Apple describes the filter data provider sandbox as blocking network access, IPC and disk writes **[F]** ([NEFilterProvider](https://developer.apple.com/documentation/networkextension/nefilterprovider)). Apple forum answers, seen only as search extracts, say macOS system extensions can nevertheless use XPC and Unix sockets within the App Sandbox **[A, S2]** ([thread 771709](https://developer.apple.com/forums/thread/771709)). Keeping storage and downloads in `hushd` stays clear of the rest of the restriction.

Swift is limited to the extension entry point. The app calls SystemExtensions, NetworkExtension, CoreWLAN, CoreLocation and ServiceManagement from Rust through the `objc2-*` crates; these exist at 0.3.2 under Zlib/Apache-2.0/MIT **[F]** ([crates.io](https://crates.io/crates/objc2-network-extension)). That they cover every call we need is **[A, S1]**.

## 3. Data model

| Type | Key fields |
|---|---|
| `ProcessIdentity` | macOS: team ID + signing ID, path, cdhash. Linux: path, SHA-256, package |
| `Process` | identity, pid + start time, owner uid, optional `via` helper |
| `Connection` | id, process, direction, protocol, local/remote endpoint, hostname + its source, verdict, rule id, bytes in/out, timestamps |
| `Rule` | process matcher, owner, direction, remote matcher, ports, protocol, action (allow/deny/ask), priority, lifetime, profile, group, sound, enabled, notes, hit count, last hit |
| `RuleGroup` | local or subscribed (URL, ETag, interval), enabled |
| `Profile` | name, network triggers |
| `Blocklist` | source, format, license, interval, entries, enabled |

`via`, owner and the `ask` action are not in the original brief's rule list. `via`, owner and `ask` appear in the reference product's public rule documentation, and `via` and `ask` in `.lsrules`, so interoperability needs them **[F]** ([rules](https://help.obdev.at/littlesnitch6/concepts-rules), [.lsrules](https://help.obdev.at/littlesnitch6/adv-lsrules-file-format)).

## 4. macOS interception

Minimum: **macOS 15**. `remoteFlowEndpoint` needs 15.0 and its predecessor is deprecated from 15.0; `sourceProcessAuditToken` needs 13.0 **[F: NEFilterFlow.h]**.

| Need | Mechanism | Evidence |
|---|---|---|
| See flows | `NEFilterDataProvider` in a system extension; Developer ID distribution allowed | **[F]** [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) |
| Direction | `NEFilterFlow.direction` | **[F: NEFilterFlow.h]** |
| App and helper ("via") | `sourceAppAuditToken` and `sourceProcessAuditToken`; they differ when a system process connects for an app | **[F]** [docs](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken) |
| Signature from token | `SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit`, cached per token | API exists **[F]** [docs](https://developer.apple.com/documentation/security/seccodecopyguestwithattributes(_:_:_:_:)); works inside the sandbox **[A, S3]** |
| Hold a flow during an alert | `pauseVerdict` / `resumeFlow` | **[F]** [docs](https://developer.apple.com/documentation/networkextension/nefilternewflowverdict/pause()) |
| Change a live flow's verdict | `updateFlow:usingVerdict:forDirection:` | **[F: NEFilterDataProvider.h]**; whether it works after a plain allow verdict **[A, S4]** |
| Byte counts | `statisticsReportFrequency`: roughly 5 s, 1 s or 0.5 s | **[F: NEFilterProvider.h]** |
| Hostname | `remoteHostname`, set only for Network.framework and URLSession flows | **[F: NEFilterFlow.h]** |

Consequences:

- `NEFilterSettings` holds at most 1000 rules **[F: NEFilterSettings.h]**, so blocklists are matched in our Rust code, never pushed to the OS.
- Loopback is allowed by default and needs explicit rules to be filtered **[F: NEFilterSettings.h]**. Hush leaves it unfiltered.
- The remote endpoint can be nil when a flow first appears **[F: NEFilterFlow.h]**. For those, the shim asks for first data and decides then.
- Packet Filter (`pf`) is not an alternative: Apple says it is not API **[F]** ([TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api)).

Hostname sources, best first: `remoteHostname`; TLS SNI peeked from outbound bytes; a recent answer seen by our DNS proxy; none. The source is stored with the connection. An IP shared by many sites can be mislabelled by the DNS method, and the UI says so.

### 4.1 Pending connections on macOS

TCP flows can be paused indefinitely. UDP flows are dropped after 10 seconds **[F]** (same `pause()` docs).

- **TCP:** pause until the user answers.
- **UDP:** pause, then drop at 9 s ourselves so the event is logged. The alert stays open, and the answer applies to the app's next attempt.
- Repeat attempts with the same process and destination join the open alert.
- If the app gives up first, the alert remains useful for creating a rule. Client connect timeouts while paused: **[A, S4]**.
- No UI connected: use the Silent Mode policy and queue the connection for review.
- Built-in, visible rules allow DHCP, the system resolver and Hush itself, so an unanswered alert cannot take the machine offline.

## 5. Linux interception (out of scope, ADR 011)

cgroup `connect4/6` and `sendmsg4/6` return the verdict; a deny reaches the app as `EPERM` ([cgroup.c](https://github.com/torvalds/linux/blob/v6.12/kernel/bpf/cgroup.c)). These program types cannot sleep: `can_be_sleepable` lists only tracing, LSM, uprobe and struct_ops types ([verifier.c](https://github.com/torvalds/linux/blob/v6.12/kernel/bpf/verifier.c)) **[F]**.

### Decision 1: pending connections on Linux

| Option | For | Against |
|---|---|---|
| Deny, allow on retry | Nothing leaks | Apps that don't retry show an error |
| Allow, then alert | Nothing breaks | First connection always leaks |
| Hold the first packet in NFQUEUE | Closest to macOS: the app simply waits | More parts; coexists with the user's nftables rules; `libnetfilter_queue` is GPL, so we must speak netlink directly |

**Choice:** hold in NFQUEUE, falling back to deny-then-retry. eBPF still decides everything with a known answer; only unknown flows are marked and queued. Marking the socket from the connect hook is **[A, S7]**.

**Kernel:** start at 6.12 with BTF. The reference product requires 6.12 because of verifier improvements **[F]** ([requirements](https://help.obdev.at/littlesnitch-linux/installation)). Older support is claimed only after VM tests pass there.

**Incoming:** `cgroup_skb` ingress keyed by listening socket, with the owner recorded at bind time **[A, S7]**.

**Licensing:** the eBPF object ships as a separate GPL-2.0 file loaded at runtime, not embedded in `hushd`. Whether that separation is enough is for a lawyer **[Q8]**.

## 6. Decision 2: IPC

| | Choice | Alternatives |
|---|---|---|
| Transport | Unix domain socket | gRPC (heavy), XPC only (not on Linux) |
| Encoding | CBOR, length-prefixed frames, 1 MiB cap | postcard (compact, but positional fields make version skew hard), JSON (slow for event streams; the CLI still prints JSON) |
| Versioning | Hello exchanges `major.minor`. Different major: refuse with a clear error. Minor: unknown fields ignored, new fields optional | |

Authentication: on macOS `LOCAL_PEERTOKEN` yields the peer's audit token **[F: sys/un.h]**, and `hushd` requires our team ID. On Linux, `SO_PEERCRED` gives the uid. Reading needs the console user or `hush` group; changes need admin rights or an authorised UI session.

If S2 shows the extension cannot use the socket, the same frames travel over XPC.

Slow clients get a bounded queue. Overflow drops live events and sends a "gap" marker; alerts are never dropped.

## 7. Decision 3: storage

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

## 8. Decision 4: rule precedence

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

## 9. Decision 5: process identity

**macOS:** team ID + signing ID, which survives moves, renames and updates. Apple binaries match by platform status + signing ID. Unsigned and ad-hoc code falls back to path + cdhash, and a change triggers a new alert.

**Linux:** "the same app" means, in order:

1. Same package and same path, where the package database's recorded checksum matches the file. Survives updates.
2. Same path and same SHA-256. Strict, and asks again after each update.
3. Path only, opt-in. Survives everything, including replacement of the binary.

Interpreters (`python`, `node`) are identified as the interpreter, so a rule for one covers every script it runs. This limit applies on both systems.

## 10. Decision 6: DNS

### macOS

| | DNS settings API | DNS proxy provider |
|---|---|---|
| Protocols | DoT and DoH classes only, no DoQ **[F: NEDNSSettings.h]** | Anything we implement |
| Metrics, log, own fallback | No access to individual queries **[A]** | Yes |
| User step | Must be enabled in System Settings **[F]** ([docs](https://developer.apple.com/documentation/networkextension/nednssettingsmanager)) | Extension approval |
| Risk | Low | Our bug breaks name resolution |

**Choice:** the DNS proxy provider, in the same system extension. The brief needs DoQ, metrics and a lookup log, and only the proxy provides them. It is allowed on unmanaged Macs with Developer ID **[F]** ([TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)), though Apple notes it is usually used on managed devices ([docs](https://developer.apple.com/documentation/networkextension/nednsproxyprovider)). Its flows carry an audit token and a matching filter-flow ID **[F: NEFlowMetaData.h]**, but whether lookups made through the system resolver name the original app is **[A, S5]**. Running both providers in one extension, with outbound network access, is **[A, S5]**.

### Linux

A stub on its own loopback address, registered with systemd-resolved as the default upstream. Without systemd-resolved, setup is opt-in and reversible. Hush never overwrites `/etc/resolv.conf` silently.

### Not breaking VPNs and company networks

- Encrypted DNS is off by default.
- Domains a VPN or network claims as its own (split DNS) go to that network's resolver.
- `.local`, single-label names and private reverse lookups stay local.
- Captive portals: when both resolvers fail on a new network, use the network's resolver and say so in the tray. A strict setting disables this.

How a DNS proxy interacts with VPN split DNS on macOS is **[A, S6]**.

`hickory-resolver` 0.26.4 (MIT OR Apache-2.0) has `tls`, `https`, `quic` and `h3` features **[F]** ([crates.io](https://crates.io/crates/hickory-resolver)).

## 11. Decisions 7 and 8

### Decision 7: fail-open

**Default: fail-open.** A privacy tool that cuts off the network when it crashes gets uninstalled.

| Failure | Fail-open | Fail-closed |
|---|---|---|
| `hushd` down | Last snapshot applies; unmatched allowed | Last snapshot applies; unmatched denied |
| Extension down | Decided by macOS **[A, S4]** | May not be enforceable **[A, S4]** |
| eBPF loader down | Pinned programs keep last rules | Same, unmatched denied |

### Decision 8: desktop UI

Dioxus 0.7.10 desktop, checked in the crate source:

| Need | Support | Gap and workaround |
|---|---|---|
| Several windows | `new_window` **[F]** | None |
| Menu bar icon | `init_tray_icon` **[F]** | Pins tray-icon 0.21.3 while 0.28.0 is current |
| Panel under the icon | Borderless window placed from the click position **[A, S8]** | tray-icon's Linux backend is AppIndicator/GTK; plan for a menu that opens a normal window |
| Always on top | `set_always_on_top` **[F]** | tao documents **Wayland as unsupported** and X11 as a suggestion |
| Alert over full-screen apps | Not exposed | Set window level and collection behaviour through `objc2` **[A, S8]** |

Map: Natural Earth, public domain **[F]** ([terms](https://www.naturalearthdata.com/about/terms-of-use/)), pre-projected to SVG. Locations: DB-IP City Lite, CC BY 4.0 with attribution **[F]** ([DB-IP](https://db-ip.com/db/download/ip-to-city-lite)). The December 2026 file is 119.5 MB, so it is downloaded after install, with the smaller country database bundled.

### Profile switching

macOS: `CWWiFiClient` reports SSID changes **[F]** ([event](https://developer.apple.com/documentation/corewlan/cweventtype/ssiddidchange)). Reading the name needs Location permission, which forum posts say a daemon cannot hold **[A, S8]** ([thread 732431](https://developer.apple.com/forums/thread/732431)). So the app reads it and tells `hushd`. Without permission, profiles can match on gateway and DNS domain. Linux: NetworkManager over D-Bus.

## 12. Spikes

Spikes run at the start of stage 4 and need a signing identity.

| ID | Proves |
|---|---|
| S1 | The app can install and enable the extension using only `objc2-*` |
| S2 | The extension can reach `hushd` over a Unix socket; otherwise XPC |
| S3 | Code signature lookup works inside the extension sandbox |
| S4 | Pause behaviour with real apps, `updateFlow` after allow, reports after allow, behaviour when the extension crashes |
| S5 | Filter and DNS proxy share one extension; original app visible for system-resolver lookups |
| S6 | DNS proxy with VPN split DNS |
| S8 | Tray panel position, alerts over full-screen apps, SSID from the app |

## 13. Threat model

**Protects against:** ordinary apps making connections the user does not want, and the user not knowing about them.

**Does not protect against:**

- Software with root or kernel access, which can disable Hush.
- Data sent through an allowed app, such as a script driving the browser.
- Scripts hiding behind a shared interpreter.
- Data leaking through allowed DNS lookups.
- Wrong hostnames caused by shared IPs, encrypted SNI or an app's own DoH.
- Linux: resource exhaustion in eBPF maps.
- Traffic before Hush starts at boot.

**Protecting Hush itself:** IPC peers are authenticated, frames are size-limited, and parsers for `.lsrules`, blocklists, DNS and SNI are fuzzed since they read hostile input. Subscribed rule groups require HTTPS. A subscription may contain allow rules, so new ones need approval by default. The connection log is sensitive: root-only files, no telemetry, one-click erase.

## 14. Licensing findings

Auditing 591 downloaded candidate crates (Dioxus, hickory, rusqlite, rodio, zbus, maxminddb and dependencies):

- No crate is copyleft-only beyond MPL-2.0, which is allowed.
- 18 crates, all ICU/Unicode, use **Unicode-3.0**, which the brief's allowlist omits . A few others combine allowed licenses with Unicode-3.0 or NCSA.
- Unicode-3.0 is now allowed (ADR 013). The Linux GTK/WebKitGTK LGPL question is moot (ADR 011).

## 15. Build order

| Stage | Work |
|---|---|
| 1 | Scaffold, CI, design (this document) |
| 2 | Rule engine, property tests, benchmarks |
| 3 | Store, IPC, daemon, CLI, plus a simulated flow source so the UI can be built without the extension |
| 4 | macOS interception: spikes, observe, attribute, block, count |
| 5 | DNS proxy and blocklists |
| 6 | Dioxus UI |
| 7 | Profiles, subscriptions, `.lsrules`, tidy-up, sounds |
| 8 | Signing and install on the owner's Mac, backup and restore, docs, parity audit |

## 16. Product features

- **Licensing, trial, demo mode, auto-update:** dropped; personal use only (ADR 012).
- **Signing:** Apple Development signing with a provisioning profile that grants the Network Extension entitlement. Whether that is enough without notarization is spike S1 / Q9.
- **Backup:** one versioned JSON file with rules, groups, profiles and settings; no history.
- **Observability:** `tracing` logs and a metrics request over IPC.
