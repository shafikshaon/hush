# Decisions

| ADR | Status | Decision | Why |
|---|---|---|---|
| 001 | Accepted (owner, 2026-12-08) | macOS first | Owner's request |
| 002 | Accepted (owner, 2026-12-09) | Data plane separate from `hushd` | Sandbox limits; keeps filtering if the daemon dies |
| 003 | Accepted (owner, 2026-12-09) | Pause TCP until answered; drop UDP at 9 s | OS limits UDP pauses to 10 s |
| 004 | Superseded by 011 | Linux NFQUEUE strategy | — |
| 005 | Accepted (owner, 2026-12-09) | CBOR frames over a Unix socket | Tolerates version skew |
| 006 | Accepted (owner, 2026-12-09) | Time-first rollup tables in SQLite | Fewer pages written |
| 007 | Accepted (owner, 2026-12-09) | Precedence order in DESIGN.md section 8 | Import compatibility; merging rules stays safe |
| 008 | Accepted (owner, 2026-12-09) | DNS proxy provider, off by default | DoQ, metrics and log |
| 009 | Accepted (owner, 2026-12-09) | Fail-open default | Privacy tool, not a security boundary |
| 010 | Accepted | UI binary is `hush-app`, renamed `Hush` in the bundle | `Hush` and `hush` collide on case-insensitive disks |
| 011 | Accepted (owner, 2026-12-09) | **macOS only.** Linux crates stay as empty placeholders; no Linux build, tests or CI | Owner: "ignore linux" |
| 012 | Accepted (owner, 2026-12-09) | **Personal use only.** No licensing module, trial, demo mode, notarized distribution or auto-update | Owner uses it personally |
| 013 | Accepted (owner, 2026-12-09) | Bundle ID `xyz.shafik.hush`; Unicode-3.0 allowed | Owner's answers to Q2 and Q4 |
| 014 | Accepted | Daemon install: SMAppService first; classic `/Library/LaunchDaemons` plist (admin password) as fallback | macOS 27.2 kept the SMAppService daemon "disallowed" after approval (MACOS_BUILD.md) |
| 015 | Accepted | Rule sets and blocklist entries travel separately, versioned; the extension caches lists | A rule edit must not resend a million entries |
| 016 | Accepted | DoH over HTTP/2 (`h2`), DoT and DoQ (`quinn`) over rustls with the macOS trust store; resolvers dialled by IP | Quad9 refuses HTTP/1.1; bootstrap lookups would loop through the proxy |
| 017 | Accepted | Archive with development entitlement values; the Developer ID export converts them | Verified on the exported bundle; avoids a second signing setup |
| 018 | Accepted | Adblock list format; AdGuard (ads) and AdGuard Family (adult content) resolver presets; StevenBlack adult-content list | Owner request, 2026-12-10 |
| 019 | Accepted | App settings: Dock icon on/off, open at login; app icon drawn in code (`macos/Icon`) | Owner request, 2026-12-09 |
| 020 | Accepted (owner, 2026-12-15) | DNS protection layer: filtering by rules and categories, SafeSearch, YouTube, bypass and rebinding protection, analytics | Owner: "complete DNS solution… Cloudflare Zero Trust level" |
| 021 | Accepted | Network Extension configurations are rewritten on every launch | macOS pins them to the signing certificate; the development → Developer ID switch stranded them |
| 022 | Accepted (owner, 2026-12-15) | Review by site visit: time-burst grouping per app (8 s gap) | The browser does not reveal which tab made a connection; documented as a heuristic |
| 023 | Accepted (owner, 2026-12-15) | Block unencrypted connections; Security Checkup; trusted network apps; work alongside a VPN (WARP) rather than build one | Owner: "all in one secure network… encrypted". A tunnel needs a server; WARP already provides it |
| 024 | Accepted (owner, 2026-12-15) | Encrypt the database with SQLCipher (CommonCrypto), key in the System keychain; set aside and restore from the daily backup if the key no longer opens it | Protects history in copies of the disk folder (Time Machine, disk images). An administrator can still read the System keychain; FileVault remains the protection at rest |
| 025 | Accepted (owner, 2026-12-15) | Temporary modes (snooze, learning, Away), the kill switch and quiet macOS services are computed by the service (`guard.rs`) and expressed as the effective mode plus built-in rules | One decision path; the extension needs no new logic, so the data plane stays as tested |
| 026 | Accepted (owner, 2026-12-15) | Kill switch rules are high priority; trusted apps and the local network are high-priority exemptions | Your own allow rules must not leak traffic around the kill switch |
| 027 | Accepted (owner, 2026-12-15) | Smart alerts allow a server when the same app already has an allow rule for the same site (registrable domain, or a curated family such as YouTube) | Stops pages stalling on alerts for their own CDNs without allowing third parties |
| 028 | Accepted (owner, 2026-12-15) | Exact per-site grouping through a Chromium extension and native messaging; Safari and Firefox not covered | Safari web extensions need an App Store-style container; Firefox lacks the needed host APIs here. Only host names are sent |
| 029 | Accepted (owner, 2026-12-15) | Focus integration through `hush://` links run by Shortcuts automations, not a Focus filter extension | A Focus filter needs an App Intents extension; Shortcuts automations reach the same result with no new process |
| 030 | Accepted (owner, 2026-12-15) | Country blocking as a generated address blocklist from the DB-IP database | Reuses the list engine; locations are approximate and CDNs span countries (documented in the UI) |
| 031 | Accepted (owner, 2026-12-15) | Lookalike detection is local (Punycode decoding, confusable letters, one-letter typos of distinctive brands, brand-in-front names), with CDN domains exempt; blocking happens at DNS and yields to the user's allow rules | No lookup service; checked against the owner's real DNS log with no false positives |
| 032 | Accepted (owner, 2026-12-15) | Lockdown, schedules and exhausted budgets are high-priority built-in rules with essential exemptions (local network, trusted apps, macOS services) | They must override allow rules without breaking the VPN or macOS itself |
| 033 | Accepted (owner, 2026-12-15) | Time budgets count minutes in which the sites moved more than 20 KB | An idle open tab should not use up the allowance; the measure is per Mac, not per person |
| 034 | Accepted (owner, 2026-12-15) | Camera and microphone use is read from Control Center's sensor-indicator log | No public API attributes sensor use; the log is what the menu bar indicator itself shows |
| 036 | Accepted (owner, 2026-12-16) | Hush's own service (`hushd`, team-signed) is never filtered, like the extension | Its downloads and network checks must work in Alert mode, lockdown and under the kill switch; identity is verified by signature |
| 037 | Accepted (owner, 2026-12-16) | Interception is reported only when two of three well-known sites fail certificate verification, no sign-in page answers and the network is online | Avoids false alarms from captive portals and single outages; an interception CA you installed yourself is trusted |
| 038 | Accepted (owner, 2026-12-16) | Metered mode blocks named background downloaders (verified signing IDs; known app folders), detecting iPhone hotspots by 172.20.10.1 | Throttling is impossible from a content filter; pausing the big consumers is what matters on a hotspot |
| 035 | Accepted (owner, 2026-12-15) | Devices are found by a one-byte UDP probe per address on networks up to /22, every 10 minutes, then the ARP table; makers from the IEEE registry downloaded at run time | Light enough for a home network; first sweep of a network is a silent baseline |
