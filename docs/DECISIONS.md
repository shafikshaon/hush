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
