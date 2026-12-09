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
