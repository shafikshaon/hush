# Decisions

| ADR | Status | Decision | Why |
|---|---|---|---|
| 001 | Accepted (owner, 2026-12-08) | macOS first, then Linux | Owner's request; replaces the brief's stage order |
| 002 | Proposed | Data plane separate from `hushd` | Sandbox limits; keeps filtering if the daemon dies |
| 003 | Proposed | macOS: pause TCP until answered; drop UDP at 9 s | OS limits UDP pauses to 10 s |
| 004 | Proposed | Linux: hold unknown flows in NFQUEUE, else deny-then-retry | cgroup hooks cannot wait |
| 005 | Proposed | CBOR frames over a Unix socket | Tolerates version skew |
| 006 | Proposed | Time-first rollup tables in SQLite | Fewer pages written |
| 007 | Proposed | Precedence order in DESIGN.md section 8 | Import compatibility; merging rules stays safe |
| 008 | Proposed | macOS DNS proxy provider | DoQ, metrics and log |
| 009 | Proposed | Fail-open default | Privacy tool, not a security boundary |
| 010 | Accepted | UI binary is `hush-app`, renamed `Hush` in the bundle | `Hush` and `hush` collide on case-insensitive disks |

Proposed items become accepted when the owner approves DESIGN.md.
