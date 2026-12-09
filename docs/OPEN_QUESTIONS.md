# Open questions

## Answered by the owner (2026-12-09)

| ID | Question | Answer |
|---|---|---|
| Q1 | Paid Apple Developer Program membership? | Yes |
| Q2 | Bundle ID domain? | shafik.xyz, so `xyz.shafik.hush` |
| Q3 | macOS 15 minimum? | Yes |
| Q4 | Allow Unicode-3.0? | Yes |
| Q5 | LGPL GTK/WebKitGTK on Linux? | Moot: Linux is out of scope |
| Q6 | DNS proxy provider, off by default? | Yes |
| Q7 | Fail-open by default? | Yes |
| Q8 | Legal review of GPL eBPF and trademark? | Moot: personal use only, no distribution |

## Still open

| ID | Question | Blocks |
|---|---|---|
| Q9 | For personal use, is Apple Development signing (no notarization) enough to activate the extension on the owner's Mac? **[A]** Verify in spike S1. | Stage 4 |

## Needs an experiment

S1–S6 and S8 in `DESIGN.md` section 12. The riskiest are S2 (extension to daemon communication), S4 (pause behaviour and extension crashes) and S5 (filter and DNS proxy in one extension).

## Source limits

Apple's developer forum blocks automated reading. Forum claims come from search extracts and are marked as assumptions.
