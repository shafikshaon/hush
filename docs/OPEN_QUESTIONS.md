# Open questions

## Needs the owner

| ID | Question | Recommendation | Blocks |
|---|---|---|---|
| Q1 | Is there a paid Apple Developer Program membership? This Mac has no signing identity, and the filter needs the Network Extension entitlement. | Enrol now; stages 2–3 don't need it | Stage 4 |
| Q2 | Which domain should the bundle ID use? Placeholder: `invalid.example.hush`. It is hard to change after release. | Pick one you own | Stage 4 |
| Q3 | Is macOS 15 acceptable as the minimum? | Yes; avoids deprecated endpoint APIs | Stage 4 |
| Q4 | Add Unicode-3.0 to the license allowlist? 18 ICU crates in the planned dependencies use it. | Yes; permissive | Stage 3 |
| Q5 | The brief bans copyleft userspace dependencies, but Dioxus on Linux needs LGPL GTK/WebKitGTK. | Allow dynamically linked LGPL system libraries on Linux | Stage 10 |
| Q6 | Use a DNS proxy instead of Apple's DNS settings? Needed for DoQ, metrics and the log, but our bugs could break name resolution. | Yes, off by default | Stage 5 |
| Q7 | Fail-open by default? | Yes | Stage 4 |
| Q8 | Legal: is shipping the GPL eBPF object as a separate file enough? Is "Hush" free to use as a trademark? | Ask a lawyer | Release |

## Needs an experiment

S1–S8 in `DESIGN.md` section 12. The riskiest are S2 (extension to daemon communication), S4 (pause behaviour and extension crashes) and S5 (filter and DNS proxy in one extension).

## Source limits

Apple's developer forum blocks automated reading. Forum claims come from search extracts and are marked as assumptions.
