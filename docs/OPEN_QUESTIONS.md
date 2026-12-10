# Open questions

## Answered by the owner

| ID | Question | Answer |
|---|---|---|
| Q1 | Paid Apple Developer Program membership? | Yes; Account Holder (Developer ID available) |
| Q2 | Bundle ID domain? | shafik.xyz → `xyz.shafik.hush` |
| Q3 | macOS 15 minimum? | Yes |
| Q4 | Allow Unicode-3.0? | Yes |
| Q5, Q8 | Linux licensing and legal review | Moot: macOS only, personal use |
| Q6 | DNS proxy, off by default? | Yes |
| Q7 | Fail-open by default? | Yes |
| Q9 | Development signing enough on the owner's Mac? | Yes (verified) |

## Still open

| ID | Question | Next step |
|---|---|---|
| Q10 | Why does Background Task Management keep the SMAppService daemon "disallowed" on macOS 27.2? | Retry after macOS updates; the classic LaunchDaemon fallback works meanwhile |
| Q11 | DNS proxy behaviour with a real VPN's split DNS | Turn on Encrypted DNS while on a VPN and check `hush dns` |
| Q12 | Incoming connections live | Run a local server (for example File Sharing) and check that incoming rules apply |

## Source limits

Apple's developer forums block automated reading. Forum claims came from search extracts; the relevant ones were later confirmed or refuted by testing on this Mac (DESIGN.md §4).
