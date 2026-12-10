# Threat model

## Purpose

Hush shows and controls which apps connect where, so the user can stop legitimate software from sending data they do not want sent. It is a privacy tool, not a security boundary.

## Assets

- The user's knowledge of their Mac's network activity.
- The user's decisions (rules).
- The history Hush records: connection, DNS and traffic logs. This is sensitive in itself.

## In scope

| Threat | Mitigation |
|---|---|
| Apps connecting without the user knowing | Every non-loopback flow reaches the content filter; unknown flows are held for an answer or logged in Silent Mode |
| An app impersonating another to inherit its rules | Code identity is trusted only when the signature chains to Apple (`anchor apple generic`); unsigned or self-signed code is identified by path |
| An unrelated process controlling Hush through its socket | Changes need an administrator; the extension link only accepts our own team-signed extension (checked from the peer's audit token) |
| Hostile input from the network | The SNI, DNS, `.lsrules`, blocklist and HTTP parsers check every length; fuzz-style tests feed them random and truncated input |
| Hostile rule subscriptions | HTTPS only; new allow rules from a subscription stay disabled until approved |
| Hostile blocklists | HTTPS only; a download that parses mostly to garbage is rejected and the previous copy kept; files are replaced atomically |
| DNS observers on the network | Optional DNS over HTTPS, TLS or QUIC, verified against the macOS trust store |
| Hush failing | Fail-open by default (configurable); paused flows are settled after 30 s without the daemon |
| The log revealing behaviour | Stored root-only; no telemetry; retention limits; one-click erase |

## Out of scope (known bypasses)

- **Root or kernel attackers.** They can unload the extension, edit the database or replace binaries.
- **Allowed apps as carriers.** Data can leave through an app you allowed (a browser, a sync client, `curl` you allowed).
- **Shared interpreters.** `python3`, `node`, `osascript` and similar are one identity for every script they run.
- **Host name confusion.** Names come from the OS, the TLS SNI, or recent DNS answers. Shared IPs (CDNs), Encrypted Client Hello, and apps doing their own DoH can produce missing or wrong names. Rules by address are not affected.
- **Loopback and local IPC.** macOS does not pass loopback traffic to content filters by default, and Hush does not filter it.
- **Early boot.** Traffic before the extension and daemon start is not filtered.
- **Other filters and VPNs.** Other content filters can see or alter traffic first. VPN tunnels are seen as the VPN app's flows to the VPN server.

## Data handling

- **Stored locally:** connection and DNS logs and traffic statistics, in `/Library/Application Support/Hush`, root-only.
- **Network requests Hush makes:** blocklist and subscription downloads, the monthly DB-IP location database, and, when enabled, DNS queries to the chosen resolver. Nothing else.
- **Location:** the Wi-Fi name is read only to switch profiles. It is passed to the daemon and not stored apart from your profile's trigger.
