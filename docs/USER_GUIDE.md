# Hush user guide

## Alerts

When an app makes a connection no rule covers, Hush holds it and shows an alert. Choose:

- **Apply to:** this app, one of its application groups, or any process.
- **Connecting to:** this host, a parent domain (for example any server in `example.com`), the address, or any server. You can limit the answer to this port and protocol.
- **For:** once, until the app quits, until restart, for 5 minutes to 24 hours, or forever.

**Once** creates no rule. Every other choice creates a rule, which you can edit later. Other connections waiting with the same app and server are answered with it.

TCP connections wait as long as needed. macOS drops held UDP after 10 seconds, so Hush denies them after 9; the alert stays open and your answer applies to the next attempt.

If no Hush window is open, unknown connections follow the "If Hush is not working" setting, and an item is added to **Alerts & Review**.

## Modes

- **Alert:** ask about unknown connections.
- **Silent: allow:** let them through and add them to **Alerts & Review**.
- **Silent: deny:** block them and add them to **Alerts & Review**.

Switching from Alert to Silent also settles connections that are waiting.

## Rules

A rule names a process (app, path, code signature, application group or any), optionally a helper ("via"), the server (host names, domains with subdomains, addresses, networks, ranges, local network, DNS servers, broadcast, multicast, Bonjour or anywhere), ports, protocol, direction, action, priority, profile, rule group, expiry, sound and notes.

When several rules match, the more specific one wins:

1. High priority over regular.
2. The server: address > host > domain (deeper first) > DNS servers > broadcast > multicast > Bonjour > local network > anywhere.
3. A narrower port range.
4. A specific protocol over any.
5. An app over a group over any process.
6. A "via" pair over a single program.
7. A specific owner over any.
8. One direction over both.
9. Your rule over a blocklist entry.
10. Deny over allow over ask.

The **Network Monitor** inspector lists every rule that applies to a connection and marks the one that decides.

**Rules** page:

- **Quick filters:** recently modified, recently used, unused, and deny rules.
- **Tidy up:** finds invalid, redundant, shadowed and unused rules, and rules that could be merged.
- **Import / Export:** `.lsrules` files.
- **Subscribe:** paste an HTTPS URL of an `.lsrules` file. It is updated daily. New allow rules from a subscription stay off until you enable them; change this in Settings.

## Network Monitor

- **Search** with words and tokens: `app:safari host:apple country:DE city:"New York" since:2h denied incoming`.
- **Chart:** pick a range (1 hour to 12 months) or drag across bars to zoom.
- **Grouping:** by app, by domain or by country. Click a group to open it, and a server to inspect it.
- **Map:** shows where servers are. Click a dot to filter by country.
- **Allow / Deny** (permanently or for 1 hour) creates a rule for that app and server.

## Control Center

Click the shield in the menu bar.

- **Widgets:** mode, profile, insights for the last 10 minutes, a 30-minute traffic graph (hover to scrub), and recent connections with 1-hour allow or deny.
- **Customize:** show, hide, reorder or resize widgets.
- **Detach:** turns the panel into a floating window. **Attach** puts it back.

## Blocklists

Lists deny outgoing connections for every app.

- **Spamhaus DROP:** on by default.
- **AdGuard DNS filter:** ads and trackers.
- **StevenBlack:** ads and malware, and an adult-content list.
- **Phishing Army**

You can add your own lists by URL (hosts, domain, address, adblock or `.lsrules` format), or type one. A rule you create for the same server overrides a list.

## Menus and versions

- **Right-click** any row for its actions. That covers a connection in the Network Monitor, a DNS lookup, a rule, an alert or a blocklist. Actions include allow or deny the server or its whole domain, timed rules, block for every app, show only this, and copy.
- **Right-click the menu bar icon** to open Hush, switch mode, or open the Security Checkup or About. **Quit Hush** is there too. Protection keeps running after you quit: the service and extension do the filtering.
- **About Hush** (sidebar, or the version line at the bottom of the sidebar) shows the version and build of the app, background service and network extension. It also has what's new, where your data lives, and credits. If an update leaves the service on an older build, a banner offers **Restart service**.

## Security Checkup

The first page lists every protection, green, amber or red, with a fix button. **Turn on all protections** switches on everything Hush can.

The checkup also shows:
- **FileVault:** whether Hush's history is encrypted on disk.
- **macOS firewall:** whether it blocks incoming connections.
- **VPN tunnel:** whether one is carrying your traffic.

Hush encrypts DNS and blocks plain-text traffic. Hiding *which* servers you use from your Wi-Fi or provider needs a VPN such as Cloudflare WARP.

## DNS Protection

The system DNS proxy turns on as soon as any of these is on:

- **Filtering:** blocked names get 0.0.0.0 before any connection is made. Choose categories (malware, phishing, ads and trackers, adult, gambling, social media) and add your own **block** or **always allow** domains.
- **Safe browsing:** SafeSearch on Google and Bing; YouTube Restricted Mode, moderate or strict.
- **Bypass protection:** apps cannot use their own DNS, whether DoH services, DNS over TLS/QUIC, iCloud Private Relay or Firefox's automatic DoH. Add VPN clients that need their own DNS as **trusted network apps** (Security Checkup).
- **Rebinding protection:** public names cannot point at your local network.
- **Encryption:** lookups go to the chosen resolver (Quad9, Cloudflare, Mullvad, AdGuard, AdGuard Family) over HTTPS, TLS or QUIC, with a fallback. VPN and local names keep using the network's resolver.

Also on the page:
- **Last 24 hours:** lookups, the blocked share, reasons, the most blocked names, and the apps that ask most.
- **Lookups:** a searchable log with a "blocked only" filter.

Browsers cache answers: restart the browser after changing these settings.

## Reviewing by site visit

In **Alerts & Review → By site visit**, each page load is one card. For example, "Google Chrome opened youtube.com" lists `youtube.com`, `ytimg.com`, `googlevideo.com` and the rest. Tick what you want, then **Allow checked** or **Allow checked, deny the rest**. Rules apply to that app, for the whole domain. **Network Monitor → By site visit** shows the same grouping for all traffic. The grouping is a best guess from timing: two sites loading at the same moment can share a card.

## Profiles

Rules can belong to a profile; rules without one always apply. Profiles switch automatically by Wi-Fi network (needs Location access for Hush), router, or DNS domain. If no profile matches, the default rules apply.

## Sounds

- **Per rule:** give a rule a sound in the editor. Rise and Geiger scale with the amount of data the connection moved.
- **Denied connections:** Settings can play a sound whenever a connection is denied.

## Settings

- **Dock icon:** show or hide it.
- **Open at login**
- **If Hush is not working:** allow (default) or block.
- **Retention:** connection log for 1–366 days; traffic statistics for up to 12 months.
- **Application groups**
- **Backup and restore:** settings, rules, groups, profiles and list sources, in one file.
- **Erase history**

## Command line

`/Applications/Hush.app/Contents/Helpers/hush`:

- `status`
- `mode alert|silent-allow|silent-deny`
- `rules list|export|import|delete|tidy`
- `alerts list|answer`
- `log [--follow --json]`
- `dns`
- `blocklists list|refresh|enable|disable`
- `settings get|set`
- `profile list|use`
- `backup`, `restore`

## Uninstall

1. **Content filter:** turn it off in Setup.
2. **Background service:** remove it in System Settings → Login Items. If you used the administrator install, run `sudo launchctl bootout system/xyz.shafik.hush.daemon; sudo rm /Library/LaunchDaemons/xyz.shafik.hush.daemon.plist`.
3. **Network extension:** remove it in System Settings → Login Items & Extensions.
4. **App:** delete Hush from Applications.
5. **Data:** delete `/Library/Application Support/Hush`.
