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

## When a page stalls

In Alert mode a page waits while Hush asks about each new server. Five things keep that short:

- **Smart alerts** (Settings, on by default): if an app may use a site, servers of the same site go through without asking. `i.ytimg.com` and `googlevideo.com` count as part of `youtube.com`.
- **Batch alerts**: the alert window asks once per page load ("Chrome wants 12 servers for youtube.com"), with **Allow all**, **Deny all** or **One by one**.
- **Snooze**: right-click the menu bar icon → *Allow everything for 15 minutes*. Blocklists and your deny rules still apply. A banner shows when protection resumes.
- **Learning**: *Learn for 24 hours* allows and records everything. Afterwards, review it under Alerts & Review → By site visit.
- **Browser helper** (Settings → Browser helper, for Chrome, Brave, Edge, Arc and Vivaldi): it groups connections by the tab that made them, exactly, instead of by timing.

## Network

- **VPN kill switch:** *On untrusted Wi-Fi* or *Always* blocks the internet whenever no VPN tunnel is up.
  - The local network and trusted network apps stay reachable, so add your VPN client (for example WARP) in Security Checkup.
  - *Pause 5 minutes* lets you sign in to hotel or airport Wi-Fi.
- **Trusted networks:** press *Trust this network* at home or work. Every other Wi-Fi network counts as untrusted, and joining one shows a notification.
  - Choose a profile for each trusted network, and it switches on automatically there.
- **Away mode:** while the screen is locked, new connections your rules do not allow are blocked silently.
- **Country blocking:** no app may connect to servers located in the countries you tick. Locations are approximate.
- **Data use:**
  - an upload warning when one app sends more than a set amount within 10 minutes;
  - daily limits per app, which notify you or block the app until midnight.

## Notifications

Choose them in Settings → Notifications:
- An app goes online for the first time, with Gatekeeper's verdict on its signature.
- Unusual uploads and data limits.
- Blocked sites (adult, malware, phishing, your own rules; ads are not reported).
- Protection switched off (the firewall, DNS protection or the background service).
- Untrusted Wi-Fi and the kill switch.
- The weekly privacy report.

## Privacy Report

**Privacy Report** covers the last 24 hours, 7 days or 30 days:
- connections, blocks and data per app;
- a **tracker score** (A to F) from the share of each app's lookups that go to advertising and tracking names;
- apps that went online for the first time, with their signature check.

**Export CSV…** saves the table.

## Why was this blocked?

Right-click a connection or a DNS lookup, or press **Why?** in the Inspector. Hush explains which rule, list, mode or protection decided, and offers the fix that fits. For example, *Always allow example.com* overrides a blocklist, and the kill switch points you to your VPN.

## Undo and backups

- **Undo** on the Rules page reverts the last rule change: a new rule, an edit, a deletion or an alert answer.
- Hush also saves rules and settings once a day and keeps two weeks. Restore one from Settings → Automatic daily backups.

## Shortcuts and Focus

Hush understands `hush://` links, so a Shortcuts automation can change it when a Focus starts. For example: *Automation → Work Focus turns on → Open URLs → `hush://category/Social%20media/on`*.

| Link | Does |
|---|---|
| `hush://mode/alert`, `/deny`, `/allow` | Switch mode |
| `hush://profile/Work`, `hush://profile/none` | Switch profile |
| `hush://snooze/15`, `hush://snooze/0` | Snooze for minutes, or resume |
| `hush://learn/1440` | Learn for minutes |
| `hush://category/Adult/on`, `/off` | Turn a blocklist category on or off |
| `hush://open/network` | Show a page |

## Leak test

Security Checkup → **Run leak test** checks three things, using only Hush's own records:
- that a fresh lookup reached Hush and went to your encrypted resolver;
- that apps cannot reach DNS-over-HTTPS services by name;
- that a plain HTTP connection to the internet is blocked.

## Your data at rest

- The database (history, rules, settings) is encrypted with SQLCipher (AES-256). Its key is kept in the System keychain.
  - A copy of the folder, for example in a Time Machine backup, cannot be read without that key.
  - An administrator of this Mac can still reach the key, so FileVault remains the main protection.
- Daily backups contain rules and settings only, no history, and are not encrypted.

## Threat Watch

- **Fake sites:** names made to pass for well-known sites, like `paypa1.com`, `rnicrosoft.com`, or `pаypal.com` with a Cyrillic letter, are blocked at DNS (with DNS filtering on), and you get a notification. An "Always allow" for the name wins.
- **Startup items:**
  - Shows every launch daemon, launch agent and system extension.
  - Anything new or changed is reported within a minute.
  - **Check** runs Gatekeeper on the program.
- **Open to the network:**
  - Lists the programs other devices can connect to.
  - An address that makes 30 attempts, or tries 8 ports, within a minute is blocked for 24 hours. Hush only sees attempts that reach a program that is listening.
- **Camera, microphone and screen:**
  - A log of which app used them, for how long, and what it sent meanwhile.
  - Use while the screen is locked is reported at once.

## Time

- **Lockdown:** blocks everything except the local network, your trusted network apps (VPN) and macOS's own services.
  - It's also in the menu bar menu, and available as `hush://lockdown/on` and `/off`.
- **Daily time budgets:**
  - Minutes a day for sites such as YouTube or social media, counted only while they move data.
  - At 80% you get a warning. At 100% the sites are blocked until midnight.
- **Schedules:** recurring blocks in local time: sites, a blocklist category, or everything except chosen apps.
  - They can run overnight, for example 23:00–06:00.
  - They override your allow rules while active.

## Per-app privacy

- **Block trackers** (Privacy Report, or right-click an app in the Network Monitor): one rule blocks the tracking names that app used in the last 30 days, for that app only.
- **While you were away:** after the screen has been locked for 10 minutes or more, a notification lists the apps that connected. The Privacy Report also shows it.

## Devices

The Network page lists the devices on your network, with maker and address. Every 10 minutes Hush sends one tiny packet to each address, up to 1,024 addresses. The first check of a network only learns what is there. After that, each new device triggers a notification.

## Staying healthy

- **Daily self-check:** once a day Hush runs the Security Checkup and the leak test, and checks that blocklists are updating. It notifies you only about problems that were not there the day before. See Security Checkup → Daily self-check, and use **Run now** any time.
- **Simple view:** Settings → Sidebar shows only Overview, Alerts, Monitor, Network and Settings. The rest is under **More**.
- **Search everything:** the box at the top of the sidebar finds pages, apps, sites, rules and devices. Choosing an app or site opens the Network Monitor already filtered to it.
- **Export history:** Settings → Export history saves the connection or DNS log for the last day, week or month, as CSV or JSON.

## On the road

- **Network checks:** each time you join a network, Hush checks two things.
  - Whether a Wi-Fi sign-in page answers.
  - Whether apple.com, google.com and cloudflare.com present genuine certificates. If two fail, the network is intercepting encrypted traffic: a red banner and a notification tell you to use your VPN or leave.
- **Sign-in pages:** while the kill switch blocks the internet and a sign-in page is found, the kill switch pauses until you are online (at most 5 minutes). It comes back by itself.
- **Metered networks:** on your iPhone hotspot (found automatically) or any network you mark, background downloads wait until you are back. That covers macOS updates, the App Store, iCloud Drive and CloudKit sync, Time Machine, Dropbox, Google Drive, OneDrive, Steam and Adobe.
- **Threat intelligence:** the HaGeZi Threat Intelligence Feeds list (about 290,000 malware, scam and command-and-control domains) is in the Malware category on the Blocklists page. It is off until you switch it on.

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
