# Feature parity

Scope: **macOS only, personal use** (ADR 011, 012). Linux is out of scope, so there is no Linux column.

Status:
- `done`: implemented, with a test or live check.
- `done*`: implemented and tested, but not yet exercised live on this Mac.
- `n/a`: out of scope, with the reason.

"Live" means observed on the owner's Mac (macOS 27.2) with the installed app. Test paths are relative to `crates/`.

## 3.1 Interception and identity

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.1.1 | Outgoing TCP per process, IPv4 and IPv6 | done | Live (Chrome, Safari, nsurlsessiond…); `hush-platform-macos/src/dataplane.rs` tests |
| 3.1.2 | Outgoing UDP per process | done | Live (QUIC, DNS, NTP); UDP pause tests in `dataplane.rs` |
| 3.1.3 | Incoming TCP per process | done* | Direction from `NEFilterFlow.direction`; engine tests with incoming rules (`hush-core/tests/precedence.rs`) |
| 3.1.4 | Incoming UDP per process | done* | As 3.1.3 |
| 3.1.5 | Code-signature identity (team + signing ID), trusted only when Apple-anchored | done | `hush-platform-macos/src/codesign.rs` tests; live (signed apps show their team) |
| 3.1.6 | Executable path fallback | done | Same; unsigned tools are matched by path |
| 3.1.7 | Path + SHA-256 identity | n/a | Linux-only design (ADR 011) |
| 3.1.8 | Package identity (dpkg/rpm) | n/a | Linux only |
| 3.1.9 | "All system processes" group | done | Built-in group; property tests (`hush-core/tests/properties.rs`) |
| 3.1.10 | User-defined application groups | done | Settings → Application groups; engine and property tests |
| 3.1.11 | Simulator group | done | `simulator_group_matches_system_and_user_simulator_apps` |
| 3.1.12 | Host name from DNS observation | done | Live: 70 of 257 sampled flows; `dns_answers_name_later_flows` |
| 3.1.13 | Host name from the extension (system name, TLS SNI) | done | Live: 69 system, 25 TLS; `peeks_for_tls_names_then_decides`, `sni.rs` tests |

## 3.2 Alerts and modes

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.2.1 | Alert for each unmatched connection | done | Live; `paused_flows_become_one_alert_and_an_answer_creates_a_rule` |
| 3.2.2 | Process scope: app or group (or any) | done | Alert window; `rule_from_answer` tests |
| 3.2.3 | Destination scope: host, domain, address, any, port, protocol | done | Alert window; `domain_answers_must_contain_the_host` |
| 3.2.4 | Duration: once, until quit, until restart, N minutes, forever | done | `once_answers_settle_without_rules`, `temporary_rules_expire` |
| 3.2.5 | Pending-connection handling | done | `udp_pauses_are_settled_before_the_os_drops_them`; live |
| 3.2.6 | Silent Mode, allow | done | Live; `switching_to_silent_mode_releases_waiting_connections` |
| 3.2.7 | Silent Mode, deny | done | `rules_modes_and_pausing` |
| 3.2.8 | Review queue for unanswered connections | done | `silent_mode_connections_queue_for_review_once`, `without_a_ui_alerts_fall_back_and_queue_for_review` |
| 3.2.9 | Sounds for rules and for denials | done | Rule editor and Settings; `tones.rs` tests |
| 3.2.10 | Built-in tones, some scaling with data volume | done | `renders_valid_wavs_that_scale` |

## 3.3 Rules

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.3.1 | Match process/group and direction | done | `hush-core/tests/precedence.rs`, `properties.rs` (engine equals reference on 2,000 random cases per run, 50,000 once) |
| 3.3.2 | Match host, domain with subdomains, IP/CIDR, ranges | done | Same; `ranges_become_minimal_cidrs` |
| 3.3.3 | Match port, port range, protocol | done | `steps3_and_4_ports_then_protocol` |
| 3.3.4 | Via pairs, owner, ask action | done | `step6_via_pairs`, `steps7_and_8_owner_then_direction`, `step10_allow_beats_ask` |
| 3.3.5 | Documented, tested precedence | done | DESIGN.md §7; one test per step; benchmarks |
| 3.3.6 | Bidirectional rules | done | `DirectionMatch::Both`; `.lsrules` export splits them |
| 3.3.7 | Rule groups, one-click toggle | done | Rules page; `inactive_rules_are_ignored` |
| 3.3.8 | Remote rule-group subscriptions | done | `subscriptions_hold_allow_rules_for_approval`; HTTPS-only check |
| 3.3.9 | `.lsrules` import | done | `parses_the_published_example`, `parses_blocklist_keys_and_details` |
| 3.3.10 | `.lsrules` export | done | `export_then_import_round_trips` |
| 3.3.11 | Profiles | done | `profiles_switch_with_the_network`; Profiles page |
| 3.3.12 | Automatic profile switching (Wi-Fi with Location permission, router, DNS domain) | done | Same test; `netwatch.rs` parser tests |
| 3.3.13 | Tidy-up: invalid, redundant, shadowed, unused | done | `hush-core/src/tidy.rs` tests |
| 3.3.14 | Tidy-up: merge suggestions | done | `finds_invalid_unused_and_merges` |
| 3.3.15 | Quick filters | done | `quick_filters` (`hush-ui/src/views/rules.rs`) |
| 3.3.16 | Per-rule hit count and last hit | done | `traffic_and_hits_are_recorded`, `rules_round_trip_with_hits` |

## 3.4 Network Monitor

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.4.1 | Offline world map | done | Natural Earth path in `hush-ui/assets/land.path`; live |
| 3.4.2 | Connection details: volume, location, port, protocol | done | Inspector; live DB-IP lookups |
| 3.4.3 | Real-time activity with one-click allow/deny | done | Inspector and Control Center buttons; `quick_rules_target_the_app_and_server` |
| 3.4.4 | Inspector showing applicable rules | done | `import_export_and_inspect`; `reference::all_matches` checked in property tests |
| 3.4.5 | Live connection log | done | Live; `hush log --follow` |
| 3.4.6 | Grouping by app, domain, country | done | `groups_two_levels` |
| 3.4.7 | Traffic chart up to 12 months, zoom and range | done | `traffic_rolls_up_and_reads_across_tables` |
| 3.4.8 | Token search | done | `parses_tokens_and_flags`, `matches_connections` |

## 3.5 Control Center

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.5.1 | Silent Mode and profile toggles | done | Mode and Profile widgets |
| 3.5.2 | Recent activity including denied | done | Recent widget |
| 3.5.3 | Insights: denied, traffic, DNS | done | Insights widget |
| 3.5.4 | Graph with scrubbing | done | Graph widget |
| 3.5.5 | Temporary allow/deny | done | 1-hour buttons; `quick_rules_target_the_app_and_server` |
| 3.5.6 | Customizable, resizable widgets | done | `layout_moves_and_round_trips`; panel is resizable |
| 3.5.7 | Detachable always-on-top window | done | Detach/Attach |

## 3.6 Blocklists

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.6.1 | Curated catalog with licenses (malware, ads, phishing, adult) | done | `catalog()`; THIRD_PARTY.md; `real_catalog_lists_parse` (live) |
| 3.6.2 | Hosts format | done | `parses_hosts_files` |
| 3.6.3 | Domain-list format | done | `parses_domain_lists` |
| 3.6.4 | IP/CIDR format (including Spamhaus JSON lines) | done | `parses_address_lists_including_drop_json` |
| 3.6.5 | Adblock format (`||domain^`, exceptions) | done | `parses_adblock_lists` |
| 3.6.6 | Hourly, daily, weekly updates | done | `schedules_and_refuses_http`, `builtin_groups_are_protected_and_catalog_is_seeded` |
| 3.6.7 | ETag / If-Modified-Since | done | `downloads_a_real_list_and_honours_validators` (live) |
| 3.6.8 | Integrity checks and atomic swap | done | Rejects empty or mostly unparsable downloads; `saves_atomically_and_loads`. Publishers offer no signatures to verify against. |
| 3.6.9 | Custom lists: local, self-hosted, import | done | `local_blocklists_publish_entries_once`; Blocklists page |

## 3.7 DNS encryption

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.7.1 | DNS over HTTPS (HTTP/2) | done | `resolves_over_doh_dot_and_doq` (live) |
| 3.7.2 | DNS over TLS | done | Same |
| 3.7.3 | DNS over QUIC | done | Same |
| 3.7.4 | Resolver presets (Quad9, Cloudflare, Mullvad, AdGuard, AdGuard Family) | done | Same; `adguard_blocks_ads` (live) |
| 3.7.5 | Fallback resolver | done | `falls_back` (live) |
| 3.7.6 | Per-resolver metrics | done | `Upstream::metrics`; DNS page |
| 3.7.7 | Searchable lookup log linked to apps | done | `dns_search`; live log from DNS observation |
| 3.7.8 | System DNS integration (DNS proxy, split DNS, captive portals) | done* | `routes_local_and_split_names`; proxy builds and activates, but has not been switched on on this Mac yet |

## Beyond parity: DNS protection, encrypted traffic, review by site

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| X.1 | DNS filtering with your rules and blocklists (0.0.0.0 / ::), per asking app | done | `dns_blocks_only_name_rules_for_any_port`, `policies_answer_without_the_network` |
| X.2 | Categories: malware, phishing, ads & trackers, adult, gambling, social media | done | `catalog()`; `catalog_is_merged_into_existing_installs` |
| X.3 | Your own DNS allow and block domains | done | DNS Protection page (rules for every app) |
| X.4 | SafeSearch (Google, Bing) and YouTube Restricted Mode | done | `special_names`, `safe_search_rewrites_google` (live) |
| X.5 | Bypass protection: DoH/DoT/DoQ services, port 853, iCloud Private Relay, Firefox canary | done | `special_names`, `bypass_protection_adds_builtin_rules_and_dns_reasons_are_readable` |
| X.6 | DNS rebinding protection | done | `detects_rebinding` |
| X.7 | DNS analytics (24 h: blocked share, reasons, top names and apps) | done | `dns_stats_and_blocked_filter` |
| X.8 | Block unencrypted connections (HTTP, FTP, Telnet, POP3, IMAP) | done | `unencrypted_block_spares_local_devices_and_trusted_apps` |
| X.9 | Trusted network apps (VPN clients such as Cloudflare WARP) | done | Same test |
| X.10 | Security Checkup (Hush, FileVault, macOS firewall, VPN tunnel) | done | `checkup_reflects_settings`, `parses_system_tools` |
| X.11 | Review by site visit (group a page load's domains, allow/deny in one go) | done | `bursts_become_visits_labelled_by_the_first_site`, `review_items_can_be_dismissed_but_waiting_ones_cannot` |
| X.12 | Smart alerts (same-site servers of an allowed site) | done | `smart_alerts_match_the_same_site`, `smart_alerts_allow_servers_of_an_allowed_site` |
| X.13 | Batch alerts (one decision per page load) | done | `batch_for` in the alert window; grouping tests in `sites.rs` |
| X.14 | Learning mode | done | `learning_counts_what_it_recorded` |
| X.15 | Snooze (menu bar, links) | done | `snooze_allows_then_ends_with_a_notice`, `temporary_modes` |
| X.16 | Why was this blocked? | done | `every_reason_has_an_explanation`, `remedies_fit_the_cause` |
| X.17 | Blocked-site notifications | done | `first_connections_and_blocked_sites_notify`, `notices_respect_preferences` |
| X.18 | Live activity in the menu bar | done | `activity_bars` |
| X.19 | Daily rule backups and undo | done | `undo_reverts_new_changed_and_deleted_rules`, `daily_backups_can_be_listed_and_restored` |
| X.20 | Tamper alerts | done | `tamper_detection_reports_only_losses` |
| X.21 | First-connection alerts with app reputation | done | `first_seen_and_app_reports`, `reputations` |
| X.22 | Leak test | done | `judgements` in `leak.rs` |
| X.23 | Per-app data limits and upload warnings | done | `data_limits_warn_and_block_until_midnight`, `uploads_warn_once_an_hour` |
| X.24 | Focus and Shortcuts (`hush://` links) | done | `links` in `urlcmd.rs` |
| X.25 | VPN kill switch | done | `kill_switch_follows_vpn_and_network`, `kill_switch_rules_override_allow_rules_but_spare_local_and_vpn`, `kill_switch_rules_follow_the_vpn` |
| X.26 | Public Wi-Fi guard and per-network profiles | done | `untrusted_networks_are_announced_once` |
| X.27 | Away mode (screen locked) | done | `away_mode_denies_while_locked`, `lock_state` |
| X.28 | Quiet macOS services | done | `quiet_services_cover_only_apple_services_and_yield_to_your_rules` |
| X.29 | Weekly privacy report and tracker score | done | `grades_and_summary` |
| X.30 | Country blocking | done | `blocked_countries_become_a_generated_list`, `country_networks_from_the_installed_database` |
| X.31 | Newly registered domain lists | done | catalog entries (HaGeZi NRD) |
| X.32 | Exact per-site grouping (browser helper) | done | `native_messages`, `manifests_agree`, `browser_helper_labels_connections_with_their_page` |
| X.33 | Encrypted database | done | `encrypted_databases_migrate_and_need_the_key` |
| X.34 | Lookalike-site detection and blocking | done | `catches_lookalikes`, `leaves_real_sites_alone`, `lookalikes_are_blocked_unless_you_allow_them`, `lookalikes_notify_as_threats`; zero false positives over 378 real names |
| X.35 | Startup item monitor | done | `startup_items`, `startup_items_baseline_then_report_new_ones` |
| X.36 | Exposure audit and scan blocking | done | `lsof_output`, `scans_and_attacks`, `scans_are_reported_and_blocked_for_a_day` |
| X.37 | Schedules | done | `windows`, `lockdown_schedules_and_budgets`, `schedules_switch_rules_on_and_off_with_the_clock` |
| X.38 | Daily time budgets | done | `devices_sensors_and_budget_minutes`, `budgets_block_after_the_daily_minutes` |
| X.39 | Lockdown | done | `lockdown_schedules_and_budgets`, `lockdown_is_a_builtin_rule` |
| X.40 | Block one app's trackers | done | `AppTrackers` request; tracker sets as in X.29 |
| X.41 | While-you-were-away summary | done | `unlocking_after_a_while_summarises_what_connected` |
| X.42 | Camera, microphone and screen log | done | `sensor_lines`, `sensors_are_logged_and_flagged_when_locked` |
| X.43 | Device list and new-device alerts | done | `arp_and_vendors`, `devices_baseline_then_new_ones` |
| X.44 | Daily self-check with regression alerts | done | `self_check_helpers` |
| X.45 | Simple view | done | Settings → Sidebar |
| X.46 | Search everything | done | `finds_everything` |
| X.47 | HTTPS interception detection | done | `verdicts`, `interception_is_reported_once_a_day`; live check on the owner's network verified 3 of 3 |
| X.48 | Threat-intelligence list (HaGeZi TIF medium) | done | catalog entry |
| X.49 | Metered networks (iPhone hotspot detected) | done | `metered_networks_pause_background_downloads`, `hotspots_pause_background_downloads` |
| X.50 | Captive-portal helper | done | `sign_in_pages_pause_the_kill_switch_until_signed_in` |
| X.51 | Log export (CSV, JSON) | done | `csv_quotes_what_needs_it` |

## 3.8 CLI

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.8.1 | Read and change settings | done | Live; `parses_answers` |
| 3.8.2 | Export and import rules and groups | done | Live |
| 3.8.3 | List and answer alerts | done | Live (released 23 held connections) |
| 3.8.4 | Stream decisions as JSON lines | done | Live (`hush log --follow --json`) |
| 3.8.5 | Silent Mode and profile switching | done | Live |

## 3.9 Product

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.9.1 | License keys | n/a | Personal use (ADR 012) |
| 3.9.2 | Trial | n/a | Personal use |
| 3.9.3 | Demo mode | n/a | Personal use |
| 3.9.4 | Settings backup and restore | done | `backup_restore_round_trip`, `settings_and_permissions` |
| 3.9.5 | Auto-update design | n/a | Personal use; dev builds update the extension and daemon in place (MACOS_BUILD.md) |
| 3.9.6 | Installable package | done | Notarized `dist/Hush-<version>.dmg` (`macos/release.sh`); Gatekeeper "Notarized Developer ID" |

## 3.10 Deferred

| ID | Feature | Status | Test or evidence |
|---|---|---|---|
| 3.10.1 | Research Assistant: trait and IPC message only | done | `hush-plugin-api`; `Request::Explain` |
