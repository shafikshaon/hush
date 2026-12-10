# Building, signing and installing on macOS

## Requirements

- macOS 15 or later; Xcode 27 or later at `/Applications/Xcode.app` (scripts set `DEVELOPER_DIR`, so `xcode-select` can stay on the Command Line Tools).
- Rust stable via rustup in `~/.cargo`; the build adds the `aarch64-apple-darwin` and `x86_64-apple-darwin` targets.
- XcodeGen (`brew install xcodegen`); the project is generated from `macos/project.yml`.
- A paid Apple Developer Program team (773VX9J2VD), with its Apple ID signed in to Xcode (Settings → Accounts). Developer ID export needs the Account Holder role.

No signing secrets live in the repository.

## Bundle layout

```
Hush.app/Contents/
  MacOS/Hush                     app (C main → Rust hush_app_main, Dioxus UI)
  MacOS/hushd                    daemon (C main → Rust hushd_main)
  Helpers/hush                   command line tool (C main → Rust hush_cli_main)
  Library/SystemExtensions/xyz.shafik.hush.extension.systemextension
                                 Swift shim + Rust staticlib (filter and DNS proxy)
  Library/LaunchDaemons/xyz.shafik.hush.daemon.plist
  Resources/AppIcon.icns
```

`macos/build-rust.sh` runs before the Xcode targets. It builds the four Rust static libraries for both architectures and merges them with `lipo`. The CLI target is named `hush-cli` (product `hush`): a target called `hush` collides with `Hush` on case-insensitive disks.

## Entitlements

| Component | Entitlements |
|---|---|
| App | `com.apple.developer.networking.networkextension` = content-filter-provider, dns-proxy; `com.apple.developer.system-extension.install`; `com.apple.security.personal-information.location` |
| Extension | the same Network Extension values; App Sandbox; app group `773VX9J2VD.xyz.shafik.hush`; `network.client` |

Archives are signed for development and use the plain values. The Developer ID export converts them to `content-filter-provider-systemextension` and `dns-proxy-systemextension` (verified on the exported bundle, Xcode 27.2).

## Development build

`macos/dev-install.sh` builds Debug with a timestamp build number, copies the app to /Applications and relaunches it. The new build number makes macOS replace the running extension. The app requests activation on every launch, and the daemon restarts itself when its binary changes.

## Release build

`macos/release.sh`:

1. Archive (Release, universal).
2. Export for Developer ID and upload for notarization (`destination=upload`, through the Xcode account; no app-specific password needed).
3. Wait for `xcodebuild -exportNotarizedApp`.
4. Staple, then check Gatekeeper (`spctl` must say "Notarized Developer ID").
5. Build `dist/Hush-<version>.dmg` with an Applications shortcut and the volume icon, then verify it.

## First run on a Mac

Hush must run from /Applications. The user approves three things:

1. The system extension: System Settings → General → Login Items & Extensions → Network Extensions.
2. The filter configuration: the "would like to filter network content" prompt.
3. The background service: Login Items → Allow in the Background.

### Known macOS issue with the background service

On this machine (macOS 27.2), Background Task Management kept the SMAppService daemon `[enabled, disallowed]` even after the user allowed it. The record showed `Developer Name: (null)`. Similar community reports exist ([OpenLogi #2309](https://github.com/AprilNEA/OpenLogi/issues/2309), [Stats #3716](https://github.com/exelban/stats/issues/3716)) without a confirmed root cause.

Hush works around it:

- **Install** unregisters and registers again.
- **Install with administrator password** installs a classic `/Library/LaunchDaemons` plist with an absolute program path and bootstraps it. This is the path that worked here.

### Useful commands

```sh
systemextensionsctl list                                   # extension state and version
sfltool dumpbtm | grep -B4 -A8 hushd                       # background item approval
log stream --predicate 'subsystem == "xyz.shafik.hush.extension"' --info
tail -f /var/log/hushd.log
/Applications/Hush.app/Contents/Helpers/hush status
```
