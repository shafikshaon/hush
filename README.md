# Hush

A per-application network monitor and firewall for macOS, written in Rust. It shows which app connects where, asks before unknown connections go out, and blocks what you deny. It also encrypts DNS and applies blocklists for ads, malware, phishing and adult content.

Personal use. macOS 15 or later, Apple Silicon and Intel.

## What it is, and is not

Hush is a **privacy tool**. It is good at showing and stopping legitimate software that phones home. It is **not a hardened security product**:

- Software running as root, or with kernel access, can turn Hush off.
- An allowed app can carry anyone's data: a script that drives your browser looks like your browser.
- Scripts run by a shared interpreter (`python3`, `node`) all look like that interpreter.
- Host names come from the app, the TLS handshake or recent DNS answers. Shared addresses, encrypted handshakes (ECH) and apps' own DNS-over-HTTPS can hide or confuse them.
- Nothing is filtered before Hush starts during boot.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Install

1. Open `Hush-<version>.dmg` and drag **Hush** to **Applications**. It must run from /Applications.
2. Open Hush and go to **Setup**:
   - **Background service → Install.** Allow it in System Settings → General → Login Items & Extensions. If macOS keeps it blocked (a known macOS bug), use **Install with administrator password**.
   - **Network extension → Install.** Allow it in System Settings.
   - **Content filter → Turn on.** Click **Allow** in the prompt.
3. Optional: **DNS** page → choose a resolver (for example AdGuard Family) → turn on **Encrypted DNS**.

The user guide is in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Build

```sh
cargo test --workspace                   # all Rust tests
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check                         # license allowlist
macos/dev-install.sh                     # Debug build, installed into /Applications
macos/release.sh                         # notarized dist/Hush-<version>.dmg
```

Requirements and signing are covered in [docs/MACOS_BUILD.md](docs/MACOS_BUILD.md).

## Documents

[Design](docs/DESIGN.md) · [Feature parity](docs/PARITY.md) · [Decisions](docs/DECISIONS.md) · [Open questions](docs/OPEN_QUESTIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [Third-party notices](docs/THIRD_PARTY.md)

Private project. `crates/hush-ebpf` is a GPL-2.0-only placeholder from the original Linux plan and is not built.
