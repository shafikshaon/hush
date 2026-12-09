# Hush

A per-application network monitor and firewall for macOS, written in Rust, for personal use.

**Status: stage 1. Design and scaffold only; nothing filters traffic yet.**

Hush is a privacy tool. It is meant to show and block connections from legitimate software that phones home. It is not a hardened security product: malware with root access can disable it, and any program can send data through an app you have allowed. See the threat model in [docs/DESIGN.md](docs/DESIGN.md).

## Develop

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

## Documents

- [Design](docs/DESIGN.md)
- [Open questions](docs/OPEN_QUESTIONS.md)
- [Decisions](docs/DECISIONS.md)
- [Feature parity](docs/PARITY.md)

Private project. `crates/hush-ebpf` is a GPL-2.0-only placeholder from the original Linux plan.
