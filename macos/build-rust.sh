#!/bin/bash
# Builds the Rust static libraries for both Mac architectures and merges them.
# Runs as an Xcode build phase; Xcode's environment is dropped so cargo and C
# build scripts see a clean toolchain.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="${HOME}/.cargo/bin/cargo"
RUSTUP="${HOME}/.cargo/bin/rustup"
TARGETS="aarch64-apple-darwin x86_64-apple-darwin"
LIBS="hush_extension hush_ui hush_daemon hush_cli"
OUT="$ROOT/target/universal/release"

for t in $TARGETS; do
  env -i HOME="$HOME" PATH="/usr/bin:/bin:/usr/sbin:/sbin:$HOME/.cargo/bin" "$RUSTUP" target add "$t" >/dev/null
  env -i HOME="$HOME" PATH="/usr/bin:/bin:/usr/sbin:/sbin:$HOME/.cargo/bin" MACOSX_DEPLOYMENT_TARGET=15.0 \
    "$CARGO" build --manifest-path "$ROOT/Cargo.toml" --release --locked --target "$t" \
    -p hush-extension -p hush-ui -p hush-daemon -p hush-cli
done
mkdir -p "$OUT"
for lib in $LIBS; do
  inputs=()
  for t in $TARGETS; do inputs+=("$ROOT/target/$t/release/lib$lib.a"); done
  lipo -create "${inputs[@]}" -output "$OUT/lib$lib.a.tmp"
  mv "$OUT/lib$lib.a.tmp" "$OUT/lib$lib.a"
done
echo "Rust libraries ready in $OUT"
