#!/bin/bash
# Regenerates macos/App/AppIcon.icns from make-icon.swift.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
swift "$DIR/make-icon.swift" "$WORK/icon_1024.png"
SET="$WORK/AppIcon.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$WORK/icon_1024.png" --out "$SET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z $d $d "$WORK/icon_1024.png" --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$DIR/../App/AppIcon.icns"
cp "$WORK/icon_1024.png" "$DIR/icon_1024.png"
rm -rf "$WORK"
echo "AppIcon.icns ready"
