#!/bin/bash
# Builds the distributable Hush.dmg:
#   archive (Release, universal) -> Developer ID export -> notarization through
#   the Xcode account -> staple -> disk image with an Applications shortcut.
# Requires Xcode signed in to the team's Apple account. Output: dist/Hush-<version>.dmg
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
ROOT="$(cd .. && pwd)"
OUT="$ROOT/target/release-build"
DIST="$ROOT/dist"
BUILD=$(date +%Y%m%d%H%M)
VERSION=$(awk -F'"' '/MARKETING_VERSION/ {print $2; exit}' project.yml)
CRATES_VERSION=$(awk -F'"' '/^version/ {print $2; exit}' "$ROOT/Cargo.toml")
if [ "$VERSION" != "$CRATES_VERSION" ]; then
  echo "Version mismatch: project.yml says $VERSION, Cargo.toml says $CRATES_VERSION" >&2
  exit 1
fi
mkdir -p "$OUT" "$DIST"

options() { # $1 = export | upload
  cat > "$OUT/Export-$1.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>method</key><string>developer-id</string>
  <key>signingStyle</key><string>automatic</string>
  <key>teamID</key><string>773VX9J2VD</string>
  <key>destination</key><string>$1</string>
</dict></plist>
PLIST
}

echo "1/5 Archiving build ${BUILD}…"
xcodegen generate -q </dev/null >/dev/null
rm -rf "$OUT/Hush.xcarchive"
xcodebuild -project Hush.xcodeproj -scheme Hush -configuration Release -derivedDataPath "$ROOT/target/xcode-release" \
  -archivePath "$OUT/Hush.xcarchive" -allowProvisioningUpdates CURRENT_PROJECT_VERSION="$BUILD" archive > "$OUT/archive.log" 2>&1 \
  || { grep -E 'error:' "$OUT/archive.log" | sort -u; exit 1; }

echo "2/5 Uploading to Apple's notary service…"
options upload
rm -rf "$OUT/upload"
xcodebuild -exportArchive -archivePath "$OUT/Hush.xcarchive" -exportOptionsPlist "$OUT/Export-upload.plist" \
  -exportPath "$OUT/upload" -allowProvisioningUpdates > "$OUT/upload.log" 2>&1 \
  || { grep -iE 'error' "$OUT/upload.log" | sort -u; exit 1; }

echo "3/5 Waiting for notarization…"
for i in $(seq 1 60); do
  rm -rf "$OUT/notarized"
  if xcodebuild -exportNotarizedApp -archivePath "$OUT/Hush.xcarchive" -exportPath "$OUT/notarized" > "$OUT/notarized.log" 2>&1; then
    break
  fi
  [ "$i" = 60 ] && { echo "notarization did not finish in 30 minutes"; tail -5 "$OUT/notarized.log"; exit 1; }
  sleep 30
done
APP="$OUT/notarized/Hush.app"
xcrun stapler validate "$APP" >/dev/null
spctl -a -t exec "$APP"

echo "4/5 Building the disk image…"
STAGE="$OUT/dmg"
rm -rf "$STAGE"; mkdir -p "$STAGE"
ditto "$APP" "$STAGE/Hush.app"
ln -s /Applications "$STAGE/Applications"
cp App/AppIcon.icns "$STAGE/.VolumeIcon.icns"
DMG="$DIST/Hush-$VERSION.dmg"
rm -f "$DMG" "$OUT/rw.dmg"
hdiutil create -volname "Hush $VERSION" -srcfolder "$STAGE" -fs HFS+ -format UDRW -ov "$OUT/rw.dmg" >/dev/null
MNT=$(hdiutil attach -readwrite -noverify -noautoopen "$OUT/rw.dmg" | awk -F'\t' '/\/Volumes\// {print $NF; exit}')
"$DEVELOPER_DIR/Tools/SetFile" -a C "$MNT" || true
hdiutil detach "$MNT" >/dev/null
hdiutil convert "$OUT/rw.dmg" -format ULFO -o "$DMG" >/dev/null
rm -f "$OUT/rw.dmg"

echo "5/5 Verifying…"
hdiutil verify "$DMG" >/dev/null
CHECK=$(hdiutil attach -nobrowse -noverify -noautoopen "$DMG" | awk -F'\t' '/\/Volumes\// {print $NF; exit}')
spctl -a -t exec "$CHECK/Hush.app"
codesign --verify --deep --strict "$CHECK/Hush.app"
hdiutil detach "$CHECK" >/dev/null
shasum -a 256 "$DMG" | tee "$DMG.sha256"
echo "Done: $DMG (version $VERSION, build $BUILD)"
