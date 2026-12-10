#!/bin/bash
# Development build: builds Debug with a fresh build number (so macOS updates
# the system extension), installs it into /Applications and relaunches.
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
BUILD=$(date +%Y%m%d%H%M)
xcodegen generate -q </dev/null >/dev/null
xcodebuild -project Hush.xcodeproj -scheme Hush -configuration Debug -derivedDataPath ../target/xcode \
  -allowProvisioningUpdates CURRENT_PROJECT_VERSION="$BUILD" build > ../target/xcode-build.log 2>&1 \
  || { grep -E 'error:' ../target/xcode-build.log | sort -u; exit 1; }
osascript -e 'quit app "Hush"' 2>/dev/null || true
sleep 2
ditto ../target/xcode/Build/Products/Debug/Hush.app /Applications/Hush.app
codesign --verify --deep --strict /Applications/Hush.app
open /Applications/Hush.app
echo "Installed build $BUILD"
