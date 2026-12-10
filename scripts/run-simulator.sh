#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
DEVICE="${1:?Pass the simulator UDID}"
shift
cd "$ROOT"
if [[ "${LP_SKIP_BUILD:-0}" != 1 ]]; then
xcodebuild -project LocalProxy.xcodeproj -scheme LocalProxy -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' -derivedDataPath DerivedData CODE_SIGNING_ALLOWED=NO build
fi
STAGING="$(mktemp -d -t localproxy-simulator)"
trap 'rm -rf "$STAGING"' EXIT
APP="$STAGING/LocalProxy.app"
ditto --norsrc --noextattr "$ROOT/DerivedData/Build/Products/Debug-iphonesimulator/LocalProxy.app" "$APP"
xattr -cr "$APP"
xcrun simctl boot "$DEVICE" 2>/dev/null || true
xcrun simctl bootstatus "$DEVICE" -b
BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$APP/Info.plist")"
xcrun simctl install "$DEVICE" "$APP"
xcrun simctl terminate "$DEVICE" "$BUNDLE_ID" 2>/dev/null || true
xcrun simctl launch "$DEVICE" "$BUNDLE_ID" --smoke-server "$@"
