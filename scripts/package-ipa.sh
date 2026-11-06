#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
cd "$ROOT"
if [[ "${LP_SKIP_BUILD:-0}" != 1 ]]; then
 xcodebuild -project LocalProxy.xcodeproj -scheme LocalProxy -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath .build/ReleaseDerivedData CODE_SIGNING_ALLOWED=NO build
fi
STAGING="$(mktemp -d -t localproxy-ipa)"
trap 'rm -rf "$STAGING"' EXIT
mkdir -p "$STAGING/Payload" "$ROOT/dist"
APP="$STAGING/Payload/LocalProxy.app"
ditto --norsrc --noextattr "$ROOT/.build/ReleaseDerivedData/Build/Products/Release-iphoneos/LocalProxy.app" "$APP"
ditto --norsrc --noextattr "$ROOT/ThirdParty" "$APP/ThirdParty"
chmod -R u+w "$APP"
xattr -cr "$APP"
# Preserve requested capabilities so sideloading tools can discover them.
# These are ad-hoc signatures, not Apple provisioning signatures.
codesign --force --sign - --entitlements "$ROOT/Config/Tunnel.entitlements" "$APP/PlugIns/LocalProxyTunnel.appex"
codesign --force --sign - --entitlements "$ROOT/Config/App.entitlements" "$APP"
codesign --verify --deep --strict "$APP"
python3 - "$STAGING" "$ROOT/dist/LocalProxy.ipa" <<'PY'
import pathlib,sys,zipfile,plistlib
stage=pathlib.Path(sys.argv[1]); app=stage/'Payload/LocalProxy.app'
for bundle in [app,app/'PlugIns/LocalProxyTunnel.appex']:
    info=plistlib.loads((bundle/'Info.plist').read_bytes())
    assert info['CFBundleSupportedPlatforms']==['iPhoneOS'],info
    assert (bundle/info['CFBundleExecutable']).is_file()
with zipfile.ZipFile(sys.argv[2],'w',zipfile.ZIP_DEFLATED) as archive:
    for item in sorted(stage.rglob('*')):
        if item.is_file(): archive.write(item,item.relative_to(stage))
with zipfile.ZipFile(sys.argv[2]) as archive:
    assert archive.testzip() is None
print(sys.argv[2])
PY
shasum -a 256 "$ROOT/dist/LocalProxy.ipa" > "$ROOT/dist/LocalProxy.ipa.sha256"
