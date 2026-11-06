#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export GOPATH="$ROOT/.tools/gopath" GOMODCACHE="$ROOT/.tools/mod" GOCACHE="$ROOT/.tools/cache"
GO="${GO:-$ROOT/.tools/go/bin/go}"
if [[ ! -x "$GO" ]]; then echo 'Go not found. Run scripts/bootstrap.sh or set GO to your Go executable.' >&2; exit 1; fi
cd "$ROOT/engine"
mkdir -p build/device build/simulator
for platform in device simulator; do
 if [[ "$platform" == device ]]; then sdk=iphoneos; target=arm64-apple-ios16.0; else sdk=iphonesimulator; target=arm64-apple-ios16.0-simulator; fi
 SDK="$(xcrun --sdk "$sdk" --show-sdk-path)"
 env GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC="$(xcrun --find clang)" CGO_CFLAGS="-target $target -isysroot $SDK" CGO_LDFLAGS="-target $target -isysroot $SDK" "$GO" build -buildmode=c-archive -trimpath -o "build/$platform/libLocalProxy.a" .
done
rm -rf build/LocalProxyEngine.xcframework
xcodebuild -create-xcframework -library build/device/libLocalProxy.a -headers "$ROOT/Shared" -library build/simulator/libLocalProxy.a -headers "$ROOT/Shared" -output "$ROOT/engine/build/LocalProxyEngine.xcframework"
