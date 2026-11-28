#!/bin/bash
# One command: the controller-only mesh C ABI as an iOS static XCFramework
# (Go c-archive; ios-arm64 device and ios-arm64-simulator slices) with the
# published header and a module map, then the symbol check.
# Output: build/mobile/ios/NoliMesh.xcframework (override with OUT=...).
# Needs macOS with Xcode. Apps link it with -lresolv and the CoreFoundation and
# Security frameworks, and must not link another Go runtime (see the header).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT=${OUT:-$ROOT/build/mobile/ios}
IOS_MIN=$(python3 "$ROOT/scripts/release/mobile.py" minimum ios) # the one declared minimum
rm -rf "$OUT"
mkdir -p "$OUT"

archive() { # sdk clang-target slice
  local sdk=$1 target=$2 slice=$3 sysroot cc
  sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
  cc=$(xcrun --sdk "$sdk" -f clang)
  mkdir -p "$OUT/$slice"
  echo "== Go c-archive $slice ($target)"
  (cd "$ROOT" && GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC="$cc" \
    CGO_CFLAGS="-isysroot $sysroot -target $target -O2" CGO_LDFLAGS="-isysroot $sysroot -target $target" \
    go build -buildmode=c-archive -trimpath -o "$OUT/$slice/libnolimesh.a" ./bindings/c)
  # cgo's generated header is not the contract; the published header is.
  rm -f "$OUT/$slice/libnolimesh.h"
}
archive iphoneos "arm64-apple-ios$IOS_MIN" device
archive iphonesimulator "arm64-apple-ios$IOS_MIN-simulator" simulator

mkdir -p "$OUT/headers/NoliMesh"
cp "$ROOT/bindings/c/noli_mesh.h" "$OUT/headers/NoliMesh/"
printf 'module NoliMesh {\n  header "noli_mesh.h"\n  export *\n}\n' > "$OUT/headers/NoliMesh/module.modulemap"
xcodebuild -create-xcframework \
  -library "$OUT/device/libnolimesh.a" -headers "$OUT/headers" \
  -library "$OUT/simulator/libnolimesh.a" -headers "$OUT/headers" \
  -output "$OUT/NoliMesh.xcframework"

"$ROOT/scripts/mobile/check-symbols.sh" "$OUT/device/libnolimesh.a" "$OUT/simulator/libnolimesh.a"
for slice in device simulator; do
  echo "$slice: $(lipo -info "$OUT/$slice/libnolimesh.a" 2>&1 | sed 's/.*: //') $(du -h "$OUT/$slice/libnolimesh.a" | cut -f1)"
done
echo "XCFramework: $OUT/NoliMesh.xcframework"
