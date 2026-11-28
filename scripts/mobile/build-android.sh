#!/bin/bash
# One command: the controller-only mesh C ABI as Android shared libraries (Go
# c-shared) for arm64-v8a and x86_64, linked for 16 KiB pages and exporting
# only the noli_mesh_* functions, packaged as an AAR (jni/<abi>/libnolimesh.so
# stored uncompressed at 16 KiB offsets), then the 16 KiB (check-16k.sh:
# readelf LOAD alignment, zipalign -P 16) and symbol checks.
# Output: build/mobile/android/noli-mesh.aar, jniLibs/<abi>/libnolimesh.so and
# include/noli_mesh.h (override with OUT=...).
# Needs the Android NDK (ANDROID_NDK, or ANDROID_HOME/ndk/NDK_VERSION), the
# build-tools zipalign (ZIPALIGN, or ANDROID_HOME/build-tools/36.0.0) and python3.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT=${OUT:-$ROOT/build/mobile/android}
: "${ANDROID_HOME:=/opt/homebrew/share/android-commandlinetools}"
: "${NDK_VERSION:=30.0.16248370}"
: "${ANDROID_NDK:=$ANDROID_HOME/ndk/$NDK_VERSION}"
ANDROID_API=$(python3 "$ROOT/scripts/release/mobile.py" minimum android) # the one declared minimum
host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64 # the NDK ships universal binaries here on Apple silicon
NDK_BIN="$ANDROID_NDK/toolchains/llvm/prebuilt/$host/bin"
[ -x "$NDK_BIN/llvm-readelf" ] || { echo "Android NDK not found at $ANDROID_NDK"; exit 2; }
export READELF="$NDK_BIN/llvm-readelf"
rm -rf "$OUT"
mkdir -p "$OUT/include"
cp "$ROOT/bindings/c/noli_mesh.h" "$OUT/include/"
# Go would otherwise export its cgo runtime entry points from the library too.
printf '{\n  global: noli_mesh_*;\n  local: *;\n};\n' > "$OUT/exports.map"

for spec in arm64-v8a:arm64:aarch64 x86_64:amd64:x86_64; do
  IFS=: read -r abi goarch triple <<<"$spec"
  mkdir -p "$OUT/jniLibs/$abi"
  echo "== Go c-shared $abi"
  (cd "$ROOT" && GOOS=android GOARCH="$goarch" CGO_ENABLED=1 CC="$NDK_BIN/${triple}-linux-android${ANDROID_API}-clang" \
    go build -buildmode=c-shared -trimpath \
    -ldflags="-s -w '-extldflags=-Wl,-z,max-page-size=16384 -Wl,--version-script=$OUT/exports.map'" \
    -o "$OUT/jniLibs/$abi/libnolimesh.so" ./bindings/c)
  rm -f "$OUT/jniLibs/$abi/libnolimesh.h"
  "$ROOT/scripts/mobile/check-16k.sh" "$OUT/jniLibs/$abi/libnolimesh.so"
done
rm -f "$OUT/exports.map"

NM="$NDK_BIN/llvm-nm" "$ROOT/scripts/mobile/check-symbols.sh" "$OUT"/jniLibs/*/libnolimesh.so
python3 "$ROOT/scripts/release/mobile.py" aar "$OUT/noli-mesh.aar" "$ANDROID_API" \
  arm64-v8a="$OUT/jniLibs/arm64-v8a/libnolimesh.so" x86_64="$OUT/jniLibs/x86_64/libnolimesh.so"
"$ROOT/scripts/mobile/check-16k.sh" "$OUT/noli-mesh.aar"
for so in "$OUT"/jniLibs/*/libnolimesh.so "$OUT/noli-mesh.aar"; do echo "$so: $(du -h "$so" | cut -f1)"; done
