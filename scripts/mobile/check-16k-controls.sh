#!/bin/bash
# Controls for the Android 16 KiB gate (check-16k.sh), with the real NDK and
# zipalign: a tiny library linked for 4 KiB pages and an AAR whose library
# entry starts 4 KiB into a 16 KiB page must both FAIL; the same library linked
# for 16 KiB pages in an AAR from mobile.py must PASS. A gate that passes
# everything would otherwise go unnoticed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
: "${ANDROID_HOME:=/opt/homebrew/share/android-commandlinetools}"
: "${NDK_VERSION:=30.0.16248370}"
: "${ANDROID_NDK:=$ANDROID_HOME/ndk/$NDK_VERSION}"
host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
NDK_BIN="$ANDROID_NDK/toolchains/llvm/prebuilt/$host/bin"
export READELF="$NDK_BIN/llvm-readelf"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gate="$ROOT/scripts/mobile/check-16k.sh"
printf 'int noli_mesh_control(void) { return 16; }\n' > "$work/control.c"
api=$(python3 "$ROOT/scripts/release/mobile.py" minimum android)
for pages in 4096 16384; do
  "$NDK_BIN/aarch64-linux-android$api-clang" -shared -fPIC -Wl,-z,max-page-size=$pages \
    -o "$work/lib$pages.so" "$work/control.c"
done
python3 "$ROOT/scripts/release/mobile.py" aar "$work/aligned.aar" "$api" arm64-v8a="$work/lib16384.so"
python3 "$ROOT/scripts/release/mobile.py" aar "$work/misaligned.aar" "$api" arm64-v8a="$work/lib16384.so" --phase 4096

expect() { # pass|fail file
  if "$gate" "$2"; then got=pass; else got=fail; fi
  [ "$got" = "$1" ] || { echo "CONTROL FAILED: expected the gate to $1 $2"; exit 1; }
}
expect fail "$work/lib4096.so"
expect pass "$work/lib16384.so"
expect fail "$work/misaligned.aar"
expect pass "$work/aligned.aar"
echo "PASS 16 KiB gate controls: 4 KiB library and misaligned AAR rejected; 16 KiB library and aligned AAR accepted"
