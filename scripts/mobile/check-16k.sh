#!/bin/bash
# The Android 16 KiB page-size gate. Fails unless:
#   - every PT_LOAD segment of every .so is aligned to at least 16 KiB
#     (llvm-readelf -lW), and
#   - every .aar/.apk/.zip passes `zipalign -c -P 16 4`: uncompressed .so
#     entries start on a 16 KiB boundary.
# A library linked for 4 KiB pages loads on 4 KiB devices and fails on 16 KiB
# ones, so a passing build on an emulator proves nothing; this gate does.
# Usage: check-16k.sh FILE...   (READELF and ZIPALIGN override the tools)
set -euo pipefail
: "${ANDROID_HOME:=/opt/homebrew/share/android-commandlinetools}"
: "${NDK_VERSION:=30.0.16248370}"
: "${ANDROID_NDK:=$ANDROID_HOME/ndk/$NDK_VERSION}"
: "${BUILD_TOOLS_VERSION:=36.0.0}"
host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64 # the NDK ships universal binaries here on Apple silicon
READELF=${READELF:-$ANDROID_NDK/toolchains/llvm/prebuilt/$host/bin/llvm-readelf}
ZIPALIGN=${ZIPALIGN:-$ANDROID_HOME/build-tools/$BUILD_TOOLS_VERSION/zipalign}
[ $# -gt 0 ] || { echo "usage: check-16k.sh FILE..."; exit 2; }

status=0
for file in "$@"; do
  case "$file" in
    *.so)
      [ -x "$READELF" ] || { echo "llvm-readelf not found at $READELF"; exit 2; }
      aligns=$("$READELF" -lW "$file" | awk '$1 == "LOAD" { print $NF }')
      if [ -z "$aligns" ]; then echo "FAIL $file: no LOAD segments"; status=1; continue; fi
      bad=0
      for align in $aligns; do
        if (( align < 0x4000 )); then echo "FAIL $file: LOAD segment aligned to $align, below 16 KiB"; bad=1; fi
      done
      [ $bad -eq 0 ] && echo "PASS $file: every LOAD segment is 16 KiB aligned ($(echo $aligns | tr '\n' ' '))"
      status=$((status | bad))
      ;;
    *.aar|*.apk|*.zip)
      [ -x "$ZIPALIGN" ] || { echo "zipalign not found at $ZIPALIGN"; exit 2; }
      if "$ZIPALIGN" -c -P 16 4 "$file" >/dev/null 2>&1; then
        echo "PASS $file: zipalign -c -P 16 4"
      else
        echo "FAIL $file: zipalign -c -P 16 4 rejects it"; "$ZIPALIGN" -c -v -P 16 4 "$file" | grep -v '(OK' | tail -5 || true
        status=1
      fi
      ;;
    *) echo "check-16k.sh: unsupported file $file"; exit 2 ;;
  esac
done
exit $status
