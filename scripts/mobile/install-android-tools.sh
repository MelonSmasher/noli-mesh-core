#!/bin/bash
# Installs the pinned Android NDK and build-tools (zipalign) for Linux x86_64 CI
# into ANDROID_HOME. Archives are verified by SHA-256 before use; DOWNLOADS may
# be a CI cache, and a cached archive is reused only when its hash matches.
# Google publishes SHA-1 only (repository2-3.xml): these SHA-256 values are of
# archives whose SHA-1 matched it (ndk 5107f898..., build-tools b0b63769...).
# Usage: ANDROID_HOME=/opt/android-sdk DOWNLOADS=.android-downloads install-android-tools.sh
set -euo pipefail
: "${ANDROID_HOME:?set ANDROID_HOME}"
: "${DOWNLOADS:?set DOWNLOADS}"
NDK_VERSION=30.0.16248370
BUILD_TOOLS_VERSION=36.0.0

fetch() { # archive sha256
  local path="$DOWNLOADS/$1"
  mkdir -p "$DOWNLOADS"
  if [ -f "$path" ] && echo "$2  $path" | sha256sum -c --status; then echo "cached $1 (SHA-256 verified)"; return; fi
  rm -f "$path"
  curl -fsSL --retry 3 -o "$path.part" "https://dl.google.com/android/repository/$1"
  if ! echo "$2  $path.part" | sha256sum -c --status; then echo "SHA-256 mismatch for $1"; rm -f "$path.part"; exit 1; fi
  mv "$path.part" "$path"
  echo "downloaded $1 (SHA-256 verified)"
}
fetch android-ndk-r30-linux.zip 753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2
fetch build-tools_r36_linux.zip 5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b

mkdir -p "$ANDROID_HOME/ndk" "$ANDROID_HOME/build-tools"
unpack=$(mktemp -d "$ANDROID_HOME/.unpack.XXXXXX")
trap 'rm -rf "$unpack"' EXIT
unzip -q "$DOWNLOADS/android-ndk-r30-linux.zip" -d "$unpack"
unzip -q "$DOWNLOADS/build-tools_r36_linux.zip" -d "$unpack"
rm -rf "$ANDROID_HOME/ndk/$NDK_VERSION" "$ANDROID_HOME/build-tools/$BUILD_TOOLS_VERSION"
mv "$unpack/android-ndk-r30" "$ANDROID_HOME/ndk/$NDK_VERSION"
mv "$unpack/android-16" "$ANDROID_HOME/build-tools/$BUILD_TOOLS_VERSION"
grep -qx "Pkg.Revision = $NDK_VERSION" "$ANDROID_HOME/ndk/$NDK_VERSION/source.properties"
grep -qx "Pkg.Revision=$BUILD_TOOLS_VERSION" "$ANDROID_HOME/build-tools/$BUILD_TOOLS_VERSION/source.properties"
echo "Android NDK $NDK_VERSION and build-tools $BUILD_TOOLS_VERSION installed in $ANDROID_HOME"
