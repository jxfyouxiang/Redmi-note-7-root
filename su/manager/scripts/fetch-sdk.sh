#!/usr/bin/env bash
# Fetch the two Android SDK pieces needed by this project into
#   ~/android-sdk/   (override: KGSLSU_ANDROID_SDK or $1)
#
#   build-tools/29.0.3   (aapt2, aapt, in-process d8, zipalign, apksigner)
#   platforms/android-29 (android.jar)
#
# Both archives come straight from dl.google.com and are checked with the
# SHA-256 of the files used for the build in this workspace. No SDK manager,
# no root, no large files on G:.
set -euo pipefail

SDK_DIR="${1:-${KGSLSU_ANDROID_SDK:-$HOME/android-sdk}}"
DL_DIR="$SDK_DIR/downloads"
BT_DIR="$SDK_DIR/build-tools/29.0.3"
PLATFORM_DIR="$SDK_DIR/platforms/android-29"

BT_URL="https://dl.google.com/android/repository/build-tools_r29.0.3-linux.zip"
PLATFORM_URL="https://dl.google.com/android/repository/platform-29_r05.zip"
BT_SHA256="5652d8cd5eaaade0b853bfe0ae6cbfa0706a6f70a0ebb25ca24a6f484ec3d855"
PLATFORM_SHA256="951da8bf175254da74626824f919bd28def64f8828f29dd3b124a535cf4049d8"

mkdir -p "$DL_DIR" "$SDK_DIR/build-tools" "$SDK_DIR/platforms"

fetch_zip() {
    local url="$1" dest="$2" want="$3"
    if [ -f "$dest" ] && printf '%s  %s\n' "$want" "$dest" | sha256sum -c - >/dev/null 2>&1; then
        echo "have   $dest (sha256 ok)"
    else
        echo "fetch  $url"
        curl -fL --retry 3 --max-time 900 -o "$dest.part" "$url"
        mv "$dest.part" "$dest"
        printf '%s  %s\n' "$want" "$dest" | sha256sum -c -
    fi
}

if [ -x "$BT_DIR/aapt2" ] && [ -x "$BT_DIR/d8" ] && [ -x "$BT_DIR/apksigner" ] \
        && [ -f "$BT_DIR/lib/d8.jar" ]; then
    echo "have   $BT_DIR"
else
    fetch_zip "$BT_URL" "$DL_DIR/build-tools_r29.0.3-linux.zip" "$BT_SHA256"
    rm -rf "$DL_DIR/unpack-bt"
    mkdir -p "$DL_DIR/unpack-bt"
    unzip -q "$DL_DIR/build-tools_r29.0.3-linux.zip" -d "$DL_DIR/unpack-bt"
    # The upstream archive has a top-level android-10/ directory.
    rm -rf "$BT_DIR"
    mv "$DL_DIR/unpack-bt/android-10" "$BT_DIR"
    echo "unpacked build-tools -> $BT_DIR"
fi

if [ -f "$PLATFORM_DIR/android.jar" ] && [ -f "$PLATFORM_DIR/build.prop" ]; then
    echo "have   $PLATFORM_DIR"
else
    fetch_zip "$PLATFORM_URL" "$DL_DIR/platform-29_r05.zip" "$PLATFORM_SHA256"
    rm -rf "$DL_DIR/unpack-pl"
    mkdir -p "$DL_DIR/unpack-pl"
    unzip -q "$DL_DIR/platform-29_r05.zip" -d "$DL_DIR/unpack-pl"
    rm -rf "$PLATFORM_DIR"
    mv "$DL_DIR/unpack-pl/android-10" "$PLATFORM_DIR"
    echo "unpacked platform -> $PLATFORM_DIR"
fi

echo
echo "Android SDK pieces ready under $SDK_DIR"
echo "Next: scripts/setup-jdk-ubuntu.sh (once) and then scripts/build.sh"
