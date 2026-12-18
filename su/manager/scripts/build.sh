#!/usr/bin/env bash
# Build and debug-sign the minimal kgslsu manager APK.
#
#   bash android/scripts/build.sh
#
# Output: <kgslsu dir>/kgslsu-manager.apk  (override: KGSLSU_OUT_APK=...)
# Uses only Android SDK build-tools 29.0.3 + platform android-29 + a full JDK.
# No Gradle, no AndroidX, no network access at build time.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"

require_sdk
require_jdk

BUILD_DIR="$PROJECT_DIR/build"
OUT_APK="${KGSLSU_OUT_APK:-$(cd "$PROJECT_DIR/.." && pwd)/kgslsu-manager.apk}"
KEYSTORE="${KGSLSU_KEYSTORE:-$PROJECT_DIR/keystore/kgslsu-debug.p12}"
KEY_ALIAS="kgslsu"
KEYSTORE_PASS="android"

echo "== environment =="
echo "project   $PROJECT_DIR"
echo "sdk       $SDK_DIR"
echo "javac     $JAVAC"
"$JAVAC" -version
echo "output    $OUT_APK"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/res" "$BUILD_DIR/gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex"

echo
echo "== 1/7 aapt2 compile (resources -> resources.zip) =="
"$BT_DIR/aapt2" compile --dir "$PROJECT_DIR/res" -o "$BUILD_DIR/res/resources.zip"

echo
echo "== 2/7 aapt2 link (resources + compiled manifest -> base.apk) =="
"$BT_DIR/aapt2" link \
    -o "$BUILD_DIR/base.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$PROJECT_DIR/AndroidManifest.xml" \
    --java "$BUILD_DIR/gen" \
    --min-sdk-version 29 \
    --target-sdk-version 29 \
    "$BUILD_DIR/res/resources.zip"

echo
echo "== 3/7 javac (Java 8 bytecode, android.jar on the classpath) =="
mapfile -t JAVA_SOURCES < <(find "$PROJECT_DIR/src" "$BUILD_DIR/gen" -name '*.java' -print | sort)
"$JAVAC" --release 8 -encoding UTF-8 -Xlint:all,-options -classpath "$ANDROID_JAR" \
    -d "$BUILD_DIR/classes" "${JAVA_SOURCES[@]}"

echo
echo "== 4/7 d8 (classes -> classes.dex, min-api 29) =="
mapfile -t CLASS_FILES < <(find "$BUILD_DIR/classes" -name '*.class' -print | sort)
"$BT_DIR/d8" --release --min-api 29 --lib "$ANDROID_JAR" \
    --output "$BUILD_DIR/dex" "${CLASS_FILES[@]}"
ls -l "$BUILD_DIR/dex/classes.dex"

echo
echo "== 5/7 add classes.dex to the APK and zipalign =="
cp "$BUILD_DIR/base.apk" "$BUILD_DIR/unsigned.apk"
(cd "$BUILD_DIR/dex" && zip -q -j "$BUILD_DIR/unsigned.apk" classes.dex)
"$BT_DIR/zipalign" -f -p 4 "$BUILD_DIR/unsigned.apk" "$BUILD_DIR/aligned.apk"

echo
echo "== 6/7 debug keystore (generated once, then reused) =="
if [ ! -f "$KEYSTORE" ]; then
    mkdir -p "$(dirname "$KEYSTORE")"
    "$KEYTOOL" -genkeypair -keystore "$KEYSTORE" -storetype PKCS12 \
        -storepass "$KEYSTORE_PASS" -keypass "$KEYSTORE_PASS" \
        -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 10950 \
        -dname "CN=KGSLSU Debug, OU=kgslsu, O=KGSLSU, C=CN"
else
    echo "reusing $KEYSTORE"
fi

echo
echo "== 7/7 apksigner (v1 + v2) =="
# build-tools 29.0.3's apksigner 0.9, when v3 is enabled, emits a v3-only APK
# and verify then reports v2=false. Android 10 would accept v3-only, but v1+v2
# is the widest-compatibility choice and verifies as v2=true, so v3 is off.
mkdir -p "$(dirname "$OUT_APK")"
"$BT_DIR/apksigner" sign \
    --ks "$KEYSTORE" --ks-type PKCS12 --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$KEYSTORE_PASS" --key-pass "pass:$KEYSTORE_PASS" \
    --min-sdk-version 29 \
    --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled false \
    --out "$OUT_APK" "$BUILD_DIR/aligned.apk"

"$BT_DIR/apksigner" verify --verbose --print-certs "$OUT_APK"

echo
echo "== result =="
ls -l "$OUT_APK"
sha256sum "$OUT_APK"
md5sum "$OUT_APK"
echo "APK: $OUT_APK"
echo
echo "Next: bash scripts/verify.sh   and   bash scripts/test-core.sh"
