#!/usr/bin/env bash
# Independent checks of the built APK (no device / adb involved).
#   bash scripts/verify.sh [path/to/kgslsu-manager.apk]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"
require_sdk

APK="${1:-$(cd "$PROJECT_DIR/.." && pwd)/kgslsu-manager.apk}"
if [ ! -f "$APK" ]; then
    echo "APK not found: $APK" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAIL=0

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=1; }

echo "== file =="
ls -l "$APK"
stat -c 'size=%s bytes' "$APK"
md5sum "$APK"
sha256sum "$APK"
file "$APK" || true

echo
echo "== aapt dump badging =="
"$BT_DIR/aapt" dump badging "$APK" > "$TMP/badging.txt"
cat "$TMP/badging.txt"

if grep -q "^package: name='com.kgslsu.manager'" "$TMP/badging.txt"; then
    pass "package is com.kgslsu.manager"
else
    fail "package is com.kgslsu.manager"
fi
if grep -q "^sdkVersion:'29'$" "$TMP/badging.txt"; then
    pass "minSdkVersion is 29"
else
    fail "minSdkVersion is 29"
fi
if grep -q "^targetSdkVersion:'29'$" "$TMP/badging.txt"; then
    pass "targetSdkVersion is 29"
else
    fail "targetSdkVersion is 29"
fi
if grep -q "^application-debuggable" "$TMP/badging.txt"; then
    pass "application is debuggable"
else
    fail "application is debuggable"
fi
if grep -q "^uses-permission:" "$TMP/badging.txt"; then
    fail "APK requests no permissions (found uses-permission)"
else
    pass "APK requests no permissions"
fi

echo
echo "== compiled AndroidManifest.xml (aapt2 dump xmltree) =="
"$BT_DIR/aapt2" dump xmltree --file AndroidManifest.xml "$APK" > "$TMP/xmltree.txt"
cat "$TMP/xmltree.txt"

if grep -q "com.kgslsu.manager.PromptActivity" "$TMP/xmltree.txt"; then
    pass "manifest contains PromptActivity"
else
    fail "manifest contains PromptActivity"
fi
if grep -q "android:exported(0x01010010)=true" "$TMP/xmltree.txt"; then
    pass "PromptActivity exported=true"
else
    fail "PromptActivity exported=true"
fi
if grep -q "android:debuggable(0x0101000f)=true" "$TMP/xmltree.txt"; then
    pass "application debuggable=true in manifest"
else
    fail "application debuggable=true in manifest"
fi

echo
echo "== APK entries =="
unzip -l "$APK"
for entry in classes.dex AndroidManifest.xml resources.arsc; do
    if unzip -Z1 "$APK" | grep -qx "$entry"; then
        pass "APK contains $entry"
    else
        fail "APK contains $entry"
    fi
done

echo
echo "== dex classes (dexdump) =="
unzip -p "$APK" classes.dex > "$TMP/classes.dex"
"$BT_DIR/dexdump" "$TMP/classes.dex" > "$TMP/dexdump.txt"
grep -E "Class descriptor" "$TMP/dexdump.txt" || true
for cls in PromptActivity RequestFiles 'R\$string' 'R\$style'; do
    if grep -q "Lcom/kgslsu/manager/${cls};" "$TMP/dexdump.txt"; then
        pass "dex contains com.kgslsu.manager.${cls//\\/}"
    else
        fail "dex contains com.kgslsu.manager.${cls//\\/}"
    fi
done

echo
echo "== apksigner verify --verbose --print-certs =="
if "$BT_DIR/apksigner" verify --verbose --print-certs "$APK" > "$TMP/sig.txt" 2>&1; then
    cat "$TMP/sig.txt"
    pass "apksigner verify"
else
    cat "$TMP/sig.txt"
    fail "apksigner verify"
fi
if grep -q "^Verifies$" "$TMP/sig.txt"; then
    pass "signature verification reports Verifies"
else
    fail "signature verification reports Verifies"
fi
if grep -q "Verified using v2 scheme (APK Signature Scheme v2): true" "$TMP/sig.txt"; then
    pass "v2 signature present (Android 7+ / Android 10 installable)"
else
    fail "v2 signature present"
fi

echo
echo "== zipalign check =="
if "$BT_DIR/zipalign" -c -p 4 "$APK"; then
    pass "zipalign -c -p 4"
else
    fail "zipalign -c -p 4"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "ALL CHECKS PASSED"
else
    echo "SOME CHECKS FAILED"
    exit 1
fi
