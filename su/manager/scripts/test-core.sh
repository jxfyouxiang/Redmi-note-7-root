#!/usr/bin/env bash
# Desktop-only test of the pure-Java protocol layer (RequestFiles.java).
# Compiles with the desktop JDK (no android.jar, no device, no adb).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"
require_jdk

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

"$JAVAC" --release 8 -encoding UTF-8 -Xlint:-options -d "$TMP" \
    "$PROJECT_DIR/src/com/kgslsu/manager/RequestFiles.java" \
    "$PROJECT_DIR/test/com/kgslsu/manager/RequestFilesTest.java"

"$JAVA" -cp "$TMP" com.kgslsu.manager.RequestFilesTest
