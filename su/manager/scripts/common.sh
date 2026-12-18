#!/usr/bin/env bash
# Shared environment resolution for the kgslsu manager build scripts.
# Source this file; do not execute it directly.

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK_DIR="${KGSLSU_ANDROID_SDK:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
BT_DIR="$SDK_DIR/build-tools/29.0.3"
ANDROID_JAR="$SDK_DIR/platforms/android-29/android.jar"

# The Ubuntu 26.04 image used for this build has only a JRE and its
# /usr/bin/javac is a broken ecj wrapper. scripts/setup-jdk-ubuntu.sh puts a
# full JDK (extracted from Ubuntu packages) under $SDK_DIR/jdk/current.
# KGSLSU_JAVA_HOME can point at any other full JDK 17+ install.
CANDIDATE_JAVA_HOME=""
if [ -n "${KGSLSU_JAVA_HOME:-}" ]; then
    CANDIDATE_JAVA_HOME="$KGSLSU_JAVA_HOME"
elif [ -x "$SDK_DIR/jdk/current/bin/javac" ] && [ -x "$SDK_DIR/jdk/current/bin/java" ]; then
    CANDIDATE_JAVA_HOME="$SDK_DIR/jdk/current"
elif [ -n "${JAVA_HOME:-}" ] && [ -x "${JAVA_HOME}/bin/javac" ] && [ -x "${JAVA_HOME}/bin/java" ]; then
    CANDIDATE_JAVA_HOME="$JAVA_HOME"
fi

if [ -n "$CANDIDATE_JAVA_HOME" ]; then
    JAVA_HOME="$CANDIDATE_JAVA_HOME"
    JAVAC="$JAVA_HOME/bin/javac"
    JAVA="$JAVA_HOME/bin/java"
    KEYTOOL="$JAVA_HOME/bin/keytool"
    export JAVA_HOME
    export PATH="$JAVA_HOME/bin:$PATH"
else
    JAVAC="$(command -v javac || true)"
    JAVA="$(command -v java || true)"
    KEYTOOL="$(command -v keytool || true)"
fi

require_sdk() {
    local missing=0
    local tool
    for tool in aapt2 aapt d8 zipalign apksigner dexdump; do
        if [ ! -x "$BT_DIR/$tool" ]; then
            echo "missing build-tools/$tool under $BT_DIR" >&2
            missing=1
        fi
    done
    if [ ! -f "$ANDROID_JAR" ]; then
        echo "missing platform android.jar under $SDK_DIR/platforms/android-29" >&2
        missing=1
    fi
    if [ "$missing" -ne 0 ]; then
        echo "Run scripts/fetch-sdk.sh first (or set KGSLSU_ANDROID_SDK)." >&2
        exit 1
    fi
}

require_jdk() {
    if [ -z "$JAVAC" ] || [ -z "$JAVA" ] || [ ! -x "$JAVAC" ] || [ ! -x "$JAVA" ]; then
        echo "No full JDK found (need bin/javac and bin/java)." >&2
        echo "Run scripts/setup-jdk-ubuntu.sh or set KGSLSU_JAVA_HOME." >&2
        exit 1
    fi
    if ! "$JAVAC" -version >/dev/null 2>&1; then
        echo "$JAVAC is not a working javac. Run scripts/setup-jdk-ubuntu.sh or set KGSLSU_JAVA_HOME." >&2
        exit 1
    fi
}
