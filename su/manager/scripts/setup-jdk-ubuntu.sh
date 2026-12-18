#!/usr/bin/env bash
# Ubuntu 26.04 workaround (no root needed).
#
# The WSL image used for this build carried only openjdk-25-jre-headless and
# /usr/bin/javac was an ecj wrapper that fails with
#   Could not find or load main class org.eclipse.jdt.internal.compiler.batch.Main
# This script downloads the matching openjdk-25-jdk-headless and
# openjdk-25-jre-headless .deb files with apt-get download and extracts them
# under <sdk>/jdk. It then creates <sdk>/jdk/current -> extracted JDK home.
#
# Any other full JDK 17+ works too: set KGSLSU_JAVA_HOME=/path/to/jdk.
set -euo pipefail

SDK_DIR="${1:-${KGSLSU_ANDROID_SDK:-$HOME/android-sdk}}"
JDK_ROOT="$SDK_DIR/jdk"
DEB_DIR="$SDK_DIR/jdk-deb"
JDK_HOME="$JDK_ROOT/usr/lib/jvm/java-25-openjdk-amd64"

if [ -x "$JDK_ROOT/current/bin/javac" ] && [ -x "$JDK_ROOT/current/bin/java" ] \
        && "$JDK_ROOT/current/bin/javac" -version >/dev/null 2>&1; then
    echo "have   $JDK_ROOT/current"
    "$JDK_ROOT/current/bin/javac" -version
    exit 0
fi

mkdir -p "$DEB_DIR" "$JDK_ROOT"
cd "$DEB_DIR"
apt-get download openjdk-25-jdk-headless openjdk-25-jre-headless
for f in openjdk-25-jdk-headless_*.deb openjdk-25-jre-headless_*.deb; do
    echo "extract $f"
    dpkg-deb -x "$f" "$JDK_ROOT"
done

ln -sfn "$JDK_HOME" "$JDK_ROOT/current"

"$JDK_ROOT/current/bin/java" -version
"$JDK_ROOT/current/bin/javac" -version
echo "JDK ready at $JDK_ROOT/current"
