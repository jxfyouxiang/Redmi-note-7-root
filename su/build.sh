#!/usr/bin/env bash
# build.sh - cross-compile kgslsu (su client + root daemon) as a static aarch64 binary.
# Desktop only.  Run from WSL:  bash build.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

API="${API:-29}"
NDK_ROOT="${NDK_ROOT:-$HOME/android-ndk-r27c}"
TOOLCHAIN="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64"
CC="$TOOLCHAIN/bin/aarch64-linux-android${API}-clang"
READELF="$TOOLCHAIN/bin/llvm-readelf"

CFLAGS=(-O2 -g0 -Wall -Wextra -Werror -static)

echo "== kgslsu build =="
"$CC" --version | head -n 1
sha256sum kgslsu.c
"$CC" "${CFLAGS[@]}" kgslsu.c -o kgslsu

ls -l kgslsu
stat -c '%s bytes' kgslsu
md5sum kgslsu
sha256sum kgslsu
"$READELF" -h kgslsu | grep -E 'Class:|Machine:|Type:'
if "$READELF" -l kgslsu | grep -q INTERP; then
	echo "ERROR: PT_INTERP present" >&2
	exit 1
fi
if "$READELF" -d kgslsu 2>/dev/null | grep -q NEEDED; then
	echo "ERROR: DT_NEEDED present" >&2
	exit 1
fi
echo "static check: no PT_INTERP, no DT_NEEDED -> OK"
