#!/bin/sh
# Compile and run tests/install/consumer.c against an installed prefix using
# only the installed files (no repo-relative paths): proves the install tree is
# usable. Uses pkg-config when available; otherwise falls back to explicit
# flags (the .pc file is then NOT exercised — a warning says so).
#   check_consumer.sh <prefix>
set -eu

prefix=${1:?usage: check_consumer.sh <prefix>}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

if command -v pkg-config >/dev/null 2>&1; then
    PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    export PKG_CONFIG_PATH
    version=$(pkg-config --modversion dislmdb)
    cflags=$(pkg-config --cflags dislmdb)
    libs=$(pkg-config --libs dislmdb)
else
    echo "check-install: WARNING pkg-config not found; using explicit flags" >&2
    major=$(sed -n 's/^#define DISLMDB_VERSION_MAJOR \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")
    minor=$(sed -n 's/^#define DISLMDB_VERSION_MINOR \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")
    patch=$(sed -n 's/^#define DISLMDB_VERSION_PATCH \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")
    version="$major.$minor.$patch"
    cflags="-I$prefix/include/dislmdb"
    libs="-L$prefix/lib -ldislmdb"
fi

mkdir "$tmp/db"
# shellcheck disable=SC2086  # flags are intentionally word-split
${CC:-clang} -Wall -Wextra -o "$tmp/consumer" "$here/consumer.c" \
    $cflags $libs "-Wl,-rpath,$prefix/lib"
"$tmp/consumer" "$tmp/db" "$version"
