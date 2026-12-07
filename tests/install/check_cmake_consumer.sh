#!/bin/sh
# Build tests/install/consumer.c through find_package(DisLMDB) against an
# installed prefix (produced by `cmake --install`) and run it.
#   check_cmake_consumer.sh <prefix>
set -eu

prefix=${1:?usage: check_cmake_consumer.sh <prefix>}
here=$(cd "$(dirname "$0")" && pwd)

command -v cmake >/dev/null 2>&1 || {
    echo "check-cmake: cmake not found" >&2
    exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

major=$(sed -n 's/^#define DISLMDB_VERSION_MAJOR \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")
minor=$(sed -n 's/^#define DISLMDB_VERSION_MINOR \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")
patch=$(sed -n 's/^#define DISLMDB_VERSION_PATCH \([0-9]*\).*/\1/p' "$prefix/include/dislmdb/dislmdb.h")

cmake -S "$here/cmake" -B "$tmp/build" -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_C_COMPILER="${CC:-clang}" \
    -DCMAKE_INSTALL_RPATH="$prefix/lib" -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON
cmake --build "$tmp/build"
mkdir "$tmp/db"
"$tmp/build/consumer" "$tmp/db" "$major.$minor.$patch"
