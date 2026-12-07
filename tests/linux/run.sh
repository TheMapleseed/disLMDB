#!/usr/bin/env bash
# Host driver for the Linux verification lane (Docker / OrbStack).
#
#   tests/linux/run.sh [arm64|amd64] [out_dir]
#
# Builds (once) the Clang-only image, snapshots the working tree (tracked +
# untracked, minus ignored files and files deleted but still indexed), and runs
# tests/linux/verify.sh inside the container. Logs land in out_dir (default
# ./build/linux-verify/<arch>). Exit status is verify.sh's status.
# amd64 on an arm64 host is emulated and takes roughly 15-25 minutes.
set -eu
umask 077

arch="${1:-arm64}"
case "$arch" in
    arm64) platform="linux/arm64" ;;
    amd64) platform="linux/amd64" ;;
    *) echo "usage: $0 [arm64|amd64] [out_dir]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../.." && pwd)
out="${2:-$root/build/linux-verify/$arch}"
image="dislmdb-ci:clang-$arch"
work=$(mktemp -d "${TMPDIR:-/tmp}/dislmdb-verify.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM

command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 2; }
mkdir -p "$out"

if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --platform "$platform" -f "$root/tests/linux/Dockerfile" \
        -t "$image" "$root/tests/linux"
fi

cd "$root"
git ls-files -co --exclude-standard | grep -v node_modules |
    while IFS= read -r f; do [ -e "$f" ] && printf '%s\n' "$f"; done > "$work/files.list"
COPYFILE_DISABLE=1 tar -T "$work/files.list" -cf "$work/repo.tar"

set +e
docker run --rm --platform "$platform" \
    -e "DISLMDB_VERIFY_LOOPS=${DISLMDB_VERIFY_LOOPS:-5}" \
    -e "DISLMDB_VERIFY_FULL=${DISLMDB_VERIFY_FULL:-0}" \
    -v "$out:/out" \
    -v "$work/repo.tar:/tmp/repo.tar:ro" \
    -v "$root/tests/linux/verify.sh:/tmp/verify.sh:ro" \
    "$image" timeout "${DISLMDB_VERIFY_TIMEOUT:-7000}" bash /tmp/verify.sh | tee "$out/summary.txt"
rc=${PIPESTATUS[0]}
echo "EXIT=$rc" | tee -a "$out/summary.txt"
exit "$rc"
