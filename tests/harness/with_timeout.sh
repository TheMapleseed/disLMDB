#!/bin/sh
# with_timeout.sh SECONDS COMMAND [ARGS...]
#
# Portable watchdog for the soak / loop gates (macOS has no `timeout`).
# Runs COMMAND; if it is still running after SECONDS, sends TERM, then KILL
# after 5 more seconds, and exits 124 (same convention as GNU timeout).
# Otherwise exits with COMMAND's status.
set -u

usage() { echo "usage: $0 SECONDS COMMAND [ARGS...]" >&2; exit 2; }
case "${1:-}" in ''|*[!0-9]*) usage ;; esac
limit=$1
shift
[ "$#" -gt 0 ] || usage

# mktemp creates the file 0600 and owned by us; the watchdog only writes into it.
marker=$(mktemp "${TMPDIR:-/tmp}/with_timeout.XXXXXX") || exit 2
trap 'rm -f "$marker"' EXIT

"$@" &
child=$!

(
    s=0
    while [ "$s" -lt "$limit" ]; do
        sleep 1
        kill -0 "$child" 2>/dev/null || exit 0
        s=$((s + 1))
    done
    echo fired > "$marker"
    echo "TIMEOUT after ${limit}s: $*" >&2
    kill -TERM "$child" 2>/dev/null
    g=0
    while [ "$g" -lt 5 ] && kill -0 "$child" 2>/dev/null; do
        sleep 1
        g=$((g + 1))
    done
    kill -KILL "$child" 2>/dev/null
    exit 0
) &
watchdog=$!

wait "$child"
rc=$?
if [ -s "$marker" ]; then
    wait "$watchdog" 2>/dev/null
    exit 124
fi
kill "$watchdog" 2>/dev/null
wait "$watchdog" 2>/dev/null
exit "$rc"
