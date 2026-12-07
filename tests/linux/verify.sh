#!/usr/bin/env bash
# DisLMDB full release verification, run INSIDE the Linux image.
# Expects /tmp/repo.tar (source snapshot) and /out (writable log directory).
# Prints one summary line per stage and exits non-zero if any stage failed.
# Driven by tests/linux/run.sh; see tests/testing.rst.
set -u

LOOPS="${DISLMDB_VERIFY_LOOPS:-5}"
case "$LOOPS" in ''|*[!0-9]*) echo "DISLMDB_VERIFY_LOOPS must be a number" >&2; exit 2 ;; esac

fail=0
stage() { # stage <label> <rc> [extra]
    if [ "$2" -ne 0 ]; then fail=1; fi
    echo "$1 rc=$2${3:+ $3}"
}
warns() { grep -c 'warning:' "$1" 2>/dev/null || true; }

mkdir -p "$HOME/src" && cd "$HOME/src" || exit 2
tar --warning=no-unknown-keyword -xf /tmp/repo.tar || { echo "cannot unpack /tmp/repo.tar" >&2; exit 2; }
echo "arch: $(uname -m)  cc: $(clang --version | head -1)"

make lib > /out/lib.log 2>&1; rc=$?
stage "lib" "$rc" "warnings=$(warns /out/lib.log)"
[ "$rc" -eq 0 ] || { tail -20 /out/lib.log; exit 1; }

make check > /out/check.log 2>&1; rc=$?
suites=$(grep -cE '^--- ' /out/check.log)
bad=$(grep -E '^--- ' /out/check.log | grep -vcE ': ([0-9]+)/\1 passed')
stage "make check" "$rc" "suites=$suites failing_suites=$bad warnings=$(warns /out/check.log) $(grep 'E2E summary' /out/check.log)"

make check-install > /out/install.log 2>&1; stage "check-install" "$?"

rm -rf /tmp/cb /tmp/cprefix
{ cmake -S . -B /tmp/cb -DCMAKE_INSTALL_PREFIX=/tmp/cprefix \
    && cmake --build /tmp/cb -j4 \
    && cmake --install /tmp/cb; } > /out/cmake.log 2>&1
stage "cmake build+install" "$?" "warnings=$(warns /out/cmake.log)"

bash tests/install/check_cmake_consumer.sh /tmp/cprefix > /out/cmake_consumer.log 2>&1
stage "cmake consumer" "$?"

make py-bindings go-bindings rust-bindings > /out/bindings.log 2>&1
stage "bindings (py/go/rust)" "$?" "warnings=$(warns /out/bindings.log)"

make check-fault-loop DISLMDB_FAULT_LOOPS="$LOOPS" > /out/fault_loop.log 2>&1
stage "fault loop (${LOOPS}x)" "$?" "$(tail -1 /out/fault_loop.log)"

if [ "${DISLMDB_VERIFY_FULL:-0}" = "1" ]; then
    make check-stress > /out/stress.log 2>&1
    stage "stress" "$?" "$(tail -1 /out/stress.log)"
    make check-quic-soak > /out/quic_soak.log 2>&1
    stage "quic soak" "$?" "$(tail -1 /out/quic_soak.log)"
    make check-slos > /out/slos.log 2>&1
    stage "slo gate" "$?" "$(tail -1 /out/slos.log)"
fi

if [ "$fail" -eq 0 ]; then echo "VERIFY PASSED"; else echo "VERIFY FAILED"; fi
exit "$fail"
