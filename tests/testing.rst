DisLMDB testing procedures
==========================

Back to the project `README.rst <../README.rst>`_ (see *Build & test* and
*Verification status* there).

This file is the authoritative description of how DisLMDB is tested and what
"passing" means for a release. Every command is run from the repository root.

.. contents::
   :local:
   :depth: 2

Ground rules
------------

- **Clang only.** The Makefile and CMake both reject GCC and every other
  compiler. Linux lanes run in an image that installs only ``clang``.
- **Zero warnings.** A build or test run that prints ``warning:`` is a failed
  run. Fix the cause; never delete functionality to silence a warning.
- **Pass means all of it.** Every suite must report ``N/N passed``; a suite
  that prints fewer passes than checks, or exits non-zero, fails the lane.
- **No Python in the build.** Python appears only as an *optional binding*
  (``make py-bindings``); the test harness is C, shell and KDL.
- **Never commit test databases.** ``dbg_*/`` and ``*.mdb`` are git-ignored.
  If a test or debug session stored a ``cluster_key``, treat it as exposed
  and rotate it.

Quick reference
---------------

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - Command
     - Needs
     - What it runs
   * - ``make check-sandbox``
     - nothing special
     - Unit + in-memory rigs. No LMDB ``mmap``; safe in agent sandboxes
   * - ``make unit``
     - nothing special
     - ``check-sandbox`` plus the library-backed crypto test
   * - ``make check-integration``
     - normal host shell (``mmap``)
     - LMDB-backed multi-node integration suites, then e2e goldens
   * - ``make e2e``
     - normal host shell
     - Scenarios ``01``–``06`` diffed against ``tests/e2e/expected``
   * - ``make check``
     - normal host shell
     - ``check-sandbox`` + ``unit`` + ``check-integration`` (**the gate**)
   * - ``make check-install``
     - normal host shell
     - Stage-install, then compile and run a pkg-config consumer
   * - ``make check-stress``
     - normal host shell
     - 20× ``raft_mtls``, 20× ``raft_quic``, matrix, churn, cluster rig
   * - ``make check-quic-soak``
     - normal host shell
     - ``DISLMDB_QUIC_SOAK_ROUNDS`` (default 30) × QUIC raft + churn, PKI reject
   * - ``make measure-slos``
     - normal host shell
     - Election / catch-up p50 and p99 (``DISLMDB_SLO_ROUNDS``, default 10)
   * - ``make check-orb``
     - Docker or OrbStack
     - Real process-per-node cluster; see ``tests/orb/README.md``
   * - ``tests/linux/run.sh``
     - Docker or OrbStack
     - Full release verification on Linux arm64 / x86_64 (below)

Agent and CI sandboxes block LMDB ``mmap``. Use ``make check-sandbox`` there
and run everything else from a normal shell.

Test layers
-----------

.. list-table::
   :header-rows: 1
   :widths: 16 26 58

   * - Layer
     - Location
     - What it proves
   * - Harness
     - ``tests/harness/test_harness.h``
     - Shared ``EXPECT_*`` helpers; each suite prints ``--- name: N/N passed ---``
   * - Unit
     - ``tests/unit/``
     - Raft state machine (including the leader no-op), crypto, metrics format,
       transport adaptation, mTLS, QUIC substrate (handshake, 1-RTT, key update)
   * - Rig
     - ``tests/rig/``
     - In-memory multi-node and fault injection (no LMDB)
   * - Integration
     - ``tests/integration/``
     - Real LMDB clusters: every transport × mTLS cell, topology modes, shard
       map, membership and leave, ACL/RBAC, indexes, versioned values, WAL
       chaos, leader kill, PBFT view change, geo regions
   * - E2E
     - ``tests/e2e/``
     - Scripted scenarios against golden transcripts
   * - Install
     - ``tests/install/``
     - Installed headers, library and ``dislmdb.pc`` work for an outside
       consumer (pkg-config and CMake ``find_package``)
   * - Orb
     - ``tests/orb/``
     - Separate containers, real network, join and shard-prefix scenarios
   * - Linux
     - ``tests/linux/``
     - Reproducible Clang-only Linux image and the release verification script

Procedures
----------

Everyday development
~~~~~~~~~~~~~~~~~~~~

.. code-block:: bash

   make check-sandbox        # fast loop; safe anywhere
   make check                # before every push, on a normal host shell

To run one suite, build it and run it from ``build/`` (working directories are
relative to ``build/``)::

   make build/bin/test_raft && (cd build && ./bin/test_raft)

Release verification
~~~~~~~~~~~~~~~~~~~~

A release candidate must pass **all three platforms** with zero warnings:
macOS (arm64), Linux arm64 and Linux x86_64.

1. **macOS (host):**

   .. code-block:: bash

      make check                 # 52 suites, e2e 6/6
      make check-install
      cmake -S . -B /tmp/cb -DCMAKE_C_COMPILER=clang -DCMAKE_INSTALL_PREFIX=/tmp/cprefix
      cmake --build /tmp/cb -j && cmake --install /tmp/cb
      bash tests/install/check_cmake_consumer.sh /tmp/cprefix
      make py-bindings go-bindings rust-bindings ts-bindings

2. **Linux (container), one run per architecture:**

   .. code-block:: bash

      tests/linux/run.sh arm64
      tests/linux/run.sh amd64     # emulated on Apple silicon: ~15-25 minutes

   Each run builds the image once (``tests/linux/Dockerfile``, Ubuntu 24.04 +
   Clang), snapshots the working tree, and executes
   ``tests/linux/verify.sh`` inside it:

   - ``make lib`` and ``make check`` (all suites, e2e, warning count)
   - ``make check-install``
   - CMake Release build + install + consumer project
   - Python, Go and Rust bindings
   - **Fault loop:** ``test_raft_leader_kill``, ``test_raft_fault``,
     ``test_fault_tolerance`` and ``test_raft_tcp`` repeated
     ``DISLMDB_VERIFY_LOOPS`` times (default 5) to flush out timing flakes

   Logs and ``summary.txt`` are written to ``build/linux-verify/<arch>/``. The
   script ends with ``VERIFY PASSED`` and exit code 0, or ``VERIFY FAILED``.

3. **Soak (pre-release / nightly):** ``make check-stress`` and
   ``make check-quic-soak``; re-run ``make measure-slos`` on new hardware and
   compare with ``docs/soak_slos.kdl``.

4. **Containers:** ``make check-orb``. Select the transport with
   ``DISLMDB_ORB_TRANSPORT=tcp|udp|both``. The admin test port is published on
   ``127.0.0.1`` only.

CMake builds must be warning-free as well. A Release build uses ``-Werror`` for
project code; third-party Mbed TLS is compiled with ``-w`` by design.

Coverage added with the current hardening work
----------------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Area
     - Where it is tested
   * - Leader no-op on election (Raft §8); reserved entries never reach the
       state machine and cannot be proposed
     - ``tests/unit/test_raft.c``
   * - Exactly-once forwarded writes: replay skip, out-of-order sequence,
       out-of-window rejection, session pruning, origin binding, forgery
       rejection
     - ``tests/integration/test_acl.c`` (``check_forward_dedupe``)
   * - QUIC key update: phase bit, previous-key window, peer-confirmation
       rule, packet-count triggers, reserved-bit rejection
     - ``tests/unit/test_quic_substrate.c``
   * - mTLS hostname-verification contract (IP peers opt out explicitly)
     - ``tests/rig/test_mtls_tcp_rig.c``, ``tests/unit/test_mtls.c``
   * - Live-counter mirroring (metrics vs stats are bounded, not identical)
     - ``tests/integration/test_udp.c``

E2E golden workflow
-------------------

1. Add or edit ``tests/e2e/scenarios/<name>.in`` (the scenario language is
   documented at the top of ``tests/e2e/e2e_runner.c``).
2. Run ``build/bin/e2e_runner tests/e2e/scenarios/<name>.in`` from ``build/``.
3. Review the transcript line by line; place the approved output in
   ``tests/e2e/expected/<name>.out``.
4. ``make e2e`` fails on any drift from the golden file. Never regenerate a
   golden to make a failure go away without understanding the diff.

Writing tests
-------------

- Include ``tests/harness/test_harness.h``; use ``EXPECT_TRUE``, ``EXPECT_EQ_INT``
  and ``EXPECT_STREQ`` with a unique check name.
- Shared cluster helpers live in ``tests/integration/it_cluster.h``. Use
  per-test ports and per-test database directories; clean them up on success.
- **Never assert exact equality on live counters.** Heartbeats keep them moving;
  read before and after and assert the value lies between the two snapshots.
- **Never assert immediately after an asynchronous event** (an election, a
  commit, a peer restart). Poll with a bounded deadline instead.
- Add the suite to the ``Makefile`` lists *and* to ``CMakeLists.txt``, then to
  the matching ``unit-sandbox`` / ``integration`` target so ``make check`` runs it.
- A new failure mode needs a new test in the same change.

Triage
------

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Symptom
     - First thing to check
   * - ``Failed to open environment: Operation not permitted``
     - Running inside a sandbox that blocks ``mmap``/``/tmp`` writes; use a
       normal shell, or ``make check-sandbox``
   * - mTLS handshake fails against an IP address
     - Mbed TLS >= 3.6.3 requires an explicit hostname decision on every
       verifying client; see ``src/network/dislmdb_mtls.c``
   * - Passes on arm64, fails on x86_64 (or the reverse)
     - Timing flake; run the suite in a loop with ``tests/linux/run.sh`` and
       read ``build/linux-verify/<arch>/<suite>_<n>.log``
   * - ``ld: warning: ignoring duplicate libraries``
     - A CMake target links ``dislmdb_mbedtls`` more than once
   * - Raft suite hangs on a leader change
     - Check the forwarded-write path (``raft_forward_exactly_once``) and the
       election timeouts in the suite's configuration
