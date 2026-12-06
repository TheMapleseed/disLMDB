"""Binding tests (stdlib unittest). Requires ``make lib`` first."""

from __future__ import annotations

import os
import pickle
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import dislmdb  # noqa: E402
from dislmdb import Env, Perm  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "db")

    def open(self, **kw: object) -> Env:
        env = Env.open(self.path, **kw)  # type: ignore[arg-type]
        self.addCleanup(env.close)
        return env


class KeyValue(Base):
    def test_version(self) -> None:
        text, major, minor, patch = dislmdb.version()
        self.assertTrue(text)
        self.assertGreaterEqual(major, 0)
        self.assertGreaterEqual(minor, 0)
        self.assertGreaterEqual(patch, 0)

    def test_put_get_del(self) -> None:
        env = self.open()
        self.assertIsNone(env.get("t", b"k"))
        env.put("t", b"k", b"v")
        self.assertEqual(env.get("t", b"k"), b"v")
        env.put("t", b"k", b"")
        self.assertEqual(env.get("t", b"k"), b"")
        self.assertTrue(env.delete("t", b"k"))
        self.assertFalse(env.delete("t", b"k"))
        self.assertFalse(env.delete("missing", b"k"))
        self.assertIsNone(env.get("t", b"k"))

    def test_binary_safe(self) -> None:
        env = self.open()
        key, val = b"\x00\xff\x01", bytes(range(256)) * 8
        env.put("t", key, val)
        self.assertEqual(env.get("t", key), val)

    def test_large_value(self) -> None:
        env = self.open(map_size=64 * 1024 * 1024)
        val = os.urandom(1 << 20)
        env.put("t", b"big", val)
        self.assertEqual(env.get("t", b"big"), val)

    def test_persists_across_reopen(self) -> None:
        with Env.open(self.path) as env:
            env.put("t", b"k", b"v")
        with Env.open(self.path) as env:
            self.assertEqual(env.get("t", b"k"), b"v")

    def test_file_modes(self) -> None:
        self.open()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode) & 0o077, 0)
        for name in os.listdir(self.path):
            mode = stat.S_IMODE(os.stat(os.path.join(self.path, name)).st_mode)
            self.assertEqual(mode & 0o077, 0, name)

    def test_threads(self) -> None:
        env = self.open()
        errors: list[BaseException] = []

        def work(n: int) -> None:
            try:
                for i in range(25):
                    k = f"{n}:{i}".encode()
                    env.put("t", k, k)
                    assert env.get("t", k) == k
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        ts = [threading.Thread(target=work, args=(n,)) for n in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errors, [])


class Validation(Base):
    def test_rejects_str_data(self) -> None:
        env = self.open()
        with self.assertRaises(TypeError):
            env.put("t", "k", b"v")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            env.put("t", b"k", "v")  # type: ignore[arg-type]

    def test_key_bounds(self) -> None:
        env = self.open()
        with self.assertRaises(dislmdb.ValidationError):
            env.put("t", b"", b"v")
        with self.assertRaises(dislmdb.ValidationError):
            env.put("t", b"k" * (dislmdb.MAX_KEY_BYTES + 1), b"v")
        env.put("t", b"k" * dislmdb.MAX_KEY_BYTES, b"v")

    def test_value_bound(self) -> None:
        env = self.open()
        with self.assertRaises(dislmdb.ValidationError):
            env.put("t", b"k", b"\x00" * (dislmdb.MAX_VALUE_BYTES + 1))

    def test_db_names(self) -> None:
        env = self.open()
        for bad in ("", "__meta", "a b", "a/b", "../x", "a\x00b", "x" * 65, "é"):
            with self.assertRaises(dislmdb.ValidationError, msg=repr(bad)):
                env.put(bad, b"k", b"v")
        with self.assertRaises(TypeError):
            env.put(b"t", b"k", b"v")  # type: ignore[arg-type]

    def test_version_range(self) -> None:
        env = self.open()
        for bad in (-1, 1 << 64):
            with self.assertRaises(dislmdb.ValidationError):
                env.put_versioned("t", b"k", b"v", bad)
        with self.assertRaises(TypeError):
            env.put_versioned("t", b"k", b"v", True)  # type: ignore[arg-type]
        env.put_versioned("t", b"k", b"v", (1 << 64) - 1)

    def test_open_args(self) -> None:
        with self.assertRaises(dislmdb.ValidationError):
            Env.open("")
        with self.assertRaises(dislmdb.ValidationError):
            Env.open(self.path + "\x00x")
        with self.assertRaises(dislmdb.ValidationError):
            Env.open(self.path, max_dbs=0)
        with self.assertRaises(TypeError):
            Env.open(self.path, enable_acl=1)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Env.open(123)  # type: ignore[arg-type]

    @unittest.skipUnless(os.name == "posix", "posix permissions")
    def test_refuses_world_writable_dir(self) -> None:
        os.makedirs(self.path)
        os.chmod(self.path, 0o777)
        with self.assertRaises(dislmdb.ValidationError):
            Env.open(self.path)

    def test_errors_do_not_leak_data(self) -> None:
        env = self.open()
        secret = b"TOP-SECRET-VALUE"
        with self.assertRaises(dislmdb.ValidationError) as cm:
            env.put("t", b"", secret)
        self.assertNotIn("TOP-SECRET", str(cm.exception))

    def test_no_pickle(self) -> None:
        env = self.open()
        with self.assertRaises(TypeError):
            pickle.dumps(env)

    def test_direct_construction_forbidden(self) -> None:
        with self.assertRaises(TypeError):
            Env(object(), None, 0)  # type: ignore[arg-type]


class Lifecycle(Base):
    def test_closed(self) -> None:
        env = self.open()
        env.close()
        env.close()  # idempotent
        self.assertTrue(env.closed)
        with self.assertRaises(dislmdb.ClosedError):
            env.get("t", b"k")
        with self.assertRaises(dislmdb.ClosedError):
            env.put("t", b"k", b"v")
        with self.assertRaises(dislmdb.ClosedError):
            env.acl_get("x")

    def test_context_manager(self) -> None:
        with Env.open(self.path) as env:
            env.put("t", b"k", b"v")
        self.assertTrue(env.closed)


class Versioned(Base):
    def test_lww(self) -> None:
        env = self.open()
        self.assertIsNone(env.get_versioned("t", b"k"))
        env.put_versioned("t", b"k", b"one", 5)
        self.assertEqual(env.get_versioned("t", b"k"), (5, b"one"))
        with self.assertRaises(dislmdb.OperationRejectedError):
            env.put_versioned("t", b"k", b"stale", 5)
        with self.assertRaises(dislmdb.OperationRejectedError):
            env.put_versioned("t", b"k", b"stale", 4)
        self.assertEqual(env.get_versioned("t", b"k"), (5, b"one"))
        env.put_versioned("t", b"k", b"", 6)
        self.assertEqual(env.get_versioned("t", b"k"), (6, b""))


class Index(Base):
    def test_roundtrip(self) -> None:
        env = self.open()
        self.assertIsNone(env.index_get("p", "i", b"s"))
        self.assertEqual(env.index_scan("p", "i"), [])
        env.index_put("p", "i", b"u1", b"alice", b"a@x")
        env.index_put("p", "i", b"u2", b"bob", b"b@x")
        env.index_put("p", "i", b"u3", b"abe", b"a2@x")
        self.assertEqual(env.index_get("p", "i", b"b@x"), (b"u2", b"bob"))
        self.assertEqual(env.get("p", b"u1"), b"alice")
        rows = env.index_scan("p", "i", prefix=b"a")
        self.assertEqual(
            [(r.secondary_key, r.primary_key, r.primary_val) for r in rows],
            [(b"a2@x", b"u3", b"abe"), (b"a@x", b"u1", b"alice")],
        )
        self.assertEqual(len(env.index_scan("p", "i", limit=1)), 1)
        self.assertEqual(len(env.index_scan("p", "i", limit=0)), 3)
        self.assertTrue(env.index_delete("p", "i", b"u2", b"b@x"))
        self.assertFalse(env.index_delete("p", "i", b"u2", b"b@x"))
        self.assertIsNone(env.index_get("p", "i", b"b@x"))
        self.assertIsNone(env.get("p", b"u2"))

    def test_scan_limit_validation(self) -> None:
        env = self.open()
        with self.assertRaises(dislmdb.ValidationError):
            env.index_scan("p", "i", limit=-1)
        with self.assertRaises(dislmdb.ValidationError):
            env.index_scan("p", "i", prefix=b"")


class Acl(Base):
    def test_enforcement_and_read_gate(self) -> None:
        env = self.open(enable_acl=True)
        env.set_principal("root")
        env.acl_grant("root", Perm.ALL)  # bootstrap
        env.put("t", b"secret", b"v")
        env.acl_grant("reader", Perm.READ)
        self.assertEqual(env.acl_get("reader"), Perm.READ)

        env.set_principal("reader")
        self.assertEqual(env.get("t", b"secret"), b"v")
        with self.assertRaises(dislmdb.NotAuthorizedError):
            env.put("t", b"x", b"y")

        env.set_principal("nobody")
        with self.assertRaises(dislmdb.NotAuthorizedError):
            env.get("t", b"secret")  # READ is enforced on get
        with self.assertRaises(dislmdb.NotAuthorizedError):
            env.acl_grant("nobody", Perm.ALL)

    def test_prefix_and_roles(self) -> None:
        env = self.open(enable_acl=True)
        env.set_principal("root")
        env.acl_grant("root", Perm.ALL)
        env.put("t", b"pub:1", b"a")
        env.put("t", b"priv:1", b"b")
        env.acl_grant_prefix("alice", "pub:", Perm.READ)
        self.assertEqual(env.acl_get_prefix("alice", "pub:"), Perm.READ)
        env.set_principal("alice")
        self.assertEqual(env.get("t", b"pub:1"), b"a")
        with self.assertRaises(dislmdb.NotAuthorizedError):
            env.get("t", b"priv:1")

        env.set_principal("root")
        env.acl_role_define("auditor", Perm.READ)
        self.assertEqual(env.acl_role_get("auditor"), (Perm.READ, ""))
        env.acl_role_assign("carol", "auditor")
        self.assertEqual(env.acl_effective("carol"), Perm.READ)
        env.acl_role_unassign("carol", "auditor")
        self.assertEqual(env.acl_effective("carol"), Perm.NONE)
        env.acl_role_define("scoped", Perm.READ, "pub:")
        self.assertEqual(env.acl_role_get("scoped"), (Perm.READ, "pub:"))
        env.acl_role_undefine("scoped")
        env.acl_revoke_prefix("alice", "pub:")
        self.assertEqual(env.acl_get_prefix("alice", "pub:"), Perm.NONE)

    def test_delegates(self) -> None:
        env = self.open(enable_acl=True)
        env.set_principal("root")
        env.acl_grant("root", Perm.ALL)
        env.acl_grant_delegate("peer-1", "svc")
        env.acl_revoke_delegate("peer-1", "svc")

    def test_acl_input_validation(self) -> None:
        env = self.open(enable_acl=True)
        for bad in ("", "x" * 65, "a\nb", "a\x00b"):
            with self.assertRaises(dislmdb.ValidationError, msg=repr(bad)):
                env.acl_grant(bad, Perm.READ)
        with self.assertRaises(dislmdb.ValidationError):
            env.acl_grant("a", 8)
        with self.assertRaises(TypeError):
            env.acl_grant("a", True)  # type: ignore[arg-type]
        with self.assertRaises(dislmdb.ValidationError):
            env.acl_grant_prefix("a", "p:", Perm.ADMIN)
        with self.assertRaises(dislmdb.ValidationError):
            env.acl_role_define("r", Perm.ADMIN, "p:")
        with self.assertRaises(dislmdb.ValidationError):
            env.acl_grant_delegate("n" * 64, "svc")

    def test_acl_persists(self) -> None:
        with Env.open(self.path, enable_acl=True) as env:
            env.set_principal("root")
            env.acl_grant("root", Perm.ALL)
            env.put("t", b"k", b"v")
        with Env.open(self.path) as env:  # flag is persisted; stays enforced
            env.set_principal("intruder")
            with self.assertRaises(dislmdb.NotAuthorizedError):
                env.get("t", b"k")


class LibraryLoading(unittest.TestCase):
    def _run(self, lib: str) -> str:
        import subprocess

        code = "import dislmdb;\ntry:\n dislmdb.version()\nexcept dislmdb.LibraryError as e: print('LIBERR', e)"
        env = dict(os.environ, DISLMDB_LIB=lib, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
        out = subprocess.run(
            [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=False
        )
        return out.stdout + out.stderr

    def test_relative_override_refused(self) -> None:
        self.assertIn("absolute", self._run("libdislmdb.so"))

    def test_missing_override_refused(self) -> None:
        self.assertIn("LIBERR", self._run("/nonexistent/libdislmdb.so"))

    @unittest.skipUnless(os.name == "posix", "posix permissions")
    def test_world_writable_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "libdislmdb.so"
            p.write_bytes(b"not a library")
            os.chmod(p, 0o666)
            self.assertIn("writable", self._run(str(p)))

    @unittest.skipUnless(os.name == "posix", "posix permissions")
    def test_garbage_library_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            p = Path(d) / "libdislmdb.so"
            p.write_bytes(b"not a library")
            os.chmod(p, 0o600)
            self.assertIn("LIBERR", self._run(str(p)))


if __name__ == "__main__":
    unittest.main()
