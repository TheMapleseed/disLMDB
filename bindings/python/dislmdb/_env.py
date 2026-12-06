"""High-level, validated wrapper around a SOLO DisLMDB environment."""

from __future__ import annotations

import ctypes
import enum
import os
import stat
import threading
import warnings
from dataclasses import dataclass
from types import TracebackType
from typing import Final, Iterator, Optional, Tuple, Union
from contextlib import contextmanager

from . import _validate as v
from ._errors import (
    ERROR_CODES,
    MDB_NOTFOUND,
    ClosedError,
    ValidationError,
    error_for,
)
from ._native import MdbVal, ScanCb, load

__all__ = ["Env", "IndexEntry", "Perm", "version"]

_OPEN_TOKEN: Final[object] = object()

_MDB_RDONLY: Final[int] = 0x2_0000
_MDB_CREATE: Final[int] = 0x4_0000
_ROLE_PREFIX_CAP: Final[int] = 128
#: Default row cap for :meth:`Env.index_scan` (``limit=0`` means unlimited).
DEFAULT_SCAN_LIMIT: Final[int] = 1000

BytesLike = Union[bytes, bytearray, memoryview]
PathLike = Union[str, "os.PathLike[str]"]


class Perm(enum.IntFlag):
    """ACL capability bits (``DISLMDB_ACL_*``)."""

    NONE = 0
    READ = 0x1
    WRITE = 0x2
    ADMIN = 0x4
    ALL = 0x7


@dataclass(frozen=True)
class IndexEntry:
    """One row yielded by :meth:`Env.index_scan`."""

    secondary_key: bytes
    primary_key: bytes
    primary_val: bytes


def version() -> Tuple[str, int, int, int]:
    """Return ``(version_string, major, minor, patch)`` of ``libdislmdb``."""
    lib = load()
    major, minor, patch = ctypes.c_int(0), ctypes.c_int(0), ctypes.c_int(0)
    raw = lib.dislmdb_version(
        ctypes.byref(major), ctypes.byref(minor), ctypes.byref(patch)
    )
    text = raw.decode("utf-8", "replace") if raw else ""
    return text, major.value, minor.value, patch.value


def _strerror(lib: ctypes.CDLL, rc: int) -> Optional[str]:
    raw = lib.dislmdb_strerror(rc)
    return raw.decode("utf-8", "replace") if raw else None


def _mdb(buf: "ctypes.Array[ctypes.c_char]", n: int) -> MdbVal:
    return MdbVal(n, ctypes.cast(buf, ctypes.c_void_p))


def _buf(data: bytes) -> "ctypes.Array[ctypes.c_char]":
    # Always allocate >= 1 byte so the pointer is never NULL for empty values.
    return ctypes.create_string_buffer(data, max(len(data), 1))


def _copy(val: MdbVal) -> bytes:
    if not val.mv_data or val.mv_size == 0:
        return b""
    return ctypes.string_at(val.mv_data, val.mv_size)


def _ensure_private_dir(path: bytes) -> None:
    """Create ``path`` (0700) if missing; refuse a world-writable directory."""
    p = os.fsdecode(path)
    try:
        os.makedirs(p, mode=0o700, exist_ok=True)
        st = os.stat(p)
    except OSError as exc:
        raise ValidationError(f"cannot prepare database directory: {exc.strerror}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValidationError("database path is not a directory")
    if os.name == "posix" and st.st_mode & stat.S_IWOTH:
        raise ValidationError("database directory must not be world-writable")


class Env:
    """A single-process (SOLO) DisLMDB environment.

    Use as a context manager (or call :meth:`close`). All methods are
    thread-safe (serialised by an internal lock) and validate their inputs
    before reaching C. Keys, values and ACL names never appear in exceptions.

    Network/consensus are forced off (``SOLO``, ephemeral port) — this binding
    is for embedded/local use; clustering is configured from C.
    """

    __slots__ = ("_lib", "_raw", "_lock", "__weakref__")

    def __init__(self, _token: object, lib: ctypes.CDLL, raw: int) -> None:
        if _token is not _OPEN_TOKEN:
            raise TypeError("use Env.open()")
        self._lib = lib
        self._raw: Optional[int] = raw
        self._lock = threading.RLock()

    # ---- lifecycle --------------------------------------------------------

    @classmethod
    def open(
        cls,
        path: PathLike,
        *,
        max_dbs: int = 16,
        map_size: int = 0,
        enable_acl: bool = False,
    ) -> "Env":
        """Open (creating ``path`` with mode 0700 if needed) a SOLO env.

        ``map_size`` of 0 uses the library default. ``enable_acl`` turns on
        ACL/RBAC enforcement (persisted by the library).
        """
        pbytes = v.path_bytes(path)
        maxdbs = v.bounded_uint(max_dbs, "max_dbs", 256)
        if maxdbs == 0:
            raise ValidationError("max_dbs must be >= 1")
        msize = v.bounded_uint(map_size, "map_size", (1 << 48))
        if not isinstance(enable_acl, bool):
            raise TypeError("enable_acl must be bool")
        _ensure_private_dir(pbytes)

        lib = load()
        handle = ctypes.c_void_p()
        rc = lib.dislmdb_env_create(ctypes.byref(handle))
        if rc != 0 or not handle.value:
            raise error_for(rc or -1, "env_create", _strerror(lib, rc))
        rc = lib.dislmdb_env_open_solo(handle, pbytes, maxdbs, msize, enable_acl)
        if rc != 0:
            lib.dislmdb_env_close(handle)
            raise error_for(rc, "env_open", _strerror(lib, rc))
        return cls(_OPEN_TOKEN, lib, int(handle.value))

    def close(self) -> None:
        """Close the environment. Idempotent."""
        with self._lock:
            raw, self._raw = self._raw, None
            if raw is not None:
                self._lib.dislmdb_env_close(ctypes.c_void_p(raw))

    @property
    def closed(self) -> bool:
        return self._raw is None

    def __enter__(self) -> "Env":
        return self

    def __exit__(
        self,
        exc_type: Optional[type],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - interpreter shutdown paths
        try:
            if getattr(self, "_raw", None) is not None:
                warnings.warn(
                    "dislmdb.Env was garbage-collected without close()",
                    ResourceWarning,
                    stacklevel=2,
                )
                self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"<dislmdb.Env {'closed' if self.closed else 'open'}>"

    def __reduce__(self) -> str:
        raise TypeError("dislmdb.Env cannot be pickled")

    # ---- internals --------------------------------------------------------

    def _handle(self) -> ctypes.c_void_p:
        if self._raw is None:
            raise ClosedError("environment is closed")
        return ctypes.c_void_p(self._raw)

    def _fail(self, rc: int, op: str) -> Exception:
        return error_for(rc, op, _strerror(self._lib, rc))

    def _ck(self, rc: int, op: str) -> None:
        if rc != 0:
            raise self._fail(rc, op)

    @contextmanager
    def _txn(self, write: bool) -> Iterator[ctypes.c_void_p]:
        """Begin a txn; commit on success (writes), abort otherwise."""
        lib = self._lib
        txn = ctypes.c_void_p()
        flags = 0 if write else _MDB_RDONLY
        self._ck(
            lib.dislmdb_txn_begin(self._handle(), None, flags, ctypes.byref(txn)),
            "txn_begin",
        )
        try:
            yield txn
        except BaseException:
            lib.dislmdb_txn_abort(txn)
            raise
        if write:
            # Commit always consumes the handle (success or failure): never
            # abort it afterwards.
            self._ck(lib.dislmdb_txn_commit(txn), "txn_commit")
        else:
            lib.dislmdb_txn_abort(txn)

    def _dbi(self, txn: ctypes.c_void_p, name: bytes) -> Optional[int]:
        """Open an existing DBI; ``None`` if it does not exist."""
        dbi = ctypes.c_uint(0)
        rc = self._lib.dislmdb_dbi_open(txn, name, 0, ctypes.byref(dbi))
        if rc == MDB_NOTFOUND:
            return None
        self._ck(rc, "dbi_open")
        return int(dbi.value)

    def _dbi_create(self, txn: ctypes.c_void_p, name: bytes) -> int:
        dbi = ctypes.c_uint(0)
        self._ck(
            self._lib.dislmdb_dbi_open(txn, name, _MDB_CREATE, ctypes.byref(dbi)),
            "dbi_open",
        )
        return int(dbi.value)

    # ---- key/value --------------------------------------------------------

    def put(self, db: str, key: BytesLike, value: BytesLike) -> None:
        name, k, val = v.db_name(db), v.key_bytes(key), v.value_bytes(value)
        with self._lock, self._txn(True) as txn:
            dbi = self._dbi_create(txn, name)
            kb, vb = _buf(k), _buf(val)
            mk, mv = _mdb(kb, len(k)), _mdb(vb, len(val))
            self._ck(
                self._lib.dislmdb_put(txn, dbi, ctypes.byref(mk), ctypes.byref(mv), 0),
                "put",
            )

    def get(self, db: str, key: BytesLike) -> Optional[bytes]:
        """Read ``key`` (ACL-enforced); ``None`` when absent."""
        name, k = v.db_name(db), v.key_bytes(key)
        with self._lock, self._txn(False) as txn:
            dbi = self._dbi(txn, name)
            if dbi is None:
                return None
            kb = _buf(k)
            mk, out = _mdb(kb, len(k)), MdbVal(0, None)
            rc = self._lib.dislmdb_get(txn, dbi, ctypes.byref(mk), ctypes.byref(out))
            if rc == MDB_NOTFOUND:
                return None
            self._ck(rc, "get")
            return _copy(out)

    def delete(self, db: str, key: BytesLike) -> bool:
        """Delete ``key``; returns ``False`` if it (or the DB) did not exist."""
        name, k = v.db_name(db), v.key_bytes(key)
        with self._lock, self._txn(True) as txn:
            dbi = self._dbi(txn, name)
            if dbi is None:
                return False
            kb = _buf(k)
            mk = _mdb(kb, len(k))
            rc = self._lib.dislmdb_del(txn, dbi, ctypes.byref(mk), None)
            if rc == MDB_NOTFOUND:
                return False
            self._ck(rc, "del")
            return True

    # ---- versioned (LWW) --------------------------------------------------

    def put_versioned(
        self, db: str, key: BytesLike, value: BytesLike, version_no: int
    ) -> None:
        """Store ``BE-u64 version || value``; stale versions are rejected
        with :class:`~dislmdb.OperationRejectedError`."""
        name, k, val = v.db_name(db), v.key_bytes(key), v.value_bytes(value)
        ver = v.u64(version_no, "version_no")
        with self._lock, self._txn(True) as txn:
            dbi = self._dbi_create(txn, name)
            kb, vb = _buf(k), _buf(val)
            mk, mv = _mdb(kb, len(k)), _mdb(vb, len(val))
            self._ck(
                self._lib.dislmdb_put_versioned(
                    txn, dbi, ctypes.byref(mk), ctypes.byref(mv), 0, ver
                ),
                "put_versioned",
            )

    def get_versioned(self, db: str, key: BytesLike) -> Optional[Tuple[int, bytes]]:
        name, k = v.db_name(db), v.key_bytes(key)
        with self._lock, self._txn(False) as txn:
            dbi = self._dbi(txn, name)
            if dbi is None:
                return None
            kb = _buf(k)
            mk = _mdb(kb, len(k))
            ver, cap = ctypes.c_uint64(0), ctypes.c_size_t(0)
            rc = self._lib.dislmdb_get_versioned(
                txn, dbi, ctypes.byref(mk), ctypes.byref(ver), None, ctypes.byref(cap)
            )
            if rc == MDB_NOTFOUND:
                return None
            self._ck(rc, "get_versioned")
            if cap.value > v.MAX_VALUE_BYTES:
                raise self._fail(ERROR_CODES["DATA_CORRUPTION"], "get_versioned")
            out = ctypes.create_string_buffer(max(cap.value, 1))
            n = ctypes.c_size_t(cap.value)
            rc = self._lib.dislmdb_get_versioned(
                txn,
                dbi,
                ctypes.byref(mk),
                ctypes.byref(ver),
                ctypes.cast(out, ctypes.c_void_p),
                ctypes.byref(n),
            )
            self._ck(rc, "get_versioned")
            return int(ver.value), out.raw[: n.value]

    # ---- secondary index --------------------------------------------------

    def _two_dbis(
        self, txn: ctypes.c_void_p, primary: bytes, index: bytes
    ) -> Optional[Tuple[int, int]]:
        p = self._dbi(txn, primary)
        if p is None:
            return None
        i = self._dbi(txn, index)
        if i is None:
            return None
        return p, i

    def index_put(
        self,
        primary_db: str,
        index_db: str,
        primary_key: BytesLike,
        primary_value: BytesLike,
        secondary_key: BytesLike,
    ) -> None:
        """Atomically write the primary row and its secondary→primary entry."""
        pn, xn = v.db_name(primary_db), v.db_name(index_db, "index name")
        pk, pv, sk = (
            v.key_bytes(primary_key, "primary_key"),
            v.value_bytes(primary_value, "primary_value"),
            v.key_bytes(secondary_key, "secondary_key"),
        )
        with self._lock, self._txn(True) as txn:
            primary = self._dbi_create(txn, pn)
            index = self._dbi_create(txn, xn)
            b1, b2, b3 = _buf(pk), _buf(pv), _buf(sk)
            m1, m2, m3 = _mdb(b1, len(pk)), _mdb(b2, len(pv)), _mdb(b3, len(sk))
            self._ck(
                self._lib.dislmdb_index_put(
                    txn,
                    primary,
                    index,
                    ctypes.byref(m1),
                    ctypes.byref(m2),
                    ctypes.byref(m3),
                    0,
                ),
                "index_put",
            )

    def index_delete(
        self,
        primary_db: str,
        index_db: str,
        primary_key: BytesLike,
        secondary_key: BytesLike,
    ) -> bool:
        """Delete the primary row and index entry; ``False`` if absent."""
        pn, xn = v.db_name(primary_db), v.db_name(index_db, "index name")
        pk, sk = (
            v.key_bytes(primary_key, "primary_key"),
            v.key_bytes(secondary_key, "secondary_key"),
        )
        with self._lock, self._txn(True) as txn:
            dbis = self._two_dbis(txn, pn, xn)
            if dbis is None:
                return False
            b1, b2 = _buf(pk), _buf(sk)
            m1, m2 = _mdb(b1, len(pk)), _mdb(b2, len(sk))
            rc = self._lib.dislmdb_index_del(
                txn, dbis[0], dbis[1], ctypes.byref(m1), ctypes.byref(m2)
            )
            if rc == MDB_NOTFOUND:
                return False
            self._ck(rc, "index_del")
            return True

    def index_get(
        self, primary_db: str, index_db: str, secondary_key: BytesLike
    ) -> Optional[Tuple[bytes, bytes]]:
        """Resolve ``secondary_key`` → ``(primary_key, primary_value)``."""
        pn, xn = v.db_name(primary_db), v.db_name(index_db, "index name")
        sk = v.key_bytes(secondary_key, "secondary_key")
        with self._lock, self._txn(False) as txn:
            dbis = self._two_dbis(txn, pn, xn)
            if dbis is None:
                return None
            b = _buf(sk)
            m = _mdb(b, len(sk))
            pk, pv = MdbVal(0, None), MdbVal(0, None)
            rc = self._lib.dislmdb_index_get(
                txn, dbis[0], dbis[1], ctypes.byref(m), ctypes.byref(pk), ctypes.byref(pv)
            )
            if rc == MDB_NOTFOUND:
                return None
            self._ck(rc, "index_get")
            return _copy(pk), _copy(pv)

    def index_scan(
        self,
        primary_db: str,
        index_db: str,
        *,
        prefix: Optional[BytesLike] = None,
        limit: int = DEFAULT_SCAN_LIMIT,
    ) -> "list[IndexEntry]":
        """Scan a secondary index. ``limit=0`` is unlimited (explicit opt-in)."""
        pn, xn = v.db_name(primary_db), v.db_name(index_db, "index name")
        pfx = v.prefix_bytes(prefix) if prefix is not None else None
        lim = v.bounded_uint(limit, "limit", (1 << 31) - 1)
        rows: "list[IndexEntry]" = []
        failure: "list[BaseException]" = []

        def on_row(sk: "ctypes._Pointer[MdbVal]", pk: "ctypes._Pointer[MdbVal]",
                   pv: "ctypes._Pointer[MdbVal]", _user: Optional[int]) -> int:
            try:
                rows.append(IndexEntry(_copy(sk[0]), _copy(pk[0]), _copy(pv[0])))
                return 0
            except BaseException as exc:  # never let it cross the C frame
                failure.append(exc)
                return 1

        cb = ScanCb(on_row)
        with self._lock, self._txn(False) as txn:
            dbis = self._two_dbis(txn, pn, xn)
            if dbis is None:
                return []
            pbuf = _buf(pfx) if pfx is not None else None
            pm = _mdb(pbuf, len(pfx)) if pbuf is not None and pfx is not None else None
            rc = self._lib.dislmdb_index_scan(
                txn,
                dbis[0],
                dbis[1],
                None,
                ctypes.byref(pm) if pm is not None else None,
                lim,
                cb,
                None,
            )
            if failure:
                raise failure[0]
            if rc == MDB_NOTFOUND:
                return rows
            self._ck(rc, "index_scan")
        return rows

    # ---- ACL / RBAC -------------------------------------------------------

    def _principal(self, name: str, what: str = "principal") -> bytes:
        return v.text(name, what, v.MAX_PRINCIPAL_BYTES)

    def set_principal(self, principal: str) -> None:
        """Set the identity this handle acts as for ACL checks."""
        p = self._principal(principal)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_set_principal(self._handle(), p),
                "acl_set_principal",
            )

    def acl_grant(self, principal: str, perms: Union[Perm, int] = Perm.ALL) -> None:
        p, m = self._principal(principal), v.perms(perms)
        with self._lock:
            self._ck(self._lib.dislmdb_acl_grant(self._handle(), p, m), "acl_grant")

    def acl_revoke(self, principal: str, perms: Union[Perm, int] = Perm.ALL) -> None:
        p, m = self._principal(principal), v.perms(perms)
        with self._lock:
            self._ck(self._lib.dislmdb_acl_revoke(self._handle(), p, m), "acl_revoke")

    def acl_get(self, principal: str) -> Perm:
        p = self._principal(principal)
        out = ctypes.c_uint(0)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_get(self._handle(), p, ctypes.byref(out)),
                "acl_get",
            )
        return Perm(out.value & 0x7)

    def acl_grant_prefix(
        self, principal: str, key_prefix: str, perms: Union[Perm, int]
    ) -> None:
        """Grant READ/WRITE on keys starting with ``key_prefix`` (no ADMIN)."""
        p = self._principal(principal)
        pre = v.text(key_prefix, "key_prefix", v.MAX_PREFIX_BYTES)
        m = v.perms(perms)
        if m & Perm.ADMIN:
            raise ValidationError("ADMIN cannot be granted on a prefix")
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_grant_prefix(self._handle(), p, pre, m),
                "acl_grant_prefix",
            )

    def acl_revoke_prefix(
        self, principal: str, key_prefix: str, perms: Union[Perm, int] = Perm.ALL
    ) -> None:
        p = self._principal(principal)
        pre = v.text(key_prefix, "key_prefix", v.MAX_PREFIX_BYTES)
        m = v.perms(perms)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_revoke_prefix(self._handle(), p, pre, m),
                "acl_revoke_prefix",
            )

    def acl_get_prefix(self, principal: str, key_prefix: str) -> Perm:
        p = self._principal(principal)
        pre = v.text(key_prefix, "key_prefix", v.MAX_PREFIX_BYTES)
        out = ctypes.c_uint(0)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_get_prefix(
                    self._handle(), p, pre, ctypes.byref(out)
                ),
                "acl_get_prefix",
            )
        return Perm(out.value & 0x7)

    def acl_role_define(
        self, role: str, perms: Union[Perm, int], key_prefix: Optional[str] = None
    ) -> None:
        """Define/update a role. ``key_prefix`` None/"" = global role."""
        r = v.text(role, "role", v.MAX_ROLE_BYTES)
        m = v.perms(perms)
        pre = (
            v.text(key_prefix, "key_prefix", v.MAX_PREFIX_BYTES)
            if key_prefix
            else None
        )
        if pre is not None and m & Perm.ADMIN:
            raise ValidationError("ADMIN is only valid on a global role")
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_role_define(self._handle(), r, pre, m),
                "acl_role_define",
            )

    def acl_role_undefine(self, role: str) -> None:
        r = v.text(role, "role", v.MAX_ROLE_BYTES)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_role_undefine(self._handle(), r),
                "acl_role_undefine",
            )

    def acl_role_get(self, role: str) -> Tuple[Perm, str]:
        """Return ``(perms, key_prefix)`` (prefix empty for a global role)."""
        r = v.text(role, "role", v.MAX_ROLE_BYTES)
        perms_out = ctypes.c_uint(0)
        buf = ctypes.create_string_buffer(_ROLE_PREFIX_CAP)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_role_get(
                    self._handle(),
                    r,
                    ctypes.byref(perms_out),
                    ctypes.cast(buf, ctypes.c_void_p),
                    _ROLE_PREFIX_CAP,
                ),
                "acl_role_get",
            )
        return Perm(perms_out.value & 0x7), buf.value.decode("utf-8", "replace")

    def acl_role_assign(self, principal: str, role: str) -> None:
        p, r = self._principal(principal), v.text(role, "role", v.MAX_ROLE_BYTES)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_role_assign(self._handle(), p, r),
                "acl_role_assign",
            )

    def acl_role_unassign(self, principal: str, role: str) -> None:
        p, r = self._principal(principal), v.text(role, "role", v.MAX_ROLE_BYTES)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_role_unassign(self._handle(), p, r),
                "acl_role_unassign",
            )

    def acl_grant_delegate(self, peer_node_id: str, principal: str) -> None:
        """Let authenticated peer ``peer_node_id`` assert ``principal`` (ADMIN)."""
        n = v.text(peer_node_id, "peer_node_id", v.MAX_NODE_ID_BYTES)
        p = self._principal(principal)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_grant_delegate(self._handle(), n, p),
                "acl_grant_delegate",
            )

    def acl_revoke_delegate(self, peer_node_id: str, principal: str) -> None:
        n = v.text(peer_node_id, "peer_node_id", v.MAX_NODE_ID_BYTES)
        p = self._principal(principal)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_revoke_delegate(self._handle(), n, p),
                "acl_revoke_delegate",
            )

    def acl_effective(self, principal: str) -> Perm:
        """Direct grants ∪ global-role bits for ``principal``."""
        p = self._principal(principal)
        out = ctypes.c_uint(0)
        with self._lock:
            self._ck(
                self._lib.dislmdb_acl_effective(self._handle(), p, ctypes.byref(out)),
                "acl_effective",
            )
        return Perm(out.value & 0x7)