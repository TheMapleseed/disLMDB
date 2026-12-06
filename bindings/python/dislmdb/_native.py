"""Locate, vet, and bind ``libdislmdb`` via :mod:`ctypes`.

Library search is deliberately closed:

1. ``$DISLMDB_LIB`` (absolute path to the shared object), else
2. a library bundled inside this package (``dislmdb/_lib/``), else
3. ``<repo>/build/lib`` when running from a source checkout.

The current working directory, ``LD_LIBRARY_PATH``/``DYLD_*`` and
``ctypes.util.find_library`` are never consulted. On POSIX the file must be a
regular file owned by the current user or root and must not be group/world
writable, and neither may its directory (sticky-bit directories excepted).
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from pathlib import Path
from typing import Final

from ._errors import LibraryError

__all__ = ["MdbVal", "ScanCb", "load"]

_SUFFIXES: Final[dict[str, str]] = {"darwin": ".dylib", "win32": ".dll"}
_ENV_VAR: Final[str] = "DISLMDB_LIB"


class MdbVal(ctypes.Structure):
    """``MDB_val`` (``size_t`` + pointer)."""

    _fields_ = [("mv_size", ctypes.c_size_t), ("mv_data", ctypes.c_void_p)]


ScanCb = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.POINTER(MdbVal),
    ctypes.POINTER(MdbVal),
    ctypes.POINTER(MdbVal),
    ctypes.c_void_p,
)

_cached: ctypes.CDLL | None = None


def _libname() -> str:
    return "libdislmdb" + _SUFFIXES.get(sys.platform, ".so")


def _trust_dir(path: Path) -> None:
    st = os.stat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise LibraryError(f"not a directory: {path}")
    if os.name == "posix":
        unsafe = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if unsafe and not st.st_mode & stat.S_ISVTX:
            raise LibraryError(f"library directory is group/world-writable: {path}")


def _trust_file(path: Path) -> Path:
    try:
        real = path.resolve(strict=True)
        st = os.stat(real)
    except OSError as exc:
        raise LibraryError(f"cannot access {path}: {exc.strerror}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise LibraryError(f"not a regular file: {real}")
    if os.name == "posix":
        if st.st_uid not in (0, os.geteuid()):
            raise LibraryError(f"library is not owned by you or root: {real}")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise LibraryError(f"library is group/world-writable: {real}")
        _trust_dir(real.parent)
    return real


def _candidates() -> list[Path]:
    override = os.environ.get(_ENV_VAR)
    if override:
        p = Path(override)
        if not p.is_absolute():
            raise LibraryError(f"{_ENV_VAR} must be an absolute path")
        return [p]  # explicit override: no fallback
    here = Path(__file__).resolve().parent
    name = _libname()
    return [here / "_lib" / name, here.parents[2] / "build" / "lib" / name]


def _declare(lib: ctypes.CDLL) -> None:
    c = ctypes
    vp, ci, cu, cs, cp = c.c_void_p, c.c_int, c.c_uint, c.c_size_t, c.c_char_p
    pmdb = c.POINTER(MdbVal)
    sigs: dict[str, tuple[object, list[object]]] = {
        "dislmdb_version": (cp, [c.POINTER(ci), c.POINTER(ci), c.POINTER(ci)]),
        "dislmdb_strerror": (cp, [ci]),
        "dislmdb_env_create": (ci, [c.POINTER(vp)]),
        "dislmdb_env_open_solo": (ci, [vp, cp, c.c_uint32, cs, c.c_bool]),
        "dislmdb_env_close": (None, [vp]),
        "dislmdb_txn_begin": (ci, [vp, vp, cu, c.POINTER(vp)]),
        "dislmdb_txn_commit": (ci, [vp]),
        "dislmdb_txn_abort": (None, [vp]),
        "dislmdb_dbi_open": (ci, [vp, cp, cu, c.POINTER(cu)]),
        "dislmdb_get": (ci, [vp, cu, pmdb, pmdb]),
        "dislmdb_put": (ci, [vp, cu, pmdb, pmdb, cu]),
        "dislmdb_del": (ci, [vp, cu, pmdb, pmdb]),
        "dislmdb_index_put": (ci, [vp, cu, cu, pmdb, pmdb, pmdb, cu]),
        "dislmdb_index_del": (ci, [vp, cu, cu, pmdb, pmdb]),
        "dislmdb_index_get": (ci, [vp, cu, cu, pmdb, pmdb, pmdb]),
        "dislmdb_index_scan": (ci, [vp, cu, cu, pmdb, pmdb, cs, ScanCb, vp]),
        "dislmdb_put_versioned": (ci, [vp, cu, pmdb, pmdb, cu, c.c_uint64]),
        "dislmdb_get_versioned": (
            ci,
            [vp, cu, pmdb, c.POINTER(c.c_uint64), vp, c.POINTER(cs)],
        ),
        "dislmdb_acl_set_principal": (ci, [vp, cp]),
        "dislmdb_acl_grant": (ci, [vp, cp, cu]),
        "dislmdb_acl_revoke": (ci, [vp, cp, cu]),
        "dislmdb_acl_get": (ci, [vp, cp, c.POINTER(cu)]),
        "dislmdb_acl_grant_prefix": (ci, [vp, cp, cp, cu]),
        "dislmdb_acl_revoke_prefix": (ci, [vp, cp, cp, cu]),
        "dislmdb_acl_get_prefix": (ci, [vp, cp, cp, c.POINTER(cu)]),
        "dislmdb_acl_role_define": (ci, [vp, cp, cp, cu]),
        "dislmdb_acl_role_undefine": (ci, [vp, cp]),
        "dislmdb_acl_role_get": (ci, [vp, cp, c.POINTER(cu), vp, cs]),
        "dislmdb_acl_role_assign": (ci, [vp, cp, cp]),
        "dislmdb_acl_role_unassign": (ci, [vp, cp, cp]),
        "dislmdb_acl_grant_delegate": (ci, [vp, cp, cp]),
        "dislmdb_acl_revoke_delegate": (ci, [vp, cp, cp]),
        "dislmdb_acl_effective": (ci, [vp, cp, c.POINTER(cu)]),
    }
    for name, (restype, argtypes) in sigs.items():
        try:
            fn = getattr(lib, name)
        except AttributeError as exc:
            raise LibraryError(
                f"libdislmdb is missing '{name}' (rebuild: make lib)"
            ) from exc
        fn.restype = restype
        fn.argtypes = argtypes


def load() -> ctypes.CDLL:
    """Return the process-wide, signature-checked library handle."""
    global _cached
    if _cached is not None:
        return _cached
    errors: list[str] = []
    for cand in _candidates():
        try:
            real = _trust_file(cand)
            lib = ctypes.CDLL(str(real))
            _declare(lib)
        except (LibraryError, OSError) as exc:
            errors.append(str(exc))
            continue
        _cached = lib
        return lib
    detail = "; ".join(errors) if errors else "no candidates"
    raise LibraryError(
        f"could not load libdislmdb ({detail}). Build it with 'make lib' or set "
        f"{_ENV_VAR} to its absolute path."
    )
