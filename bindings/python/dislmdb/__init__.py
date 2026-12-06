"""Secure, typed Python bindings for DisLMDB (ctypes; no third-party deps).

>>> import dislmdb
>>> with dislmdb.Env.open("/tmp/db") as env:       # doctest: +SKIP
...     env.put("users", b"alice", b"1")
...     env.get("users", b"alice")
b'1'

See ``bindings/ABI.kdl`` for the underlying C ABI.
"""

from __future__ import annotations

from ._env import DEFAULT_SCAN_LIMIT, Env, IndexEntry, Perm, version
from ._errors import (
    ERR_BASE,
    ERROR_CODES,
    MDB_NOTFOUND,
    ClosedError,
    DislmdbError,
    LibraryError,
    NotAuthorizedError,
    OperationRejectedError,
    ValidationError,
)
from ._validate import MAX_KEY_BYTES, MAX_VALUE_BYTES

__all__ = [
    "DEFAULT_SCAN_LIMIT",
    "ERROR_CODES",
    "ERR_BASE",
    "MAX_KEY_BYTES",
    "MAX_VALUE_BYTES",
    "MDB_NOTFOUND",
    "ClosedError",
    "DislmdbError",
    "Env",
    "IndexEntry",
    "LibraryError",
    "NotAuthorizedError",
    "OperationRejectedError",
    "Perm",
    "ValidationError",
    "version",
]

__version__ = "0.1.0"
