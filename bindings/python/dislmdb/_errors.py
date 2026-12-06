"""Typed exceptions for the DisLMDB Python binding.

Messages never contain key or value bytes (only the operation name, the
numeric code, and the library's own ``dislmdb_strerror`` text).
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "DislmdbError",
    "LibraryError",
    "ClosedError",
    "NotAuthorizedError",
    "OperationRejectedError",
    "ValidationError",
    "ERR_BASE",
    "MDB_NOTFOUND",
]

#: First DisLMDB-specific error code (``DISLMDB_ERR_BASE``).
ERR_BASE: Final[int] = 1000
#: LMDB "key/data pair not found".
MDB_NOTFOUND: Final[int] = -30798

# Order mirrors ``enum`` in include/dislmdb_errors.h (starts at ERR_BASE).
_NAMES: Final[tuple[str, ...]] = (
    "NOOP",
    "NETWORK",
    "CONNECTION",
    "NODE_NOT_FOUND",
    "NODE_UNREACHABLE",
    "NO_LEADER",
    "LEADER_CHANGE",
    "CONSENSUS_FAILED",
    "CONSENSUS_TIMEOUT",
    "OPERATION_REJECTED",
    "VERSION_MISMATCH",
    "NODE_ID_MISMATCH",
    "AUTH_FAILED",
    "NOT_AUTHORIZED",
    "NETWORK_PARTITION",
    "SYNC_FAILED",
    "DATA_CORRUPTION",
    "CHECKPOINT_FAILED",
    "NODE_EXISTS",
    "MAX_NODES",
    "READ_ONLY",
    "IN_PROGRESS",
    "INVALID_OPERATION",
    "OPERATION_EXISTS",
    "TXN_FAILED",
    "CONFIG",
    "NOT_IMPLEMENTED",
    "OUT_OF_SEQUENCE",
    "VIEW_MISMATCH",
    "MESSAGE_VALIDATION",
    "SIGNATURE_VERIFICATION",
    "NOT_INITIALIZED",
    "ALREADY_INITIALIZED",
    "BYZANTINE",
    "TOO_MANY_FAULTS",
    "DIGEST_MISMATCH",
    "STATE_TRANSFER_REQUIRED",
    "BATCH_FAILED",
    "UNREACHABLE_STATE",
    "INVALID_PARAMETER",
    "MEMORY_ERROR",
    "THREAD_ERROR",
    "BUFFER_OVERFLOW",
)

#: ``DISLMDB_ERR_*`` name -> numeric code.
ERROR_CODES: Final[dict[str, int]] = {
    name: ERR_BASE + i for i, name in enumerate(_NAMES)
}
_CODE_NAMES: Final[dict[int, str]] = {v: k for k, v in ERROR_CODES.items()}


class DislmdbError(Exception):
    """A DisLMDB or LMDB error returned by the C library."""

    code: int
    op: str

    def __init__(self, code: int, op: str, message: str | None = None) -> None:
        self.code = code
        self.op = op
        name = _CODE_NAMES.get(code)
        detail = message or (name if name is not None else "error")
        super().__init__(f"{op}: {detail} ({code})")

    @property
    def name(self) -> str | None:
        """``DISLMDB_ERR_*`` suffix when the code is a DisLMDB code."""
        return _CODE_NAMES.get(self.code)


class NotAuthorizedError(DislmdbError):
    """ACL denied the operation (``DISLMDB_ERR_NOT_AUTHORIZED``)."""


class OperationRejectedError(DislmdbError):
    """Operation rejected (e.g. versioned put with a stale version)."""


class LibraryError(RuntimeError):
    """``libdislmdb`` could not be located, trusted, or is incompatible."""


class ClosedError(RuntimeError):
    """The environment has been closed."""


class ValidationError(ValueError):
    """An argument failed client-side validation (nothing was sent to C)."""


def error_for(code: int, op: str, message: str | None) -> DislmdbError:
    """Build the most specific :class:`DislmdbError` subclass for ``code``."""
    if code == ERROR_CODES["NOT_AUTHORIZED"]:
        return NotAuthorizedError(code, op, message)
    if code == ERROR_CODES["OPERATION_REJECTED"]:
        return OperationRejectedError(code, op, message)
    return DislmdbError(code, op, message)
