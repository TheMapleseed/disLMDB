"""Client-side argument validation (defence in depth; C re-validates)."""

from __future__ import annotations

import os
import re
from typing import Final

from ._errors import ValidationError

#: LMDB default maximum key size.
MAX_KEY_BYTES: Final[int] = 511
#: Matches ``DISLMDB_MAX_MESSAGE_SIZE`` (16 MiB).
MAX_VALUE_BYTES: Final[int] = 16 * 1024 * 1024
MAX_NAME_BYTES: Final[int] = 64
MAX_PRINCIPAL_BYTES: Final[int] = 64
MAX_PREFIX_BYTES: Final[int] = 64
MAX_ROLE_BYTES: Final[int] = 64
#: Peer node ids must be < 64 bytes (C check is ``>= 64``).
MAX_NODE_ID_BYTES: Final[int] = 63
MAX_PATH_BYTES: Final[int] = 4095
U64_MAX: Final[int] = 0xFFFF_FFFF_FFFF_FFFF

_DB_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]*")


def key_bytes(value: object, what: str = "key") -> bytes:
    """Return ``value`` as immutable bytes; ``str`` is rejected (be explicit)."""
    b = _as_bytes(value, what)
    if not 1 <= len(b) <= MAX_KEY_BYTES:
        raise ValidationError(f"{what} must be 1..{MAX_KEY_BYTES} bytes")
    return b


def value_bytes(value: object, what: str = "value") -> bytes:
    b = _as_bytes(value, what)
    if len(b) > MAX_VALUE_BYTES:
        raise ValidationError(f"{what} exceeds {MAX_VALUE_BYTES} bytes")
    return b


def prefix_bytes(value: object, what: str = "prefix") -> bytes:
    b = _as_bytes(value, what)
    if not 1 <= len(b) <= MAX_KEY_BYTES:
        raise ValidationError(f"{what} must be 1..{MAX_KEY_BYTES} bytes")
    return b


def _as_bytes(value: object, what: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like, not {type(value).__name__}")


def db_name(value: object, what: str = "database name") -> bytes:
    """Validate an application DBI name; reserved ``__*`` names are refused."""
    if not isinstance(value, str):
        raise TypeError(f"{what} must be str, not {type(value).__name__}")
    if not value or len(value) > MAX_NAME_BYTES:
        raise ValidationError(f"{what} must be 1..{MAX_NAME_BYTES} characters")
    if not _DB_NAME_RE.fullmatch(value):
        raise ValidationError(
            f"{what} must match [A-Za-z0-9][A-Za-z0-9_.-]*"
        )
    # Leading char is alphanumeric, so "__" prefixes are already excluded;
    # keep the explicit check should the regex ever be relaxed.
    if value.startswith("__"):
        raise ValidationError(f"{what} is reserved")
    return value.encode("ascii")


def text(value: object, what: str, max_bytes: int, *, allow_empty: bool = False) -> bytes:
    """Validate an ACL principal / role / prefix string; return UTF-8 bytes."""
    if not isinstance(value, str):
        raise TypeError(f"{what} must be str, not {type(value).__name__}")
    if not value:
        if allow_empty:
            return b""
        raise ValidationError(f"{what} must not be empty")
    try:
        b = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(f"{what} is not valid UTF-8") from exc
    if len(b) > max_bytes:
        raise ValidationError(f"{what} exceeds {max_bytes} bytes")
    if any(c < 0x20 or c == 0x7F for c in b):
        raise ValidationError(f"{what} contains control characters")
    return b


def perms(value: object, what: str = "perms") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} must be an int / Perm")
    v = int(value)
    if not 0 <= v <= 0x7:
        raise ValidationError(f"{what} must be within 0..7")
    return v


def u64(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} must be an int")
    v = int(value)
    if not 0 <= v <= U64_MAX:
        raise ValidationError(f"{what} must fit in an unsigned 64-bit integer")
    return v


def bounded_uint(value: object, what: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} must be an int")
    v = int(value)
    if not 0 <= v <= maximum:
        raise ValidationError(f"{what} must be within 0..{maximum}")
    return v


def path_bytes(value: object) -> bytes:
    """Encode a filesystem path for the C layer (no NUL, bounded)."""
    if not isinstance(value, (str, os.PathLike)):
        raise TypeError("path must be str or os.PathLike")
    b = os.fsencode(os.fspath(value))
    if not b or len(b) > MAX_PATH_BYTES:
        raise ValidationError(f"path must be 1..{MAX_PATH_BYTES} bytes")
    if b"\x00" in b:
        raise ValidationError("path contains a NUL byte")
    return b
