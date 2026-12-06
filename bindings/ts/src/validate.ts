/** Client-side argument validation (defence in depth; C re-validates). */

import { ValidationError } from "./errors.js";

/** LMDB default maximum key size. */
export const MAX_KEY_BYTES = 511;
/** Matches `DISLMDB_MAX_MESSAGE_SIZE` (16 MiB). */
export const MAX_VALUE_BYTES = 16 * 1024 * 1024;
export const MAX_NAME_BYTES = 64;
export const MAX_PRINCIPAL_BYTES = 64;
export const MAX_PREFIX_BYTES = 64;
export const MAX_ROLE_BYTES = 64;
/** Peer node ids must be < 64 bytes (C check is `>= 64`). */
export const MAX_NODE_ID_BYTES = 63;
export const MAX_PATH_BYTES = 4095;
export const U64_MAX = 0xffff_ffff_ffff_ffffn;

const DB_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

/**
 * Private, exactly-sized copy of `value` backed by its own `ArrayBuffer`
 * (never a pooled slice, never shared memory) so its address is stable and
 * cannot be mutated by another thread during an FFI call.
 */
export function own(value: Uint8Array): Buffer {
  const out = Buffer.allocUnsafeSlow(Math.max(value.byteLength, 1));
  out.fill(0);
  out.set(value);
  return out;
}

function asBytes(value: unknown, what: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${what} must be a Uint8Array/Buffer`);
  }
  return value;
}

export function keyBytes(value: unknown, what = "key"): Uint8Array {
  const b = asBytes(value, what);
  if (b.byteLength < 1 || b.byteLength > MAX_KEY_BYTES) {
    throw new ValidationError(`${what} must be 1..${MAX_KEY_BYTES} bytes`);
  }
  return b;
}

export function valueBytes(value: unknown, what = "value"): Uint8Array {
  const b = asBytes(value, what);
  if (b.byteLength > MAX_VALUE_BYTES) {
    throw new ValidationError(`${what} exceeds ${MAX_VALUE_BYTES} bytes`);
  }
  return b;
}

export function prefixBytes(value: unknown, what = "prefix"): Uint8Array {
  return keyBytes(value, what);
}

/** Validate an application DBI name; reserved `__*` names are refused. */
export function dbName(value: unknown, what = "database name"): string {
  if (typeof value !== "string") throw new TypeError(`${what} must be a string`);
  if (value.length < 1 || value.length > MAX_NAME_BYTES) {
    throw new ValidationError(`${what} must be 1..${MAX_NAME_BYTES} characters`);
  }
  if (!DB_NAME_RE.test(value)) {
    throw new ValidationError(`${what} must match [A-Za-z0-9][A-Za-z0-9_.-]*`);
  }
  if (value.startsWith("__")) throw new ValidationError(`${what} is reserved`);
  return value;
}

/** Validate an ACL principal / role / prefix string (no control characters). */
export function text(value: unknown, what: string, maxBytes: number): string {
  if (typeof value !== "string") throw new TypeError(`${what} must be a string`);
  if (value.length === 0) throw new ValidationError(`${what} must not be empty`);
  if (!value.isWellFormed()) throw new ValidationError(`${what} is not valid UTF-16/UTF-8`);
  const bytes = Buffer.byteLength(value, "utf8");
  if (bytes > maxBytes) throw new ValidationError(`${what} exceeds ${maxBytes} bytes`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw new ValidationError(`${what} contains control characters`);
  }
  return value;
}

export function u64(value: unknown, what: string): bigint {
  if (typeof value !== "bigint") throw new TypeError(`${what} must be a bigint`);
  if (value < 0n || value > U64_MAX) {
    throw new ValidationError(`${what} must fit in an unsigned 64-bit integer`);
  }
  return value;
}

export function boundedUint(value: unknown, what: string, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new TypeError(`${what} must be an integer number`);
  }
  if (value < 0 || value > maximum) {
    throw new ValidationError(`${what} must be within 0..${maximum}`);
  }
  return value;
}

export function pathString(value: unknown): string {
  if (typeof value !== "string") throw new TypeError("path must be a string");
  if (value.length === 0 || Buffer.byteLength(value, "utf8") > MAX_PATH_BYTES) {
    throw new ValidationError(`path must be 1..${MAX_PATH_BYTES} bytes`);
  }
  if (value.includes("\u0000")) throw new ValidationError("path contains a NUL byte");
  if (!value.isWellFormed()) throw new ValidationError("path is not valid UTF-16/UTF-8");
  return value;
}
