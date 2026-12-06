/**
 * Typed errors. Messages never contain keys, values or ACL principals — only
 * the operation, the numeric code and the library's own `dislmdb_strerror`.
 */

/** First DisLMDB-specific error code (`DISLMDB_ERR_BASE`). */
export const ERR_BASE = 1000 as const;
/** LMDB "key/data pair not found". */
export const MDB_NOTFOUND = -30798 as const;

// Order mirrors the enum in include/dislmdb_errors.h (starts at ERR_BASE).
const NAMES = [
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
] as const;

/** `DISLMDB_ERR_*` suffix of every DisLMDB error code. */
export type ErrorName = (typeof NAMES)[number];

/** `DISLMDB_ERR_*` suffix -> numeric code. */
export const ERROR_CODES: Readonly<Record<ErrorName, number>> = Object.freeze(
  Object.fromEntries(NAMES.map((n, i) => [n, ERR_BASE + i])) as Record<ErrorName, number>,
);

const CODE_NAMES: ReadonlyMap<number, ErrorName> = new Map(
  NAMES.map((n, i): [number, ErrorName] => [ERR_BASE + i, n]),
);

/** A DisLMDB or LMDB error returned by the C library. */
export class DislmdbError extends Error {
  readonly code: number;
  readonly op: string;

  constructor(code: number, op: string, detail?: string) {
    const name = CODE_NAMES.get(code);
    super(`${op}: ${detail ?? name ?? "error"} (${code})`);
    this.name = new.target.name;
    this.code = code;
    this.op = op;
  }

  /** `DISLMDB_ERR_*` suffix when the code is a DisLMDB code. */
  get codeName(): ErrorName | undefined {
    return CODE_NAMES.get(this.code);
  }
}

/** ACL denied the operation (`DISLMDB_ERR_NOT_AUTHORIZED`). */
export class NotAuthorizedError extends DislmdbError {}

/** Operation rejected (e.g. a versioned put with a stale version). */
export class OperationRejectedError extends DislmdbError {}

/** `libdislmdb` could not be located, trusted, or is incompatible. */
export class LibraryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LibraryError";
  }
}

/** The environment has been closed. */
export class ClosedError extends Error {
  constructor(message = "environment is closed") {
    super(message);
    this.name = "ClosedError";
  }
}

/** An argument failed client-side validation (nothing reached C). */
export class ValidationError extends RangeError {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

/** Build the most specific {@link DislmdbError} for `code`. */
export function errorFor(code: number, op: string, detail?: string): DislmdbError {
  if (code === ERROR_CODES.NOT_AUTHORIZED) return new NotAuthorizedError(code, op, detail);
  if (code === ERROR_CODES.OPERATION_REJECTED) return new OperationRejectedError(code, op, detail);
  return new DislmdbError(code, op, detail);
}
