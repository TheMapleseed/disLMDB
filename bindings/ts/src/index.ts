/**
 * Strictly typed, zero-dependency Node.js bindings for DisLMDB.
 *
 * ```ts
 * import { Env } from "dislmdb";
 * using env = Env.open("/var/lib/app/db");
 * env.put("users", Buffer.from("alice"), Buffer.from("1"));
 * ```
 */

export {
  DEFAULT_SCAN_LIMIT,
  Env,
  Perm,
  perms,
  version,
  type IndexEntry,
  type IndexScanOptions,
  type LibraryVersion,
  type OpenOptions,
  type PermMask,
  type VersionedValue,
} from "./env.js";
export {
  ClosedError,
  DislmdbError,
  ERROR_CODES,
  ERR_BASE,
  LibraryError,
  MDB_NOTFOUND,
  NotAuthorizedError,
  OperationRejectedError,
  ValidationError,
  type ErrorName,
} from "./errors.js";
export { MAX_KEY_BYTES, MAX_VALUE_BYTES } from "./validate.js";
