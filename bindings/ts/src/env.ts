/** High-level, validated wrapper around a SOLO DisLMDB environment. */

import { getRawPointer, getUint64, toBuffer, toString as readCString } from "node:ffi";
import { mkdirSync, statSync } from "node:fs";

import {
  ClosedError,
  ERROR_CODES,
  MDB_NOTFOUND,
  ValidationError,
  errorFor,
  type DislmdbError,
} from "./errors.js";
import { SCAN_CALLBACK_SIGNATURE, loadNative, strerror, type Native } from "./native.js";
import * as v from "./validate.js";

const MDB_RDONLY = 0x2_0000;
const MDB_CREATE = 0x4_0000;
const ROLE_PREFIX_CAP = 128;
const S_IWOTH = 0o002;

/** Default row cap for {@link Env.indexScan} (`limit: 0` means unlimited). */
export const DEFAULT_SCAN_LIMIT = 1000;

/** ACL capability bits (`DISLMDB_ACL_*`). */
export const Perm = {
  NONE: 0,
  READ: 1,
  WRITE: 2,
  ADMIN: 4,
  ALL: 7,
} as const;

/** A permission mask: any combination of the {@link Perm} bits (0..7). */
export type PermMask = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7;

/** Combine {@link Perm} bits into a {@link PermMask}. */
export function perms(...bits: readonly PermMask[]): PermMask {
  let m = 0;
  for (const b of bits) m |= b;
  return (m & 7) as PermMask;
}

export interface OpenOptions {
  /** Named-DBI budget, 1..256 (default 16). */
  readonly maxDbs?: number;
  /** LMDB map size in bytes; 0 / omitted = library default. */
  readonly mapSize?: number;
  /** Enforce ACL/RBAC (persisted by the library). Default false. */
  readonly enableAcl?: boolean;
}

export interface IndexEntry {
  readonly secondaryKey: Uint8Array;
  readonly primaryKey: Uint8Array;
  readonly primaryValue: Uint8Array;
}

export interface VersionedValue {
  readonly version: bigint;
  readonly value: Uint8Array;
}

export interface IndexScanOptions {
  /** Only rows whose secondary key starts with these bytes. */
  readonly prefix?: Uint8Array;
  /** Max rows (default {@link DEFAULT_SCAN_LIMIT}); 0 = unlimited (explicit). */
  readonly limit?: number;
}

export interface LibraryVersion {
  readonly text: string;
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
}

/** `libdislmdb` version. */
export function version(): LibraryVersion {
  const n = loadNative();
  const out = Buffer.alloc(12);
  const raw = n.fn.dislmdb_version(out.subarray(0, 4), out.subarray(4, 8), out.subarray(8, 12));
  return {
    text: raw === 0n ? "" : (readCString(raw) ?? ""),
    major: out.readInt32LE(0),
    minor: out.readInt32LE(4),
    patch: out.readInt32LE(8),
  };
}

/** NUL-terminated UTF-8 copy for `const char *` arguments. */
function cstr(s: string): Buffer {
  return Buffer.from(`${s}\u0000`, "utf8");
}

/** Build an `MDB_val` (size_t + pointer) over `data`; keep `data` alive. */
function mdbVal(data: Buffer, length: number): Buffer {
  const val = Buffer.alloc(16);
  val.writeBigUInt64LE(BigInt(length), 0);
  val.writeBigUInt64LE(getRawPointer(data), 8);
  return val;
}

/** Callback pointer arguments arrive as `bigint`; anything else is a bug. */
function asPointer(value: unknown): bigint {
  if (typeof value !== "bigint" || value === 0n) {
    throw errorFor(ERROR_CODES.INVALID_PARAMETER, "index_scan");
  }
  return value;
}

function emptyVal(): Buffer {
  return Buffer.alloc(16);
}

/** Copy `size` bytes at `ptr` into a plain `Uint8Array` that owns its memory. */
function copyBytes(size: bigint, ptr: bigint, op: string): Uint8Array {
  if (size === 0n || ptr === 0n) return new Uint8Array(0);
  if (size > BigInt(v.MAX_VALUE_BYTES) * 2n) throw errorFor(ERROR_CODES.DATA_CORRUPTION, op);
  const copy = toBuffer(ptr, Number(size), true);
  return new Uint8Array(copy.buffer, copy.byteOffset, copy.byteLength);
}

/** Copy the bytes an `MDB_val` out-param points at. */
function copyVal(val: Buffer, op: string): Uint8Array {
  return copyBytes(val.readBigUInt64LE(0), val.readBigUInt64LE(8), op);
}

function ensurePrivateDir(path: string): void {
  try {
    mkdirSync(path, { recursive: true, mode: 0o700 });
    const st = statSync(path);
    if (!st.isDirectory()) throw new ValidationError("database path is not a directory");
    if (process.platform !== "win32" && st.mode & S_IWOTH) {
      throw new ValidationError("database directory must not be world-writable");
    }
  } catch (error: unknown) {
    if (error instanceof ValidationError) throw error;
    throw new ValidationError("cannot prepare database directory");
  }
}

const OPEN_TOKEN: unique symbol = Symbol("dislmdb.Env.open");

/** Closes handles whose `Env` was garbage-collected without `close()`. */
const leakGuard = new FinalizationRegistry<bigint>((handle) => {
  try {
    loadNative().fn.dislmdb_env_close(handle);
  } catch {
    /* process teardown */
  }
});

/**
 * A single-process (SOLO) DisLMDB environment.
 *
 * Calls are synchronous and run to completion on the calling thread. Network
 * and consensus are forced off (SOLO, ephemeral port); clustering is
 * configured from C. Keys, values and ACL names never appear in errors.
 */
export class Env implements Disposable {
  readonly #native: Native;
  #handle: bigint | undefined;

  private constructor(token: symbol, native: Native, handle: bigint) {
    if (token !== OPEN_TOKEN) throw new TypeError("use Env.open()");
    this.#native = native;
    this.#handle = handle;
    leakGuard.register(this, handle, this);
  }

  /** Open (creating `path` with mode 0700 if needed) a SOLO environment. */
  static open(path: string, options: OpenOptions = {}): Env {
    const dir = v.pathString(path);
    const maxDbs = v.boundedUint(options.maxDbs ?? 16, "maxDbs", 256);
    if (maxDbs === 0) throw new ValidationError("maxDbs must be >= 1");
    const mapSize = v.boundedUint(options.mapSize ?? 0, "mapSize", 2 ** 48);
    const enableAcl = options.enableAcl ?? false;
    if (typeof enableAcl !== "boolean") throw new TypeError("enableAcl must be boolean");
    ensurePrivateDir(dir);

    const native = loadNative();
    const out = Buffer.alloc(8);
    let rc = native.fn.dislmdb_env_create(out);
    const handle = out.readBigUInt64LE(0);
    if (rc !== 0 || handle === 0n) {
      throw errorFor(rc !== 0 ? rc : -1, "env_create", strerror(native, rc));
    }
    rc = native.fn.dislmdb_env_open_solo(handle, cstr(dir), maxDbs, BigInt(mapSize), enableAcl ? 1 : 0);
    if (rc !== 0) {
      native.fn.dislmdb_env_close(handle);
      throw errorFor(rc, "env_open", strerror(native, rc));
    }
    return new Env(OPEN_TOKEN, native, handle);
  }

  /** Close the environment. Idempotent. */
  close(): void {
    const h = this.#handle;
    if (h === undefined) return;
    this.#handle = undefined;
    leakGuard.unregister(this);
    this.#native.fn.dislmdb_env_close(h);
  }

  get closed(): boolean {
    return this.#handle === undefined;
  }

  [Symbol.dispose](): void {
    this.close();
  }

  toJSON(): never {
    throw new TypeError("Env cannot be serialised");
  }

  // ---- internals -----------------------------------------------------------

  #h(): bigint {
    if (this.#handle === undefined) throw new ClosedError();
    return this.#handle;
  }

  #fail(rc: number, op: string): DislmdbError {
    return errorFor(rc, op, strerror(this.#native, rc));
  }

  #ck(rc: number, op: string): void {
    if (rc !== 0) throw this.#fail(rc, op);
  }

  /** Run `fn` in a txn: commit on success (writes), abort otherwise. */
  #txn<T>(write: boolean, fn: (txn: bigint) => T): T {
    const f = this.#native.fn;
    const out = Buffer.alloc(8);
    this.#ck(f.dislmdb_txn_begin(this.#h(), null, write ? 0 : MDB_RDONLY, out), "txn_begin");
    const txn = out.readBigUInt64LE(0);
    let result: T;
    try {
      result = fn(txn);
    } catch (error: unknown) {
      f.dislmdb_txn_abort(txn);
      throw error;
    }
    if (write) {
      // Commit always consumes the handle (success or failure): never abort it.
      this.#ck(f.dislmdb_txn_commit(txn), "txn_commit");
    } else {
      f.dislmdb_txn_abort(txn);
    }
    return result;
  }

  #dbi(txn: bigint, name: string): number | undefined {
    const out = Buffer.alloc(4);
    const rc = this.#native.fn.dislmdb_dbi_open(txn, cstr(name), 0, out);
    if (rc === MDB_NOTFOUND) return undefined;
    this.#ck(rc, "dbi_open");
    return out.readUInt32LE(0);
  }

  #dbiCreate(txn: bigint, name: string): number {
    const out = Buffer.alloc(4);
    this.#ck(this.#native.fn.dislmdb_dbi_open(txn, cstr(name), MDB_CREATE, out), "dbi_open");
    return out.readUInt32LE(0);
  }

  #twoDbis(txn: bigint, primary: string, index: string): [number, number] | undefined {
    const p = this.#dbi(txn, primary);
    if (p === undefined) return undefined;
    const i = this.#dbi(txn, index);
    return i === undefined ? undefined : [p, i];
  }

  // ---- key/value -------------------------------------------------------------

  put(db: string, key: Uint8Array, value: Uint8Array): void {
    const name = v.dbName(db);
    const k = v.keyBytes(key);
    const val = v.valueBytes(value);
    const kb = v.own(k);
    const vb = v.own(val);
    this.#txn(true, (txn) => {
      const dbi = this.#dbiCreate(txn, name);
      const mk = mdbVal(kb, k.byteLength);
      const mv = mdbVal(vb, val.byteLength);
      this.#ck(this.#native.fn.dislmdb_put(txn, dbi, mk, mv, 0), "put");
    });
  }

  /** Read `key` (ACL-enforced); `null` when absent. */
  get(db: string, key: Uint8Array): Uint8Array | null {
    const name = v.dbName(db);
    const k = v.keyBytes(key);
    const kb = v.own(k);
    return this.#txn(false, (txn) => {
      const dbi = this.#dbi(txn, name);
      if (dbi === undefined) return null;
      const mk = mdbVal(kb, k.byteLength);
      const out = emptyVal();
      const rc = this.#native.fn.dislmdb_get(txn, dbi, mk, out);
      if (rc === MDB_NOTFOUND) return null;
      this.#ck(rc, "get");
      return copyVal(out, "get");
    });
  }

  /** Delete `key`; returns `false` if it (or the DB) did not exist. */
  delete(db: string, key: Uint8Array): boolean {
    const name = v.dbName(db);
    const k = v.keyBytes(key);
    const kb = v.own(k);
    return this.#txn(true, (txn) => {
      const dbi = this.#dbi(txn, name);
      if (dbi === undefined) return false;
      const rc = this.#native.fn.dislmdb_del(txn, dbi, mdbVal(kb, k.byteLength), null);
      if (rc === MDB_NOTFOUND) return false;
      this.#ck(rc, "del");
      return true;
    });
  }

  // ---- versioned (LWW) ---------------------------------------------------------

  /**
   * Store `BE-u64 version || value`. A stale version is rejected with
   * {@link OperationRejectedError}.
   */
  putVersioned(db: string, key: Uint8Array, value: Uint8Array, versionNo: bigint): void {
    const name = v.dbName(db);
    const k = v.keyBytes(key);
    const val = v.valueBytes(value);
    const ver = v.u64(versionNo, "versionNo");
    const kb = v.own(k);
    const vb = v.own(val);
    this.#txn(true, (txn) => {
      const dbi = this.#dbiCreate(txn, name);
      const rc = this.#native.fn.dislmdb_put_versioned(
        txn,
        dbi,
        mdbVal(kb, k.byteLength),
        mdbVal(vb, val.byteLength),
        0,
        ver,
      );
      this.#ck(rc, "put_versioned");
    });
  }

  getVersioned(db: string, key: Uint8Array): VersionedValue | null {
    const name = v.dbName(db);
    const k = v.keyBytes(key);
    const kb = v.own(k);
    return this.#txn(false, (txn) => {
      const dbi = this.#dbi(txn, name);
      if (dbi === undefined) return null;
      const mk = mdbVal(kb, k.byteLength);
      const ver = Buffer.alloc(8);
      const cap = Buffer.alloc(8);
      const f = this.#native.fn;
      let rc = f.dislmdb_get_versioned(txn, dbi, mk, ver, null, cap);
      if (rc === MDB_NOTFOUND) return null;
      this.#ck(rc, "get_versioned");
      const size = cap.readBigUInt64LE(0);
      if (size > BigInt(v.MAX_VALUE_BYTES)) {
        throw this.#fail(ERROR_CODES.DATA_CORRUPTION, "get_versioned");
      }
      const out = Buffer.allocUnsafeSlow(Math.max(Number(size), 1));
      out.fill(0);
      rc = f.dislmdb_get_versioned(txn, dbi, mk, ver, out, cap);
      this.#ck(rc, "get_versioned");
      const n = Number(cap.readBigUInt64LE(0));
      return { version: ver.readBigUInt64LE(0), value: new Uint8Array(out.subarray(0, n)) };
    });
  }

  // ---- secondary index ---------------------------------------------------------

  /** Atomically write the primary row and its secondary → primary entry. */
  indexPut(
    primaryDb: string,
    indexDb: string,
    primaryKey: Uint8Array,
    primaryValue: Uint8Array,
    secondaryKey: Uint8Array,
  ): void {
    const pn = v.dbName(primaryDb);
    const xn = v.dbName(indexDb, "index name");
    const pk = v.keyBytes(primaryKey, "primaryKey");
    const pv = v.valueBytes(primaryValue, "primaryValue");
    const sk = v.keyBytes(secondaryKey, "secondaryKey");
    const b1 = v.own(pk);
    const b2 = v.own(pv);
    const b3 = v.own(sk);
    this.#txn(true, (txn) => {
      const primary = this.#dbiCreate(txn, pn);
      const index = this.#dbiCreate(txn, xn);
      const rc = this.#native.fn.dislmdb_index_put(
        txn,
        primary,
        index,
        mdbVal(b1, pk.byteLength),
        mdbVal(b2, pv.byteLength),
        mdbVal(b3, sk.byteLength),
        0,
      );
      this.#ck(rc, "index_put");
    });
  }

  /** Delete the primary row and index entry; `false` if absent. */
  indexDelete(
    primaryDb: string,
    indexDb: string,
    primaryKey: Uint8Array,
    secondaryKey: Uint8Array,
  ): boolean {
    const pn = v.dbName(primaryDb);
    const xn = v.dbName(indexDb, "index name");
    const pk = v.keyBytes(primaryKey, "primaryKey");
    const sk = v.keyBytes(secondaryKey, "secondaryKey");
    const b1 = v.own(pk);
    const b2 = v.own(sk);
    return this.#txn(true, (txn) => {
      const dbis = this.#twoDbis(txn, pn, xn);
      if (dbis === undefined) return false;
      const rc = this.#native.fn.dislmdb_index_del(
        txn,
        dbis[0],
        dbis[1],
        mdbVal(b1, pk.byteLength),
        mdbVal(b2, sk.byteLength),
      );
      if (rc === MDB_NOTFOUND) return false;
      this.#ck(rc, "index_del");
      return true;
    });
  }

  /** Resolve `secondaryKey` → `{ primaryKey, primaryValue }`. */
  indexGet(
    primaryDb: string,
    indexDb: string,
    secondaryKey: Uint8Array,
  ): { readonly primaryKey: Uint8Array; readonly primaryValue: Uint8Array } | null {
    const pn = v.dbName(primaryDb);
    const xn = v.dbName(indexDb, "index name");
    const sk = v.keyBytes(secondaryKey, "secondaryKey");
    const b = v.own(sk);
    return this.#txn(false, (txn) => {
      const dbis = this.#twoDbis(txn, pn, xn);
      if (dbis === undefined) return null;
      const pk = emptyVal();
      const pv = emptyVal();
      const rc = this.#native.fn.dislmdb_index_get(
        txn,
        dbis[0],
        dbis[1],
        mdbVal(b, sk.byteLength),
        pk,
        pv,
      );
      if (rc === MDB_NOTFOUND) return null;
      this.#ck(rc, "index_get");
      return { primaryKey: copyVal(pk, "index_get"), primaryValue: copyVal(pv, "index_get") };
    });
  }

  /** Scan a secondary index (rows are in secondary-key order). */
  indexScan(primaryDb: string, indexDb: string, options: IndexScanOptions = {}): IndexEntry[] {
    const pn = v.dbName(primaryDb);
    const xn = v.dbName(indexDb, "index name");
    const prefix = options.prefix === undefined ? undefined : v.prefixBytes(options.prefix);
    const limit = v.boundedUint(options.limit ?? DEFAULT_SCAN_LIMIT, "limit", 2 ** 31 - 1);
    const pbuf = prefix === undefined ? undefined : v.own(prefix);

    const rows: IndexEntry[] = [];
    let failure: unknown;
    let failed = false;
    const readVal = (ptr: bigint): Uint8Array =>
      copyBytes(getUint64(ptr, 0), getUint64(ptr, 8), "index_scan");

    return this.#txn(false, (txn) => {
      const dbis = this.#twoDbis(txn, pn, xn);
      if (dbis === undefined) return [];
      const lib = this.#native.lib;
      const cb = lib.registerCallback(
        SCAN_CALLBACK_SIGNATURE,
        (sk, pk, pv): number => {
          try {
            rows.push({
              secondaryKey: readVal(asPointer(sk)),
              primaryKey: readVal(asPointer(pk)),
              primaryValue: readVal(asPointer(pv)),
            });
            return 0;
          } catch (error: unknown) {
            // Callbacks must never throw across the C frame.
            failed = true;
            failure = error;
            return 1;
          }
        },
      );
      let rc: number;
      try {
        rc = this.#native.fn.dislmdb_index_scan(
          txn,
          dbis[0],
          dbis[1],
          null,
          pbuf === undefined || prefix === undefined ? null : mdbVal(pbuf, prefix.byteLength),
          BigInt(limit),
          cb,
          null,
        );
      } finally {
        lib.unregisterCallback(cb);
      }
      if (failed) throw failure;
      if (rc !== 0 && rc !== MDB_NOTFOUND) this.#ck(rc, "index_scan");
      return rows;
    });
  }

  // ---- ACL / RBAC --------------------------------------------------------------

  #principal(name: string, what = "principal"): Buffer {
    return cstr(v.text(name, what, v.MAX_PRINCIPAL_BYTES));
  }

  static #perm(mask: number, what = "perms"): number {
    if (typeof mask !== "number" || !Number.isInteger(mask)) {
      throw new TypeError(`${what} must be an integer`);
    }
    if (mask < 0 || mask > 7) throw new ValidationError(`${what} must be within 0..7`);
    return mask;
  }

  /** Set the identity this handle acts as for ACL checks. */
  setPrincipal(principal: string): void {
    const p = this.#principal(principal);
    this.#ck(this.#native.fn.dislmdb_acl_set_principal(this.#h(), p), "acl_set_principal");
  }

  aclGrant(principal: string, mask: PermMask = Perm.ALL): void {
    const p = this.#principal(principal);
    const m = Env.#perm(mask);
    this.#ck(this.#native.fn.dislmdb_acl_grant(this.#h(), p, m), "acl_grant");
  }

  aclRevoke(principal: string, mask: PermMask = Perm.ALL): void {
    const p = this.#principal(principal);
    const m = Env.#perm(mask);
    this.#ck(this.#native.fn.dislmdb_acl_revoke(this.#h(), p, m), "acl_revoke");
  }

  aclGet(principal: string): PermMask {
    const p = this.#principal(principal);
    const out = Buffer.alloc(4);
    this.#ck(this.#native.fn.dislmdb_acl_get(this.#h(), p, out), "acl_get");
    return (out.readUInt32LE(0) & 7) as PermMask;
  }

  /** Grant READ/WRITE on keys starting with `keyPrefix` (ADMIN is refused). */
  aclGrantPrefix(principal: string, keyPrefix: string, mask: PermMask): void {
    const p = this.#principal(principal);
    const pre = cstr(v.text(keyPrefix, "keyPrefix", v.MAX_PREFIX_BYTES));
    const m = Env.#perm(mask);
    if (m & Perm.ADMIN) throw new ValidationError("ADMIN cannot be granted on a prefix");
    this.#ck(this.#native.fn.dislmdb_acl_grant_prefix(this.#h(), p, pre, m), "acl_grant_prefix");
  }

  aclRevokePrefix(principal: string, keyPrefix: string, mask: PermMask = Perm.ALL): void {
    const p = this.#principal(principal);
    const pre = cstr(v.text(keyPrefix, "keyPrefix", v.MAX_PREFIX_BYTES));
    const m = Env.#perm(mask);
    this.#ck(this.#native.fn.dislmdb_acl_revoke_prefix(this.#h(), p, pre, m), "acl_revoke_prefix");
  }

  aclGetPrefix(principal: string, keyPrefix: string): PermMask {
    const p = this.#principal(principal);
    const pre = cstr(v.text(keyPrefix, "keyPrefix", v.MAX_PREFIX_BYTES));
    const out = Buffer.alloc(4);
    this.#ck(this.#native.fn.dislmdb_acl_get_prefix(this.#h(), p, pre, out), "acl_get_prefix");
    return (out.readUInt32LE(0) & 7) as PermMask;
  }

  /** Define/update a role. `keyPrefix` omitted/empty = global role. */
  aclRoleDefine(role: string, mask: PermMask, keyPrefix?: string): void {
    const r = cstr(v.text(role, "role", v.MAX_ROLE_BYTES));
    const m = Env.#perm(mask);
    const pre =
      keyPrefix === undefined || keyPrefix === ""
        ? null
        : cstr(v.text(keyPrefix, "keyPrefix", v.MAX_PREFIX_BYTES));
    if (pre !== null && m & Perm.ADMIN) {
      throw new ValidationError("ADMIN is only valid on a global role");
    }
    this.#ck(this.#native.fn.dislmdb_acl_role_define(this.#h(), r, pre, m), "acl_role_define");
  }

  aclRoleUndefine(role: string): void {
    const r = cstr(v.text(role, "role", v.MAX_ROLE_BYTES));
    this.#ck(this.#native.fn.dislmdb_acl_role_undefine(this.#h(), r), "acl_role_undefine");
  }

  /** `{ perms, keyPrefix }` (prefix is empty for a global role). */
  aclRoleGet(role: string): { readonly perms: PermMask; readonly keyPrefix: string } {
    const r = cstr(v.text(role, "role", v.MAX_ROLE_BYTES));
    const permsOut = Buffer.alloc(4);
    const prefixOut = Buffer.alloc(ROLE_PREFIX_CAP);
    this.#ck(
      this.#native.fn.dislmdb_acl_role_get(
        this.#h(),
        r,
        permsOut,
        prefixOut,
        BigInt(ROLE_PREFIX_CAP),
      ),
      "acl_role_get",
    );
    const end = prefixOut.indexOf(0);
    return {
      perms: (permsOut.readUInt32LE(0) & 7) as PermMask,
      keyPrefix: prefixOut.toString("utf8", 0, end < 0 ? ROLE_PREFIX_CAP : end),
    };
  }

  aclRoleAssign(principal: string, role: string): void {
    const p = this.#principal(principal);
    const r = cstr(v.text(role, "role", v.MAX_ROLE_BYTES));
    this.#ck(this.#native.fn.dislmdb_acl_role_assign(this.#h(), p, r), "acl_role_assign");
  }

  aclRoleUnassign(principal: string, role: string): void {
    const p = this.#principal(principal);
    const r = cstr(v.text(role, "role", v.MAX_ROLE_BYTES));
    this.#ck(this.#native.fn.dislmdb_acl_role_unassign(this.#h(), p, r), "acl_role_unassign");
  }

  /** Let authenticated peer `peerNodeId` assert `principal` (requires ADMIN). */
  aclGrantDelegate(peerNodeId: string, principal: string): void {
    const n = cstr(v.text(peerNodeId, "peerNodeId", v.MAX_NODE_ID_BYTES));
    const p = this.#principal(principal);
    this.#ck(this.#native.fn.dislmdb_acl_grant_delegate(this.#h(), n, p), "acl_grant_delegate");
  }

  aclRevokeDelegate(peerNodeId: string, principal: string): void {
    const n = cstr(v.text(peerNodeId, "peerNodeId", v.MAX_NODE_ID_BYTES));
    const p = this.#principal(principal);
    this.#ck(this.#native.fn.dislmdb_acl_revoke_delegate(this.#h(), n, p), "acl_revoke_delegate");
  }

  /** Direct grants ∪ global-role bits for `principal`. */
  aclEffective(principal: string): PermMask {
    const p = this.#principal(principal);
    const out = Buffer.alloc(4);
    this.#ck(this.#native.fn.dislmdb_acl_effective(this.#h(), p, out), "acl_effective");
    return (out.readUInt32LE(0) & 7) as PermMask;
  }
}
