/**
 * The only module that touches `node:ffi`. Locates, vets and binds
 * `libdislmdb`.
 *
 * Library search is deliberately closed:
 *  1. `$DISLMDB_LIB` (absolute path to the shared object), else
 *  2. a library bundled in this package (`_lib/`), else
 *  3. `<repo>/build/lib` when running from a source checkout.
 * The working directory and `*LD_LIBRARY_PATH` are never consulted. On POSIX
 * the file must be a regular file owned by the current user or root and not
 * group/world-writable, and neither may its directory (sticky dirs excepted).
 */

import { DynamicLibrary, suffix, toString as readCString } from "node:ffi";
import { endianness } from "node:os";
import { realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";

import { LibraryError } from "./errors.js";

const ENV_VAR = "DISLMDB_LIB";
const S_IFMT = 0o170000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;
const S_IWGRP = 0o020;
const S_IWOTH = 0o002;
const S_ISVTX = 0o1000;

const SIGNATURES = {
  dislmdb_version: { arguments: ["pointer", "pointer", "pointer"], return: "pointer" },
  dislmdb_strerror: { arguments: ["i32"], return: "pointer" },
  dislmdb_env_create: { arguments: ["pointer"], return: "i32" },
  dislmdb_env_open_solo: {
    arguments: ["pointer", "pointer", "u32", "u64", "u8"],
    return: "i32",
  },
  dislmdb_env_close: { arguments: ["pointer"], return: "void" },
  dislmdb_txn_begin: { arguments: ["pointer", "pointer", "u32", "pointer"], return: "i32" },
  dislmdb_txn_commit: { arguments: ["pointer"], return: "i32" },
  dislmdb_txn_abort: { arguments: ["pointer"], return: "void" },
  dislmdb_dbi_open: { arguments: ["pointer", "pointer", "u32", "pointer"], return: "i32" },
  dislmdb_get: { arguments: ["pointer", "u32", "pointer", "pointer"], return: "i32" },
  dislmdb_put: { arguments: ["pointer", "u32", "pointer", "pointer", "u32"], return: "i32" },
  dislmdb_del: { arguments: ["pointer", "u32", "pointer", "pointer"], return: "i32" },
  dislmdb_index_put: {
    arguments: ["pointer", "u32", "u32", "pointer", "pointer", "pointer", "u32"],
    return: "i32",
  },
  dislmdb_index_del: {
    arguments: ["pointer", "u32", "u32", "pointer", "pointer"],
    return: "i32",
  },
  dislmdb_index_get: {
    arguments: ["pointer", "u32", "u32", "pointer", "pointer", "pointer"],
    return: "i32",
  },
  dislmdb_index_scan: {
    arguments: ["pointer", "u32", "u32", "pointer", "pointer", "u64", "pointer", "pointer"],
    return: "i32",
  },
  dislmdb_put_versioned: {
    arguments: ["pointer", "u32", "pointer", "pointer", "u32", "u64"],
    return: "i32",
  },
  dislmdb_get_versioned: {
    arguments: ["pointer", "u32", "pointer", "pointer", "pointer", "pointer"],
    return: "i32",
  },
  dislmdb_acl_set_principal: { arguments: ["pointer", "pointer"], return: "i32" },
  dislmdb_acl_grant: { arguments: ["pointer", "pointer", "u32"], return: "i32" },
  dislmdb_acl_revoke: { arguments: ["pointer", "pointer", "u32"], return: "i32" },
  dislmdb_acl_get: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
  dislmdb_acl_grant_prefix: { arguments: ["pointer", "pointer", "pointer", "u32"], return: "i32" },
  dislmdb_acl_revoke_prefix: {
    arguments: ["pointer", "pointer", "pointer", "u32"],
    return: "i32",
  },
  dislmdb_acl_get_prefix: {
    arguments: ["pointer", "pointer", "pointer", "pointer"],
    return: "i32",
  },
  dislmdb_acl_role_define: {
    arguments: ["pointer", "pointer", "pointer", "u32"],
    return: "i32",
  },
  dislmdb_acl_role_undefine: { arguments: ["pointer", "pointer"], return: "i32" },
  dislmdb_acl_role_get: {
    arguments: ["pointer", "pointer", "pointer", "pointer", "u64"],
    return: "i32",
  },
  dislmdb_acl_role_assign: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
  dislmdb_acl_role_unassign: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
  dislmdb_acl_grant_delegate: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
  dislmdb_acl_revoke_delegate: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
  dislmdb_acl_effective: { arguments: ["pointer", "pointer", "pointer"], return: "i32" },
} as const;

/** The scan callback shape (`dislmdb_index_scan_cb`). */
export const SCAN_CALLBACK_SIGNATURE = {
  arguments: ["pointer", "pointer", "pointer", "pointer"],
  return: "i32",
} as const;

function bind(lib: DynamicLibrary) {
  return lib.getFunctions(SIGNATURES);
}

export interface Native {
  readonly lib: DynamicLibrary;
  readonly fn: ReturnType<typeof bind>;
}

let cached: Native | undefined;

function trustDir(dir: string): void {
  const st = statSync(dir);
  if ((st.mode & S_IFMT) !== S_IFDIR) throw new LibraryError(`not a directory: ${dir}`);
  if (process.platform !== "win32" && st.mode & (S_IWGRP | S_IWOTH) && !(st.mode & S_ISVTX)) {
    throw new LibraryError(`library directory is group/world-writable: ${dir}`);
  }
}

function trustFile(path: string): string {
  let real: string;
  try {
    real = realpathSync(path);
  } catch {
    throw new LibraryError(`cannot access ${path}`);
  }
  const st = statSync(real);
  if ((st.mode & S_IFMT) !== S_IFREG) throw new LibraryError(`not a regular file: ${real}`);
  if (process.platform !== "win32") {
    const euid = process.geteuid?.();
    if (euid !== undefined && st.uid !== 0 && st.uid !== euid) {
      throw new LibraryError(`library is not owned by you or root: ${real}`);
    }
    if (st.mode & (S_IWGRP | S_IWOTH)) {
      throw new LibraryError(`library is group/world-writable: ${real}`);
    }
    trustDir(dirname(real));
  }
  return real;
}

function candidates(): string[] {
  const override = process.env[ENV_VAR];
  if (override !== undefined && override !== "") {
    if (!isAbsolute(override)) throw new LibraryError(`${ENV_VAR} must be an absolute path`);
    return [override]; // explicit override: no fallback
  }
  const name = `libdislmdb.${suffix}`;
  const here = import.meta.dirname; // <pkg>/dist/src
  return [
    join(resolve(here, "..", "..", "_lib"), name),
    join(resolve(here, "..", "..", "..", "..", "build", "lib"), name),
  ];
}

/** Return the process-wide, signature-checked library binding. */
export function loadNative(): Native {
  if (cached !== undefined) return cached;
  if (endianness() !== "LE" || !["x64", "arm64", "riscv64", "loong64"].includes(process.arch)) {
    throw new LibraryError(`unsupported platform: ${process.arch} (${endianness()})`);
  }
  const errors: string[] = [];
  for (const candidate of candidates()) {
    try {
      const lib = new DynamicLibrary(trustFile(candidate));
      cached = { lib, fn: bind(lib) };
      return cached;
    } catch (error: unknown) {
      errors.push(error instanceof Error ? error.message : "unknown error");
    }
  }
  throw new LibraryError(
    `could not load libdislmdb (${errors.join("; ") || "no candidates"}). ` +
      `Build it with 'make lib' or set ${ENV_VAR} to its absolute path.`,
  );
}

/** `dislmdb_strerror` text, if any. */
export function strerror(native: Native, rc: number): string | undefined {
  const p = native.fn.dislmdb_strerror(rc);
  return p === 0n ? undefined : (readCString(p) ?? undefined);
}
