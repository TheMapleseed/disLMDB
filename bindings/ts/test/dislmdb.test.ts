/** Binding tests (node:test). Requires `make lib` first. */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, test } from "node:test";

import {
  ClosedError,
  Env,
  MAX_KEY_BYTES,
  MAX_VALUE_BYTES,
  NotAuthorizedError,
  OperationRejectedError,
  Perm,
  ValidationError,
  perms,
  version,
  type OpenOptions,
} from "../src/index.js";

const b = (s: string): Uint8Array => new Uint8Array(Buffer.from(s));
const text = (u: Uint8Array | null): string | null => (u === null ? null : Buffer.from(u).toString());

let tmp = "";
let path = "";
const opened: Env[] = [];

function open(options: OpenOptions = {}): Env {
  const env = Env.open(path, options);
  opened.push(env);
  return env;
}

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "dislmdb-ts-"));
  path = join(tmp, "db");
});

afterEach(() => {
  for (const env of opened.splice(0)) env.close();
  rmSync(tmp, { recursive: true, force: true });
});

describe("key/value", () => {
  test("version", () => {
    const v = version();
    assert.ok(v.text.length > 0);
    assert.ok(v.major >= 0 && v.minor >= 0 && v.patch >= 0);
  });

  test("put/get/delete", () => {
    const env = open();
    assert.equal(env.get("t", b("k")), null);
    env.put("t", b("k"), b("v"));
    assert.equal(text(env.get("t", b("k"))), "v");
    env.put("t", b("k"), new Uint8Array(0));
    assert.equal(env.get("t", b("k"))?.byteLength, 0);
    assert.equal(env.delete("t", b("k")), true);
    assert.equal(env.delete("t", b("k")), false);
    assert.equal(env.delete("missing", b("k")), false);
    assert.equal(env.get("t", b("k")), null);
  });

  test("binary safe, large values, and input isolation", () => {
    const env = open({ mapSize: 64 * 1024 * 1024 });
    const key = Uint8Array.of(0, 255, 1);
    const val = new Uint8Array(1 << 20).map((_, i) => i & 0xff);
    env.put("t", key, val);
    assert.deepEqual(env.get("t", key), val);
    // returned bytes are a copy, not a view of the map
    const got = env.get("t", key);
    assert.ok(got !== null);
    got[0] = 9;
    assert.equal(env.get("t", key)?.[0], 0);
  });

  test("persists across reopen", () => {
    Env.open(path)[Symbol.dispose]();
    {
      using env = Env.open(path);
      env.put("t", b("k"), b("v"));
    }
    using env = Env.open(path);
    assert.equal(text(env.get("t", b("k"))), "v");
  });

  test("files are private", () => {
    open();
    assert.equal(statSync(path).mode & 0o077, 0);
    for (const name of readdirSync(path)) {
      assert.equal(statSync(join(path, name)).mode & 0o077, 0, name);
    }
  });
});

describe("validation", () => {
  test("rejects non-bytes", () => {
    const env = open();
    assert.throws(() => env.put("t", "k" as never, b("v")), TypeError);
    assert.throws(() => env.put("t", b("k"), "v" as never), TypeError);
    assert.throws(() => env.get("t", [1, 2] as never), TypeError);
  });

  test("key and value bounds", () => {
    const env = open();
    assert.throws(() => env.put("t", new Uint8Array(0), b("v")), ValidationError);
    assert.throws(() => env.put("t", new Uint8Array(MAX_KEY_BYTES + 1), b("v")), ValidationError);
    env.put("t", new Uint8Array(MAX_KEY_BYTES).fill(1), b("v"));
    assert.throws(() => env.put("t", b("k"), new Uint8Array(MAX_VALUE_BYTES + 1)), ValidationError);
  });

  test("db names", () => {
    const env = open();
    for (const bad of ["", "__meta", "a b", "a/b", "../x", "a\u0000b", "x".repeat(65), "é"]) {
      assert.throws(() => env.put(bad, b("k"), b("v")), ValidationError, JSON.stringify(bad));
    }
    assert.throws(() => env.put(1 as never, b("k"), b("v")), TypeError);
  });

  test("version range", () => {
    const env = open();
    assert.throws(() => env.putVersioned("t", b("k"), b("v"), -1n), ValidationError);
    assert.throws(() => env.putVersioned("t", b("k"), b("v"), 1n << 64n), ValidationError);
    assert.throws(() => env.putVersioned("t", b("k"), b("v"), 1 as never), TypeError);
    env.putVersioned("t", b("k"), b("v"), (1n << 64n) - 1n);
  });

  test("open args", () => {
    assert.throws(() => Env.open(""), ValidationError);
    assert.throws(() => Env.open(`${path}\u0000x`), ValidationError);
    assert.throws(() => Env.open(path, { maxDbs: 0 }), ValidationError);
    assert.throws(() => Env.open(path, { maxDbs: 1.5 }), TypeError);
    assert.throws(() => Env.open(path, { enableAcl: 1 as never }), TypeError);
    assert.throws(() => Env.open(5 as never), TypeError);
  });

  test("refuses world-writable directory", { skip: process.platform === "win32" }, () => {
    mkdirSync(path);
    chmodSync(path, 0o777);
    assert.throws(() => Env.open(path), ValidationError);
  });

  test("errors do not leak data", () => {
    const env = open();
    try {
      env.put("t", new Uint8Array(0), b("TOP-SECRET-VALUE"));
      assert.fail("expected throw");
    } catch (error: unknown) {
      assert.ok(error instanceof ValidationError);
      assert.ok(!error.message.includes("TOP-SECRET"));
    }
  });

  test("direct construction and serialisation are refused", () => {
    const env = open();
    assert.throws(() => JSON.stringify(env), TypeError);
    const Ctor = Env as unknown as new (...a: unknown[]) => Env;
    assert.throws(() => new Ctor(Symbol("x"), null, 0n), TypeError);
  });
});

describe("lifecycle", () => {
  test("closed env", () => {
    const env = open();
    env.close();
    env.close();
    assert.equal(env.closed, true);
    assert.throws(() => env.get("t", b("k")), ClosedError);
    assert.throws(() => env.put("t", b("k"), b("v")), ClosedError);
    assert.throws(() => env.aclGet("x"), ClosedError);
  });
});

describe("versioned", () => {
  test("last-writer-wins", () => {
    const env = open();
    assert.equal(env.getVersioned("t", b("k")), null);
    env.putVersioned("t", b("k"), b("one"), 5n);
    const got = env.getVersioned("t", b("k"));
    assert.equal(got?.version, 5n);
    assert.equal(text(got?.value ?? null), "one");
    assert.throws(() => env.putVersioned("t", b("k"), b("stale"), 5n), OperationRejectedError);
    assert.throws(() => env.putVersioned("t", b("k"), b("stale"), 4n), OperationRejectedError);
    assert.equal(env.getVersioned("t", b("k"))?.version, 5n);
    env.putVersioned("t", b("k"), new Uint8Array(0), 6n);
    assert.equal(env.getVersioned("t", b("k"))?.value.byteLength, 0);
  });
});

describe("secondary index", () => {
  test("round trip", () => {
    const env = open();
    assert.equal(env.indexGet("p", "i", b("s")), null);
    assert.deepEqual(env.indexScan("p", "i"), []);
    env.indexPut("p", "i", b("u1"), b("alice"), b("a@x"));
    env.indexPut("p", "i", b("u2"), b("bob"), b("b@x"));
    env.indexPut("p", "i", b("u3"), b("abe"), b("a2@x"));
    const hit = env.indexGet("p", "i", b("b@x"));
    assert.equal(text(hit?.primaryKey ?? null), "u2");
    assert.equal(text(hit?.primaryValue ?? null), "bob");
    assert.equal(text(env.get("p", b("u1"))), "alice");

    const rows = env.indexScan("p", "i", { prefix: b("a") });
    assert.deepEqual(
      rows.map((r) => [text(r.secondaryKey), text(r.primaryKey), text(r.primaryValue)]),
      [
        ["a2@x", "u3", "abe"],
        ["a@x", "u1", "alice"],
      ],
    );
    assert.equal(env.indexScan("p", "i", { limit: 1 }).length, 1);
    assert.equal(env.indexScan("p", "i", { limit: 0 }).length, 3);
    assert.equal(env.indexDelete("p", "i", b("u2"), b("b@x")), true);
    assert.equal(env.indexDelete("p", "i", b("u2"), b("b@x")), false);
    assert.equal(env.indexGet("p", "i", b("b@x")), null);
    assert.equal(env.get("p", b("u2")), null);
  });

  test("scan option validation", () => {
    const env = open();
    assert.throws(() => env.indexScan("p", "i", { limit: -1 }), ValidationError);
    assert.throws(() => env.indexScan("p", "i", { prefix: new Uint8Array(0) }), ValidationError);
  });
});

describe("acl", () => {
  test("enforcement and READ gate", () => {
    const env = open({ enableAcl: true });
    env.setPrincipal("root");
    env.aclGrant("root", Perm.ALL);
    env.put("t", b("secret"), b("v"));
    env.aclGrant("reader", Perm.READ);
    assert.equal(env.aclGet("reader"), Perm.READ);

    env.setPrincipal("reader");
    assert.equal(text(env.get("t", b("secret"))), "v");
    assert.throws(() => env.put("t", b("x"), b("y")), NotAuthorizedError);

    env.setPrincipal("nobody");
    assert.throws(() => env.get("t", b("secret")), NotAuthorizedError);
    assert.throws(() => env.aclGrant("nobody", Perm.ALL), NotAuthorizedError);
  });

  test("prefix grants and roles", () => {
    const env = open({ enableAcl: true });
    env.setPrincipal("root");
    env.aclGrant("root", Perm.ALL);
    env.put("t", b("pub:1"), b("a"));
    env.put("t", b("priv:1"), b("b"));
    env.aclGrantPrefix("alice", "pub:", Perm.READ);
    assert.equal(env.aclGetPrefix("alice", "pub:"), Perm.READ);
    env.setPrincipal("alice");
    assert.equal(text(env.get("t", b("pub:1"))), "a");
    assert.throws(() => env.get("t", b("priv:1")), NotAuthorizedError);

    env.setPrincipal("root");
    env.aclRoleDefine("auditor", Perm.READ);
    assert.deepEqual(env.aclRoleGet("auditor"), { perms: Perm.READ, keyPrefix: "" });
    env.aclRoleAssign("carol", "auditor");
    assert.equal(env.aclEffective("carol"), Perm.READ);
    env.aclRoleUnassign("carol", "auditor");
    assert.equal(env.aclEffective("carol"), Perm.NONE);
    env.aclRoleDefine("scoped", Perm.READ, "pub:");
    assert.deepEqual(env.aclRoleGet("scoped"), { perms: Perm.READ, keyPrefix: "pub:" });
    env.aclRoleUndefine("scoped");
    env.aclRevokePrefix("alice", "pub:");
    assert.equal(env.aclGetPrefix("alice", "pub:"), Perm.NONE);
  });

  test("delegates", () => {
    const env = open({ enableAcl: true });
    env.setPrincipal("root");
    env.aclGrant("root", Perm.ALL);
    env.aclGrantDelegate("peer-1", "svc");
    env.aclRevokeDelegate("peer-1", "svc");
  });

  test("input validation", () => {
    const env = open({ enableAcl: true });
    for (const bad of ["", "x".repeat(65), "a\nb", "a\u0000b"]) {
      assert.throws(() => env.aclGrant(bad, Perm.READ), ValidationError, JSON.stringify(bad));
    }
    assert.throws(() => env.aclGrant("a", 8 as never), ValidationError);
    assert.throws(() => env.aclGrant("a", "1" as never), TypeError);
    assert.throws(() => env.aclGrantPrefix("a", "p:", Perm.ADMIN), ValidationError);
    assert.throws(() => env.aclRoleDefine("r", Perm.ADMIN, "p:"), ValidationError);
    assert.throws(() => env.aclGrantDelegate("n".repeat(64), "svc"), ValidationError);
    assert.equal(perms(Perm.READ, Perm.WRITE), 3);
  });

  test("flag persists across reopen", () => {
    {
      using env = Env.open(path, { enableAcl: true });
      env.setPrincipal("root");
      env.aclGrant("root", Perm.ALL);
      env.put("t", b("k"), b("v"));
    }
    using env = Env.open(path);
    env.setPrincipal("intruder");
    assert.throws(() => env.get("t", b("k")), NotAuthorizedError);
  });
});

describe("library loading", () => {
  const run = (lib: string): string => {
    const r = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { version, LibraryError } from ${JSON.stringify(new URL("../src/index.js", import.meta.url).href)};
         try { version(); } catch (e) { if (e instanceof LibraryError) console.log("LIBERR", e.message); else throw e; }`,
      ],
      { env: { ...process.env, DISLMDB_LIB: lib }, encoding: "utf8" },
    );
    return r.stdout + r.stderr;
  };

  test("relative override refused", () => {
    assert.match(run("libdislmdb.so"), /absolute/);
  });

  test("missing override refused", () => {
    assert.match(run("/nonexistent/libdislmdb.so"), /LIBERR/);
  });

  test("world-writable library refused", { skip: process.platform === "win32" }, () => {
    const p = join(tmp, "libdislmdb.so");
    writeFileSync(p, "not a library");
    chmodSync(p, 0o666);
    assert.match(run(p), /writable/);
  });

  test("garbage library refused", { skip: process.platform === "win32" }, () => {
    chmodSync(tmp, 0o700);
    const p = join(tmp, "libdislmdb.so");
    writeFileSync(p, "not a library");
    chmodSync(p, 0o600);
    assert.match(run(p), /LIBERR/);
  });
});
