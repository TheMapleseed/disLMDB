# dislmdb (TypeScript / Node.js)

Strictly typed, **zero-dependency** bindings for the DisLMDB C ABI, built on
Node's built-in `node:ffi` (Node >= 26.1). No native add-on to compile and no
third-party runtime packages; all FFI is confined to `src/native.ts`.

```ts
import { Env, Perm } from "dislmdb";

const enc = (s: string) => new Uint8Array(Buffer.from(s));

using env = Env.open("/var/lib/myapp/db", { enableAcl: false });
env.put("users", enc("alice"), enc("1"));
env.get("users", enc("alice")); // Uint8Array | null

env.putVersioned("lww", enc("k"), enc("v"), 7n); // u64 versions are bigint
env.indexPut("users", "users_by_email", enc("alice"), enc("{...}"), enc("a@x.io"));
env.indexScan("users", "users_by_email", { prefix: enc("a@"), limit: 100 });
```

## Build / test

```sh
make lib            # builds build/lib/libdislmdb.{dylib,so}
make ts-bindings    # npm ci --ignore-scripts && tsc && node --test
```

`tsconfig.json` enables `strict`, `noUncheckedIndexedAccess`,
`exactOptionalPropertyTypes`, `noPropertyAccessFromIndexSignature`, and more.

## Security model

- `libdislmdb` is loaded only from `$DISLMDB_LIB` (absolute), `./_lib/`, or
  `<repo>/build/lib`. It must be a regular file owned by you or root and not
  group/world-writable (nor its directory). Never the CWD or `*LD_LIBRARY_PATH`.
- Opens a **SOLO** environment through `dislmdb_env_open_solo`: no networking,
  ephemeral port, files `0600`, directory `0700` (world-writable directories are
  refused). Clustering is configured from C.
- `get` uses `dislmdb_get`, which enforces the key-scoped READ ACL.
- Inputs are copied into private, exactly sized buffers before every FFI call
  (no pooled slices, no shared memory) and validated first: `Uint8Array` only
  (strings are rejected), keys 1..511 B, values <= 16 MiB, DB names
  `[A-Za-z0-9][A-Za-z0-9_.-]*` (`__*` reserved), bounded ACL strings without
  control characters, `bigint` u64 versions, permission masks 0..7.
- Errors never contain keys, values or principals. `Env` cannot be serialised.
- The scan callback never throws across the C frame and is always unregistered.
- `indexScan` defaults to `limit: 1000`; `limit: 0` (unlimited) is explicit.
- Closed handles throw `ClosedError`; un-closed handles are closed by a
  `FinalizationRegistry` as a last resort. Prefer `using`.

`node:ffi` is experimental in Node; with the permission model enabled, run
with `--allow-ffi`.
