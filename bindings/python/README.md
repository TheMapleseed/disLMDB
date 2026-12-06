# dislmdb (Python)

Typed, dependency-free (`ctypes`) bindings for the DisLMDB C ABI.

```python
import dislmdb

with dislmdb.Env.open("/var/lib/myapp/db", enable_acl=False) as env:
    env.put("users", b"alice", b"1")
    assert env.get("users", b"alice") == b"1"

    env.put_versioned("lww", b"k", b"v", 7)
    env.index_put("users", "users_by_email", b"alice", b"{...}", b"a@x.io")
    rows = env.index_scan("users", "users_by_email", prefix=b"a@", limit=100)
```

## Build / load

```sh
make lib                 # builds build/lib/libdislmdb.{dylib,so}
make py-bindings         # unit tests (stdlib unittest)
```

The library is searched only in `$DISLMDB_LIB` (absolute path), the package's
`_lib/` directory, then `<repo>/build/lib`. Never the CWD or `*LD_LIBRARY_PATH`.
On POSIX the file and its directory must not be group/world-writable and must
be owned by you or root.

## Security model

- Opens a **SOLO** environment (`dislmdb_env_open_solo`): no networking,
  ephemeral port, files `0600`, directory created `0700` (world-writable
  directories are refused). Clustering is configured from C.
- `get` uses `dislmdb_get`, which enforces the key-scoped READ ACL.
- Strict validation before C: `bytes`-like keys (1..511 B) and values
  (<= 16 MiB), DB names `[A-Za-z0-9][A-Za-z0-9_.-]*` (`__*` reserved), bounded
  ACL strings without control characters, `u64` versions, permission masks 0..7.
  `str` is rejected where bytes are expected.
- Exceptions never contain keys, values or ACL principals.
- `index_scan` defaults to `limit=1000`; `limit=0` (unlimited) is explicit.
- `Env` is thread-safe, context-managed, non-picklable.
