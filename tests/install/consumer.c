/*
 * Install-tree consumer smoke test: includes only <dislmdb.h> (which pulls in
 * <lmdb.h> from the same installed directory), links -ldislmdb, and performs a
 * SOLO open / put / ACL-checked get round trip.
 *
 *   consumer <empty-existing-dir> <expected-version e.g. 0.1.0>
 */
#include <dislmdb.h>

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                          \
    do {                                                                     \
        int rc_ = (expr);                                                    \
        if (rc_ != 0) {                                                      \
            fprintf(stderr, "FAIL %s -> %d (%s)\n", #expr, rc_,              \
                    dislmdb_strerror(rc_));                                  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <dir> <version>\n", argv[0]);
        return 2;
    }

    int major = -1, minor = -1, patch = -1;
    (void)dislmdb_version(&major, &minor, &patch);
    char got[32];
    snprintf(got, sizeof(got), "%d.%d.%d", major, minor, patch);
    if (strcmp(got, argv[2]) != 0) {
        fprintf(stderr, "FAIL version: library %s, expected %s\n", got, argv[2]);
        return 1;
    }

    DISLMDB_env *env = NULL;
    CHECK(dislmdb_env_create(&env));
    CHECK(dislmdb_env_open_solo(env, argv[1], 4, 8u * 1024u * 1024u, false));

    DISLMDB_txn *txn = NULL;
    MDB_dbi dbi = 0;
    MDB_val key = {.mv_size = 5, .mv_data = (void *)"hello"};
    MDB_val val = {.mv_size = 5, .mv_data = (void *)"world"};
    CHECK(dislmdb_txn_begin(env, NULL, 0, &txn));
    CHECK(dislmdb_dbi_open(txn, "kv", MDB_CREATE, &dbi));
    CHECK(dislmdb_put(txn, dbi, &key, &val, 0));
    CHECK(dislmdb_txn_commit(txn));

    CHECK(dislmdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
    CHECK(dislmdb_dbi_open(txn, "kv", 0, &dbi));
    MDB_val out = {0, NULL};
    CHECK(dislmdb_get(txn, dbi, &key, &out));
    int ok = out.mv_size == 5 && memcmp(out.mv_data, "world", 5) == 0;
    dislmdb_txn_abort(txn);
    dislmdb_env_close(env);
    if (!ok) {
        fprintf(stderr, "FAIL value mismatch\n");
        return 1;
    }
    printf("consumer OK (DisLMDB %s)\n", got);
    return 0;
}
