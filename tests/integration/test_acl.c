/**
 * @file test_acl.c
 * @brief Integration: enable_acl gates put/admin; bootstrap grant
 */
#include "../harness/test_harness.h"
#include "dislmdb.h"
#include "dislmdb_errors.h"
#include "dislmdb_crypto.h"
#include "dislmdb_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DBPATH "./it_acl_db"

static void rm_rf(const char *path)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    (void)system(cmd);
}

static int try_put(DISLMDB_env *env, const char *ks, const char *vs)
{
    DISLMDB_txn *txn = NULL;
    int rc = dislmdb_txn_begin(env, NULL, 0, &txn);
    if (rc != 0) {
        return rc;
    }
    MDB_dbi dbi;
    rc = dislmdb_dbi_open(txn, "kv", MDB_CREATE, &dbi);
    if (rc != 0) {
        dislmdb_txn_abort(txn);
        return rc;
    }
    MDB_val k = {.mv_size = strlen(ks), .mv_data = (void *)ks};
    MDB_val v = {.mv_size = strlen(vs), .mv_data = (void *)vs};
    rc = dislmdb_put(txn, dbi, &k, &v, 0);
    if (rc != 0) {
        dislmdb_txn_abort(txn);
        return rc;
    }
    return dislmdb_txn_commit(txn);
}

/* ACL-enforcing read via dislmdb_get; copies the value into out (NUL-term). */
static int try_get(DISLMDB_env *env, const char *ks, char *out, size_t cap)
{
    DISLMDB_txn *txn = NULL;
    int rc = dislmdb_txn_begin(env, NULL, MDB_RDONLY, &txn);
    if (rc != 0) {
        return rc;
    }
    MDB_dbi dbi;
    rc = dislmdb_dbi_open(txn, "kv", 0, &dbi);
    if (rc != 0) {
        dislmdb_txn_abort(txn);
        return rc;
    }
    MDB_val k = {.mv_size = strlen(ks), .mv_data = (void *)ks};
    MDB_val v = {0, NULL};
    rc = dislmdb_get(txn, dbi, &k, &v);
    if (rc == 0 && out && cap > 0) {
        size_t n = v.mv_size < cap - 1 ? v.mv_size : cap - 1;
        memcpy(out, v.mv_data, n);
        out[n] = '\0';
    }
    dislmdb_txn_abort(txn);
    return rc;
}

/* OPLG v1 with one PUT kv/k=v; returns length written to @p out (cap ≥ 64). */
static size_t build_put_oplog(uint8_t *out)
{
    size_t o = 0;
    dislmdb_write_u32(out + o, DISLMDB_OPLOG_MAGIC); o += 4;
    dislmdb_write_u32(out + o, 1); o += 4;
    dislmdb_write_u32(out + o, 1); o += 4;
    dislmdb_write_u32(out + o, (uint32_t)DISLMDB_OP_TYPE_PUT); o += 4;
    dislmdb_write_u16(out + o, 2); o += 2;
    memcpy(out + o, "kv", 2); o += 2;
    dislmdb_write_u32(out + o, 1); o += 4;
    out[o++] = 'k';
    dislmdb_write_u32(out + o, 1); o += 4;
    out[o++] = 'v';
    dislmdb_write_u32(out + o, 0); o += 4;
    return o;
}

/* SYN2 wrap: magic | origin_len | origin | principal_len | principal | oplog. */
static size_t build_syn2(uint8_t *out, const char *origin, const char *principal,
                         const uint8_t *oplog, size_t oplog_len)
{
    size_t o = 0;
    size_t olen = strlen(origin);
    size_t plen = strlen(principal);
    dislmdb_write_u32(out + o, DISLMDB_SYNC_WRAP_MAGIC); o += 4;
    out[o++] = (uint8_t)olen;
    memcpy(out + o, origin, olen); o += olen;
    out[o++] = (uint8_t)plen;
    memcpy(out + o, principal, plen); o += plen;
    memcpy(out + o, oplog, oplog_len); o += oplog_len;
    return o;
}

/*
 * Remote assertions must never borrow this node's principal: an empty
 * asserted principal is anonymous, and an unattributed SYN2 is refused.
 */
static void check_remote_principal(test_ctx_t *ctx, DISLMDB_env *env)
{
    /* alice holds DISLMDB_ACL_ALL from the bootstrap grant above. */
    EXPECT_EQ_INT(ctx, "remote_as_alice", dislmdb_acl_set_principal(env, "alice"), 0);

    uint8_t oplog[64];
    size_t oplog_len = build_put_oplog(oplog);
    EXPECT_EQ_INT(ctx, "remote_named_ok",
                  dislmdb_acl_authorize_oplog(env, "alice", oplog, oplog_len), 0);
    EXPECT_EQ_INT(ctx, "remote_empty_is_anonymous",
                  dislmdb_acl_authorize_oplog(env, NULL, oplog, oplog_len),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(ctx, "remote_restores_local", try_put(env, "after_remote", "v"), 0);

    EXPECT_EQ_INT(ctx, "anon_set", dislmdb_acl_set_thread_anonymous(env), 0);
    EXPECT_STREQ(ctx, "anon_no_fallback", dislmdb_acl_current_principal(env), "");
    EXPECT_EQ_INT(ctx, "anon_denied", dislmdb_acl_require(env, DISLMDB_ACL_WRITE),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    dislmdb_acl_thread_state st;
    dislmdb_acl_thread_save(&st);
    EXPECT_EQ_INT(ctx, "anon_restore_named", dislmdb_acl_set_thread_principal(env, "alice"),
                  0);
    EXPECT_EQ_INT(ctx, "anon_restore", dislmdb_acl_thread_restore(env, &st), 0);
    EXPECT_EQ_INT(ctx, "anon_restored_denied", dislmdb_acl_require(env, DISLMDB_ACL_WRITE),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(ctx, "back_to_alice", dislmdb_acl_set_principal(env, "alice"), 0);

    uint8_t wrapped[160];
    size_t wlen = build_syn2(wrapped, "peer-x", "", oplog, oplog_len);
    const uint8_t *inner = NULL;
    size_t inner_len = 0;
    bool owned = false;
    EXPECT_EQ_INT(ctx, "syn2_unattributed",
                  dislmdb_sync_unwrap_authorize(env, "", wrapped, wlen, &inner,
                                                &inner_len, &owned),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(ctx, "syn2_origin_mismatch",
                  dislmdb_sync_unwrap_authorize(env, "peer-y", wrapped, wlen, &inner,
                                                &inner_len, &owned),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(ctx, "syn2_no_principal_anonymous",
                  dislmdb_sync_unwrap_authorize(env, "peer-x", wrapped, wlen, &inner,
                                                &inner_len, &owned),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(ctx, "syn2_keeps_local", try_put(env, "after_syn2", "v"), 0);
}

int main(void)
{
    test_ctx_t ctx;
    test_begin(&ctx, "integration/acl");

    rm_rf(DBPATH);
    mkdir(DBPATH, 0700);

    DISLMDB_env *env = NULL;
    EXPECT_EQ_INT(&ctx, "create", dislmdb_env_create(&env), 0);

    DISLMDB_env_config cfg;
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.consensus.persist_state = true;
    cfg.enable_acl = true;
    EXPECT_EQ_INT(&ctx, "open", dislmdb_env_open(env, &cfg), 0);

    EXPECT_EQ_INT(&ctx, "put_no_principal", try_put(env, "k", "v"),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    EXPECT_EQ_INT(&ctx, "set_prin", dislmdb_acl_set_principal(env, "alice"), 0);
    EXPECT_EQ_INT(&ctx, "put_no_grant", try_put(env, "k", "v"),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    EXPECT_EQ_INT(&ctx, "bootstrap_grant",
                  dislmdb_acl_grant(env, "alice", DISLMDB_ACL_ALL), 0);
    unsigned int mask = 0;
    EXPECT_EQ_INT(&ctx, "get_mask", dislmdb_acl_get(env, "alice", &mask), 0);
    EXPECT_TRUE(&ctx, "mask_all", (mask & DISLMDB_ACL_ALL) == DISLMDB_ACL_ALL);

    EXPECT_EQ_INT(&ctx, "put_ok", try_put(env, "k", "v"), 0);

    EXPECT_EQ_INT(&ctx, "grant_bob_read",
                  dislmdb_acl_grant(env, "bob", DISLMDB_ACL_READ), 0);
    EXPECT_EQ_INT(&ctx, "as_bob", dislmdb_acl_set_principal(env, "bob"), 0);
    EXPECT_EQ_INT(&ctx, "bob_put_deny", try_put(env, "k2", "v2"),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(&ctx, "bob_ckpt_deny", dislmdb_checkpoint(env),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(&ctx, "bob_grant_deny",
                  dislmdb_acl_grant(env, "carol", DISLMDB_ACL_READ),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    {
        char got[8] = {0};
        EXPECT_EQ_INT(&ctx, "bob_get_ok", try_get(env, "k", got, sizeof(got)), 0);
        EXPECT_STREQ(&ctx, "bob_get_val", got, "v");
        EXPECT_EQ_INT(&ctx, "as_mallory",
                      dislmdb_acl_set_principal(env, "mallory"), 0);
        EXPECT_EQ_INT(&ctx, "mallory_get_deny",
                      try_get(env, "k", got, sizeof(got)),
                      DISLMDB_ERR_NOT_AUTHORIZED);
        EXPECT_EQ_INT(&ctx, "as_bob_back",
                      dislmdb_acl_set_principal(env, "bob"), 0);
    }

    const uint8_t bc[] = {0x0A, 0x0B, 0x0C};
    EXPECT_EQ_INT(&ctx, "bob_bc_store_deny",
                  dislmdb_store_bytecode(env, bc, sizeof(bc), "acl-bc", 0),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    EXPECT_EQ_INT(&ctx, "as_alice", dislmdb_acl_set_principal(env, "alice"), 0);
    EXPECT_EQ_INT(&ctx, "ckpt", dislmdb_checkpoint(env), 0);
    EXPECT_EQ_INT(&ctx, "alice_bc_store",
                  dislmdb_store_bytecode(env, bc, sizeof(bc), "acl-bc",
                                         DISLMDB_BYTECODE_COMPRESS),
                  0);
    EXPECT_EQ_INT(&ctx, "as_bob2", dislmdb_acl_set_principal(env, "bob"), 0);
    {
        uint8_t out[8];
        size_t osz = sizeof(out);
        unsigned oopts = 0;
        EXPECT_EQ_INT(&ctx, "bob_bc_get_ok",
                      dislmdb_get_bytecode(env, "acl-bc", out, &osz, &oopts), 0);
        EXPECT_EQ_INT(&ctx, "bob_bc_len", (int)osz, (int)sizeof(bc));
        EXPECT_MEMEQ(&ctx, "bob_bc_bytes", out, bc, sizeof(bc));
    }

    EXPECT_EQ_INT(&ctx, "as_alice2", dislmdb_acl_set_principal(env, "alice"), 0);
    EXPECT_EQ_INT(&ctx, "revoke_bob",
                  dislmdb_acl_revoke(env, "bob", DISLMDB_ACL_READ), 0);
    mask = 0xff;
    EXPECT_EQ_INT(&ctx, "bob_gone", dislmdb_acl_get(env, "bob", &mask), 0);
    EXPECT_EQ_INT(&ctx, "bob_zero", (int)mask, 0);

    EXPECT_EQ_INT(&ctx, "as_bob3", dislmdb_acl_set_principal(env, "bob"), 0);
    {
        uint8_t out[8];
        size_t osz = sizeof(out);
        unsigned oopts = 0;
        EXPECT_EQ_INT(&ctx, "bob_bc_get_deny",
                      dislmdb_get_bytecode(env, "acl-bc", out, &osz, &oopts),
                      DISLMDB_ERR_NOT_AUTHORIZED);
    }

    /* Persist grants across close/reopen (meta DBI). */
    dislmdb_env_close(env);
    env = NULL;
    EXPECT_EQ_INT(&ctx, "create_re", dislmdb_env_create(&env), 0);
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.consensus.persist_state = true;
    cfg.enable_acl = true;
    EXPECT_EQ_INT(&ctx, "open_re", dislmdb_env_open(env, &cfg), 0);
    mask = 0;
    EXPECT_EQ_INT(&ctx, "alice_re", dislmdb_acl_get(env, "alice", &mask), 0);
    EXPECT_TRUE(&ctx, "alice_re_all",
                (mask & DISLMDB_ACL_ALL) == DISLMDB_ACL_ALL);
    EXPECT_EQ_INT(&ctx, "set_alice_re", dislmdb_acl_set_principal(env, "alice"),
                  0);
    EXPECT_EQ_INT(&ctx, "put_re", try_put(env, "k3", "v3"), 0);

    /* Prefix ACL: carol may write only under user/carol/ */
    EXPECT_EQ_INT(&ctx, "grant_carol_pfx",
                  dislmdb_acl_grant_prefix(env, "carol", "user/carol/",
                                           DISLMDB_ACL_WRITE | DISLMDB_ACL_READ),
                  0);
    unsigned int pfx = 0;
    EXPECT_EQ_INT(&ctx, "get_pfx",
                  dislmdb_acl_get_prefix(env, "carol", "user/carol/", &pfx), 0);
    EXPECT_TRUE(&ctx, "pfx_rw",
                (pfx & (DISLMDB_ACL_READ | DISLMDB_ACL_WRITE)) ==
                    (DISLMDB_ACL_READ | DISLMDB_ACL_WRITE));
    EXPECT_EQ_INT(&ctx, "pfx_admin_rej",
                  dislmdb_acl_grant_prefix(env, "carol", "user/carol/",
                                           DISLMDB_ACL_ADMIN),
                  DISLMDB_ERR_INVALID_PARAMETER);

    EXPECT_EQ_INT(&ctx, "as_carol", dislmdb_acl_set_principal(env, "carol"), 0);
    EXPECT_EQ_INT(&ctx, "carol_other_deny", try_put(env, "user/alice/x", "no"),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(&ctx, "carol_own_ok", try_put(env, "user/carol/inbox", "yes"),
                  0);
    EXPECT_EQ_INT(&ctx, "carol_ckpt_deny", dislmdb_checkpoint(env),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    /* Persist prefix grants across reopen. */
    dislmdb_env_close(env);
    env = NULL;
    EXPECT_EQ_INT(&ctx, "create_pfx", dislmdb_env_create(&env), 0);
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.consensus.persist_state = true;
    cfg.enable_acl = true;
    EXPECT_EQ_INT(&ctx, "open_pfx", dislmdb_env_open(env, &cfg), 0);
    pfx = 0;
    EXPECT_EQ_INT(&ctx, "pfx_re",
                  dislmdb_acl_get_prefix(env, "carol", "user/carol/", &pfx), 0);
    EXPECT_TRUE(&ctx, "pfx_re_rw", (pfx & DISLMDB_ACL_WRITE) != 0);
    EXPECT_EQ_INT(&ctx, "as_carol_re", dislmdb_acl_set_principal(env, "carol"),
                  0);
    EXPECT_EQ_INT(&ctx, "carol_re_ok", try_put(env, "user/carol/out", "y"), 0);
    EXPECT_EQ_INT(&ctx, "as_alice_rev", dislmdb_acl_set_principal(env, "alice"),
                  0);
    EXPECT_EQ_INT(&ctx, "revoke_pfx",
                  dislmdb_acl_revoke_prefix(env, "carol", "user/carol/",
                                            DISLMDB_ACL_WRITE | DISLMDB_ACL_READ),
                  0);
    EXPECT_EQ_INT(&ctx, "as_carol_gone", dislmdb_acl_set_principal(env, "carol"),
                  0);
    EXPECT_EQ_INT(&ctx, "carol_gone_deny",
                  try_put(env, "user/carol/z", "n"), DISLMDB_ERR_NOT_AUTHORIZED);

    /* RBAC: global writer role + prefix-scoped reader role */
    EXPECT_EQ_INT(&ctx, "as_alice_rbac", dislmdb_acl_set_principal(env, "alice"),
                  0);
    EXPECT_EQ_INT(&ctx, "role_writer",
                  dislmdb_acl_role_define(env, "writer", NULL,
                                          DISLMDB_ACL_READ | DISLMDB_ACL_WRITE),
                  0);
    EXPECT_EQ_INT(&ctx, "role_tenant",
                  dislmdb_acl_role_define(env, "tenant_dave", "dave/",
                                          DISLMDB_ACL_READ | DISLMDB_ACL_WRITE),
                  0);
    EXPECT_EQ_INT(&ctx, "assign_eve",
                  dislmdb_acl_role_assign(env, "eve", "writer"), 0);
    EXPECT_EQ_INT(&ctx, "assign_dave",
                  dislmdb_acl_role_assign(env, "dave", "tenant_dave"), 0);
    unsigned int eff = 0;
    EXPECT_EQ_INT(&ctx, "eff_eve", dislmdb_acl_effective(env, "eve", &eff), 0);
    EXPECT_TRUE(&ctx, "eve_rw",
                (eff & (DISLMDB_ACL_READ | DISLMDB_ACL_WRITE)) ==
                    (DISLMDB_ACL_READ | DISLMDB_ACL_WRITE));
    EXPECT_EQ_INT(&ctx, "as_eve", dislmdb_acl_set_principal(env, "eve"), 0);
    EXPECT_EQ_INT(&ctx, "eve_put", try_put(env, "anywhere", "1"), 0);
    EXPECT_EQ_INT(&ctx, "as_dave", dislmdb_acl_set_principal(env, "dave"), 0);
    EXPECT_EQ_INT(&ctx, "dave_other", try_put(env, "eve/x", "n"),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(&ctx, "dave_own", try_put(env, "dave/inbox", "y"), 0);

    dislmdb_env_close(env);
    env = NULL;
    EXPECT_EQ_INT(&ctx, "create_rbac", dislmdb_env_create(&env), 0);
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.consensus.persist_state = true;
    cfg.enable_acl = true;
    EXPECT_EQ_INT(&ctx, "open_rbac", dislmdb_env_open(env, &cfg), 0);
    unsigned int rperms = 0;
    char rpfx[64] = {0};
    EXPECT_EQ_INT(&ctx, "role_get",
                  dislmdb_acl_role_get(env, "tenant_dave", &rperms, rpfx,
                                       sizeof(rpfx)),
                  0);
    EXPECT_STREQ(&ctx, "role_pfx", rpfx, "dave/");
    EXPECT_EQ_INT(&ctx, "as_dave_re", dislmdb_acl_set_principal(env, "dave"),
                  0);
    EXPECT_EQ_INT(&ctx, "dave_re_ok", try_put(env, "dave/out", "z"), 0);
    EXPECT_EQ_INT(&ctx, "as_alice_un", dislmdb_acl_set_principal(env, "alice"),
                  0);
    EXPECT_EQ_INT(&ctx, "unassign",
                  dislmdb_acl_role_unassign(env, "dave", "tenant_dave"), 0);
    EXPECT_EQ_INT(&ctx, "as_dave_gone", dislmdb_acl_set_principal(env, "dave"),
                  0);
    EXPECT_EQ_INT(&ctx, "dave_gone", try_put(env, "dave/z", "n"),
                  DISLMDB_ERR_NOT_AUTHORIZED);

    check_remote_principal(&ctx, env);

    dislmdb_env_close(env);
    rm_rf(DBPATH);

    /* A stored enable_acl=0 must not switch off ACL the opener asked for. */
    mkdir(DBPATH, 0700);
    EXPECT_EQ_INT(&ctx, "downgrade_create", dislmdb_env_create(&env), 0);
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.consensus.persist_state = true;
    cfg.enable_acl = false;
    EXPECT_EQ_INT(&ctx, "downgrade_open_off", dislmdb_env_open(env, &cfg), 0);
    EXPECT_EQ_INT(&ctx, "downgrade_put_off", try_put(env, "k", "v"), 0);
    dislmdb_env_close(env);
    env = NULL;
    EXPECT_EQ_INT(&ctx, "downgrade_recreate", dislmdb_env_create(&env), 0);
    cfg.enable_acl = true;
    EXPECT_EQ_INT(&ctx, "downgrade_open_on", dislmdb_env_open(env, &cfg), 0);
    EXPECT_EQ_INT(&ctx, "downgrade_enforced", try_put(env, "k2", "v"),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    dislmdb_env_close(env);
    rm_rf(DBPATH);

    /* ACL off: grant rejected; put works without principal. */
    mkdir(DBPATH, 0700);
    EXPECT_EQ_INT(&ctx, "create2", dislmdb_env_create(&env), 0);
    dislmdb_env_config_init(&cfg);
    cfg.path = DBPATH;
    cfg.mapsize = 8 * 1024 * 1024;
    cfg.maxdbs = 8;
    cfg.consensus.mechanism = DISLMDB_CONSENSUS_PBFT;
    cfg.consensus.fault_tolerance = 0;
    cfg.enable_acl = false;
    EXPECT_EQ_INT(&ctx, "open_off", dislmdb_env_open(env, &cfg), 0);
    EXPECT_EQ_INT(&ctx, "grant_off",
                  dislmdb_acl_grant(env, "x", DISLMDB_ACL_ALL),
                  DISLMDB_ERR_INVALID_OPERATION);
    EXPECT_EQ_INT(&ctx, "put_off", try_put(env, "k", "v"), 0);
    dislmdb_env_close(env);
    rm_rf(DBPATH);

    /* dislmdb_env_open_solo: layout-independent SOLO open used by bindings. */
    mkdir(DBPATH, 0700);
    EXPECT_EQ_INT(&ctx, "solo_create", dislmdb_env_create(&env), 0);
    EXPECT_EQ_INT(&ctx, "solo_null_path",
                  dislmdb_env_open_solo(env, NULL, 4, 0, false),
                  DISLMDB_ERR_INVALID_PARAMETER);
    EXPECT_EQ_INT(&ctx, "solo_empty_path",
                  dislmdb_env_open_solo(env, "", 4, 0, false),
                  DISLMDB_ERR_INVALID_PARAMETER);
    EXPECT_EQ_INT(&ctx, "solo_open",
                  dislmdb_env_open_solo(env, DBPATH, 4, 8 * 1024 * 1024, true),
                  0);
    EXPECT_EQ_INT(&ctx, "solo_acl_enforced", try_put(env, "k", "v"),
                  DISLMDB_ERR_NOT_AUTHORIZED);
    EXPECT_EQ_INT(&ctx, "solo_principal",
                  dislmdb_acl_set_principal(env, "root"), 0);
    EXPECT_EQ_INT(&ctx, "solo_bootstrap",
                  dislmdb_acl_grant(env, "root", DISLMDB_ACL_ALL), 0);
    EXPECT_EQ_INT(&ctx, "solo_put", try_put(env, "k", "v"), 0);
    {
        char got[8] = {0};
        EXPECT_EQ_INT(&ctx, "solo_get", try_get(env, "k", got, sizeof(got)), 0);
        EXPECT_STREQ(&ctx, "solo_val", got, "v");
        EXPECT_EQ_INT(&ctx, "solo_get_missing",
                      try_get(env, "absent", got, sizeof(got)), MDB_NOTFOUND);
    }
    dislmdb_env_close(env);
    rm_rf(DBPATH);
    return test_end(&ctx);
}
