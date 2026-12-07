/**
 * @file raft_adapter.c
 * @brief DisLMDB ↔ Raft bridge (propose oplog, apply on commit)
 *
 * Bootstrap is staged: create the Raft node and install the network callback
 * first so JOIN/HELLO can engage the mesh; elections start only after
 * dislmdb_raft_start() once peers are wired.
 */
#include "raft_adapter.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dislmdb_errors.h"
#include "dislmdb_crypto.h"
#include "dislmdb_internal.h"
#include "dislmdb_network.h"
#include "../../Enhanced-Raft-mechanism/raft.h"
#include "raft_wal.h"
#include "pbft_adapter.h" /* serialize + apply oplog helpers + HELLO */

#define RAFT_INBOX_MAX 4096u
/* Digests of recently applied entries; a forwarding follower must observe its own. */
#define RAFT_APPLIED_RING 1024u

typedef struct raft_inbox_item {
    DISLMDB_MESSAGE_TYPE type;
    uint8_t *payload;
    uint32_t payload_size;
    char sender_id[64];
    struct raft_inbox_item *next;
} raft_inbox_item;

typedef struct {
    raft_inbox_item *head;
    raft_inbox_item *tail;
    uint32_t depth;
    pthread_cond_t cv;
    pthread_t thread;
    bool thread_started;
} raft_queue;

typedef struct {
    DISLMDB_env *env;
    RaftNode *node;
    bool started;
    /*
     * Phase G: Raft / SYNC work off the network thread. Raft RPCs and
     * forwarded writes use separate workers: a forwarded write blocks until
     * commit, and commit needs the AppendEntries replies the RPC worker drains.
     */
    pthread_mutex_t inbox_mu;
    bool inbox_running;
    raft_queue rpc;
    raft_queue sync;
    pthread_mutex_t applied_mu;
    pthread_cond_t applied_cv;
    uint64_t applied_seq;
    uint8_t applied_ring[RAFT_APPLIED_RING][DISLMDB_SHA256_DIGEST_LENGTH];
    /* SYN3 request ids: random per process, seq unique within it. */
    uint64_t fwd_session;
    _Atomic uint64_t fwd_seq;
} raft_adapter_ctx;

static void raft_queue_clear(raft_queue *q)
{
    while (q->head) {
        raft_inbox_item *it = q->head;
        q->head = it->next;
        free(it->payload);
        free(it);
    }
    q->tail = NULL;
    q->depth = 0;
}

static void raft_inbox_clear(raft_adapter_ctx *actx)
{
    raft_queue_clear(&actx->rpc);
    raft_queue_clear(&actx->sync);
}

static int raft_inbox_push(raft_adapter_ctx *actx, DISLMDB_MESSAGE_TYPE type,
                           const uint8_t *payload, uint32_t payload_size,
                           const char *sender_id)
{
    if (!payload || payload_size == 0) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_queue *q = (type == DISLMDB_MESSAGE_SYNC_REQUEST) ? &actx->sync : &actx->rpc;
    pthread_mutex_lock(&actx->inbox_mu);
    if (!actx->inbox_running || q->depth >= RAFT_INBOX_MAX) {
        pthread_mutex_unlock(&actx->inbox_mu);
        return DISLMDB_ERR_IN_PROGRESS;
    }
    raft_inbox_item *it = calloc(1, sizeof(*it));
    if (!it) {
        pthread_mutex_unlock(&actx->inbox_mu);
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    it->payload = malloc(payload_size);
    if (!it->payload) {
        free(it);
        pthread_mutex_unlock(&actx->inbox_mu);
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    memcpy(it->payload, payload, payload_size);
    it->payload_size = payload_size;
    it->type = type;
    if (sender_id && sender_id[0] != '\0') {
        strncpy(it->sender_id, sender_id, sizeof(it->sender_id) - 1);
    }
    if (q->tail) {
        q->tail->next = it;
    } else {
        q->head = it;
    }
    q->tail = it;
    q->depth++;
    pthread_cond_signal(&q->cv);
    pthread_mutex_unlock(&actx->inbox_mu);
    return DISLMDB_SUCCESS;
}

/** Blocks for the next item of @p q; NULL once the adapter stops and @p q is drained. */
static raft_inbox_item *raft_queue_pop(raft_adapter_ctx *actx, raft_queue *q)
{
    pthread_mutex_lock(&actx->inbox_mu);
    while (actx->inbox_running && !q->head) {
        pthread_cond_wait(&q->cv, &actx->inbox_mu);
    }
    raft_inbox_item *it = q->head;
    if (it) {
        q->head = it->next;
        if (!q->head) {
            q->tail = NULL;
        }
        q->depth--;
    }
    pthread_mutex_unlock(&actx->inbox_mu);
    return it;
}

static void *raft_sync_main(void *arg)
{
    raft_adapter_ctx *actx = arg;
    DISLMDB_env *env = actx->env;
    raft_inbox_item *it;
    while ((it = raft_queue_pop(actx, &actx->sync)) != NULL) {
        if (it->type == DISLMDB_MESSAGE_SYNC_REQUEST) {
            if (actx->started && raft_is_leader(actx->node)) {
                const uint8_t *oplog = NULL;
                size_t olen = 0;
                bool owned = false;
                dislmdb_sync_request_id rid;
                int urc = dislmdb_sync_unwrap_authorize_ex(env, it->sender_id,
                                                          it->payload, it->payload_size,
                                                          &oplog, &olen, &owned, &rid);
                if (urc == DISLMDB_SUCCESS && oplog && olen > 0) {
                    if (!rid.tagged) {
                        (void)raft_propose(actx->node, oplog, olen,
                                           env->config.consensus.timeout_ms);
                    } else if (rid.term <= raft_term(actx->node)) {
                        /*
                         * A sender already in a later term knows this node was
                         * deposed; anything proposed here could never commit.
                         */
                        uint8_t *entry = NULL;
                        size_t entry_len = 0;
                        if (dislmdb_rqid_encode(rid.origin, rid.session, rid.seq,
                                                oplog, olen, &entry,
                                                &entry_len) == DISLMDB_SUCCESS) {
                            (void)raft_propose(actx->node, entry, entry_len,
                                               env->config.consensus.timeout_ms);
                            free(entry);
                        }
                    }
                }
                if (owned) {
                    free((void *)oplog);
                }
            }
        }
        free(it->payload);
        free(it);
    }
    return NULL;
}

static void *raft_inbox_main(void *arg)
{
    raft_adapter_ctx *actx = arg;
    DISLMDB_env *env = actx->env;
    raft_inbox_item *it;
    while ((it = raft_queue_pop(actx, &actx->rpc)) != NULL) {
        if (it->type == DISLMDB_MESSAGE_ELECTION) {
            RaftMessage msg;
            if (raft_message_deserialize(it->payload, it->payload_size, &msg) == 0) {
                (void)raft_handle_message(actx->node, &msg);
                raft_message_clear(&msg);
                env->pbft_state.is_primary = raft_is_leader(actx->node);
                raft_leader_id(actx->node, env->pbft_state.primary_id);
            }
        }
        free(it->payload);
        free(it);
    }
    return NULL;
}

/** Stop both workers and drop queued items. Safe if either thread never started. */
static void raft_workers_stop(raft_adapter_ctx *actx)
{
    pthread_mutex_lock(&actx->inbox_mu);
    actx->inbox_running = false;
    pthread_cond_broadcast(&actx->rpc.cv);
    pthread_cond_broadcast(&actx->sync.cv);
    pthread_mutex_unlock(&actx->inbox_mu);
    if (actx->rpc.thread_started) {
        pthread_join(actx->rpc.thread, NULL);
        actx->rpc.thread_started = false;
    }
    if (actx->sync.thread_started) {
        pthread_join(actx->sync.thread, NULL);
        actx->sync.thread_started = false;
    }
    raft_inbox_clear(actx);
}

static void raft_ctx_sync_destroy(raft_adapter_ctx *actx)
{
    pthread_mutex_destroy(&actx->inbox_mu);
    pthread_cond_destroy(&actx->rpc.cv);
    pthread_cond_destroy(&actx->sync.cv);
    pthread_mutex_destroy(&actx->applied_mu);
    pthread_cond_destroy(&actx->applied_cv);
}

static void raft_record_applied(raft_adapter_ctx *actx, const uint8_t *data, size_t len)
{
    uint8_t digest[DISLMDB_SHA256_DIGEST_LENGTH];
    if (dislmdb_crypto_sha256(data, len, digest) != 0) {
        return;
    }
    pthread_mutex_lock(&actx->applied_mu);
    actx->applied_seq++;
    memcpy(actx->applied_ring[actx->applied_seq % RAFT_APPLIED_RING], digest,
           sizeof(digest));
    pthread_cond_broadcast(&actx->applied_cv);
    pthread_mutex_unlock(&actx->applied_mu);
}

/**
 * Wait until an entry with @p digest is applied after @p since_seq, or until
 * @p deadline_ms (dislmdb_get_time_ms clock).
 */
static int raft_wait_applied(raft_adapter_ctx *actx, const uint8_t *digest,
                             uint64_t since_seq, uint64_t deadline_ms)
{
    uint64_t scanned = since_seq;
    pthread_mutex_lock(&actx->applied_mu);
    for (;;) {
        if (actx->applied_seq - scanned > RAFT_APPLIED_RING) {
            /* Ring wrapped past unscanned entries; resume at the oldest kept. */
            scanned = actx->applied_seq - RAFT_APPLIED_RING;
        }
        while (scanned < actx->applied_seq) {
            scanned++;
            if (dislmdb_crypto_secure_eq(actx->applied_ring[scanned % RAFT_APPLIED_RING],
                                         digest, DISLMDB_SHA256_DIGEST_LENGTH)) {
                pthread_mutex_unlock(&actx->applied_mu);
                return DISLMDB_SUCCESS;
            }
        }
        /* Lock order: applied_mu before inbox_mu (never the reverse). */
        pthread_mutex_lock(&actx->inbox_mu);
        bool running = actx->inbox_running;
        pthread_mutex_unlock(&actx->inbox_mu);
        uint64_t now = dislmdb_get_time_ms();
        if (now >= deadline_ms || !running) {
            pthread_mutex_unlock(&actx->applied_mu);
            return DISLMDB_ERR_CONSENSUS_TIMEOUT;
        }
        uint64_t wait_ms = deadline_ms - now;
        if (wait_ms > 50u) {
            wait_ms = 50u; /* re-check shutdown regularly */
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += (time_t)(wait_ms / 1000u);
        ts.tv_nsec += (long)(wait_ms % 1000u) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&actx->applied_cv, &actx->applied_mu, &ts);
    }
}

static void raft_outbound(const RaftMessage *msg, void *user_data)
{
    DISLMDB_env *env = user_data;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (raft_message_serialize(msg, &wire, &wire_len) != 0) {
        return;
    }
    DISLMDB_network_message nm;
    /*
     * All Raft frames use ELECTION (UDP under BOTH) until TCP upgrade under
     * mTLS is proven not to strand CONNECTING slots. Commit visibility is
     * ensured by advance_commit() → immediate empty AppendEntries.
     */
    if (dislmdb_network_create_message(&nm, DISLMDB_MESSAGE_ELECTION, wire,
                                       (uint32_t)wire_len,
                                       msg->to[0] ? msg->to : NULL) == DISLMDB_SUCCESS) {
        strncpy(nm.header.sender_id, msg->from, sizeof(nm.header.sender_id) - 1);
        if (msg->to[0] != '\0') {
            (void)dislmdb_network_send(env, &nm, msg->to, DISLMDB_DEFAULT_NETWORK_TIMEOUT_MS);
        } else {
            (void)dislmdb_network_broadcast(env, &nm, DISLMDB_DEFAULT_NETWORK_TIMEOUT_MS);
        }
        dislmdb_network_free_message(&nm);
    }
    free(wire);
}

static void raft_apply(uint64_t index, const uint8_t *data, size_t len, void *user_data)
{
    DISLMDB_env *env = user_data;
    if (!env || !data || len == 0) {
        return;
    }
    int rc;
    if (len >= 4 && dislmdb_read_u32(data) == DISLMDB_RQID_MAGIC) {
        rc = dislmdb_apply_rqid_payload(env, data, len, index);
        if (rc == DISLMDB_SUCCESS) {
            env->consensus_commits++;
            (void)dislmdb_persist_save(env);
        }
    } else {
        rc = dislmdb_pbft_apply_transaction(env, data, len);
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (actx) {
        /* A forwarder may report success only for a write that actually landed. */
        if (rc == DISLMDB_SUCCESS) {
            raft_record_applied(actx, data, len);
        }
        env->pbft_state.sequence = (uint32_t)raft_commit_index(actx->node);
    }
}

static void raft_sync_peers_from_env(raft_adapter_ctx *actx)
{
    DISLMDB_env *env = actx->env;
    /*
     * Snapshot peer decisions under nodes_mutex, then call raft_* without it.
     * Holding nodes_mutex across raft_add_peer deadlocks with apply_committed
     * (raft lock → apply → persist_save → nodes_mutex).
     */
    typedef struct {
        char id[RAFT_NODE_ID_LEN];
        bool remove;
        bool as_learner;
    } sync_peer;
    sync_peer *ops = NULL;
    uint32_t nops = 0;

    pthread_mutex_lock(&env->nodes_mutex);
    for (uint32_t i = 0; i < env->node_count; i++) {
        const char *id = env->nodes[i].node_id;
        if (strncmp(id, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
            continue;
        }
        if (strncmp(id, "seed-", 5) == 0) {
            continue;
        }
        /*
         * Regional voter set: same-region peers vote; cross-region policy
         * depends on topology_mode (Phase B + D).
         *  - mirror/hybrid: cross-region → learners (async full/hot replicate)
         *  - shard: cross-region → not in Raft (ownership redirects locally)
         * Non-voting HELLO peers are always learners on a voting hub.
         */
        bool cross = env->config.region[0] != '\0' &&
                     env->nodes[i].region[0] != '\0' &&
                     strncmp(env->config.region, env->nodes[i].region,
                             sizeof(env->config.region)) != 0;
        bool peer_votes = true;
        DISLMDB_connection_info ci;
        if (dislmdb_network_get_connection_info(env, id, &ci) == DISLMDB_SUCCESS) {
            peer_votes = ci.peer_voting;
            if (ci.region[0] != '\0' && env->nodes[i].region[0] == '\0') {
                strncpy(env->nodes[i].region, ci.region, sizeof(env->nodes[i].region) - 1);
                cross = env->config.region[0] != '\0' &&
                        env->nodes[i].region[0] != '\0' &&
                        strncmp(env->config.region, env->nodes[i].region,
                                sizeof(env->config.region)) != 0;
            }
        }
        sync_peer *nops_arr =
            realloc(ops, (size_t)(nops + 1) * sizeof(sync_peer));
        if (!nops_arr) {
            continue;
        }
        ops = nops_arr;
        memset(&ops[nops], 0, sizeof(ops[nops]));
        strncpy(ops[nops].id, id, RAFT_NODE_ID_LEN - 1);
        if (cross && env->config.topology_mode == DISLMDB_TOPO_SHARD) {
            ops[nops].remove = true;
        } else {
            ops[nops].as_learner =
                env->config.consensus.enable_voting && (cross || !peer_votes);
        }
        nops++;
    }
    pthread_mutex_unlock(&env->nodes_mutex);

    for (uint32_t i = 0; i < nops; i++) {
        if (ops[i].remove) {
            (void)raft_remove_peer(actx->node, ops[i].id);
        } else if (ops[i].as_learner) {
            (void)raft_add_learner(actx->node, ops[i].id);
        } else {
            (void)raft_add_peer(actx->node, ops[i].id);
        }
    }
    free(ops);
}

int dislmdb_raft_init(DISLMDB_env *env)
{
    if (!env) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    RaftConfig cfg = raft_config_default();
    strncpy(cfg.node_id, env->local_node_id, RAFT_NODE_ID_LEN - 1);
    cfg.election_timeout_min_ms = env->config.consensus.election_timeout_min_ms
                                      ? env->config.consensus.election_timeout_min_ms
                                      : 300;
    cfg.election_timeout_max_ms = env->config.consensus.election_timeout_max_ms
                                      ? env->config.consensus.election_timeout_max_ms
                                      : 600;
    cfg.heartbeat_ms = env->config.consensus.heartbeat_interval_ms
                           ? env->config.consensus.heartbeat_interval_ms
                           : 100;
    cfg.enable_voting = env->config.consensus.enable_voting;

    /* Peers grow via raft_add_peer after create (uncapped heap tables). */
    cfg.peer_count = 0;

    raft_adapter_ctx *actx = calloc(1, sizeof(*actx));
    if (!actx) {
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    actx->env = env;
    actx->started = false;
    bool mu_ok = pthread_mutex_init(&actx->inbox_mu, NULL) == 0;
    bool rpc_ok = pthread_cond_init(&actx->rpc.cv, NULL) == 0;
    bool sync_ok = pthread_cond_init(&actx->sync.cv, NULL) == 0;
    bool amu_ok = pthread_mutex_init(&actx->applied_mu, NULL) == 0;
    bool acv_ok = pthread_cond_init(&actx->applied_cv, NULL) == 0;
    if (!mu_ok || !rpc_ok || !sync_ok || !amu_ok || !acv_ok) {
        if (mu_ok) {
            pthread_mutex_destroy(&actx->inbox_mu);
        }
        if (rpc_ok) {
            pthread_cond_destroy(&actx->rpc.cv);
        }
        if (sync_ok) {
            pthread_cond_destroy(&actx->sync.cv);
        }
        if (amu_ok) {
            pthread_mutex_destroy(&actx->applied_mu);
        }
        if (acv_ok) {
            pthread_cond_destroy(&actx->applied_cv);
        }
        free(actx);
        return DISLMDB_ERR_THREAD_ERROR;
    }
    {
        uint8_t sb[8];
        if (dislmdb_crypto_random_bytes(sb, sizeof(sb)) != 0) {
            raft_ctx_sync_destroy(actx);
            free(actx);
            return DISLMDB_ERR_NOT_INITIALIZED;
        }
        actx->fwd_session = dislmdb_read_u64(sb);
        atomic_init(&actx->fwd_seq, 0);
    }
    actx->node = raft_create(&cfg, raft_outbound, raft_apply, env);
    if (!actx->node) {
        raft_ctx_sync_destroy(actx);
        free(actx);
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    (void)dislmdb_raft_wal_attach(env, actx->node);
    raft_sync_peers_from_env(actx);
    env->consensus_context = actx;
    env->pbft_state.is_primary = false;
    env->pbft_state.node_count = raft_peer_count(actx->node) + 1;
    env->pbft_state.f = 0;
    strncpy(env->pbft_state.primary_id, "", sizeof(env->pbft_state.primary_id) - 1);

    actx->inbox_running = true;
    actx->rpc.thread_started =
        pthread_create(&actx->rpc.thread, NULL, raft_inbox_main, actx) == 0;
    actx->sync.thread_started = actx->rpc.thread_started &&
        pthread_create(&actx->sync.thread, NULL, raft_sync_main, actx) == 0;
    int rc = DISLMDB_ERR_THREAD_ERROR;
    if (actx->sync.thread_started) {
        rc = dislmdb_network_set_message_callback(env, dislmdb_raft_message_handler, env);
    }
    if (rc != DISLMDB_SUCCESS) {
        raft_workers_stop(actx);
        raft_destroy(actx->node);
        raft_ctx_sync_destroy(actx);
        free(actx);
        env->consensus_context = NULL;
        return rc;
    }
    /* Do not raft_start yet — cluster HELLO/mesh engages first. */
    env->consensus_running = false;
    dislmdb_log(env, DISLMDB_LOG_INFO, "RAFT",
                "Raft armed (not started) peers=%u election=%u-%ums",
                cfg.peer_count, cfg.election_timeout_min_ms, cfg.election_timeout_max_ms);
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_start(DISLMDB_env *env)
{
    if (!env || !env->consensus_context ||
        env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (actx->started) {
        return DISLMDB_SUCCESS;
    }

    /*
     * Prefer a live peer before the election ticker fires — critical for
     * TCP+mTLS where CONNECTING handshakes otherwise burn the first votes.
     * Solo / first-node opens time out cleanly and start anyway.
     */
    if (env->node_count > 1) {
        uint32_t wait_ms = env->config.network.enable_mtls ? 3000u : 750u;
        int wrc = dislmdb_network_wait_connected(env, 1, wait_ms);
        dislmdb_log(env, DISLMDB_LOG_INFO, "RAFT",
                    "pre-start mesh wait peers=%u rc=%d connected=%u",
                    env->node_count, wrc,
                    (unsigned)dislmdb_network_connected_peer_count(env));
        (void)dislmdb_pbft_send_hello(env, "");
    }

    raft_sync_peers_from_env(actx);
    /* Replay durable hard state + log before the election ticker starts. */
    (void)dislmdb_raft_wal_load(env, actx->node);
    raft_start(actx->node);
    actx->started = true;
    env->consensus_running = true;
    env->pbft_state.node_count = env->node_count ? env->node_count : 1;
    dislmdb_log(env, DISLMDB_LOG_INFO, "RAFT",
                "Raft started after cluster engage node_count=%u", env->pbft_state.node_count);
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_shutdown(DISLMDB_env *env)
{
    if (!env || !env->consensus_context) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    pthread_mutex_lock(&actx->inbox_mu);
    actx->inbox_running = false;
    pthread_mutex_unlock(&actx->inbox_mu);
    /* Wakes a forwarded write blocked in raft_propose before joining its worker. */
    raft_stop(actx->node);
    raft_workers_stop(actx);
    raft_destroy(actx->node);
    raft_ctx_sync_destroy(actx);
    free(actx);
    env->consensus_context = NULL;
    env->consensus_running = false;
    return DISLMDB_SUCCESS;
}

static void raft_record_commit(DISLMDB_env *env)
{
    DISLMDB_op_id oid;
    if (dislmdb_consensus_generate_op_id(env, &oid) != DISLMDB_SUCCESS) {
        return;
    }
    DISLMDB_consensus_result cres;
    memset(&cres, 0, sizeof(cres));
    cres.status = DISLMDB_CONSENSUS_COMMITTED;
    cres.error_code = DISLMDB_SUCCESS;
    cres.commit_view = env->pbft_state.view;
    cres.commit_sequence = env->pbft_state.sequence;
    cres.commit_time = dislmdb_get_time_ms();
    cres.node_count = env->node_count ? env->node_count : 1;
    cres.agree_count = cres.node_count;
    dislmdb_record_consensus_result(env, &oid, DISLMDB_OP_TYPE_PUT, &cres);
}

/** Propose opaque consensus payload (oplog / BCOD / SMAP); takes ownership of data. */
void dislmdb_raft_fill_metrics(DISLMDB_env *env, DISLMDB_metrics *metrics)
{
    if (!env || !metrics || !env->consensus_context ||
        env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->node) {
        return;
    }
    metrics->raft_term = raft_term(actx->node);
    metrics->raft_commit_index = raft_commit_index(actx->node);
    metrics->raft_peer_count = raft_peer_count(actx->node);
    metrics->is_leader = raft_is_leader(actx->node);
    metrics->voting_enabled = raft_voting_enabled(actx->node);
    metrics->current_view = (uint32_t)metrics->raft_term;
    metrics->last_committed_seq = metrics->raft_commit_index;
}

/* Re-send an unconfirmed forward this often even when the leader is unchanged. */
#define RAFT_FWD_RESEND_MS 1000u
#define RAFT_FWD_POLL_MS 50u

/*
 * A forward that timed out has an unknown outcome. A caller retrying the same
 * oplog bytes from the same thread reuses its request id, so the dedupe table
 * applies whichever copy commits first and drops the rest.
 */
static thread_local struct {
    bool valid;
    uint64_t session;
    uint64_t seq;
    uint64_t expires_ms;
    uint8_t oplog_digest[DISLMDB_SHA256_DIGEST_LENGTH];
} tl_fwd_unconfirmed;

static bool raft_adapter_running(raft_adapter_ctx *actx)
{
    pthread_mutex_lock(&actx->inbox_mu);
    bool running = actx->inbox_running;
    pthread_mutex_unlock(&actx->inbox_mu);
    return running;
}

static int raft_send_syn3(DISLMDB_env *env, const char *leader, uint64_t term,
                          uint64_t session, uint64_t seq,
                          const uint8_t *oplog, size_t oplog_len)
{
    uint8_t *wrapped = NULL;
    size_t wrapped_len = 0;
    int rc = dislmdb_sync_wrap3_oplog(env, term, session, seq, oplog, oplog_len,
                                      &wrapped, &wrapped_len);
    if (rc != DISLMDB_SUCCESS) {
        return rc;
    }
    DISLMDB_network_message nm;
    rc = dislmdb_network_create_message(&nm, DISLMDB_MESSAGE_SYNC_REQUEST, wrapped,
                                        (uint32_t)wrapped_len, leader);
    free(wrapped);
    if (rc != DISLMDB_SUCCESS) {
        return rc;
    }
    strncpy(nm.header.sender_id, env->local_node_id, sizeof(nm.header.sender_id) - 1);
    rc = dislmdb_network_send(env, &nm, leader, env->config.consensus.timeout_ms);
    dislmdb_network_free_message(&nm);
    return rc;
}

/**
 * Exactly-once forward of an OPLG to the leader (takes ownership of @p data).
 * The leader logs it as an RQID entry; this node waits for that entry's digest.
 * On a leader change (or after RAFT_FWD_RESEND_MS) the same request is sent
 * again at once: the replicated dedupe table makes every extra copy a no-op.
 */
static int raft_forward_exactly_once(DISLMDB_env *env, raft_adapter_ctx *actx,
                                     uint8_t *data, size_t size)
{
    RaftNode *node = actx->node;
    const uint64_t timeout_ms = env->config.consensus.timeout_ms;
    uint8_t oplog_digest[DISLMDB_SHA256_DIGEST_LENGTH];
    if (dislmdb_crypto_sha256(data, size, oplog_digest) != 0) {
        free(data);
        return DISLMDB_ERR_CONSENSUS_FAILED;
    }
    uint64_t now = dislmdb_get_time_ms();
    uint64_t seq;
    if (tl_fwd_unconfirmed.valid && tl_fwd_unconfirmed.session == actx->fwd_session &&
        now < tl_fwd_unconfirmed.expires_ms &&
        dislmdb_crypto_secure_eq(tl_fwd_unconfirmed.oplog_digest, oplog_digest,
                                 sizeof(oplog_digest))) {
        seq = tl_fwd_unconfirmed.seq;
    } else {
        seq = atomic_fetch_add(&actx->fwd_seq, 1) + 1;
    }
    tl_fwd_unconfirmed.valid = false;

    uint8_t *entry = NULL;
    size_t entry_len = 0;
    int rc = dislmdb_rqid_encode(env->local_node_id, actx->fwd_session, seq, data, size,
                                 &entry, &entry_len);
    if (rc != DISLMDB_SUCCESS) {
        free(data);
        return rc;
    }
    uint8_t digest[DISLMDB_SHA256_DIGEST_LENGTH];
    if (dislmdb_crypto_sha256(entry, entry_len, digest) != 0) {
        free(entry);
        free(data);
        return DISLMDB_ERR_CONSENSUS_FAILED;
    }
    /*
     * A retry of an earlier unconfirmed copy may already be applied; scan the
     * whole ring rather than only entries applied from now on.
     */
    pthread_mutex_lock(&actx->applied_mu);
    uint64_t since_seq = actx->applied_seq > RAFT_APPLIED_RING
                             ? actx->applied_seq - RAFT_APPLIED_RING
                             : 0;
    pthread_mutex_unlock(&actx->applied_mu);

    const uint64_t deadline_ms = now + timeout_ms;
    char sent_to[RAFT_NODE_ID_LEN] = {0};
    uint64_t sent_at = 0;
    bool delivered = false;
    int last = DISLMDB_ERR_NO_LEADER;
    for (;;) {
        rc = raft_wait_applied(actx, digest, since_seq, dislmdb_get_time_ms());
        if (rc == DISLMDB_SUCCESS) {
            break;
        }
        now = dislmdb_get_time_ms();
        if (now >= deadline_ms || !raft_adapter_running(actx)) {
            rc = delivered ? DISLMDB_ERR_CONSENSUS_TIMEOUT : last;
            break;
        }
        char leader[RAFT_NODE_ID_LEN];
        raft_leader_id(node, leader);
        bool changed = strncmp(leader, sent_to, RAFT_NODE_ID_LEN) != 0;
        bool stale = delivered && now - sent_at >= RAFT_FWD_RESEND_MS;
        if (leader[0] != '\0' && (changed || stale || !delivered)) {
            if (strncmp(leader, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
                /* Became leader ourselves: log the same RQID entry directly. */
                memcpy(sent_to, leader, RAFT_NODE_ID_LEN);
                sent_at = now;
                delivered = true;
                uint64_t remain = deadline_ms - now;
                (void)raft_propose(node, entry, entry_len, (uint32_t)remain);
            } else {
                int src = raft_send_syn3(env, leader, raft_term(node), actx->fwd_session,
                                         seq, data, size);
                if (src == DISLMDB_SUCCESS) {
                    memcpy(sent_to, leader, RAFT_NODE_ID_LEN);
                    sent_at = now;
                    delivered = true;
                } else {
                    last = src;
                }
            }
        }
        uint64_t poll_until = dislmdb_get_time_ms() + RAFT_FWD_POLL_MS;
        rc = raft_wait_applied(actx, digest, since_seq,
                               poll_until < deadline_ms ? poll_until : deadline_ms);
        if (rc == DISLMDB_SUCCESS) {
            break;
        }
    }
    free(entry);
    if (rc == DISLMDB_ERR_CONSENSUS_TIMEOUT && delivered) {
        tl_fwd_unconfirmed.valid = true;
        tl_fwd_unconfirmed.session = actx->fwd_session;
        tl_fwd_unconfirmed.seq = seq;
        tl_fwd_unconfirmed.expires_ms = dislmdb_get_time_ms() + 2u * timeout_ms;
        memcpy(tl_fwd_unconfirmed.oplog_digest, oplog_digest, sizeof(oplog_digest));
    }
    free(data);
    if (rc != DISLMDB_SUCCESS) {
        return rc;
    }
    env->pbft_state.sequence = (uint32_t)raft_commit_index(node);
    raft_record_commit(env);
    return DISLMDB_SUCCESS;
}

static int raft_propose_owned(DISLMDB_env *env, uint8_t *data, size_t size)
{
    raft_adapter_ctx *actx = env->consensus_context;
    RaftNode *node = actx->node;
    env->consensus_proposes++;

    /* Only an election in progress is worth waiting out; a known leader gets the forward. */
    for (int i = 0; i < 50 && !raft_is_leader(node); i++) {
        char known[RAFT_NODE_ID_LEN];
        raft_leader_id(node, known);
        if (known[0] != '\0') {
            break;
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }

    RaftError err = raft_propose(node, data, size, env->config.consensus.timeout_ms);
    if (err == RAFT_ERR_NOT_LEADER) {
        char leader[RAFT_NODE_ID_LEN];
        raft_leader_id(node, leader);
        if (leader[0] == '\0' ||
            strncmp(leader, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
            free(data);
            return DISLMDB_ERR_NO_LEADER;
        }
        if (size >= 12 && dislmdb_read_u32(data) == DISLMDB_OPLOG_MAGIC) {
            return raft_forward_exactly_once(env, actx, data, size);
        }
        /*
         * The leader proposes exactly these oplog bytes (SYN2 unwrap yields
         * them verbatim), so success means this digest was applied locally
         * after the forward, not that some other entry was.
         */
        uint8_t digest[DISLMDB_SHA256_DIGEST_LENGTH];
        if (dislmdb_crypto_sha256(data, size, digest) != 0) {
            free(data);
            return DISLMDB_ERR_CONSENSUS_FAILED;
        }
        pthread_mutex_lock(&actx->applied_mu);
        uint64_t since_seq = actx->applied_seq;
        pthread_mutex_unlock(&actx->applied_mu);
        uint64_t deadline_ms = dislmdb_get_time_ms() + env->config.consensus.timeout_ms;
        uint8_t *wrapped = NULL;
        size_t wrapped_len = 0;
        int wrc = dislmdb_sync_wrap_oplog(env, data, size, &wrapped, &wrapped_len);
        free(data);
        data = NULL;
        if (wrc != DISLMDB_SUCCESS) {
            return wrc;
        }
        DISLMDB_network_message nm;
        int rc = dislmdb_network_create_message(&nm, DISLMDB_MESSAGE_SYNC_REQUEST, wrapped,
                                                (uint32_t)wrapped_len, leader);
        free(wrapped);
        if (rc != DISLMDB_SUCCESS) {
            return rc;
        }
        strncpy(nm.header.sender_id, env->local_node_id, sizeof(nm.header.sender_id) - 1);
        rc = dislmdb_network_send(env, &nm, leader, env->config.consensus.timeout_ms);
        dislmdb_network_free_message(&nm);
        if (rc != DISLMDB_SUCCESS) {
            return rc;
        }
        rc = raft_wait_applied(actx, digest, since_seq, deadline_ms);
        if (rc != DISLMDB_SUCCESS) {
            return rc;
        }
        env->pbft_state.sequence = (uint32_t)raft_commit_index(node);
        raft_record_commit(env);
        return DISLMDB_SUCCESS;
    }
    if (err != RAFT_OK) {
        free(data);
        switch (err) {
            case RAFT_ERR_TIMEOUT: return DISLMDB_ERR_CONSENSUS_TIMEOUT;
            case RAFT_ERR_MEMORY: return DISLMDB_ERR_MEMORY_ERROR;
            default: return DISLMDB_ERR_CONSENSUS_FAILED;
        }
    }

    free(data);
    env->pbft_state.is_primary = raft_is_leader(node);
    env->pbft_state.sequence = (uint32_t)raft_commit_index(node);
    raft_leader_id(node, env->pbft_state.primary_id);
    raft_record_commit(env);
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_force_election(DISLMDB_env *env)
{
    if (!env || !env->consensus_context ||
        env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        return DISLMDB_ERR_NOT_INITIALIZED;
    }
    RaftError err = raft_step_down(actx->node);
    if (err != RAFT_OK) {
        return DISLMDB_ERR_CONSENSUS_FAILED;
    }
    env->view_changes++;
    env->pbft_state.is_primary = false;
    env->pbft_state.primary_id[0] = '\0';
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_propose_raw(DISLMDB_env *env, uint8_t *data, size_t size)
{
    if (!env || !env->consensus_context || !data) {
        free(data);
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        free(data);
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        free(data);
        return DISLMDB_ERR_NOT_INITIALIZED;
    }
    return raft_propose_owned(env, data, size);
}

int dislmdb_raft_remove_peer(DISLMDB_env *env, const char *node_id)
{
    if (!env || !env->consensus_context || !node_id || node_id[0] == '\0') {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (strncmp(node_id, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    (void)raft_remove_peer(actx->node, node_id);

    if (!actx->started || !raft_is_leader(actx->node)) {
        return DISLMDB_SUCCESS;
    }
    if (raft_in_joint_consensus(actx->node)) {
        return DISLMDB_ERR_IN_PROGRESS;
    }

    char (*peers)[RAFT_NODE_ID_LEN] = NULL;
    uint32_t pc = 0;
    uint32_t pcap = env->node_count > 0 ? env->node_count : 1u;
    peers = calloc(pcap, sizeof(*peers));
    if (!peers) {
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    pthread_mutex_lock(&env->nodes_mutex);
    for (uint32_t i = 0; i < env->node_count; i++) {
        const char *id = env->nodes[i].node_id;
        if (strncmp(id, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
            continue;
        }
        if (strncmp(id, node_id, RAFT_NODE_ID_LEN) == 0) {
            continue;
        }
        if (strncmp(id, "seed-", 5) == 0) {
            continue;
        }
        if (pc >= pcap) {
            break;
        }
        strncpy(peers[pc], id, RAFT_NODE_ID_LEN - 1);
        peers[pc][RAFT_NODE_ID_LEN - 1] = '\0';
        pc++;
    }
    pthread_mutex_unlock(&env->nodes_mutex);

    RaftError err = raft_propose_membership(actx->node, peers, pc,
                                            env->config.consensus.timeout_ms);
    free(peers);
    if (err != RAFT_OK) {
        switch (err) {
            case RAFT_ERR_TIMEOUT: return DISLMDB_ERR_CONSENSUS_TIMEOUT;
            case RAFT_ERR_NOT_LEADER: return DISLMDB_SUCCESS; /* raced away */
            case RAFT_ERR_STATE: return DISLMDB_ERR_IN_PROGRESS;
            default: return DISLMDB_ERR_CONSENSUS_FAILED;
        }
    }
    env->pbft_state.node_count = pc + 1;
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_propose_transaction(DISLMDB_txn *txn)
{
    if (!txn || !txn->env || !txn->env->consensus_context) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (!txn->is_write_txn) {
        return DISLMDB_SUCCESS;
    }
    DISLMDB_env *env = txn->env;
    raft_adapter_ctx *actx = env->consensus_context;

    if (!actx->started) {
        return DISLMDB_ERR_NOT_INITIALIZED;
    }

    uint8_t *data = NULL;
    size_t size = 0;
    int rc = dislmdb_pbft_serialize_transaction(txn, &data, &size);
    if (rc != DISLMDB_SUCCESS) {
        return rc;
    }
    /* Drop staging write txn before Raft apply (LMDB single-writer) */
    if (txn->mdb_txn) {
        mdb_txn_abort(txn->mdb_txn);
        txn->mdb_txn = NULL;
    }

    return raft_propose_owned(env, data, size);
}

#define RAFT_BCOD_MAGIC 0x42434F44u /* BCOD — must match pbft_adapter */

int dislmdb_raft_store_bytecode(DISLMDB_env *env,
                                const uint8_t *bytecode,
                                size_t bytecode_size,
                                const char *bytecode_id,
                                unsigned int options)
{
    if (!env || !env->consensus_context || !bytecode || !bytecode_id) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (bytecode_size == 0) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        return DISLMDB_ERR_NOT_INITIALIZED;
    }

    size_t id_len = strnlen(bytecode_id, 129);
    if (id_len == 0 || id_len > 128) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    size_t meta = 4 + 4 + 4 + id_len + 4 + 8;
    if (meta + bytecode_size > DISLMDB_MAX_MESSAGE_SIZE) {
        return DISLMDB_ERR_BUFFER_OVERFLOW;
    }

    uint8_t *buffer = malloc(meta + bytecode_size);
    if (!buffer) {
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    size_t o = 0;
    dislmdb_write_u32(buffer + o, RAFT_BCOD_MAGIC); o += 4;
    dislmdb_write_u32(buffer + o, 1); o += 4;
    dislmdb_write_u32(buffer + o, (uint32_t)id_len); o += 4;
    memcpy(buffer + o, bytecode_id, id_len); o += id_len;
    dislmdb_write_u32(buffer + o, options); o += 4;
    dislmdb_write_u64(buffer + o, (uint64_t)time(NULL)); o += 8;
    memcpy(buffer + o, bytecode, bytecode_size);

    return raft_propose_owned(env, buffer, meta + bytecode_size);
}

int dislmdb_raft_checkpoint(DISLMDB_env *env)
{
    if (!env || !env->consensus_context ||
        env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        return DISLMDB_ERR_NOT_INITIALIZED;
    }
    env->pbft_state.sequence = (uint32_t)raft_commit_index(actx->node);
    env->pbft_state.is_primary = raft_is_leader(actx->node);
    raft_leader_id(actx->node, env->pbft_state.primary_id);
    env->checkpoints++;
    (void)dislmdb_raft_wal_snapshot(env, actx->node);
    int rc = dislmdb_persist_save(env);
    if (rc == DISLMDB_SUCCESS) {
        (void)dislmdb_raft_wal_sync(env);
    }
    return rc;
}

int dislmdb_raft_current_leader(DISLMDB_env *env, char *out, size_t out_len)
{
    if (!env || !out || out_len < 2 || !env->consensus_context) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        return DISLMDB_ERR_NO_LEADER;
    }
    char leader[RAFT_NODE_ID_LEN];
    raft_leader_id(actx->node, leader);
    if (leader[0] == '\0') {
        return DISLMDB_ERR_NO_LEADER;
    }
    strncpy(out, leader, out_len - 1);
    out[out_len - 1] = '\0';
    strncpy(env->pbft_state.primary_id, leader, sizeof(env->pbft_state.primary_id) - 1);
    env->pbft_state.is_primary = raft_is_leader(actx->node);
    return DISLMDB_SUCCESS;
}

int dislmdb_raft_reconfigure(DISLMDB_env *env,
                             const DISLMDB_node_addr *nodes,
                             size_t node_count)
{
    if (!env || !env->consensus_context || !nodes || node_count == 0) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    if (env->config.consensus.mechanism != DISLMDB_CONSENSUS_RAFT) {
        return DISLMDB_ERR_INVALID_PARAMETER;
    }
    raft_adapter_ctx *actx = env->consensus_context;
    if (!actx->started) {
        return DISLMDB_ERR_NOT_INITIALIZED;
    }
    if (env->config.max_peers != 0 && node_count > env->config.max_peers) {
        return DISLMDB_ERR_MAX_NODES;
    }

    char (*peers)[RAFT_NODE_ID_LEN] = calloc(node_count > 0 ? node_count : 1u,
                                            sizeof(*peers));
    if (!peers) {
        return DISLMDB_ERR_MEMORY_ERROR;
    }
    uint32_t pc = 0;

    for (size_t i = 0; i < node_count; i++) {
        int arc = dislmdb_add_node(env, &nodes[i]);
        if (arc != DISLMDB_SUCCESS) {
            free(peers);
            return arc;
        }
        if (strncmp(nodes[i].node_id, env->local_node_id, RAFT_NODE_ID_LEN) == 0) {
            continue;
        }
        strncpy(peers[pc], nodes[i].node_id, RAFT_NODE_ID_LEN - 1);
        peers[pc][RAFT_NODE_ID_LEN - 1] = '\0';
        pc++;
    }

    /* Wait briefly so new peers can complete TCP/mTLS before AppendEntries. */
    if (pc > 0) {
        uint32_t wait_ms = env->config.network.enable_mtls ? 2000u : 500u;
        (void)dislmdb_network_wait_connected(env, pc > 3 ? 3 : pc, wait_ms);
    }

    for (int i = 0; i < 50 && !raft_is_leader(actx->node); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    if (!raft_is_leader(actx->node)) {
        free(peers);
        return DISLMDB_ERR_NO_LEADER;
    }

    RaftError err = raft_propose_membership(actx->node, peers, pc,
                                            env->config.consensus.timeout_ms);
    free(peers);
    if (err != RAFT_OK) {
        switch (err) {
            case RAFT_ERR_TIMEOUT: return DISLMDB_ERR_CONSENSUS_TIMEOUT;
            case RAFT_ERR_NOT_LEADER: return DISLMDB_ERR_NO_LEADER;
            case RAFT_ERR_MEMORY: return DISLMDB_ERR_MEMORY_ERROR;
            case RAFT_ERR_STATE: return DISLMDB_ERR_IN_PROGRESS;
            default: return DISLMDB_ERR_CONSENSUS_FAILED;
        }
    }
    env->pbft_state.node_count = pc + 1;
    raft_sync_peers_from_env(actx);
    return dislmdb_persist_save(env);
}

void dislmdb_raft_message_handler(const DISLMDB_network_message *message, void *user_data)
{
    DISLMDB_env *env = user_data;
    if (!env || !message || !env->consensus_context) {
        return;
    }
    raft_adapter_ctx *actx = env->consensus_context;

    if (dislmdb_topo_handle_forward_message(env, message)) {
        return;
    }

    /* Membership engages before / alongside Raft elections */
    if (message->header.type == DISLMDB_MESSAGE_JOIN) {
        dislmdb_pbft_handle_hello(env, message);
        raft_sync_peers_from_env(actx);
        return;
    }
    if (message->header.type == DISLMDB_MESSAGE_LEAVE) {
        dislmdb_pbft_handle_leave(env, message);
        /* Durably shrink voter set when we are leader; else local drop.
         * peer_id already bound to sender inside handle_leave. */
        if (message->payload && message->header.payload_size >= 5) {
            const uint8_t *p = message->payload;
            if (dislmdb_read_u32(p) == DISLMDB_LEAV_MAGIC) {
                uint8_t id_len = p[4];
                if ((size_t)5 + id_len <= message->header.payload_size &&
                    id_len > 0 && id_len < 64) {
                    char peer_id[RAFT_NODE_ID_LEN];
                    memset(peer_id, 0, sizeof(peer_id));
                    memcpy(peer_id, p + 5, id_len);
                    if (message->header.sender_id[0] == '\0' ||
                        strncmp(peer_id, message->header.sender_id, 63) == 0) {
                        (void)dislmdb_raft_remove_peer(env, peer_id);
                    }
                }
            }
        }
        return;
    }

    if (message->header.type == DISLMDB_MESSAGE_SYNC_REQUEST && message->payload) {
        (void)raft_inbox_push(actx, DISLMDB_MESSAGE_SYNC_REQUEST, message->payload,
                              message->header.payload_size, message->header.sender_id);
        return;
    }
    if (message->header.type != DISLMDB_MESSAGE_ELECTION || !message->payload) {
        return;
    }
    /* Phase G: deserialize + handle on the Raft inbox worker. */
    (void)raft_inbox_push(actx, DISLMDB_MESSAGE_ELECTION, message->payload,
                          message->header.payload_size, message->header.sender_id);
}
