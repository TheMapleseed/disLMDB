/**
 * @file dislmdb_internal.h
 * @brief Internal definitions for Distributed LMDB
 *
 * This file contains internal structures and function declarations that
 * are shared between the different components of DisLMDB but are not
 * part of the public API.
 *
 * @copyright Copyright 2025 David Harmon, The Mapleseed Inc.
 * 
 * This software is proprietary and confidential.
 * Unauthorized copying, transfer, or use of this file, in source or binary form,
 * is strictly prohibited except under the terms of a commercial license agreement
 * with The Mapleseed Inc.
 */

#ifndef DISLMDB_INTERNAL_H
#define DISLMDB_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <time.h>
#include <sys/types.h>

#include "lmdb.h"
#include "dislmdb.h"
#include "dislmdb_errors.h"
#include "dislmdb_consensus.h"
#include "dislmdb_network.h"

/** @brief Magic number for validation */
#define DISLMDB_MAGIC DISLMDB_MAGIC_NUMBER

/** @brief Maximum number of log messages to keep */
#define DISLMDB_MAX_LOG_MESSAGES 1000

/** @brief Maximum length of a log message */
#define DISLMDB_MAX_LOG_LENGTH 1024

/** @brief Log levels for internal logging */
typedef enum DISLMDB_LOG_LEVEL {
    DISLMDB_LOG_DEBUG,    /**< Debug information */
    DISLMDB_LOG_INFO,     /**< General information */
    DISLMDB_LOG_WARNING,  /**< Warnings */
    DISLMDB_LOG_ERROR,    /**< Errors */
    DISLMDB_LOG_FATAL     /**< Fatal errors */
} DISLMDB_LOG_LEVEL;

/** @brief Log message structure */
typedef struct DISLMDB_log_message {
    DISLMDB_LOG_LEVEL level;     /**< Log level */
    uint64_t timestamp;          /**< Timestamp in milliseconds */
    char module[32];             /**< Module that generated the message */
    char message[DISLMDB_MAX_LOG_LENGTH]; /**< Log message text */
} DISLMDB_log_message;

/** @brief Operation log entry for PBFT consensus */
typedef struct DISLMDB_operation_log_entry {
    DISLMDB_operation operation;         /**< The operation */
    DISLMDB_consensus_result result;     /**< Result of the consensus process */
    uint64_t start_time;                 /**< Time when the operation was started */
    uint64_t end_time;                   /**< Time when the operation completed */
    uint32_t prepare_count;              /**< Number of prepare messages received */
    uint32_t commit_count;               /**< Number of commit messages received */
    bool prepare_quorum_reached;         /**< Whether prepare quorum was reached */
    bool commit_quorum_reached;          /**< Whether commit quorum was reached */
    char prepare_nodes[DISLMDB_MAX_NODES][64]; /**< Nodes that sent prepare messages */
    char commit_nodes[DISLMDB_MAX_NODES][64];  /**< Nodes that sent commit messages */
} DISLMDB_operation_log_entry;

/** @brief Internal environment structure */
struct DISLMDB_env {
    uint32_t magic;                          /**< Magic number for validation */
    MDB_env *mdb_env;                        /**< The underlying LMDB environment */
    bool lmdb_opened;                        /**< True after successful mdb_env_open */
    DISLMDB_env_config config;               /**< Configuration parameters */
    
    /* Network state */
    pthread_t network_thread;                /**< Network thread handle */
    bool network_running;                    /**< Whether the network thread is running */
    void *network_context;                   /**< Context for the network subsystem */
    dislmdb_message_callback msg_callback;   /**< Callback for received messages */
    void *msg_callback_data;                 /**< User data for message callback */
    dislmdb_connection_callback conn_callback; /**< Callback for connection state changes */
    void *conn_callback_data;                /**< User data for connection callback */
    
    /* Consensus state */
    pthread_t consensus_thread;              /**< Consensus thread handle */
    bool consensus_running;                  /**< Whether the consensus thread is running */
    void *consensus_context;                 /**< Context for the consensus subsystem */
    int pbft_subscriber_id;                  /**< Broadcast channel subscriber id */
    DISLMDB_pbft_state pbft_state;           /**< Current PBFT state */
    dislmdb_consensus_callback cons_callback; /**< Callback for consensus events */
    void *cons_callback_data;                /**< User data for consensus callback */
    
    /* Transaction state */
    pthread_mutex_t txn_mutex;               /**< Mutex for transaction operations */
    DISLMDB_txn *active_txns;                /**< List of active transactions */
    uint32_t txn_count;                      /**< Number of active transactions */
    
    /* Operation log */
    pthread_mutex_t oplog_mutex;             /**< Mutex for operation log */
    DISLMDB_operation_log_entry *oplog;      /**< Operation log */
    uint32_t oplog_size;                     /**< Maximum number of operation log entries */
    uint32_t oplog_count;                    /**< Current number of operation log entries */
    uint32_t oplog_head;                     /**< Index of the oldest entry */
    
    /* Node state tracking */
    pthread_mutex_t nodes_mutex;             /**< Mutex for node state */
    DISLMDB_node_addr *nodes;                /**< Array of known nodes */
    DISLMDB_NODE_STATE *node_states;         /**< Array of node states */
    uint32_t node_count;                     /**< Number of known nodes */
    char local_node_id[64];                  /**< ID of this node */
    
    /* Status tracking */
    pthread_mutex_t status_mutex;            /**< Mutex for status updates */
    dislmdb_status_callback status_callback; /**< Callback for node status changes */
    void *status_callback_data;              /**< User data for status callback */
    
    /* Logging */
    pthread_mutex_t log_mutex;               /**< Mutex for logging */
    DISLMDB_log_message *log_messages;       /**< Array of log messages */
    uint32_t log_count;                      /**< Number of log messages */
    uint32_t log_head;                       /**< Index of the oldest log message */
    
    /* Error tracking */
    char last_error[DISLMDB_MAX_ERROR_LENGTH]; /**< Last error message */
    int last_error_code;                     /**< Last error code */
    
    /* Statistics */
    uint64_t start_time;                     /**< Time when the environment was opened */
    uint64_t total_commits;                  /**< Total number of committed transactions */
    uint64_t total_operations;               /**< Total number of operations */
    uint64_t total_sync_bytes;               /**< Total bytes synchronized */
    uint64_t consensus_proposes;
    uint64_t raft_wal_appends;               /**< Durable Raft log appends (sync policy) */
    uint64_t consensus_commits;
    uint64_t view_changes;
    uint64_t checkpoints;
    uint64_t state_transfers;

    /* Last recorded consensus op (for get_last_op_id / status follow-up) */
    DISLMDB_op_id last_op_id;
    bool has_last_op_id;

    /* Cluster crypto */
    uint8_t cluster_key[32];
    bool has_cluster_key;

    /* Shard map (key-prefix → owner affinity) */
    pthread_mutex_t shard_mutex;
    DISLMDB_shard_desc shards[DISLMDB_MAX_SHARDS];
    uint32_t shard_count;

    /* Shard owner forward waiters (FORWARD → FORWARD_REPLY) */
    pthread_mutex_t forward_mutex;
    pthread_cond_t forward_cv;
    uint64_t forward_corr_seq;
    struct {
        uint64_t corr_id;
        int status;
        bool active;
        bool done;
        uint8_t *reply_val; /**< owned; GET replies only */
        size_t reply_vlen;
    } forward_waiters[16];

    /* Access-control (independent of transport crypto) */
    pthread_mutex_t acl_mutex;
    bool acl_mutex_ready;
    /**
     * Once true, empty grant table no longer allows unauthenticated bootstrap
     * (survives full revoke). Set on first grant / non-empty persist load.
     */
    bool acl_sealed;
    /** Process-wide fallback when TLS principal unset (legacy single-thread). */
    char acl_principal[DISLMDB_ACL_PRINCIPAL_MAX + 1];
    struct {
        char name[DISLMDB_ACL_PRINCIPAL_MAX + 1];
        unsigned int perms;
        bool used;
    } acl_grants[DISLMDB_ACL_MAX_PRINCIPALS];
    uint32_t acl_grant_count;
    struct {
        char name[DISLMDB_ACL_PRINCIPAL_MAX + 1];
        char prefix[DISLMDB_ACL_PREFIX_MAX + 1];
        unsigned int perms;
        bool used;
    } acl_prefix_grants[DISLMDB_ACL_MAX_PREFIX_GRANTS];
    uint32_t acl_prefix_grant_count;
    struct {
        char name[DISLMDB_ACL_ROLE_MAX + 1];
        char prefix[DISLMDB_ACL_PREFIX_MAX + 1]; /**< empty = global role */
        unsigned int perms;
        bool used;
    } acl_roles[DISLMDB_ACL_MAX_ROLES];
    uint32_t acl_role_count;
    struct {
        char principal[DISLMDB_ACL_PRINCIPAL_MAX + 1];
        char role[DISLMDB_ACL_ROLE_MAX + 1];
        bool used;
    } acl_role_members[DISLMDB_ACL_MAX_ROLE_MEMBERS];
    uint32_t acl_role_member_count;
    /**
     * Peer node_id may assert @p principal on FWD/SYN2 only when listed here
     * (or when principal equals the authenticated origin).
     */
    struct {
        char peer[DISLMDB_MAX_NODE_ID_SIZE];
        char principal[DISLMDB_ACL_PRINCIPAL_MAX + 1];
        bool used;
    } acl_delegates[DISLMDB_ACL_MAX_DELEGATES];
    uint32_t acl_delegate_count;
};

/** Thread-local (preferred) or env fallback principal string; never NULL. */
const char *dislmdb_acl_current_principal(DISLMDB_env *env);

/**
 * Set TLS principal for this thread only (does not change env fallback).
 * @p principal NULL/"" clears TLS so fallback applies.
 */
int dislmdb_acl_set_thread_principal(DISLMDB_env *env, const char *principal);

/**
 * Mark this thread anonymous: dislmdb_acl_current_principal() returns ""
 * with no env fallback, so every ACL requirement fails while enable_acl.
 */
int dislmdb_acl_set_thread_anonymous(DISLMDB_env *env);

/**
 * Act as a principal asserted by a remote peer. NULL/"" is anonymous, never
 * the local node principal.
 */
int dislmdb_acl_set_thread_asserted(DISLMDB_env *env, const char *principal);

typedef enum {
    DISLMDB_ACL_THREAD_UNSET = 0,
    DISLMDB_ACL_THREAD_ANONYMOUS,
    DISLMDB_ACL_THREAD_PRINCIPAL,
} dislmdb_acl_thread_kind;

/** Exact TLS principal state, for save/restore around nested authorization. */
typedef struct {
    dislmdb_acl_thread_kind kind;
    char principal[DISLMDB_ACL_PRINCIPAL_MAX + 1];
} dislmdb_acl_thread_state;

void dislmdb_acl_thread_save(dislmdb_acl_thread_state *st);
/** Restore @p st; on failure the thread is left anonymous (fail closed). */
int dislmdb_acl_thread_restore(DISLMDB_env *env, const dislmdb_acl_thread_state *st);

/** Require @p need bits when enable_acl; no-op success when ACL off. */
int dislmdb_acl_require(DISLMDB_env *env, unsigned int need);

/**
 * Require @p need for a key: global grant OR longest matching prefix grant.
 * ADMIN is never satisfied by a prefix grant.
 */
int dislmdb_acl_require_key(DISLMDB_env *env, unsigned int need,
                            const void *key, size_t key_len);

/**
 * Walk an OPLG blob and require WRITE (put/del) for each key under @p principal
 * (TLS set for the check). No-op success when enable_acl is false.
 */
int dislmdb_acl_authorize_oplog(DISLMDB_env *env, const char *principal,
                                const uint8_t *data, size_t size);

/**
 * Wrap OPLG for SYNC_REQUEST: SYN2 | origin_len | origin | prin_len | principal | oplog.
 * Caller frees *@p out.
 */
int dislmdb_sync_wrap_oplog(DISLMDB_env *env, const uint8_t *oplog, size_t oplog_len,
                            uint8_t **out, size_t *out_len);

/**
 * Unwrap SYN2 (or accept legacy bare OPLG from older peers): bind origin to
 * @p sender_id, ACL-check under principal, return inner oplog pointers into @p data
 * (or allocated copy for legacy — *@p oplog_out owned if *@p oplog_owned).
 */
int dislmdb_sync_unwrap_authorize(DISLMDB_env *env, const char *sender_id,
                                  const uint8_t *data, size_t size,
                                  const uint8_t **oplog_out, size_t *oplog_len,
                                  bool *oplog_owned);

/** Request id carried by SYN3 (tagged == false for SYN2 / legacy frames). */
typedef struct dislmdb_sync_request_id {
    bool tagged;
    uint64_t term;
    uint64_t session;
    uint64_t seq;
    char origin[64];
} dislmdb_sync_request_id;

/** As dislmdb_sync_unwrap_authorize, also accepting SYN3 and returning its id. */
int dislmdb_sync_unwrap_authorize_ex(DISLMDB_env *env, const char *sender_id,
                                     const uint8_t *data, size_t size,
                                     const uint8_t **oplog_out, size_t *oplog_len,
                                     bool *oplog_owned, dislmdb_sync_request_id *rid);

/** Wrap OPLG as SYN3 for an exactly-once forward. Caller frees *@p out. */
int dislmdb_sync_wrap3_oplog(DISLMDB_env *env, uint64_t term, uint64_t session,
                             uint64_t seq, const uint8_t *oplog, size_t oplog_len,
                             uint8_t **out, size_t *out_len);

/** Build the RQID log entry both leader and forwarder hash. Caller frees *@p out. */
int dislmdb_rqid_encode(const char *origin, uint64_t session, uint64_t seq,
                        const uint8_t *oplog, size_t oplog_len,
                        uint8_t **out, size_t *out_len);

/**
 * Apply an RQID entry committed at Raft @p index: the OPLG and its dedupe record
 * land in one LMDB txn. DISLMDB_SUCCESS when applied now or already applied;
 * DISLMDB_ERR_OUT_OF_SEQUENCE when the seq fell out of the dedupe window.
 */
int dislmdb_apply_rqid_payload(DISLMDB_env *env, const uint8_t *data, size_t size,
                               uint64_t index);

/** Pack grant table for meta DBI (owns *out). Empty table → len 8 header only. */
int dislmdb_acl_persist_pack(DISLMDB_env *env, uint8_t **out, size_t *out_len);

/** Replace grant table from packed blob (ignores principal). */
int dislmdb_acl_persist_unpack(DISLMDB_env *env, const uint8_t *data, size_t len);

/** Pack prefix-grant table for meta DBI (owns *out). */
int dislmdb_acl_prefix_persist_pack(DISLMDB_env *env, uint8_t **out, size_t *out_len);

/** Replace prefix-grant table from packed blob. */
int dislmdb_acl_prefix_persist_unpack(DISLMDB_env *env, const uint8_t *data,
                                      size_t len);

/** Pack RBAC role definitions (owns *out). */
int dislmdb_acl_roles_persist_pack(DISLMDB_env *env, uint8_t **out,
                                   size_t *out_len);
int dislmdb_acl_roles_persist_unpack(DISLMDB_env *env, const uint8_t *data,
                                     size_t len);
/** Pack principal→role memberships (owns *out). */
int dislmdb_acl_role_members_persist_pack(DISLMDB_env *env, uint8_t **out,
                                          size_t *out_len);
int dislmdb_acl_role_members_persist_unpack(DISLMDB_env *env,
                                            const uint8_t *data, size_t len);

/** Pack peer→principal delegation table (owns *out). */
int dislmdb_acl_delegates_persist_pack(DISLMDB_env *env, uint8_t **out,
                                       size_t *out_len);
int dislmdb_acl_delegates_persist_unpack(DISLMDB_env *env, const uint8_t *data,
                                         size_t len);

/**
 * Authorize a wire-asserted principal from authenticated @p origin.
 * ACL off / empty principal → success. principal==origin → success.
 * Otherwise requires an ADMIN-granted delegate entry.
 */
int dislmdb_acl_authorize_asserted_principal(DISLMDB_env *env,
                                             const char *origin,
                                             const char *principal);

/** True for reserved internal DBI names (__* / known meta/raft/bytecode). */
bool dislmdb_dbname_is_reserved(const char *name);

/** One op in an atomic forward TXN (FWD_OP_TXN). */
typedef struct DISLMDB_fwd_op {
    uint32_t op; /**< 1=PUT, 2=DEL */
    const char *dbname;
    const void *key;
    size_t key_len;
    const void *val;
    size_t val_len;
} DISLMDB_fwd_op;

/**
 * Forward a multi-op write to one shard owner; applied in a single local txn.
 * All keys must resolve to the same remote owner.
 */
int dislmdb_topo_forward_txn(DISLMDB_env *env, const DISLMDB_fwd_op *ops,
                             size_t nop, uint32_t timeout_ms);

/** @brief Pending op recorded for replication */
typedef struct DISLMDB_pending_op {
    DISLMDB_OP_TYPE type;
    char dbname[64];
    uint8_t *key;
    size_t key_len;
    uint8_t *val;
    size_t val_len;
    unsigned int flags;
    struct DISLMDB_pending_op *next;
} DISLMDB_pending_op;

/** @brief Internal transaction structure */
struct DISLMDB_txn {
    uint32_t magic;              /**< Magic number for validation */
    DISLMDB_env *env;            /**< The environment */
    MDB_txn *mdb_txn;            /**< The underlying LMDB transaction */
    DISLMDB_txn *parent;         /**< Parent transaction for nested transactions */
    DISLMDB_txn *next;           /**< Next transaction in linked list */
    uint32_t flags;              /**< Transaction flags */
    bool is_write_txn;           /**< Whether this is a write transaction */
    bool is_distributed;         /**< Whether this transaction affects distributed state */
    uint64_t start_time;         /**< Time when transaction was started */
    uint32_t operation_count;    /**< Number of operations in this transaction */
    char txn_id[64];             /**< Unique transaction ID */
    DISLMDB_pending_op *pending_ops; /**< Ops to replicate */
    char open_db_names[32][64];  /**< Names for opened DBIs */
    MDB_dbi open_db_handles[32];
    uint32_t open_db_count;
};

#define DISLMDB_META_DBI "__dislmdb_meta__"
#define DISLMDB_OPLOG_MAGIC 0x4F504C47u /* OPLG */
/** SYNC_REQUEST envelope: origin + principal + inner OPLG (ACL-checked at leader). */
#define DISLMDB_SYNC_WRAP_MAGIC 0x32594E53u /* SYN2 */
/**
 * SYN3: SYN2 plus a request id (sender term, session, seq). The leader turns it
 * into an RQID log entry so a re-forwarded write applies at most once.
 */
#define DISLMDB_SYNC_WRAP3_MAGIC 0x33594E53u /* SYN3 */
/** RQID log entry: magic | origin_len | origin | session u64 | seq u64 | OPLG. */
#define DISLMDB_RQID_MAGIC 0x44495152u /* RQID */
/** Replicated dedupe table (FSM state; carried in Raft snapshots). */
#define DISLMDB_RQID_DBI "__fsm_rqid"
/** Per-session window of recently applied seqs below the highest seen. */
#define DISLMDB_RQID_WINDOW 4096u
/** Sessions idle this many Raft indexes are pruned from the dedupe table. */
#define DISLMDB_RQID_SESSION_IDLE 1000000u
#define DISLMDB_SMAP_MAGIC 0x534D4150u  /* SMAP — shard map consensus blob */
#define DISLMDB_TOPO_MAGIC 0x544F504Fu  /* TOPO — peer topology consensus blob */
#define DISLMDB_REPL_MAGIC 0x5245504Cu  /* REPL — length-prefixed replica stream */
#define DISLMDB_LEAV_MAGIC 0x4C454156u  /* LEAV — graceful leave */
#define DISLMDB_DQGM_MAGIC 0x4451474Du  /* DQGM — UDP datagram session envelope */
#define DISLMDB_DGRAM_ENVELOPE_V1_SIZE 16 /* magic+ver+flags+stream+cid */
#define DISLMDB_DGRAM_ENVELOPE_V2_SIZE 24 /* v1 + pkt_num (QUIC-oriented) */
#define DISLMDB_DGRAM_ENVELOPE_V3_SIZE 32 /* v2 + cumulative ack_num */
#define DISLMDB_DGRAM_ENVELOPE_SIZE DISLMDB_DGRAM_ENVELOPE_V3_SIZE
#define DISLMDB_DQGM_VERSION 3
#define DISLMDB_DQGM_FLAG_CID_RESET 0x01u /* sender restarted session (optional) */

int dislmdb_persist_save(DISLMDB_env *env);
int dislmdb_persist_load(DISLMDB_env *env);
int dislmdb_serialize_pending_ops(const DISLMDB_txn *txn, uint8_t **out, size_t *out_len);
int dislmdb_apply_oplog_payload(DISLMDB_env *env, const uint8_t *data, size_t size);
/** Install shard map locally (no consensus propose). */
int dislmdb_shard_map_install(DISLMDB_env *env,
                              const DISLMDB_shard_desc *shards,
                              size_t count);
/** Apply a committed SMAP consensus payload. */
int dislmdb_shard_map_apply_payload(DISLMDB_env *env, const uint8_t *data, size_t size);
/** Encode shard descriptors into an owned SMAP buffer. */
int dislmdb_shard_map_encode(const DISLMDB_shard_desc *shards,
                             size_t count,
                             uint8_t **out,
                             size_t *out_len);
/** Reject txn writes that violate topology_mode / shard ownership. */
int dislmdb_topo_check_txn_writes(const DISLMDB_txn *txn);
/** Apply a committed TOPO consensus payload into the node table. */
int dislmdb_topo_map_apply_payload(DISLMDB_env *env, const uint8_t *data, size_t size);
/**
 * @brief Handle inbound FORWARD / FORWARD_REPLY.
 * @return true if the message was consumed (caller must not treat as consensus).
 */
bool dislmdb_topo_handle_forward_message(DISLMDB_env *env,
                                         const DISLMDB_network_message *message);
void dislmdb_free_pending_ops(DISLMDB_txn *txn);
/** Record a consensus outcome into the env operation-status ring. */
void dislmdb_record_consensus_result(DISLMDB_env *env,
                                     const DISLMDB_op_id *op_id,
                                     DISLMDB_OP_TYPE type,
                                     const DISLMDB_consensus_result *result);
int dislmdb_network_set_auth_key(DISLMDB_env *env, const uint8_t key[32]);
int dislmdb_network_set_encryption(DISLMDB_env *env, bool enable);

/**
 * Pack bytecode for durable storage:
 * [u32 options][optional sha256 of plaintext][u32 raw_len if COMPRESS][payload].
 * COMPRESS uses zlib. Owns *out on success.
 */
int dislmdb_bytecode_pack(unsigned int options,
                          const uint8_t *src,
                          size_t src_len,
                          uint8_t **out,
                          size_t *out_len);

/**
 * Unpack durable bytecode. When VERIFY is set, checks SHA-256 of plaintext.
 * When COMPRESS is set, *data_out is malloc'd (caller frees); otherwise it
 * points into @p stored. @p owned_out may be NULL if COMPRESS is impossible.
 */
int dislmdb_bytecode_unpack(const uint8_t *stored,
                            size_t stored_len,
                            unsigned int *options_out,
                            const uint8_t **data_out,
                            size_t *data_len_out,
                            bool *owned_out);

/**
 * @brief Log a message to the environment's log
 * 
 * @param env The environment
 * @param level Log level
 * @param module Module name
 * @param format Format string
 * @param ... Format arguments
 */
void dislmdb_log(DISLMDB_env *env, DISLMDB_LOG_LEVEL level, 
                const char *module, const char *format, ...);

/**
 * @brief Set the last error message and code
 * 
 * @param env The environment
 * @param code Error code
 * @param format Format string
 * @param ... Format arguments
 */
void dislmdb_set_error(DISLMDB_env *env, int code, 
                      const char *format, ...);

/**
 * @brief Get the current time in milliseconds
 * 
 * @return Current time in milliseconds
 */
uint64_t dislmdb_get_time_ms(void);

/**
 * @brief Generate a unique node ID
 * 
 * @param node_id Buffer to store the node ID (must be at least 64 bytes)
 * @return 0 on success, non-zero on error
 */
int dislmdb_generate_node_id(char *node_id);

/**
 * @brief Calculate SHA-256 digest of data
 * 
 * @param data Input data
 * @param size Size of input data
 * @param digest Output digest (must be at least 32 bytes)
 * @return 0 on success, non-zero on error
 */

/**
 * @brief Add a node to the environment's node list
 * 
 * @param env The environment
 * @param node_addr Node address information
 * @return 0 on success, non-zero on error
 */
int dislmdb_add_node_internal(DISLMDB_env *env, 
                             const DISLMDB_node_addr *node_addr);

/**
 * @brief Update the state of a node
 * 
 * @param env The environment
 * @param node_id ID of the node
 * @param state New state
 * @return 0 on success, non-zero on error
 */
int dislmdb_update_node_state(DISLMDB_env *env, 
                             const char *node_id,
                             DISLMDB_NODE_STATE state);

/**
 * @brief Find a node by its ID
 * 
 * @param env The environment
 * @param node_id ID of the node
 * @param index Output: Index of the node in the nodes array
 * @return 0 on success, non-zero on error
 */
int dislmdb_find_node(DISLMDB_env *env, 
                     const char *node_id,
                     uint32_t *index);

/**
 * @brief Add an entry to the operation log
 * 
 * @param env The environment
 * @param entry The operation log entry to add
 * @return 0 on success, non-zero on error
 */
int dislmdb_add_operation_log_entry(DISLMDB_env *env,
                                   const DISLMDB_operation_log_entry *entry);

/**
 * @brief Find an operation log entry by operation ID
 * 
 * @param env The environment
 * @param op_id Operation ID to find
 * @param entry Output: The found operation log entry
 * @return 0 on success, non-zero on error
 */
int dislmdb_find_operation_log_entry(DISLMDB_env *env,
                                    const DISLMDB_op_id *op_id,
                                    DISLMDB_operation_log_entry *entry);

#endif /* DISLMDB_INTERNAL_H */
