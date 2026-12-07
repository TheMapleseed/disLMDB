/**
 * @file test_raft_leader_kill.c
 * @brief Raft 3-node: ALWAYS kill the elected leader and trace recovery.
 *
 * test_raft_fault only kills the leader when the first election happens to
 * pick raft-c, so a leader-kill defect shows up as an intermittent failure.
 * This test removes the dice: it kills whichever node is leader, then polls
 * both survivors every POLL_MS and attempts a write on each at every step, so
 * the timeline shows what survivors report, when writes start to succeed and
 * how a write behaves while the leader view is stale.
 *
 * Pass criteria (product behaviour, not test timing):
 *   - a survivor reports a leader other than the killed node,
 *   - a write through every survivor then succeeds, and
 *   - the value replicates to both survivors.
 */
#include "../harness/test_harness.h"
#include "it_cluster.h"

#include <stdio.h>
#include <string.h>

#define PORT_A 30690
#define PORT_B 30691
#define PORT_C 30692
#define POLL_MS 25
#define RECOVER_MS 20000

static const char *const NAMES[3] = {"raft-a", "raft-b", "raft-c"};

static int index_of(const char *name)
{
    for (int i = 0; i < 3; i++) {
        if (strcmp(NAMES[i], name) == 0) {
            return i;
        }
    }
    return -1;
}

int main(void)
{
    test_ctx_t ctx;
    test_begin(&ctx, "integration/raft_leader_kill");

    const char *dirs[3] = {"./it_lk_a", "./it_lk_b", "./it_lk_c"};
    for (int i = 0; i < 3; i++) {
        it_rm_rf(dirs[i]);
        it_mkdir(dirs[i]);
    }

    uint8_t key[32];
    memset(key, 0x4c, sizeof(key));
    const uint16_t ports[3] = {PORT_A, PORT_B, PORT_C};

    DISLMDB_node_addr peers[3][2];
    for (int i = 0; i < 3; i++) {
        int n = 0;
        for (int j = 0; j < 3; j++) {
            if (j != i) {
                it_peer(&peers[i][n++], NAMES[j], ports[j]);
            }
        }
    }

    char seed[64];
    snprintf(seed, sizeof(seed), "127.0.0.1:%u", (unsigned)PORT_A);

    DISLMDB_env *envs[3] = {NULL, NULL, NULL};
    for (int i = 0; i < 3; i++) {
        it_raft_opts o = it_raft_opts_default();
        o.path = dirs[i];
        o.name = NAMES[i];
        o.port = ports[i];
        o.cluster_key = key;
        o.peers = peers[i];
        o.npeers = 2;
        o.seed = (i == 0) ? NULL : seed;
        o.transport = DISLMDB_TRANSPORT_TCP;
        char label[16];
        snprintf(label, sizeof(label), "open_%d", i);
        EXPECT_EQ_INT(&ctx, label, it_open_raft(&envs[i], &o), 0);
    }
    it_mesh_warmup(envs, 3, 20);

    char leader[64] = {0};
    EXPECT_EQ_INT(&ctx, "elect", it_wait_leader(envs, 3, leader, sizeof(leader), 12000), 0);
    int li = index_of(leader);
    EXPECT_TRUE(&ctx, "leader_known", li >= 0);
    if (li < 0) {
        li = 0;
    }
    EXPECT_EQ_INT(&ctx, "put_before_kill", it_put_kv(envs[li], "k1", "v1"), 0);
    for (int i = 0; i < 3; i++) {
        if (i != li) {
            EXPECT_EQ_INT(&ctx, "see_k1", it_wait_val(envs[i], "k1", "v1", 10000), 0);
        }
    }

    printf("  [trace] killing leader %s\n", NAMES[li]);
    uint64_t t0 = it_mono_ms();
    dislmdb_env_close(envs[li]);
    envs[li] = NULL;

    /* Timeline: what each survivor reports, and what a write does, each step. */
    int stale_polls = 0;
    int put_fail_while_stale = 0;
    int put_ok_while_stale = 0;
    int recovered = 0;
    char new_leader[64] = {0};
    uint64_t t_new_leader = 0, t_first_ok = 0;
    char last_line[256] = {0};
    int seq = 0;

    while (it_mono_ms() - t0 < RECOVER_MS) {
        char reported[3][64];
        memset(reported, 0, sizeof(reported));
        bool any_new = false;
        bool any_stale = false;
        for (int i = 0; i < 3; i++) {
            if (!envs[i]) {
                continue;
            }
            (void)dislmdb_get_leader(envs[i], reported[i], sizeof(reported[i]));
            if (reported[i][0] != '\0') {
                if (strcmp(reported[i], NAMES[li]) == 0) {
                    any_stale = true;
                } else {
                    any_new = true;
                    strncpy(new_leader, reported[i], sizeof(new_leader) - 1);
                }
            }
        }
        if (any_new && t_new_leader == 0) {
            t_new_leader = it_mono_ms() - t0;
        }
        if (any_stale) {
            stale_polls++;
        }

        /* Attempt one write on each survivor at this instant. */
        int rcs[3] = {-99, -99, -99};
        for (int i = 0; i < 3; i++) {
            if (!envs[i]) {
                continue;
            }
            char k[24];
            snprintf(k, sizeof(k), "p%d", seq++);
            rcs[i] = it_put_kv(envs[i], k, "x");
            if (rcs[i] == 0 && t_first_ok == 0) {
                t_first_ok = it_mono_ms() - t0;
            }
            if (any_stale && !any_new) {
                if (rcs[i] == 0) {
                    put_ok_while_stale++;
                } else {
                    put_fail_while_stale++;
                }
            }
        }

        char line[256];
        snprintf(line, sizeof(line), "leader_view[a=%s b=%s c=%s] put_rc[a=%d b=%d c=%d]",
                 reported[0][0] ? reported[0] : "-", reported[1][0] ? reported[1] : "-",
                 reported[2][0] ? reported[2] : "-", rcs[0], rcs[1], rcs[2]);
        if (strcmp(line, last_line) != 0) {
            printf("  [trace] t=%5llums %s\n", (unsigned long long)(it_mono_ms() - t0), line);
            snprintf(last_line, sizeof(last_line), "%s", line);
        }

        bool all_ok = true;
        for (int i = 0; i < 3; i++) {
            if (envs[i] && rcs[i] != 0) {
                all_ok = false;
            }
        }
        if (all_ok && any_new) {
            recovered = 1;
            break;
        }
        usleep(POLL_MS * 1000);
    }

    printf("  [trace] new_leader=%s seen_at=%llums first_ok_put_at=%llums stale_polls=%d "
           "put_fail_while_stale=%d put_ok_while_stale=%d\n",
           new_leader[0] ? new_leader : "-", (unsigned long long)t_new_leader,
           (unsigned long long)t_first_ok, stale_polls, put_fail_while_stale,
           put_ok_while_stale);

    EXPECT_TRUE(&ctx, "survivor_elects_new_leader", new_leader[0] != '\0');
    EXPECT_TRUE(&ctx, "writes_recover_on_all_survivors", recovered == 1);
    if (recovered) {
        for (int i = 0; i < 3; i++) {
            if (envs[i]) {
                EXPECT_EQ_INT(&ctx, "replicated_k1", it_wait_val(envs[i], "k1", "v1", 10000), 0);
            }
        }
    }

    for (int i = 2; i >= 0; i--) {
        if (envs[i]) {
            dislmdb_env_close(envs[i]);
        }
    }
    for (int i = 0; i < 3; i++) {
        it_rm_rf(dirs[i]);
    }
    return test_end(&ctx);
}
