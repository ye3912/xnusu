#pragma once
#include "snapshot.h"
#include "watch.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct {
    bool valid;
    uint8_t build_digest[32];
    uint8_t boot_uuid[16];
    uint64_t epoch;
    uint64_t instance;
    uint64_t service_id;
    uint64_t endpoint_id;
    uint64_t provider_gen;
} xn_domain_evidence;

typedef struct {
    int listener_fd;
    size_t fd_count;
    bool exclusive_owner;
    bool alias_free;
    xn_domain_evidence domain;
    bool require_watch_hub;
    const xn_snapshot_input *snapshot;
} xn_handoff;

typedef struct {
    bool valid;
    uint64_t endpoint_id;
    uint64_t service_id;
    uint64_t role_id;
    uint8_t expected_token[32];
    bool has_token;
    pid_t peer_pid;
    uint64_t peer_pidversion;
} xn_peer_evidence;

// Platform read-only provider unit (swapped at link time between Target A and B-service).
bool xn_provider_acquire(xn_handoff *out);
bool xn_provider_domain_current(uint64_t expected_gen, bool *media_changed,
                                bool *authority_lost);
bool xn_provider_check_peer(int client_fd, const uint8_t token[32],
                            size_t token_len, xn_peer_evidence *out);
watch_result xn_provider_verify_pid(pid_t pid, uint64_t version, void *ctx);
