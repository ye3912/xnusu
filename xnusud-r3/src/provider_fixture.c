#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "provider.h"
#include "gates.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(XU_ENABLE_CSOPS_AUDITTOKEN == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_XPC_CONNECTION_GET_AUDIT_TOKEN == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_XPC_CONNECTION_CREATE_MACH_SERVICE == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_LAUNCH_ACTIVATE_SOCKET == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_AUDIT_TOKEN_TO_PID == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_AUDIT_TOKEN_TO_PIDVERSION == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_AUDIT_TOKEN_TO_AUID == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_AUDIT_TOKEN_TO_EUID == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_AUDIT_TOKEN_TO_ASID == 0, "capability must remain disabled");
_Static_assert(XU_ENABLE_BSM == 0, "BSM must remain disabled");

// Linked ONLY into B-service (macOS multi-process fixture). Never linked into Target A.
static uint64_t g_fixture_gen = 1u;
static pid_t g_fixture_watch_pid = 0;
static uint64_t g_fixture_watch_ver = 0;

static bool parse_pos_long(const char *s, long *out) {
    if (!s || !*s)
        return false;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 0)
        return false;
    *out = v;
    return true;
}

bool xn_provider_acquire(xn_handoff *out) {
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    out->listener_fd = -1;

    long fd_val = -1;
    if (!parse_pos_long(getenv("XNUSU_FIXTURE_FD"), &fd_val) || fd_val < 3 ||
        fd_val > 65535)
        return false;

    out->listener_fd = (int)fd_val;
    out->fd_count = 1u;
    out->exclusive_owner = true;
    out->alias_free = true;

    out->domain.valid = true;
    memset(out->domain.build_digest, 0xA5, sizeof(out->domain.build_digest));
    memset(out->domain.boot_uuid, 0x5A, sizeof(out->domain.boot_uuid));
    out->domain.epoch = 410u;
    out->domain.instance = 1u;
    out->domain.service_id = 1u;
    out->domain.endpoint_id = 1u;
    out->domain.provider_gen = g_fixture_gen;

    long watch_pid = 0;
    if (parse_pos_long(getenv("XNUSU_FIXTURE_WATCH_PID"), &watch_pid)) {
        g_fixture_watch_pid = (pid_t)watch_pid;
        g_fixture_watch_ver = 1u;
        out->require_watch_hub = true;
    } else {
        g_fixture_watch_pid = 0;
        g_fixture_watch_ver = 0;
        out->require_watch_hub = false;
    }
    out->snapshot = NULL;
    return true;
}

bool xn_provider_domain_current(uint64_t expected_gen, bool *media_changed,
                                bool *authority_lost) {
    if (media_changed)
        *media_changed = false;
    if (authority_lost)
        *authority_lost = (expected_gen != g_fixture_gen);
    return expected_gen == g_fixture_gen;
}

bool xn_provider_check_peer(int client_fd, const uint8_t token[32],
                            size_t token_len, xn_peer_evidence *out) {
    (void)client_fd;
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!token || token_len != 32u)
        return false;
    bool all_zero = true;
    for (size_t i = 0; i < 32u; i++) {
        if (token[i] != 0)
            all_zero = false;
    }
    if (all_zero)
        return false;
    out->valid = true;
    out->endpoint_id = 1u;
    out->service_id = 1u;
    out->role_id = 1u;
    memcpy(out->expected_token, token, 32u);
    out->has_token = true;
    out->peer_pid = g_fixture_watch_pid;
    out->peer_pidversion = g_fixture_watch_ver;
    return true;
}

watch_result xn_provider_verify_pid(pid_t pid, uint64_t version, void *ctx) {
    (void)ctx;
    if (pid <= 0 || !version || pid != g_fixture_watch_pid ||
        version != g_fixture_watch_ver)
        return WATCH_DENIED;
    if (kill(pid, 0) == 0)
        return WATCH_ALIVE;
    if (errno == ESRCH)
        return WATCH_GONE;
    if (errno == EPERM)
        return WATCH_DENIED;
    return WATCH_TRANSIENT;
}
