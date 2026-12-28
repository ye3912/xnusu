#include "provider.h"
#include "gates.h"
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

static void wipe_deny(void *p, size_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--)
        *b++ = 0;
}

bool xn_provider_acquire(xn_handoff *out) {
    if (out) {
        memset(out, 0, sizeof(*out));
        out->listener_fd = -1;
    }
    return false;
}

bool xn_provider_domain_current(uint64_t expected_gen, bool *media_changed,
                                bool *authority_lost) {
    (void)expected_gen;
    if (media_changed)
        *media_changed = false;
    if (authority_lost)
        *authority_lost = true;
    return false;
}

bool xn_provider_check_peer(int client_fd, const uint8_t token[32],
                            size_t token_len, xn_peer_evidence *out) {
    (void)client_fd;
    (void)token;
    (void)token_len;
    if (out)
        wipe_deny(out, sizeof(*out));
    return false;
}

watch_result xn_provider_verify_pid(pid_t pid, uint64_t version, void *ctx) {
    (void)pid;
    (void)version;
    (void)ctx;
    return WATCH_DENIED;
}
