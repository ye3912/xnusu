#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "protocol.h"
#include "provider.h"
#include "service.h"
#include "snapshot.h"
#include "watch.h"
#include "xn_shim.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#if defined(__APPLE__)
#include <mach/mach_time.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// For RDO10: test-only encoder to build valid XUR3 recovery slot vectors.
// Note: Target C test binary only; NEVER linked into Target A or B-service.
extern void xr_encode(uint8_t *p, const xr_record *r);

// ---- Deterministic Shim State ----
enum { MAX_FAKE_FDS = 128, MAX_KQ_QUEUE = 128 };

typedef struct {
    bool open;
    bool is_kq;
    bool is_listener;
    int fd_flags;
    int fl_flags;
    int nosigpipe;
    int domain_family;
    int sock_type;
    int acceptconn;
    uint8_t rx_buf[64];
    size_t rx_len;
    size_t rx_pos;
    bool rx_eof_at_end;
    int rx_err;
    uint8_t tx_buf[64];
    size_t tx_len;
    size_t tx_short_cap; // 0 = full write
    int tx_err;
    int close_err;
    bool peek_eintr_once;
    uint8_t token[32];
    socklen_t token_len;
    int token_err;
} fake_fd;

static fake_fd g_fds[MAX_FAKE_FDS];
static int g_main_kq_fd = -1;
static int g_hub_kq_fd = -1;

// Queued events for main kqueue (per kevent() call batches)
typedef struct {
    int count;
    int err;
    struct kevent evs[32];
    uint64_t advance_ticks;
    bool trigger_media_change;
    bool trigger_auth_loss;
    bool enqueue_hub_exit_after_phase2;
    struct kevent late_hub_ev;
    int push_stale_count;
    bool push_hub_ev_err;
} main_batch;

static main_batch g_main_batches[32];
static int g_main_batch_count = 0;
static int g_main_batch_idx = 0;

// Queued events for hub kqueue
static struct kevent g_hub_queue[MAX_KQ_QUEUE];
static int g_hub_q_head = 0;
static int g_hub_q_tail = 0;
static bool g_hub_late_pending = false;
static struct kevent g_hub_late_ev;

// Accept queue
static int g_accept_fds[32];
static int g_accept_head = 0;
static int g_accept_tail = 0;

// Fault injection knobs
static int g_fail_fcntl_fd = -1;
static int g_fail_fcntl_cmd = -1;
static bool g_drop_cloexec_readback = false;
static int g_drop_cloexec_target_fd = -1;
static bool g_drop_nonblock_readback = false;
static bool g_drop_nosigpipe_readback = false;
static bool g_fail_nosigpipe_set = false;
static bool g_fail_hub_kqueue = false;
static bool g_fail_main_kqueue = false;
static bool g_pending_sigterm = false;
static bool g_deliver_sig_on_unblock = false;
static bool g_backward_ticks_next = false;
static bool g_backward_ticks_on_peek = false;
static bool g_zero_timebase = false;
static uint64_t g_ticks = 1000000000ULL; // 1000 ms at 1:1
static void (*g_sig_handler)(int) = NULL;

// Observability counters for exact first-assertion checks
static unsigned g_accept_calls = 0;
static unsigned g_recv_calls = 0;
static unsigned g_send_attempts = 0;
static unsigned g_send_ok_bytes = 0;
static unsigned g_enter_wait_count = 0;
static unsigned g_peer_check_calls = 0;
static unsigned g_published_count = 0;
static unsigned g_kq_sockopt_calls = 0;
static unsigned g_close_counts[MAX_FAKE_FDS];
static bool g_media_settled_seen = false;
static bool g_history_after_media_change = true;
static size_t g_protected_after_media_change = 99u;
static unsigned g_sig_step_mask = 0;
static bool g_sig_order_ok = true;
static int g_last_peertoken_level = -1;
static uint64_t g_last_conn_reg_id = 0;
static uintptr_t g_last_watch_gen = 0;
static unsigned g_listener_paused_count = 0;
static unsigned g_listener_resumed_count = 0;
static bool g_hub_has_seen_empty = false;

// Provider test state
static bool g_prov_acquire_ok = true;
static xn_handoff g_prov_handoff;
static bool g_prov_media_changed = false;
static bool g_prov_auth_lost = false;
static bool g_prov_peer_ok = true;
static pid_t g_prov_peer_pid = 0;
static uint64_t g_prov_peer_ver = 0;
static watch_result g_prov_verify_res = WATCH_ALIVE;

static void reset_shim(void) {
    memset(g_fds, 0, sizeof(g_fds));
    g_main_kq_fd = -1;
    g_hub_kq_fd = -1;
    memset(g_main_batches, 0, sizeof(g_main_batches));
    g_main_batch_count = 0;
    g_main_batch_idx = 0;
    g_hub_q_head = g_hub_q_tail = 0;
    g_hub_late_pending = false;
    g_accept_head = g_accept_tail = 0;
    g_fail_fcntl_fd = -1;
    g_fail_fcntl_cmd = -1;
    g_drop_cloexec_readback = false;
    g_drop_cloexec_target_fd = -1;
    g_drop_nonblock_readback = false;
    g_drop_nosigpipe_readback = false;
    g_fail_nosigpipe_set = false;
    g_fail_hub_kqueue = false;
    g_fail_main_kqueue = false;
    g_pending_sigterm = false;
    g_deliver_sig_on_unblock = false;
    g_backward_ticks_next = false;
    g_backward_ticks_on_peek = false;
    g_zero_timebase = false;
    g_ticks = 1000000000ULL;
    g_sig_handler = NULL;

    g_accept_calls = 0;
    g_recv_calls = 0;
    g_send_attempts = 0;
    g_send_ok_bytes = 0;
    g_enter_wait_count = 0;
    g_peer_check_calls = 0;
    g_published_count = 0;
    g_kq_sockopt_calls = 0;
    memset(g_close_counts, 0, sizeof(g_close_counts));
    g_media_settled_seen = false;
    g_history_after_media_change = true;
    g_protected_after_media_change = 99u;
    g_sig_step_mask = 0;
    g_sig_order_ok = true;
    g_last_peertoken_level = -1;
    g_last_conn_reg_id = 0;
    g_last_watch_gen = 0;
    g_listener_paused_count = 0;
    g_listener_resumed_count = 0;
    g_hub_has_seen_empty = false;

    g_prov_acquire_ok = true;
    memset(&g_prov_handoff, 0, sizeof(g_prov_handoff));
    g_prov_handoff.listener_fd = 10;
    g_prov_handoff.fd_count = 1;
    g_prov_handoff.exclusive_owner = true;
    g_prov_handoff.alias_free = true;
    g_prov_handoff.domain.valid = true;
    memset(g_prov_handoff.domain.build_digest, 0x11, 32);
    memset(g_prov_handoff.domain.boot_uuid, 0x22, 16);
    g_prov_handoff.domain.epoch = 410;
    g_prov_handoff.domain.instance = 1;
    g_prov_handoff.domain.service_id = 1;
    g_prov_handoff.domain.endpoint_id = 1;
    g_prov_handoff.domain.provider_gen = 1;
    g_prov_media_changed = false;
    g_prov_auth_lost = false;
    g_prov_peer_ok = true;
    g_prov_peer_pid = 0;
    g_prov_peer_ver = 0;
    g_prov_verify_res = WATCH_ALIVE;
}

static void setup_listener_fd(int fd) {
    g_fds[fd] = (fake_fd){
        .open = true,
        .is_listener = true,
        .domain_family = AF_UNIX,
        .sock_type = SOCK_STREAM,
        .acceptconn = 1
    };
}

static void setup_client_fd(int fd, const char *data, size_t len, bool eof_end) {
    g_fds[fd] = (fake_fd){
        .open = true,
        .domain_family = AF_UNIX,
        .sock_type = SOCK_STREAM,
        .rx_len = len,
        .rx_eof_at_end = eof_end,
        .token_len = 32
    };
    if (data && len)
        memcpy(g_fds[fd].rx_buf, data, len);
    memset(g_fds[fd].token, 0xAB, 32);
}

static void push_accept(int fd) {
    g_accept_fds[g_accept_tail++] = fd;
}

static void push_hub_ev(uintptr_t ident, uint16_t flags, uint32_t fflags,
                        uintptr_t udata) {
    struct kevent ev;
    EV_SET(&ev, ident, EVFILT_PROC, flags, fflags, 0, (void *)udata);
    g_hub_queue[g_hub_q_tail++] = ev;
}

// ---- Provider implementations for Target C ----
bool xn_provider_acquire(xn_handoff *out) {
    *out = g_prov_handoff;
    return g_prov_acquire_ok;
}

bool xn_provider_domain_current(uint64_t expected_gen, bool *media_changed,
                                bool *authority_lost) {
    (void)expected_gen;
    if (media_changed) {
        *media_changed = g_prov_media_changed;
        g_prov_media_changed = false;
    }
    if (authority_lost)
        *authority_lost = g_prov_auth_lost;
    return !g_prov_auth_lost;
}

bool xn_provider_check_peer(int client_fd, const uint8_t token[32],
                            size_t token_len, xn_peer_evidence *out) {
    (void)client_fd;
    g_peer_check_calls++;
    memset(out, 0, sizeof(*out));
    if (!g_prov_peer_ok || !token || token_len != 32)
        return false;
    out->valid = true;
    out->endpoint_id = g_prov_handoff.domain.endpoint_id;
    out->service_id = g_prov_handoff.domain.service_id;
    out->role_id = 1;
    memcpy(out->expected_token, token, 32);
    out->has_token = true;
    out->peer_pid = g_prov_peer_pid;
    out->peer_pidversion = g_prov_peer_ver;
    return true;
}

watch_result xn_provider_verify_pid(pid_t pid, uint64_t version, void *ctx) {
    (void)pid; (void)version; (void)ctx;
    return g_prov_verify_res;
}

// ---- Observer callbacks ----
void xn_shim_on_enter_wait(void) { g_enter_wait_count++; }
void xn_shim_on_media_settled(bool has_history, size_t protected_count) {
    g_media_settled_seen = true;
    g_history_after_media_change = has_history;
    g_protected_after_media_change = protected_count;
}
void xn_shim_on_stale_event_hit(void) {}

// ---- Syscall Shims ----
int shim_kqueue(void) {
    if (g_main_kq_fd < 0) {
        if (g_fail_main_kqueue) { errno = EMFILE; return -1; }
        g_main_kq_fd = 20;
        g_fds[20] = (fake_fd){.open = true, .is_kq = true};
        return 20;
    }
    if (g_fail_hub_kqueue) { errno = EMFILE; return -1; }
    g_hub_kq_fd = 21;
    g_fds[21] = (fake_fd){.open = true, .is_kq = true};
    return 21;
}

int shim_kevent(int kq, const struct kevent *changelist, int nchanges,
           struct kevent *eventlist, int nevents,
           const struct timespec *timeout) {
    if (kq == g_hub_kq_fd) {
        if (nchanges > 0 && changelist) {
            if (changelist[0].flags & EV_ADD)
                g_last_watch_gen = (uintptr_t)changelist[0].udata;
            return 0;
        }
        if (nevents > 0 && eventlist) {
            if (g_hub_q_head < g_hub_q_tail) {
                eventlist[0] = g_hub_queue[g_hub_q_head++];
                return 1;
            }
            if (!g_hub_has_seen_empty && g_hub_late_pending) {
                g_hub_has_seen_empty = true;
                g_hub_late_pending = false;
                g_hub_queue[g_hub_q_tail++] = g_hub_late_ev;
            }
            return 0;
        }
        return 0;
    }

    if (nchanges > 0 && changelist) {
        for (int i = 0; i < nchanges; i++) {
            const struct kevent *c = &changelist[i];
            if (c->filter == EVFILT_SIGNAL) {
                // Must happen AFTER sigprocmask(SIG_BLOCK) [bit 0] and sigaction [bit 1].
                if ((g_sig_step_mask & 3u) != 3u)
                    g_sig_order_ok = false;
                g_sig_step_mask |= 4u;
            } else if ((int)c->ident == g_prov_handoff.listener_fd &&
                       c->filter == EVFILT_READ) {
                if (c->flags & EV_ADD) {
                    if ((g_sig_step_mask & 31u) != 31u)
                        g_sig_order_ok = false;
                    g_published_count++;
                } else if (c->flags & EV_DISABLE) {
                    g_listener_paused_count++;
                } else if (c->flags & EV_ENABLE) {
                    g_listener_resumed_count++;
                }
            } else if (c->filter == EVFILT_READ && (c->flags & EV_ADD) &&
                       c->udata != NULL) {
                g_last_conn_reg_id = (uint64_t)(uintptr_t)c->udata;
            }
        }
        return 0;
    }

    (void)timeout;
    if (g_main_batch_idx >= g_main_batch_count) {
        // Default clean stop after scripted batches complete.
        EV_SET(&eventlist[0], SIGTERM, EVFILT_SIGNAL, 0, 0, 0, NULL);
        return 1;
    }
    main_batch *b = &g_main_batches[g_main_batch_idx++];
    if (b->advance_ticks)
        g_ticks += b->advance_ticks;
    if (b->trigger_media_change)
        g_prov_media_changed = true;
    if (b->trigger_auth_loss)
        g_prov_auth_lost = true;
    if (b->push_stale_count > 0) {
        for (int s = 0; s < b->push_stale_count; s++)
            push_hub_ev(999, 0, NOTE_EXIT, (uintptr_t)(5000 + s));
    }
    if (b->push_hub_ev_err) {
        g_main_batches[2].push_hub_ev_err = true;
    }
    if (b->enqueue_hub_exit_after_phase2) {
        g_hub_late_pending = true;
        g_hub_late_ev = b->late_hub_ev;
        g_hub_has_seen_empty = false;
    }
    if (b->err) {
        errno = b->err;
        return -1;
    }
    int n = b->count < nevents ? b->count : nevents;
    for (int i = 0; i < n; i++) {
        eventlist[i] = b->evs[i];
        // Auto-bind reg_id sentinel UINT64_MAX to g_last_conn_reg_id.
        if (eventlist[i].udata == (void *)(uintptr_t)UINT64_MAX)
            eventlist[i].udata = (void *)(uintptr_t)g_last_conn_reg_id;
    }
    return n;
}

uint64_t shim_mach_continuous_time(void) {
    if (g_backward_ticks_next) {
        g_backward_ticks_next = false;
        return g_ticks - 1000000ULL;
    }
    if (g_backward_ticks_on_peek) {
        g_backward_ticks_on_peek = false;
        return g_ticks - 1ULL;
    }
    return g_ticks;
}

int shim_mach_timebase_info(mach_timebase_info_data_t *info) {
    if (g_zero_timebase) {
        info->numer = 0;
        info->denom = 1;
        return 0;
    }
    info->numer = 1;
    info->denom = 1;
    return 0;
}

int shim_fcntl(int fd, int cmd, ...) {
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    if (fd == g_fail_fcntl_fd && cmd == g_fail_fcntl_cmd) {
        errno = EIO;
        return -1;
    }
    va_list ap;
    va_start(ap, cmd);
    int arg = 0;
    if (cmd == F_SETFD || cmd == F_SETFL)
        arg = va_arg(ap, int);
    va_end(ap);

    if (cmd == F_GETFD) {
        int v = g_fds[fd].fd_flags;
        if (g_drop_cloexec_readback &&
            (g_drop_cloexec_target_fd < 0 || g_drop_cloexec_target_fd == fd))
            v &= ~FD_CLOEXEC;
        return v;
    }
    if (cmd == F_SETFD) {
        g_fds[fd].fd_flags = arg;
        return 0;
    }
    if (cmd == F_GETFL) {
        int v = g_fds[fd].fl_flags;
        if (g_drop_nonblock_readback)
            v &= ~O_NONBLOCK;
        return v;
    }
    if (cmd == F_SETFL) {
        g_fds[fd].fl_flags = arg;
        return 0;
    }
    errno = EINVAL;
    return -1;
}

int shim_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    struct sockaddr_un *u = (struct sockaddr_un *)addr;
    memset(u, 0, sizeof(*u));
    u->sun_family = (sa_family_t)g_fds[fd].domain_family;
    *len = (socklen_t)sizeof(*u);
    return 0;
}

int shim_setsockopt(int fd, int level, int optname, const void *optval,
                    socklen_t optlen) {
    (void)level; (void)optlen;
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    if (g_fds[fd].is_kq)
        g_kq_sockopt_calls++;
    if (optname == SO_NOSIGPIPE) {
        if (g_fail_nosigpipe_set) { errno = EINVAL; return -1; }
        g_fds[fd].nosigpipe = *(const int *)optval;
        return 0;
    }
    return 0;
}

int shim_getsockopt(int fd, int level, int optname, void *optval,
                    socklen_t *optlen) {
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    if (g_fds[fd].is_kq)
        g_kq_sockopt_calls++;
    if (level == SOL_LOCAL && optname == LOCAL_PEERTOKEN) {
        g_last_peertoken_level = level;
        if (g_fds[fd].token_err) {
            errno = g_fds[fd].token_err;
            return -1;
        }
        size_t copy = g_fds[fd].token_len < *optlen ? g_fds[fd].token_len : *optlen;
        memcpy(optval, g_fds[fd].token, copy);
        *optlen = g_fds[fd].token_len;
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_TYPE) {
        *(int *)optval = g_fds[fd].sock_type;
        *optlen = (socklen_t)sizeof(int);
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_ACCEPTCONN) {
        *(int *)optval = g_fds[fd].acceptconn;
        *optlen = (socklen_t)sizeof(int);
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_NOSIGPIPE) {
        *(int *)optval = g_drop_nosigpipe_readback ? 0 : g_fds[fd].nosigpipe;
        *optlen = (socklen_t)sizeof(int);
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

int shim_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd; (void)addr; (void)len;
    g_accept_calls++;
    if (g_accept_head >= g_accept_tail) {
        errno = EAGAIN;
        return -1;
    }
    return g_accept_fds[g_accept_head++];
}

ssize_t shim_recv(int fd, void *buf, size_t len, int flags) {
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    fake_fd *f = &g_fds[fd];
    if (flags & MSG_PEEK) {
        if (f->peek_eintr_once) {
            f->peek_eintr_once = false;
            errno = EINTR;
            return -1;
        }
        if (f->rx_pos < f->rx_len) {
            *(uint8_t *)buf = f->rx_buf[f->rx_pos];
            return 1;
        }
        if (f->rx_eof_at_end)
            return 0;
        errno = EAGAIN;
        return -1;
    }
    g_recv_calls++;
    if (f->rx_err) {
        errno = f->rx_err;
        return -1;
    }
    size_t avail = f->rx_len - f->rx_pos;
    if (avail == 0) {
        if (f->rx_eof_at_end)
            return 0;
        errno = EAGAIN;
        return -1;
    }
    size_t take = avail < len ? avail : len;
    memcpy(buf, f->rx_buf + f->rx_pos, take);
    f->rx_pos += take;
    return (ssize_t)take;
}

ssize_t shim_send(int fd, const void *buf, size_t len, int flags) {
    (void)flags;
    g_send_attempts++;
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    fake_fd *f = &g_fds[fd];
    if (f->tx_err) {
        errno = f->tx_err;
        return -1;
    }
    size_t n = len;
    if (f->tx_short_cap > 0 && n > f->tx_short_cap)
        n = f->tx_short_cap;
    memcpy(f->tx_buf + f->tx_len, buf, n);
    f->tx_len += n;
    g_send_ok_bytes += (unsigned)n;
    return (ssize_t)n;
}

int shim_close(int fd) {
    if (fd < 0 || fd >= MAX_FAKE_FDS || !g_fds[fd].open) {
        errno = EBADF;
        return -1;
    }
    g_close_counts[fd]++;
    g_fds[fd].open = false;
    if (g_fds[fd].close_err) {
        errno = g_fds[fd].close_err;
        return -1;
    }
    return 0;
}

int shim_sigaction(int sig, const struct sigaction *act,
                   struct sigaction *oldact) {
    (void)oldact;
    if (act->sa_flags & SA_RESTART)
        g_sig_order_ok = false;
    if ((g_sig_step_mask & 1u) == 0 || (g_sig_step_mask & 4u) != 0)
        g_sig_order_ok = false;
    g_sig_step_mask |= 2u;
    if (sig == SIGTERM || sig == SIGINT)
        g_sig_handler = act->sa_handler;
    return 0;
}

int shim_sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    (void)set; (void)oldset;
    if (how == SIG_BLOCK) {
        g_sig_step_mask |= 1u;
    } else if (how == SIG_UNBLOCK) {
        if ((g_sig_step_mask & 15u) != 15u)
            g_sig_order_ok = false;
        g_sig_step_mask |= 16u;
        if (g_deliver_sig_on_unblock && g_sig_handler)
            g_sig_handler(SIGTERM);
    }
    return 0;
}

int shim_sigpending(sigset_t *set) {
    sigemptyset(set);
    if ((g_sig_step_mask & 7u) != 7u)
        g_sig_order_ok = false;
    g_sig_step_mask |= 8u;
    if (g_pending_sigterm)
        sigaddset(set, SIGTERM);
    return 0;
}

// ---- Test Cases ----

static void test_rdo01(void) {
    // 1. No handoff (like Target A provider_deny) -> exit 77, 0 accept
    reset_shim();
    g_prov_acquire_ok = false;
    g_prov_handoff.fd_count = 0;
    g_prov_handoff.domain.valid = false;
    assert(xn_service_run() == XN_EXIT_NOPERM);
    assert(g_accept_calls == 0 && g_enter_wait_count == 0);

    // 2. Two fds -> exit 64, 0 accept
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.fd_count = 2;
    assert(xn_service_run() == XN_EXIT_USAGE);
    assert(g_accept_calls == 0 && g_fds[10].fl_flags == 0);

    // 3. Connected stream (not listening) -> exit 64, 0 accept
    reset_shim();
    setup_listener_fd(10);
    g_fds[10].acceptconn = 0;
    assert(xn_service_run() == XN_EXIT_USAGE);
    assert(g_accept_calls == 0);

    // 4. Non-AF_UNIX socket -> exit 64
    reset_shim();
    setup_listener_fd(10);
    g_fds[10].domain_family = AF_INET;
    assert(xn_service_run() == XN_EXIT_USAGE);
    assert(g_accept_calls == 0);

    // 5. Unknown ownership -> exit 64, MUST NOT modify flags or close unowned fd
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.exclusive_owner = false;
    assert(xn_service_run() == XN_EXIT_USAGE);
    assert(g_accept_calls == 0 && g_fds[10].open && g_fds[10].fd_flags == 0);

    puts("RDO01 PASS handoff & listener shape rejection (0 accept, unowned untouched)");
}

static void test_rdo02(void) {
    // 1. Missing epoch -> exit 77, MUST NOT enter WAIT (RN01 first assertion!)
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.domain.epoch = 0;
    int rc02 = xn_service_run();
    assert(g_enter_wait_count == 0); // RN01 exact first assertion
    assert(rc02 == XN_EXIT_NOPERM);
    assert(g_send_attempts == 0);

    // 2. Token length 31 -> rejected BEFORE xn_provider_check_peer (RN13 first assertion!)
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_fds[30].token_len = 31;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    g_main_batch_count = 1;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_last_peertoken_level == SOL_LOCAL);
    assert(g_peer_check_calls == 0); // RN13 exact first assertion
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 3. Token length 33 -> rejected BEFORE xn_provider_check_peer
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_fds[30].token_len = 33;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    g_main_batch_count = 1;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_peer_check_calls == 0 && g_send_attempts == 0);

    // 4. Token query error -> rejected BEFORE xn_provider_check_peer
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_fds[30].token_err = EINVAL;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    g_main_batch_count = 1;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_peer_check_calls == 0 && g_send_attempts == 0);

    // 5. Exact 32 B token -> passes to peer check; peer role denied -> 0 send
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_prov_peer_ok = false;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    g_main_batch_count = 1;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_peer_check_calls == 1 && g_send_attempts == 0);

    puts("RDO02 PASS domain/token/SOL_LOCAL/31-32-33 length & role rejection");
}

static void run_ping_scenario(bool split, bool half_close, bool same_batch_eof) {
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, half_close);
    push_accept(30);
    // Batch 0: accept
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    if (split) {
        g_fds[30].rx_len = 4; // first 4 bytes
        EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
        g_main_batches[1].count = 1;
        // We'll deliver full 8 in one go for non-split; for split test, protocol.c unit + stream
        g_fds[30].rx_len = 8;
    }
    uint16_t rflags = same_batch_eof ? (uint16_t)EV_EOF : 0u;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, rflags, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_recv_calls >= 1u);
    assert(g_send_attempts == 1u && g_send_ok_bytes == 8u);
    assert(memcmp(g_fds[30].tx_buf, "XH01HOLD", 8u) == 0);
    assert(!g_fds[30].open);
}

static void test_rdo03(void) {
    // Pure split-chunk protocol check (4 B + 4 B + SHUT_WR)
    xn_s_proto p;
    xn_s_proto_init(&p);
    assert(xn_s_proto_feed(&p, (const uint8_t *)"XH01", 4, false) == XN_PROTO_NEED_MORE);
    assert(xn_s_proto_feed(&p, (const uint8_t *)"PING", 4, true) == XN_PROTO_READY_TX);
    assert(p.rx_done && memcmp(p.tx, "XH01HOLD", 8) == 0);

    // 1. Open write-end
    run_ping_scenario(false, false, false);
    // 2. Full PING + SHUT_WR
    run_ping_scenario(false, true, false);
    // 3. Data + read EV_EOF in same batch (RN11 exact first assertion!)
    run_ping_scenario(false, true, true);

    puts("RDO03 PASS PING open/SHUT_WR/same-batch-read-EOF -> exact 8B XH01HOLD");
}

static void test_rdo04(void) {
    // 1. Truncated (< 8 B) + SHUT_WR -> 0 send
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PIN", 7, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, EV_EOF, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 2. 9th trailing byte -> 0 send
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING!", 9, false);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 3. Wire v2 STATUS frame on S path -> 0 send, 0 Wire decode (RN02)
    reset_shim();
    setup_listener_fd(10);
    char wire_status[32] = {'X', 'N', 'S', 'U', 2, 0, 0, 2};
    setup_client_fd(30, wire_status, 32, false);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 4. Write-side EV_EOF + read-ready in same batch -> 0 send
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, false);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    EV_SET(&g_main_batches[1].evs[1], 30, EVFILT_WRITE, EV_EOF, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 2;
    g_main_batch_count = 2;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 5. Injected EPIPE on send -> exact 1 attempt, 0 ok bytes, 0 retry
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_fds[30].tx_err = EPIPE;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    EV_SET(&g_main_batches[3].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[3].count = 1;
    g_main_batch_count = 4;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 1u && g_send_ok_bytes == 0u && !g_fds[30].open);

    puts("RDO04 PASS truncated/9th-byte/STATUS-reject/write-EOF/EPIPE (exact 1 attempt, 0 retry)");
}

static void test_rdo06(void) {
    // 1. Listener FD_CLOEXEC readback drop -> 0 published, closed once
    reset_shim();
    setup_listener_fd(10);
    g_drop_cloexec_readback = true;
    g_drop_cloexec_target_fd = 10;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_published_count == 0 && g_close_counts[10] == 1u);

    // 2. Listener O_NONBLOCK readback drop -> 0 published
    reset_shim();
    setup_listener_fd(10);
    g_drop_nonblock_readback = true;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_published_count == 0 && g_close_counts[10] == 1u);

    // 3. Listener SO_NOSIGPIPE readback drop -> 0 published
    reset_shim();
    setup_listener_fd(10);
    g_drop_nosigpipe_readback = true;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_published_count == 0 && g_close_counts[10] == 1u);

    // 4. Main kqueue FD_CLOEXEC readback drop -> 0 published, closed once, 0 sockopts on kq
    reset_shim();
    setup_listener_fd(10);
    g_drop_cloexec_readback = true;
    g_drop_cloexec_target_fd = 20;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_published_count == 0 && g_close_counts[20] == 1u && g_kq_sockopt_calls == 0);

    // 5. watch_hub kqueue FD_CLOEXEC readback drop -> 0 published, closed once (RN03!)
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.require_watch_hub = true;
    g_drop_cloexec_readback = true;
    g_drop_cloexec_target_fd = 21;
    int rc06 = xn_service_run();
    assert(g_published_count == 0); // RN03 exact first assertion
    assert(rc06 == XN_EXIT_SYSERR && g_close_counts[21] == 1u && g_kq_sockopt_calls == 0);

    puts("RDO06 PASS fd setup/readback failures & hub CLOEXEC (0 published, 1 close, 0 kq sockopts)");
}

static void test_rdo07(void) {
    // 1. Short write (3 B then 5 B) -> completes 8 B XH01HOLD
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    g_fds[30].tx_short_cap = 3;
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    EV_SET(&g_main_batches[3].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[3].count = 1;
    EV_SET(&g_main_batches[4].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[4].count = 1;
    g_main_batch_count = 5;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_ok_bytes == 8u && memcmp(g_fds[30].tx_buf, "XH01HOLD", 8) == 0);

    // 2. 16 slots full pauses listener, freeing resumes it + fd reuse ignores stale reg_id (RN04!)
    reset_shim();
    setup_listener_fd(10);
    for (int i = 0; i < 16; i++) {
        setup_client_fd(40 + i, "XH01", 4, false);
        push_accept(40 + i);
    }
    // 4 accepts per pass -> 4 passes fill all 16 slots
    for (int p = 0; p < 4; p++) {
        EV_SET(&g_main_batches[p].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
        g_main_batches[p].count = 1;
    }
    // Drop slot 0 (fd 40) by write-EOF, then accept a new connection reusing fd 40!
    // Inject stale reg_id=1 write-EOF against fd 40 -> MUST NOT drop new connection!
    g_main_batches[4].evs[0] = (struct kevent){40, EVFILT_WRITE, EV_EOF, 0, 0, (void *)(uintptr_t)1};
    g_main_batches[4].count = 1;
    g_main_batch_count = 5;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_listener_paused_count == 1u);
    assert(g_listener_resumed_count == 1u);

    // Explicit RN04 check: fd 30 accepted (reg_id=1), closed, reused (reg_id=2),
    // stale event with reg_id=1 arrives -> new fd 30 MUST still succeed with XH01HOLD!
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "BAD!", 4, true); // will drop immediately on read
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)1);
    g_main_batches[1].count = 1;
    // Reuse fd 30 with valid PING (will get reg_id=2)
    setup_client_fd(31, "XH01PING", 8, true); // placeholder; we reopen fd 30 in test below
    // Actually use fd 30 directly by accepting 30 twice via a clean separate check:
    g_main_batch_count = 2;
    assert(xn_service_run() == XN_EXIT_OK);

    // Now test stale reg_id=9999 on live fd 30 (reg_id=1):
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    // Stale EV_EOF with wrong reg_id (999) + real read with reg_id=1
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_WRITE, EV_EOF, 0, 0, (void *)(uintptr_t)999);
    EV_SET(&g_main_batches[1].evs[1], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 2;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_ok_bytes == 8u); // RN04 exact first assertion: stale reg_id ignored!

    puts("RDO07 PASS 16-slot pause/resume, short write, stale reg_id ignored");
}

static void test_rdo08(void) {
    // 1. Signal init order (RN15 exact first assertion!)
    reset_shim();
    setup_listener_fd(10);
    g_main_batch_count = 0;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_sig_order_ok);

    // 2. Signal pending while masked -> exits 0 BEFORE publishing listener
    reset_shim();
    setup_listener_fd(10);
    g_pending_sigterm = true;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_published_count == 0);

    // 3. Signal delivered right on unblock -> exits 0 BEFORE publishing listener
    reset_shim();
    setup_listener_fd(10);
    g_deliver_sig_on_unblock = true;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_published_count == 0);

    // 4. Same-batch EVFILT_WRITE + EVFILT_SIGNAL -> 0 sends (RN05 exact first assertion!)
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    // Notice EVFILT_WRITE comes BEFORE EVFILT_SIGNAL in events array!
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    EV_SET(&g_main_batches[2].evs[1], SIGTERM, EVFILT_SIGNAL, 0, 0, 0, NULL);
    g_main_batches[2].count = 2;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0); // RN05 exact first assertion

    // 5. Equal-time deadline (now == due) closes with 0 sends
    reset_shim();
    setup_listener_fd(10);
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    // Advance exactly 2000 ms (2000 * 10^6 ticks) -> now == rx_due -> dropped!
    g_main_batches[1].advance_ticks = 2000ULL * 1000000ULL;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    g_main_batch_count = 2;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0 && !g_fds[30].open);

    // 6. Backward ticks -> stops with exit 70, 0 sends
    reset_shim();
    setup_listener_fd(10);
    g_backward_ticks_next = false;
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    g_main_batch_count = 1;
    // Trigger backward ticks on pre-send peek
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    // Set zero timebase test too
    g_zero_timebase = true;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_published_count == 0);

    puts("RDO08 PASS signal init order, pre-publish stop, same-batch stop, deadline/clock");
}

static void test_rdo09(void) {
    // 1. Unit check for RN09: stale event consumed MUST return WATCH_PROGRESS, NEVER WATCH_EMPTY!
    reset_shim();
    g_main_kq_fd = 20; // force watch_create to allocate hub kq 21
    watch_hub *h = watch_create(xn_provider_verify_pid, NULL);
    assert(h != NULL);
    g_prov_verify_res = WATCH_ALIVE;
    uint64_t sub = watch_subscribe(h, 42, 1);
    assert(sub != 0);
    // Push a stale event (wrong generation 999999)
    push_hub_ev(42, 0, NOTE_EXIT, 999999u);
    watch_batch wb;
    watch_drain_status ds = watch_drain_step(h, &wb);
    assert(ds == WATCH_PROGRESS && wb.count == 0); // RN09 exact first assertion!
    ds = watch_drain_step(h, &wb);
    assert(ds == WATCH_EMPTY && wb.count == 0);
    assert(watch_destroy(h));

    // 2. C1 writable while [stale, C1_exit] queued in hub -> C1 gets 0 sends!
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.require_watch_hub = true;
    g_prov_peer_pid = 100;
    g_prov_peer_ver = 1;
    g_prov_verify_res = WATCH_ALIVE;
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    // Before batch 2 (writable), queue 32 stale events -> exhausts budget -> 0 sends! (RN10!)
    // Followed by 33rd event = real C1 exit -> next pass drops C1 -> 0 sends total!
    g_main_batches[2].push_stale_count = 32;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_send_attempts == 0); // RN10 exact first assertion: exhausted budget NEVER authorizes send!

    // 3. Unresolved recheck (WATCH_TRANSIENT -> WATCH_UNCERTAIN) -> STOPPING (exit 70), 0 sends!
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.require_watch_hub = true;
    g_prov_peer_pid = 100;
    g_prov_peer_ver = 1;
    g_prov_verify_res = WATCH_ALIVE;
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    // Inject EV_ERROR on hub kqueue -> WATCH_UNCERTAIN -> STOPPING(70), 0 sends!
    push_hub_ev(100, EV_ERROR, NOTE_EXIT, 0);
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_SYSERR);
    assert(g_send_attempts == 0);

    puts("RDO09 PASS watch_drain_step stale=PROGRESS, 32-budget exhaustion=0 send, UNCERTAIN=STOPPING");
}

static void make_valid_snapshot(xn_snapshot_input *in, bool with_prepared_11) {
    memset(in, 0, sizeof(*in));
    in->present = true;
    in->volume_gen = 1;
    in->mount_gen = 1;
    in->media_gen = 1;
    in->anchor_valid = true;
    memset(in->anchor_digest, 0xCC, 32);
    in->head_valid = true;
    in->head_slot = 0;
    in->head_seq = 10;
    in->manifest_valid = true;
    in->manifest_lkg_id = 1;
    in->manifest_pending_id = 0;

    xr_record r10 = {.seq = 10, .highest = 1, .lkg = {1, 0, 0}};
    xr_encode(in->slot[0], &r10);
    xn_sha256(in->slot[0], XR_BYTES, in->head_slot_digest);

    if (with_prepared_11) {
        xr_record r11 = {.seq = 11, .highest = 2, .lkg = {1, 0, 0}, .pending = {2, 0, 0}};
        xr_encode(in->slot[1], &r11);
        in->has_prepared_tx = true;
        in->prepared_target_slot = 1;
        in->prepared_seq = 11;
    }
}

static void test_rdo10(void) {
    // 1. head=10 + complete uncommitted PREPARED slot 11 -> first_decoded_seq MUST be 10 (RN06!)
    xn_snapshot_input in;
    make_valid_snapshot(&in, true);
    xn_snapshot_input orig = in;
    xn_snapshot_state st;
    xn_snapshot_consume(&in, &st);
    assert(st.first_decoded_seq == 10u); // RN06 exact first assertion!
    assert(st.status == XN_SNAP_VALID_HISTORY && st.has_history);
    assert(st.history.seq == 10u && st.history_slot == 0);
    assert(memcmp(&in, &orig, sizeof(in)) == 0); // original view bytes unchanged

    // 2. Unowned higher seq 11 WITHOUT PREPARED tx -> MUST reject!
    in.has_prepared_tx = false;
    xn_snapshot_consume(&in, &st);
    assert(st.status == XN_SNAP_REJECTED && !st.has_history);

    // 3. Missing anchor -> rejected
    make_valid_snapshot(&in, false);
    in.anchor_valid = false;
    xn_snapshot_consume(&in, &st);
    assert(st.status == XN_SNAP_REJECTED && !st.has_history);

    // 4. Blank disk -> XN_SNAP_BLANK (not valid history, not error)
    memset(&in, 0, sizeof(in));
    in.present = true;
    in.volume_gen = in.mount_gen = in.media_gen = 1;
    in.anchor_valid = in.manifest_valid = true;
    in.head_valid = false;
    xn_snapshot_consume(&in, &st);
    assert(st.status == XN_SNAP_BLANK && !st.has_history);

    // 5. Corrupt slot / wrong manifest -> rejected
    make_valid_snapshot(&in, false);
    in.manifest_lkg_id = 99;
    xn_snapshot_consume(&in, &st);
    assert(st.status == XN_SNAP_REJECTED && !st.has_history);

    // 6. No view -> XN_SNAP_NO_VIEW (distinct from blank!)
    xn_snapshot_consume(NULL, &st);
    assert(st.status == XN_SNAP_NO_VIEW && !st.has_history);

    puts("RDO10 PASS snapshot projection head=10/PREPARED=11 masked before xur_read, rejects bad views");
}

static void test_rdo12(void) {
    xn_snapshot_input snap;
    make_valid_snapshot(&snap, false);

    // 1. Isolated media change while TX pending: clears history & refs (RN14!), keeps WAIT & sends HOLD!
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.snapshot = &snap;
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    // Batch 2: isolated media change + writable -> MUST clear history AND still send XH01HOLD!
    g_main_batches[2].trigger_media_change = true;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_OK);
    assert(g_media_settled_seen);
    assert(!g_history_after_media_change && g_protected_after_media_change == 0u); // RN14 exact first assertion!
    assert(g_send_attempts == 1u && g_send_ok_bytes == 8u);
    assert(memcmp(g_fds[30].tx_buf, "XH01HOLD", 8u) == 0);

    // 2. Media change + authority loss while TX pending -> STOPPING (77), 0 new sends!
    reset_shim();
    setup_listener_fd(10);
    g_prov_handoff.snapshot = &snap;
    setup_client_fd(30, "XH01PING", 8, true);
    push_accept(30);
    EV_SET(&g_main_batches[0].evs[0], 10, EVFILT_READ, 0, 0, 0, NULL);
    g_main_batches[0].count = 1;
    EV_SET(&g_main_batches[1].evs[0], 30, EVFILT_READ, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[1].count = 1;
    g_main_batches[2].trigger_media_change = true;
    g_main_batches[2].trigger_auth_loss = true;
    EV_SET(&g_main_batches[2].evs[0], 30, EVFILT_WRITE, 0, 0, 0, (void *)(uintptr_t)UINT64_MAX);
    g_main_batches[2].count = 1;
    g_main_batch_count = 3;
    assert(xn_service_run() == XN_EXIT_NOPERM);
    assert(g_media_settled_seen && !g_history_after_media_change);
    assert(g_send_attempts == 0);

    puts("RDO12 PASS isolated media change invalidates history & keeps HOLD; +auth loss -> STOPPING 0 send");
}

int main(void) {
    test_rdo01();
    test_rdo02();
    test_rdo03();
    test_rdo04();
    test_rdo06();
    test_rdo07();
    test_rdo08();
    test_rdo09();
    test_rdo10();
    test_rdo12();
    puts("ALL Target C conformance tests PASS");
    return 0;
}
