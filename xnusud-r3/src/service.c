#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "service.h"
#include "gates.h"
#include "protocol.h"
#include "provider.h"
#include "snapshot.h"
#include "watch.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <mach/message.h>
#endif
#ifdef XNUSU_TEST_SHIM
#include "xn_shim.h"
#endif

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

_Static_assert(SOL_LOCAL == 0, "SOL_LOCAL must be 0");
_Static_assert(sizeof(audit_token_t) == 32, "audit_token_t must be 32 bytes");

enum {
    XN_MAX_SLOTS = 16,
    XN_MAX_EVENTS = 64,
    XN_MAX_ACCEPTS = 4,
    XN_RX_TIMEOUT_MS = 2000,
    XN_TX_TIMEOUT_MS = 500,
    XN_TOTAL_TIMEOUT_MS = 2500,
    XN_WAIT_CAP_MS = 50
};

typedef enum {
    XN_STATE_INIT = 0,
    XN_STATE_VALIDATE,
    XN_STATE_WAIT,
    XN_STATE_STOPPING,
    XN_STATE_EXIT
} xn_lifecycle;

typedef struct {
    bool active;
    int fd;
    uint64_t reg_id;
    uint64_t watch_sub;
    uint64_t rx_due;
    uint64_t tx_due;
    uint64_t total_due;
    bool read_armed;
    bool write_armed;
    bool writable;
    bool peer_read_ready;
    bool peer_read_eof;
    bool peer_write_eof;
    bool peer_err;
    xn_s_proto proto;
} xn_conn;

typedef struct {
    uint64_t numer;
    uint64_t denom;
    uint64_t last_ticks;
    bool has_ticks;
    uint64_t now_ms;
} xn_clock;

typedef struct {
    xn_lifecycle state;
    int exit_code;
    int main_kq;
    int listener_fd;
    bool listener_owned;
    bool listener_published;
    bool listener_paused;
    watch_hub *hub;
    bool hub_required;
    xn_domain_evidence domain;
    xn_snapshot_state snap;
    xn_clock clk;
    xn_conn conns[XN_MAX_SLOTS];
    size_t active_count;
    size_t tx_cursor;
    uint64_t next_reg_id;
    bool need_zero_wait;
    bool cleanup_err;
} xn_service;

static volatile sig_atomic_t g_stop_signal = 0;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop_signal = 1;
}

static void wipe_mem(void *p, size_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--)
        *b++ = 0;
}

static bool any_nonzero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0)
            return true;
    return false;
}

// Pure C11 exact 64x64 -> 128-bit divided by 64-bit d (d > 0), no __uint128_t.
static bool mul_div_u64(uint64_t a, uint64_t b, uint64_t d, uint64_t *out) {
    if (d == 0 || !out)
        return false;
    uint64_t a_lo = a & 0xffffffffULL;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffULL;
    uint64_t b_hi = b >> 32;

    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;

    uint64_t mid = (p0 >> 32) + (p1 & 0xffffffffULL) + (p2 & 0xffffffffULL);
    uint64_t lo = (p0 & 0xffffffffULL) | (mid << 32);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);

    if (hi >= d)
        return false; // quotient would exceed UINT64_MAX

    uint64_t q = 0;
    uint64_t r = hi;
    for (int i = 63; i >= 0; i--) {
        uint64_t bit = (lo >> i) & 1ULL;
        bool r_top = (r >> 63) != 0;
        r = (r << 1) | bit;
        if (r_top || r >= d) {
            r -= d;
            q |= (1ULL << i);
        }
    }
    *out = q;
    return true;
}

static bool clock_init(xn_clock *c) {
    memset(c, 0, sizeof(*c));
    mach_timebase_info_data_t tb = {0, 0};
    if (mach_timebase_info(&tb) != 0)
        return false;
    if (tb.numer == 0 || tb.denom == 0)
        return false;
    c->numer = (uint64_t)tb.numer;
    c->denom = (uint64_t)tb.denom;
    return true;
}

static bool clock_convert(const xn_clock *c, uint64_t ticks, uint64_t *out_ms) {
    uint64_t d = c->denom * 1000000ULL;
    uint64_t q = ticks / d;
    uint64_t r = ticks % d;
    if (q > (UINT64_MAX - 1ULL) / c->numer)
        return false;
    uint64_t p1 = q * c->numer;
    uint64_t p2 = 0;
    if (!mul_div_u64(r, c->numer, d, &p2))
        return false;
    if (p1 > UINT64_MAX - 1ULL - p2)
        return false;
    *out_ms = 1ULL + p1 + p2;
    return true;
}

static bool clock_sample(xn_clock *c) {
    uint64_t ticks = mach_continuous_time();
    if (c->has_ticks && ticks < c->last_ticks)
        return false;
    uint64_t ms = 0;
    if (!clock_convert(c, ticks, &ms))
        return false;
    c->last_ticks = ticks;
    c->has_ticks = true;
    c->now_ms = ms;
    return true;
}

// §4.2.4: Last-chance tighten check before send() without mutating now_ms or last_ticks.
static bool clock_peek_tighten(const xn_clock *c, uint64_t *out_ms) {
    uint64_t ticks = mach_continuous_time();
    if (c->has_ticks && ticks < c->last_ticks)
        return false;
    return clock_convert(c, ticks, out_ms);
}

static bool add_ms_checked(uint64_t base, uint64_t delta, uint64_t *out) {
    if (base > UINT64_MAX - delta)
        return false;
    *out = base + delta;
    return true;
}

static bool set_cloexec_readback(int fd) {
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0)
        return false;
    if (fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0)
        return false;
    int rb = fcntl(fd, F_GETFD);
    return rb >= 0 && (rb & FD_CLOEXEC) != 0;
}

static bool configure_stream_socket(int fd) {
    if (!set_cloexec_readback(fd))
        return false;
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0)
        return false;
    if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
        return false;
    int rb_fl = fcntl(fd, F_GETFL);
    if (rb_fl < 0 || (rb_fl & O_NONBLOCK) == 0)
        return false;

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one)) != 0)
        return false;
    int rb_opt = 0;
    socklen_t rb_len = (socklen_t)sizeof(rb_opt);
    if (getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &rb_opt, &rb_len) != 0)
        return false;
    if (rb_len != (socklen_t)sizeof(rb_opt) || rb_opt == 0)
        return false;
    return true;
}

static bool validate_listener_shape(int fd) {
    if (fd < 3)
        return false;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    socklen_t salen = (socklen_t)sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &salen) != 0)
        return false;
    if (salen < (socklen_t)(offsetof(struct sockaddr_un, sun_family) +
                            sizeof(sa.sun_family)))
        return false;
    if (sa.sun_family != AF_UNIX)
        return false;

    int stype = 0;
    socklen_t len = (socklen_t)sizeof(stype);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &len) != 0 ||
        len != (socklen_t)sizeof(stype) || stype != SOCK_STREAM)
        return false;

    int acc = 0;
    len = (socklen_t)sizeof(acc);
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &len) != 0 ||
        len != (socklen_t)sizeof(acc) || acc == 0)
        return false;

    return true;
}

static bool validate_domain(const xn_domain_evidence *d) {
    if (!d || !d->valid)
        return false;
    if (!any_nonzero(d->build_digest, sizeof(d->build_digest)))
        return false;
    if (!any_nonzero(d->boot_uuid, sizeof(d->boot_uuid)))
        return false;
    if (!d->epoch || !d->instance || !d->service_id || !d->endpoint_id ||
        !d->provider_gen)
        return false;
    return true;
}

static uint64_t conn_deadline(const xn_conn *c) {
    uint64_t phase = c->proto.tx_ready ? c->tx_due : c->rx_due;
    return phase < c->total_due ? phase : c->total_due;
}

static void conn_set_read(xn_service *svc, xn_conn *c, bool enable) {
    if (!c->active || c->fd < 0 || c->read_armed == enable)
        return;
    struct kevent ev;
    uint16_t flags = enable ? (uint16_t)(EV_ADD | EV_ENABLE)
                            : (uint16_t)EV_DELETE;
    EV_SET(&ev, (uintptr_t)c->fd, EVFILT_READ, flags, 0, 0,
           (void *)(uintptr_t)c->reg_id);
    if (kevent(svc->main_kq, &ev, 1, NULL, 0, NULL) == 0 ||
        (!enable && errno == ENOENT)) {
        c->read_armed = enable;
    }
}

static void conn_set_write(xn_service *svc, xn_conn *c, bool enable) {
    if (!c->active || c->fd < 0 || c->write_armed == enable)
        return;
    struct kevent ev;
    uint16_t flags = enable ? (uint16_t)(EV_ADD | EV_ENABLE)
                            : (uint16_t)EV_DELETE;
    EV_SET(&ev, (uintptr_t)c->fd, EVFILT_WRITE, flags, 0, 0,
           (void *)(uintptr_t)c->reg_id);
    if (kevent(svc->main_kq, &ev, 1, NULL, 0, NULL) == 0 ||
        (!enable && errno == ENOENT)) {
        c->write_armed = enable;
    }
}

static void listener_set_paused(xn_service *svc, bool pause) {
    if (!svc->listener_published || svc->listener_fd < 0 ||
        svc->listener_paused == pause)
        return;
    struct kevent ev;
    uint16_t flags = pause ? (uint16_t)EV_DISABLE : (uint16_t)EV_ENABLE;
    EV_SET(&ev, (uintptr_t)svc->listener_fd, EVFILT_READ, flags, 0, 0, NULL);
    if (kevent(svc->main_kq, &ev, 1, NULL, 0, NULL) == 0)
        svc->listener_paused = pause;
}

static void conn_drop(xn_service *svc, xn_conn *c) {
    if (!c || !c->active)
        return;
    int fd = c->fd;
    uint64_t sub = c->watch_sub;
    c->active = false;
    c->fd = -1;
    c->watch_sub = 0;

    if (sub && svc->hub)
        (void)watch_release(svc->hub, sub);

    if (fd >= 0 && svc->main_kq >= 0) {
        if (c->read_armed) {
            struct kevent ev;
            EV_SET(&ev, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0,
                   (void *)(uintptr_t)c->reg_id);
            (void)kevent(svc->main_kq, &ev, 1, NULL, 0, NULL);
        }
        if (c->write_armed) {
            struct kevent ev;
            EV_SET(&ev, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0,
                   (void *)(uintptr_t)c->reg_id);
            (void)kevent(svc->main_kq, &ev, 1, NULL, 0, NULL);
        }
    }
    xn_s_proto_clear(&c->proto);
    c->read_armed = false;
    c->write_armed = false;
    c->writable = false;
    c->peer_read_ready = false;
    c->peer_read_eof = false;
    c->peer_write_eof = false;
    c->peer_err = false;
    if (fd >= 0) {
        if (close(fd) != 0)
            svc->cleanup_err = true;
    }
    if (svc->active_count > 0)
        svc->active_count--;
    if (svc->active_count < XN_MAX_SLOTS && svc->state == XN_STATE_WAIT)
        listener_set_paused(svc, false);
}

static void drop_by_watch_batch(xn_service *svc, const watch_batch *batch) {
    for (size_t i = 0; i < batch->count; i++) {
        uint64_t sid = batch->ids[i];
        for (size_t s = 0; s < XN_MAX_SLOTS; s++) {
            if (svc->conns[s].active && svc->conns[s].watch_sub == sid) {
                svc->conns[s].watch_sub = 0; // already released by watch_hub
                conn_drop(svc, &svc->conns[s]);
            }
        }
    }
}

static void enter_stopping(xn_service *svc, int code) {
    if (svc->state != XN_STATE_STOPPING && svc->state != XN_STATE_EXIT) {
        svc->state = XN_STATE_STOPPING;
        svc->exit_code = code;
    } else if (code != XN_EXIT_OK && svc->exit_code == XN_EXIT_OK) {
        svc->exit_code = code;
    }
}

static bool check_domain_and_media(xn_service *svc) {
    bool media_changed = false;
    bool authority_lost = false;
    bool ok = xn_provider_domain_current(svc->domain.provider_gen,
                                         &media_changed, &authority_lost);
    if (media_changed) {
        xn_snapshot_invalidate_media(&svc->snap);
#ifdef XNUSU_TEST_SHIM
        xn_shim_on_media_settled(svc->snap.has_history, svc->snap.protected_count);
#endif
    }
    if (!ok || authority_lost) {
        enter_stopping(svc, XN_EXIT_NOPERM);
        return false;
    }
    return true;
}

// §4.3: Shared WATCH_LIMIT budget across a reactor pass.
static bool drain_watch_until_empty(xn_service *svc, size_t *budget_used) {
    if (!svc->hub)
        return true;
    while (*budget_used < WATCH_LIMIT) {
        watch_batch batch;
        (*budget_used)++;
        watch_drain_status st = watch_drain_step(svc->hub, &batch);
        if (st == WATCH_UNCERTAIN) {
            enter_stopping(svc, XN_EXIT_SYSERR);
            return false;
        }
        if (st == WATCH_PROGRESS) {
            if (batch.count > 0)
                drop_by_watch_batch(svc, &batch);
            continue;
        }
        // WATCH_EMPTY
        return true;
    }
    // Budget exhausted without fresh EMPTY: zero sends this pass, zero-wait next pass.
    svc->need_zero_wait = true;
    return false;
}

static xn_conn *find_conn_by_event(xn_service *svc, const struct kevent *ev) {
    uint64_t rid = (uint64_t)(uintptr_t)ev->udata;
    if (!rid)
        return NULL;
    for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
        xn_conn *c = &svc->conns[i];
        if (c->active && c->fd == (int)ev->ident && c->reg_id == rid)
            return c;
    }
    return NULL;
}

static bool verify_peer_token_and_accept(xn_service *svc, int cfd) {
    if (!configure_stream_socket(cfd)) {
        (void)close(cfd);
        return false;
    }

    audit_token_t token;
    memset(&token, 0, sizeof(token));
    socklen_t tlen = (socklen_t)sizeof(token);
    int rc = getsockopt(cfd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tlen);
    if (rc != 0 || tlen != (socklen_t)sizeof(token)) {
        wipe_mem(&token, sizeof(token));
        (void)close(cfd);
        return false;
    }

    uint8_t raw_token[32];
    memcpy(raw_token, &token, 32u);
    wipe_mem(&token, sizeof(token));

    xn_peer_evidence peer;
    memset(&peer, 0, sizeof(peer));
    bool ok = xn_provider_check_peer(cfd, raw_token, 32u, &peer);
    if (!ok || !peer.valid || !peer.has_token ||
        peer.endpoint_id != svc->domain.endpoint_id ||
        peer.service_id != svc->domain.service_id || peer.role_id == 0 ||
        memcmp(peer.expected_token, raw_token, 32u) != 0) {
        wipe_mem(raw_token, sizeof(raw_token));
        wipe_mem(&peer, sizeof(peer));
        (void)close(cfd);
        return false;
    }
    wipe_mem(raw_token, sizeof(raw_token));

    // Find vacant slot.
    xn_conn *slot = NULL;
    for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
        if (!svc->conns[i].active) {
            slot = &svc->conns[i];
            break;
        }
    }
    if (!slot) {
        wipe_mem(&peer, sizeof(peer));
        (void)close(cfd);
        return false;
    }

    uint64_t rx_due = 0, total_due = 0;
    if (!add_ms_checked(svc->clk.now_ms, XN_RX_TIMEOUT_MS, &rx_due) ||
        !add_ms_checked(svc->clk.now_ms, XN_TOTAL_TIMEOUT_MS, &total_due)) {
        wipe_mem(&peer, sizeof(peer));
        (void)close(cfd);
        enter_stopping(svc, XN_EXIT_SYSERR);
        return false;
    }

    uint64_t sub = 0;
    if (svc->hub && peer.peer_pid > 0 && peer.peer_pidversion != 0) {
        sub = watch_subscribe(svc->hub, peer.peer_pid, peer.peer_pidversion);
        if (!sub) {
            wipe_mem(&peer, sizeof(peer));
            (void)close(cfd);
            return false;
        }
    }
    wipe_mem(&peer, sizeof(peer));

    if (svc->next_reg_id == UINT64_MAX) {
        if (sub && svc->hub)
            (void)watch_release(svc->hub, sub);
        (void)close(cfd);
        enter_stopping(svc, XN_EXIT_SYSERR);
        return false;
    }
    uint64_t rid = ++svc->next_reg_id;

    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    slot->fd = cfd;
    slot->reg_id = rid;
    slot->watch_sub = sub;
    slot->rx_due = rx_due;
    slot->total_due = total_due;
    xn_s_proto_init(&slot->proto);
    svc->active_count++;

    struct kevent ev;
    EV_SET(&ev, (uintptr_t)cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0,
           (void *)(uintptr_t)rid);
    if (kevent(svc->main_kq, &ev, 1, NULL, 0, NULL) != 0) {
        conn_drop(svc, slot);
        return false;
    }
    slot->read_armed = true;

    if (svc->active_count >= XN_MAX_SLOTS)
        listener_set_paused(svc, true);
    return true;
}

static void handle_accepts(xn_service *svc) {
    for (unsigned i = 0; i < XN_MAX_ACCEPTS; i++) {
        if (svc->state != XN_STATE_WAIT || svc->active_count >= XN_MAX_SLOTS)
            break;
        int cfd = accept(svc->listener_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS ||
                errno == ENOMEM) {
                listener_set_paused(svc, true);
                break;
            }
            enter_stopping(svc, XN_EXIT_SYSERR);
            break;
        }
        (void)verify_peer_token_and_accept(svc, cfd);
    }
}

static void handle_conn_read(xn_service *svc, xn_conn *c) {
    if (!c->active)
        return;
    size_t want = c->proto.tx_ready ? 1u
                                    : (XN_S_FRAME_LEN - c->proto.rx_len) + 1u;
    uint8_t buf[XN_S_RX_CAP];
    ssize_t n = recv(c->fd, buf, want, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return;
        conn_drop(svc, c);
        return;
    }
    bool read_eof = (n == 0);
    xn_proto_action act =
        xn_s_proto_feed(&c->proto, buf, (size_t)n, read_eof);
    wipe_mem(buf, sizeof(buf));
    if (act == XN_PROTO_DROP) {
        conn_drop(svc, c);
        return;
    }
    if (c->proto.rx_done) {
        // §3.1: Record RX_DONE and disable EVFILT_READ to prevent EOF spin.
        conn_set_read(svc, c, false);
    }
    if (act == XN_PROTO_READY_TX && !c->write_armed) {
        uint64_t tx_due = 0;
        if (!add_ms_checked(svc->clk.now_ms, XN_TX_TIMEOUT_MS, &tx_due)) {
            conn_drop(svc, c);
            enter_stopping(svc, XN_EXIT_SYSERR);
            return;
        }
        c->tx_due = tx_due;
        conn_set_write(svc, c, true);
    }
}

static void handle_one_send(xn_service *svc, size_t *budget_used) {
    if (svc->state != XN_STATE_WAIT || g_stop_signal)
        return;

    // Pick at most one ready TX slot via round-robin cursor.
    xn_conn *chosen = NULL;
    size_t chosen_idx = 0;
    for (size_t step = 0; step < XN_MAX_SLOTS; step++) {
        size_t idx = (svc->tx_cursor + step) % XN_MAX_SLOTS;
        xn_conn *c = &svc->conns[idx];
        if (c->active && c->proto.tx_ready && c->writable) {
            chosen = c;
            chosen_idx = idx;
            break;
        }
    }
    if (!chosen)
        return;

    // §4.3: Fresh WATCH_EMPTY required immediately before send() using shared budget.
    if (svc->hub) {
        if (!drain_watch_until_empty(svc, budget_used))
            return;
        if (!chosen->active || svc->state != XN_STATE_WAIT)
            return;
    }

    // §4.2.4 & §4.3: Final non-blocking tightening checks.
    if (g_stop_signal) {
        enter_stopping(svc, XN_EXIT_OK);
        return;
    }
    if (!check_domain_and_media(svc))
        return;

    uint64_t peek_now = 0;
    if (!clock_peek_tighten(&svc->clk, &peek_now)) {
        enter_stopping(svc, XN_EXIT_SYSERR);
        return;
    }
    if (peek_now >= conn_deadline(chosen)) {
        conn_drop(svc, chosen);
        return;
    }

    // §3.1: Pre-send MSG_PEEK 1 B if !rx_done.
    if (!chosen->proto.rx_done) {
        uint8_t peek_byte = 0;
        ssize_t prc = recv(chosen->fd, &peek_byte, 1u, MSG_PEEK);
        if (prc > 0) {
            conn_drop(svc, chosen);
            return;
        }
        if (prc == 0) {
            chosen->proto.rx_done = true;
            conn_set_read(svc, chosen, false);
        } else {
            if (errno == EINTR)
                return; // defer this pass, re-check guards next pass
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                conn_drop(svc, chosen);
                return;
            }
        }
    }

    svc->tx_cursor = (chosen_idx + 1u) % XN_MAX_SLOTS;

    size_t rem = XN_S_FRAME_LEN - chosen->proto.tx_off;
    ssize_t sent = send(chosen->fd, chosen->proto.tx + chosen->proto.tx_off,
                        rem, 0);
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            chosen->writable = false;
            return;
        }
        // EPIPE or socket error: 1 attempt, 0 new bytes, idempotent drop, 0 retry.
        conn_drop(svc, chosen);
        return;
    }
    chosen->proto.tx_off += (size_t)sent;
    if (chosen->proto.tx_off >= XN_S_FRAME_LEN) {
        conn_drop(svc, chosen);
    } else {
        chosen->writable = false;
    }
}

static bool init_signals_and_publish(xn_service *svc) {
    // §4.2.1: Mask SIGINT/SIGTERM -> sigaction (no SA_RESTART) -> EVFILT_SIGNAL
    // -> check latch & sigpending -> unmask -> check latch -> publish listener.
    sigset_t mask, pending;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // explicitly NO SA_RESTART
    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }

    struct kevent sig_evs[2];
    EV_SET(&sig_evs[0], SIGINT, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);
    EV_SET(&sig_evs[1], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (kevent(svc->main_kq, sig_evs, 2, NULL, 0, NULL) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }

    sigemptyset(&pending);
    if (sigpending(&pending) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }
    if (g_stop_signal || sigismember(&pending, SIGINT) == 1 ||
        sigismember(&pending, SIGTERM) == 1) {
        svc->exit_code = XN_EXIT_OK;
        return false;
    }

    if (sigprocmask(SIG_UNBLOCK, &mask, NULL) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }
    if (g_stop_signal) {
        svc->exit_code = XN_EXIT_OK;
        return false;
    }

    struct kevent lev;
    EV_SET(&lev, (uintptr_t)svc->listener_fd, EVFILT_READ, EV_ADD | EV_ENABLE,
           0, 0, NULL);
    if (kevent(svc->main_kq, &lev, 1, NULL, 0, NULL) != 0) {
        svc->exit_code = XN_EXIT_SYSERR;
        return false;
    }
    svc->listener_published = true;
    return true;
}

static struct timespec compute_wait_timeout(const xn_service *svc) {
    struct timespec ts = {0, 0};
    if (svc->need_zero_wait)
        return ts;
    uint64_t wait_ms = XN_WAIT_CAP_MS;
    for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
        const xn_conn *c = &svc->conns[i];
        if (!c->active)
            continue;
        uint64_t due = conn_deadline(c);
        if (due <= svc->clk.now_ms)
            return ts;
        uint64_t rem = due - svc->clk.now_ms;
        if (rem < wait_ms)
            wait_ms = rem;
    }
    ts.tv_sec = (time_t)(wait_ms / 1000ULL);
    ts.tv_nsec = (long)((wait_ms % 1000ULL) * 1000000ULL);
    return ts;
}

static void cleanup_service(xn_service *svc) {
    svc->state = XN_STATE_STOPPING;
    if (svc->listener_published && svc->listener_fd >= 0 && svc->main_kq >= 0) {
        struct kevent lev;
        EV_SET(&lev, (uintptr_t)svc->listener_fd, EVFILT_READ, EV_DELETE, 0, 0,
               NULL);
        (void)kevent(svc->main_kq, &lev, 1, NULL, 0, NULL);
        svc->listener_published = false;
    }
    for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
        if (svc->conns[i].active)
            conn_drop(svc, &svc->conns[i]);
    }
    if (svc->hub) {
        if (!watch_destroy(svc->hub))
            svc->cleanup_err = true;
        svc->hub = NULL;
    }
    if (svc->listener_owned && svc->listener_fd >= 0) {
        if (close(svc->listener_fd) != 0)
            svc->cleanup_err = true;
        svc->listener_fd = -1;
        svc->listener_owned = false;
    }
    if (svc->main_kq >= 0) {
        if (close(svc->main_kq) != 0)
            svc->cleanup_err = true;
        svc->main_kq = -1;
    }
    if (svc->cleanup_err && svc->exit_code == XN_EXIT_OK)
        svc->exit_code = XN_EXIT_SYSERR;
    svc->state = XN_STATE_EXIT;
}

int xn_service_run(void) {
    g_stop_signal = 0;
    xn_service svc;
    memset(&svc, 0, sizeof(svc));
    svc.state = XN_STATE_INIT;
    svc.exit_code = XN_EXIT_SYSERR;
    svc.main_kq = -1;
    svc.listener_fd = -1;

    xn_handoff handoff;
    memset(&handoff, 0, sizeof(handoff));
    handoff.listener_fd = -1;

    svc.state = XN_STATE_VALIDATE;
    bool acquired = xn_provider_acquire(&handoff);
    if (!acquired) {
        if (handoff.fd_count == 0 && !handoff.domain.valid) {
            svc.exit_code = XN_EXIT_NOPERM;
        } else {
            svc.exit_code = XN_EXIT_USAGE;
        }
        cleanup_service(&svc);
        return svc.exit_code;
    }

    if (handoff.fd_count != 1u || handoff.listener_fd < 3 ||
        !handoff.exclusive_owner || !handoff.alias_free) {
        svc.exit_code = XN_EXIT_USAGE;
        cleanup_service(&svc);
        return svc.exit_code;
    }

    // Ownership proved by provider; validate listener shape BEFORE modifying flags.
    svc.listener_fd = handoff.listener_fd;
    svc.listener_owned = true;
    if (!validate_listener_shape(svc.listener_fd)) {
        svc.exit_code = XN_EXIT_USAGE;
        cleanup_service(&svc);
        return svc.exit_code;
    }

    if (!validate_domain(&handoff.domain)) {
        svc.exit_code = XN_EXIT_NOPERM;
        cleanup_service(&svc);
        return svc.exit_code;
    }
    svc.domain = handoff.domain;

    if (!configure_stream_socket(svc.listener_fd)) {
        svc.exit_code = XN_EXIT_SYSERR;
        cleanup_service(&svc);
        return svc.exit_code;
    }

    if (!clock_init(&svc.clk) || !clock_sample(&svc.clk)) {
        svc.exit_code = XN_EXIT_SYSERR;
        cleanup_service(&svc);
        return svc.exit_code;
    }

    // §5: Consume bounded read-only snapshot ONCE before entering WAIT.
    xn_snapshot_consume(handoff.snapshot, &svc.snap);

    int kq = kqueue();
    if (kq < 0) {
        svc.exit_code = XN_EXIT_SYSERR;
        cleanup_service(&svc);
        return svc.exit_code;
    }
    if (!set_cloexec_readback(kq)) {
        (void)close(kq);
        svc.exit_code = XN_EXIT_SYSERR;
        cleanup_service(&svc);
        return svc.exit_code;
    }
    svc.main_kq = kq;

    svc.hub_required = handoff.require_watch_hub;
    if (svc.hub_required) {
        svc.hub = watch_create(xn_provider_verify_pid, NULL);
        if (!svc.hub) {
            svc.exit_code = XN_EXIT_SYSERR;
            cleanup_service(&svc);
            return svc.exit_code;
        }
    }

    if (!init_signals_and_publish(&svc)) {
        cleanup_service(&svc);
        return svc.exit_code;
    }

    svc.state = XN_STATE_WAIT;
    svc.exit_code = XN_EXIT_OK;
#ifdef XNUSU_TEST_SHIM
    xn_shim_on_enter_wait();
#endif

    while (svc.state == XN_STATE_WAIT) {
        if (g_stop_signal) {
            enter_stopping(&svc, XN_EXIT_OK);
            break;
        }

        struct timespec timeout = compute_wait_timeout(&svc);
        svc.need_zero_wait = false;

        struct kevent events[XN_MAX_EVENTS];
        int nev = kevent(svc.main_kq, NULL, 0, events, XN_MAX_EVENTS, &timeout);
        if (nev < 0) {
            if (errno == EINTR) {
                if (g_stop_signal) {
                    enter_stopping(&svc, XN_EXIT_OK);
                    break;
                }
                if (!clock_sample(&svc.clk)) {
                    enter_stopping(&svc, XN_EXIT_SYSERR);
                    break;
                }
                continue;
            }
            enter_stopping(&svc, XN_EXIT_SYSERR);
            break;
        }

        if (!clock_sample(&svc.clk)) {
            enter_stopping(&svc, XN_EXIT_SYSERR);
            break;
        }

        // Phase 1: Coalesce stop signals, domain/media changes, EV_ERROR, write-EOF.
        bool listener_ready = false;
        if (g_stop_signal)
            enter_stopping(&svc, XN_EXIT_OK);

        for (int i = 0; i < nev; i++) {
            const struct kevent *ev = &events[i];
            if (ev->filter == EVFILT_SIGNAL) {
                enter_stopping(&svc, XN_EXIT_OK);
                continue;
            }
            if ((int)ev->ident == svc.listener_fd && ev->filter == EVFILT_READ) {
                if (ev->flags & (EV_ERROR | EV_EOF)) {
                    enter_stopping(&svc, XN_EXIT_SYSERR);
                } else {
                    listener_ready = true;
                }
                continue;
            }
            xn_conn *c = find_conn_by_event(&svc, ev);
            if (!c)
                continue; // stale registration ID ignored
            if (ev->flags & EV_ERROR) {
                c->peer_err = true;
                continue;
            }
            if (ev->filter == EVFILT_WRITE) {
                if (ev->flags & EV_EOF)
                    c->peer_write_eof = true;
                else
                    c->writable = true;
            } else if (ev->filter == EVFILT_READ) {
                c->peer_read_ready = true;
                if (ev->flags & EV_EOF)
                    c->peer_read_eof = true;
            }
        }

        if (svc.state != XN_STATE_WAIT)
            break;

        if (!check_domain_and_media(&svc))
            break;

        // Phase 2 (§4.3): Initial bounded watch_hub drain + at most 1 watch_retry.
        size_t watch_budget = 0;
        if (svc.hub) {
            (void)watch_retry(svc.hub);
            (void)drain_watch_until_empty(&svc, &watch_budget);
            if (svc.state != XN_STATE_WAIT)
                break;
        }

        // Phase 3: Drop errored, write-EOF, and expired connections BEFORE any I/O.
        for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
            xn_conn *c = &svc.conns[i];
            if (!c->active)
                continue;
            if (c->peer_err || c->peer_write_eof ||
                svc.clk.now_ms >= conn_deadline(c)) {
                conn_drop(&svc, c);
            }
        }

        // Phase 4: Accept up to 4 new connections.
        if (listener_ready && svc.state == XN_STATE_WAIT)
            handle_accepts(&svc);

        if (svc.state != XN_STATE_WAIT)
            break;

        // Phase 5: At most 1 recv per live readable slot.
        for (size_t i = 0; i < XN_MAX_SLOTS; i++) {
            xn_conn *c = &svc.conns[i];
            if (!c->active)
                continue;
            if (c->peer_read_ready || c->peer_read_eof) {
                c->peer_read_ready = false;
                c->peer_read_eof = false;
                handle_conn_read(&svc, c);
            }
        }

        if (svc.state != XN_STATE_WAIT)
            break;

        // Phase 6: Round-robin at most 1 send (with fresh WATCH_EMPTY + MSG_PEEK).
        handle_one_send(&svc, &watch_budget);
    }

    cleanup_service(&svc);
    return svc.exit_code;
}
