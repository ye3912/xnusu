#include "protocol.h"
#include <string.h>

static const uint8_t XN_PING[XN_S_FRAME_LEN] = {
    'X', 'H', '0', '1', 'P', 'I', 'N', 'G'
};
static const uint8_t XN_HOLD[XN_S_FRAME_LEN] = {
    'X', 'H', '0', '1', 'H', 'O', 'L', 'D'
};

static void wipe_proto(void *p, size_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--)
        *b++ = 0;
}

void xn_s_proto_init(xn_s_proto *p) {
    if (!p)
        return;
    memset(p, 0, sizeof(*p));
}

void xn_s_proto_clear(xn_s_proto *p) {
    if (!p)
        return;
    wipe_proto(p, sizeof(*p));
}

xn_proto_action xn_s_proto_feed(xn_s_proto *p, const uint8_t *buf, size_t n,
                                bool read_eof) {
    if (!p)
        return XN_PROTO_DROP;
    if (p->tx_ready) {
        // Any post-request byte is rejected; never parsed as a second request.
        if (n > 0)
            return XN_PROTO_DROP;
        if (read_eof)
            p->rx_done = true;
        return XN_PROTO_READY_TX;
    }
    if (n > 0) {
        if (!buf || p->rx_len + n > XN_S_FRAME_LEN)
            return XN_PROTO_DROP;
        if (memcmp(buf, XN_PING + p->rx_len, n) != 0)
            return XN_PROTO_DROP;
        memcpy(p->rx + p->rx_len, buf, n);
        p->rx_len += n;
    }
    if (read_eof) {
        if (p->rx_len < XN_S_FRAME_LEN)
            return XN_PROTO_DROP;
        p->rx_done = true;
    }
    if (p->rx_len == XN_S_FRAME_LEN) {
        memcpy(p->tx, XN_HOLD, XN_S_FRAME_LEN);
        p->tx_off = 0;
        p->tx_ready = true;
        return XN_PROTO_READY_TX;
    }
    return XN_PROTO_NEED_MORE;
}
