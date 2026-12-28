#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    XN_S_FRAME_LEN = 8,
    XN_S_RX_CAP = 9
};

typedef enum {
    XN_PROTO_NEED_MORE = 0,
    XN_PROTO_READY_TX,
    XN_PROTO_DROP
} xn_proto_action;

typedef struct {
    uint8_t rx[XN_S_RX_CAP];
    size_t rx_len;
    bool rx_done;
    uint8_t tx[XN_S_FRAME_LEN];
    size_t tx_off;
    bool tx_ready;
} xn_s_proto;

void xn_s_proto_init(xn_s_proto *p);
void xn_s_proto_clear(xn_s_proto *p);
xn_proto_action xn_s_proto_feed(xn_s_proto *p, const uint8_t *buf, size_t n,
                                bool read_eof);
