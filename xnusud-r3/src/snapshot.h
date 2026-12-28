#pragma once
#include "xnusu/recovery.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    XN_SNAP_NO_VIEW = 0,
    XN_SNAP_VALID_HISTORY,
    XN_SNAP_BLANK,
    XN_SNAP_REJECTED,
    XN_SNAP_INVALIDATED
} xn_snapshot_status;

typedef struct {
    bool present;
    uint64_t volume_gen;
    uint64_t mount_gen;
    uint64_t media_gen;
    bool anchor_valid;
    uint8_t anchor_digest[32];
    bool head_valid;
    int head_slot;
    uint64_t head_seq;
    uint8_t head_slot_digest[32];
    bool manifest_valid;
    uint64_t manifest_lkg_id;
    uint64_t manifest_pending_id;
    bool has_prepared_tx;
    int prepared_target_slot;
    uint64_t prepared_seq;
    uint8_t slot[2][XR_BYTES];
} xn_snapshot_input;

typedef struct {
    xn_snapshot_status status;
    bool has_history;
    xr_record history;
    int history_slot;
    uint64_t media_gen;
    xr_id protected_ids[XR_LISTS];
    size_t protected_count;
    uint64_t first_decoded_seq;
} xn_snapshot_state;

void xn_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void xn_snapshot_consume(const xn_snapshot_input *in, xn_snapshot_state *out);
void xn_snapshot_invalidate_media(xn_snapshot_state *st);
