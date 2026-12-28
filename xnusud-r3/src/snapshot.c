#include "snapshot.h"
#include <string.h>

static void wipe_bytes(void *p, size_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--)
        *b++ = 0;
}

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static const uint32_t SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_block(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void xn_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t pos = 0;
    while (len - pos >= 64) {
        sha256_block(st, data + pos);
        pos += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem)
        memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    size_t total_blks = (rem >= 56) ? 2u : 1u;
    uint64_t bits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++)
        tail[total_blks * 64 - 1 - (size_t)i] = (uint8_t)(bits >> (i * 8));
    sha256_block(st, tail);
    if (total_blks == 2u)
        sha256_block(st, tail + 64);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(st[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(st[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(st[i] >> 8);
        out[i * 4 + 3] = (uint8_t)st[i];
    }
}

static bool slot_is_all_zero(const uint8_t s[XR_BYTES]) {
    for (size_t i = 0; i < XR_BYTES; i++)
        if (s[i] != 0)
            return false;
    return true;
}

void xn_snapshot_invalidate_media(xn_snapshot_state *st) {
    if (!st)
        return;
    wipe_bytes(&st->history, sizeof(st->history));
    wipe_bytes(st->protected_ids, sizeof(st->protected_ids));
    st->protected_count = 0;
    st->has_history = false;
    st->history_slot = -1;
    st->media_gen = 0;
    st->status = XN_SNAP_INVALIDATED;
}

void xn_snapshot_consume(const xn_snapshot_input *in, xn_snapshot_state *out) {
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->history_slot = -1;
    if (!in || !in->present) {
        out->status = XN_SNAP_NO_VIEW;
        return;
    }
    if (!in->volume_gen || !in->mount_gen || !in->media_gen ||
        !in->anchor_valid || !in->manifest_valid) {
        out->status = XN_SNAP_REJECTED;
        return;
    }

    xr_disk proj;
    memset(&proj, 0, sizeof(proj));
    proj.readonly = true;
    memcpy(proj.slot[0], in->slot[0], XR_BYTES);
    memcpy(proj.slot[1], in->slot[1], XR_BYTES);

    if (!in->head_valid) {
        if (!slot_is_all_zero(proj.slot[0]) || !slot_is_all_zero(proj.slot[1])) {
            out->status = XN_SNAP_REJECTED;
            return;
        }
        xr_record rec = {0};
        int chosen = -1;
        xr_status rc = xur_read(&proj, &rec, &chosen);
        out->status = (rc == XR_BLANK) ? XN_SNAP_BLANK : XN_SNAP_REJECTED;
        return;
    }

    if ((in->head_slot != 0 && in->head_slot != 1) || in->head_seq == 0) {
        out->status = XN_SNAP_REJECTED;
        return;
    }

    uint8_t digest[32];
    xn_sha256(in->slot[in->head_slot], XR_BYTES, digest);
    if (memcmp(digest, in->head_slot_digest, 32) != 0) {
        out->status = XN_SNAP_REJECTED;
        return;
    }

    // Preserve union of protected refs across raw slots before masking PREPARED.
    xr_id union_ids[XR_LISTS] = {0};
    size_t union_n = xur_protected(&proj, union_ids);

    int other = 1 - in->head_slot;
    if (in->has_prepared_tx) {
        if (in->prepared_target_slot != other ||
            in->prepared_seq != in->head_seq + 1u) {
            out->status = XN_SNAP_REJECTED;
            return;
        }
        // §5.2: Mask uncommitted PREPARED target slot trailer in memory copy BEFORE xur_read.
        proj.slot[other][XR_BYTES - 1] = 0;
    }

    xr_record rec = {0};
    int chosen = -1;
    xr_status rc = xur_read(&proj, &rec, &chosen);
    out->first_decoded_seq = (rc == XR_OK) ? rec.seq : 0;

    if (rc != XR_OK || chosen != in->head_slot || rec.seq != in->head_seq ||
        rec.lkg.id != in->manifest_lkg_id ||
        rec.pending.id != in->manifest_pending_id) {
        out->status = XN_SNAP_REJECTED;
        return;
    }

    out->status = XN_SNAP_VALID_HISTORY;
    out->has_history = true;
    out->history = rec;
    out->history_slot = chosen;
    out->media_gen = in->media_gen;
    if (union_n <= XR_LISTS) {
        memcpy(out->protected_ids, union_ids, union_n * sizeof(xr_id));
        out->protected_count = union_n;
    }
}
