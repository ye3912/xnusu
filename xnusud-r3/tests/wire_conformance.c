#include "wire.h"
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    bool domain_valid;
    uint64_t epoch;
    bool inventory_known;
    bool gate_closed;
    bool frozen;
    uint64_t cause_override; // 0 = auto, 6 = policy-rejected cause 6
} wire_ro_ctx;

static unsigned g_begin_calls = 0;

// §3.2 read-only STATUS policy encoder over sealed wire.c
static bool ro_encode_status_reply(const wire_ro_ctx *ctx, const frame *req,
                                   frame *rep) {
    if (!ctx || !req || !rep)
        return false;
    // §3.2: Missing domain MUST be rejected BEFORE begin(), never filling epoch=1.
    if (!ctx->domain_valid || ctx->epoch == 0)
        return false;

    fields in;
    if (!decode(req, false, &in))
        return false;
    if (in.type != STATUS || in.epoch != ctx->epoch)
        return false;

    uint64_t cause = ctx->cause_override;
    if (cause == 0) {
        // §3.2: inventory=unknown (1) takes precedence over gate_closed/frozen (2).
        if (!ctx->inventory_known)
            cause = 1u;
        else if (ctx->gate_closed || ctx->frozen)
            cause = 2u;
        else
            cause = 6u;
    }

    // §3.2: Read-only output policy MUST reject cause 6 even if generic wire codec accepts it.
    if (cause == 6u)
        return false;

    g_begin_calls++;
    begin(rep, STATUS, true, in.corr, ctx->epoch);
    if (!number(rep, 16, 0u))
        return false;
    if (!number(rep, 17, 2u))
        return false;
    if (!number(rep, 28, cause))
        return false;
    return true;
}

int main(void) {
    // 1. Valid STATUS request: 32 B, no TLV, explicit non-zero corr and test E.
    frame req;
    begin(&req, STATUS, false, 0x1122334455667788ULL, 410ULL);
    assert(req.n == 32u);

    // 2. Missing domain rejected BEFORE begin() (zero begin calls, never epoch=1).
    g_begin_calls = 0;
    wire_ro_ctx bad_dom = {
        .domain_valid = false, .epoch = 0, .inventory_known = false,
        .gate_closed = true, .frozen = false
    };
    frame rep;
    assert(!ro_encode_status_reply(&bad_dom, &req, &rep));
    assert(g_begin_calls == 0u);

    // Wrong epoch also rejected before begin().
    wire_ro_ctx wrong_dom = {
        .domain_valid = true, .epoch = 999ULL, .inventory_known = false,
        .gate_closed = true, .frozen = false
    };
    assert(!ro_encode_status_reply(&wrong_dom, &req, &rep));
    assert(g_begin_calls == 0u);

    // 3. Valid vector: inventory=unknown + frozen + gate_closed -> Tag 28 MUST be 1 (not 2!).
    wire_ro_ctx unknown_frozen = {
        .domain_valid = true, .epoch = 410ULL, .inventory_known = false,
        .gate_closed = true, .frozen = true
    };
    assert(ro_encode_status_reply(&unknown_frozen, &req, &rep));
    assert(g_begin_calls == 1u);
    assert(rep.n == 48u); // 32 B header + 16 B payload (6 + 5 + 5)

    fields out;
    assert(decode(&rep, true, &out));
    assert(out.type == STATUS);
    assert(out.corr == 0x1122334455667788ULL);
    assert(out.epoch == 410ULL);
    assert(val(&out, 16) == 0u);
    assert(val(&out, 17) == 2u);
    assert(val(&out, 28) == 1u); // RN08 exact first assertion

    // 4. Control vector: synthetic known inventory + gate closed -> Tag 28 = 2.
    wire_ro_ctx known_closed = {
        .domain_valid = true, .epoch = 410ULL, .inventory_known = true,
        .gate_closed = true, .frozen = true
    };
    assert(ro_encode_status_reply(&known_closed, &req, &rep));
    assert(rep.n == 48u);
    assert(decode(&rep, true, &out));
    assert(val(&out, 16) == 0u);
    assert(val(&out, 17) == 2u);
    assert(val(&out, 28) == 2u);

    // 5. Cause 6 accepted by generic wire codec, MUST be rejected by read-only policy layer.
    frame generic_c6;
    begin(&generic_c6, STATUS, true, 0x1122334455667788ULL, 410ULL);
    assert(number(&generic_c6, 16, 0u));
    assert(number(&generic_c6, 17, 1u));
    assert(number(&generic_c6, 28, 6u));
    assert(decode(&generic_c6, true, &out)); // generic codec accepts cause 6
    wire_ro_ctx policy_c6 = {
        .domain_valid = true, .epoch = 410ULL, .inventory_known = true,
        .gate_closed = false, .frozen = false, .cause_override = 6u
    };
    assert(!ro_encode_status_reply(&policy_c6, &req, &rep));

    puts("RDO05 PASS Wire v2 STATUS conformance (32B req, 48B rep, domain/cause6/unknown+frozen)");
    return 0;
}
