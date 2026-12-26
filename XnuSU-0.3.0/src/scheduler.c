#include "coord_internal.h"
bool coord_stack(size_t bytes) { return bytes >= C_MIN_STACK; }
void record_step(coordinator *c, cid op, cid rc) {
  // Fold explicit values only, never addresses or padding.
  cid values[] = {op,
                  rc,
                  c->now,
                  c->r.rec.seq,
                  c->r.stage,
                  c->r.mode,
                  c->r.gate,
                  c->r.restricted,
                  c->r.uncertain,
                  c->m.phase,
                  c->m.refs,
                  c->m.committed,
                  c->p.active,
                  c->closed,
                  c->ready,
                  c->incoming,
                  c->processed,
                  c->serial,
                  c->count,
                  c->frozen};
  for (size_t i = 0; i < sizeof values / sizeof *values; i++)
    c->trace = (c->trace ^ values[i]) * UINT64_C(1099511628211);
}
bool coord_init(coordinator *c, supervisor *s, xr_disk *d, cid boot,
                cid instance) {
  if (!c || !s || !d || !boot || !instance)
    return false;
  memset(c, 0, sizeof *c);
  c->disk = d;
  c->instance = instance;
  c->frozen = true;
  if (!s->trusted || s->epoch == UINT64_MAX)
    return false;
  cid epoch = ++s->epoch;
  xum_init(&c->m);
  xu_id ids[XU_MAX];
  for (size_t i = 0; i < XU_MAX; i++)
    ids[i] = i + 1;
  if (xu_init(&c->p, ids, XU_MAX, XU_MAX) != XU_OK)
    return false;
  if (xur_init(&c->r, d, boot, instance, 30000, (xr_triggers){0}) != XR_OK)
    return false;
  c->epoch = epoch;
  c->manager = s->manager;
  c->frozen = false;
  return true;
}
bool coord_time(coordinator *c, cid now) {
  if (now < c->now) {
    c->frozen = true;
    return false;
  }
  c->now = now;
  return true;
}
bool coord_gate(const coordinator *c) {
  return !c->frozen && c->epoch && c->r.gate && !c->r.restricted &&
         !c->r.uncertain && c->r.mode == XR_NORMAL && c->r.stage >= 4 &&
         c->r.rec.boot == c->r.boot && !c->disk->readonly;
}
bool mod_call(coordinator *c, xum_event e) {
  record_step(c, e.generation, e.trial);
  record_step(c, e.slot, e.ticket.id);
  xum_result result;
  c->invoked = true;
  c->raw = xum_apply(&c->m, &c->mw, sizeof c->mw, &e, c->now, &result);
  record_step(c, 200u + (cid)e.op, c->raw);
  return c->raw == XUM_OK;
}
bool coord_module(coordinator *c, xum_event e) {
  c->invoked = false;
  switch (e.op) {
  case XUM_STAGE:
  case XUM_VERIFY:
  case XUM_INSTALL:
  case XUM_PLAN:
  case XUM_PREPARE:
  case XUM_TRIAL_START:
  case XUM_ADVANCE:
  case XUM_RETRY:
    if (!coord_gate(c) || c->r.rec.intent_boot)
      return false;
    if (e.op == XUM_PLAN &&
        !match_config(
            c, &(xum_graph){.selected = e.selected, .enabled = e.enabled},
            c->r.rec.pending))
      return false;
    if (e.op == XUM_TRIAL_START &&
        !match_config(c, &c->m.next, c->r.rec.pending))
      return false;
    break;
  case XUM_EXIT:
  case XUM_QUARANTINE:
  case XUM_TIMEOUT:
    break;
  default:
    return false;
  }
  return mod_call(c, e);
}
bool coord_revoke(coordinator *c, size_t i, cid activation) {
  if (i >= c->m.count || !activation || activation != c->m.builds[i].activation)
    return false;
  if ((c->closed & BIT(i)) && c->rev_activation[i] == activation)
    return true;
  c->closed |= BIT(i);
  c->rev_activation[i] = activation;
  c->incoming |= BIT(i);
  return true;
}
static bool same_receipt(receipt a, receipt b) {
  return a.boot == b.boot && a.coord == b.coord && a.action == b.action &&
         a.key == b.key && a.seq == b.seq && a.instance == b.instance &&
         xum_matches(a.inner, b.inner);
}
static bool current(const coordinator *c, receipt a) {
  xum_ticket t = a.inner;
  return c->epoch && t.slot < c->m.count && (unsigned)t.kind < XUM_ACTIONS &&
         a.boot == c->r.boot && a.seq == c->r.rec.seq &&
         a.instance == c->instance && a.key && a.key == c->keys[t.slot] &&
         xum_matches(t, c->m.builds[t.slot].pending[t.kind]);
}
// A valid outstanding START stays tracked during a freeze. Only settle it
// after cleanup has begun, when a late success results in a compensating STOP.
static bool can_settle(const coordinator *c, xum_ticket t) {
  return t.kind != XUM_START || c->m.builds[t.slot].runtime == XUM_STOPPING ||
         (coord_gate(c) && !c->r.rec.intent_boot &&
          !((c->closed | c->session_hold) & BIT(t.slot)));
}
bool coord_receive(coordinator *c, receipt a) {
  if (!current(c, a) || !can_settle(c, a.inner))
    return false;
  lane *l = &c->lanes[a.inner.slot * XUM_ACTIONS + a.inner.kind];
  if (!l->waiting || !same_receipt(l->sent, a))
    return false;
  l->arrived = true;
  return true;
}
static bool runnable(const coordinator *c, size_t n) {
  size_t i = n / XUM_ACTIONS;
  if (!c->epoch || i >= c->m.count || c->lanes[n].waiting)
    return false;
  const xum_ticket *t = &c->m.builds[i].pending[n % XUM_ACTIONS];
  return t->id &&
         (t->kind != XUM_START || (coord_gate(c) && !c->r.rec.intent_boot &&
                                   !((c->closed | c->session_hold) & BIT(i))));
}
static void issue(coordinator *c, size_t n) {
  size_t i = n / XUM_ACTIONS;
  xum_ticket t = c->m.builds[i].pending[n % XUM_ACTIONS];
  if (!c->keys[i] || c->serial == UINT64_MAX) {
    c->frozen = true;
    return;
  }
  if ((t.kind == XUM_REVOKE || t.kind == XUM_RETIRE) &&
      !clean(c, i, t.kind == XUM_RETIRE))
    return;
  c->lanes[n] = (lane){.sent = {c->r.boot, c->epoch, ++c->serial, c->keys[i],
                                c->r.rec.seq, c->instance, t},
                       .waiting = true};
}
void coord_absorb(coordinator *c) {
  if (c->count)
    c->frozen = true;
  // 1. Snapshot tightening. Ingress already closed each affected gate.
  c->ready |= c->incoming;
  c->incoming = 0;
}
void coord_receipts(coordinator *c) {
  // 2. One bounded receipt sweep, even under continuous tightening.
  for (size_t n = 0; n < C_LANES; n++) {
    lane *l = &c->lanes[n];
    if (!l->waiting)
      continue;
    if (!current(c, l->sent)) {
      *l = (lane){0};
      continue;
    }
    if (!l->arrived || !can_settle(c, l->sent.inner))
      continue;
    xum_ticket t = l->sent.inner;
    if (mod_call(c, (xum_event){.op = c->m.builds[t.slot].unknown[t.kind]
                                          ? XUM_RECONCILE
                                          : XUM_ACK,
                                .ticket = t,
                                .success = true})) {
      c->processed++;
      *l = (lane){0};
    }
  }
}
void coord_cleanup(coordinator *c) {
  // 3. Each eligible slot gets at most one attempt.
  for (size_t j = 0; j < XUM_MAX; j++) {
    size_t i = (c->cursor + j) % XUM_MAX;
    if (c->ready & BIT(i)) {
      c->attempts++;
      if (c->rev_activation[i] != c->m.builds[i].activation)
        c->frozen = true;
      else if (clean(c, i, false))
        c->ready &= ~BIT(i);
    }
  }
  for (size_t j = 0; j < C_LANES; j++) {
    size_t n = (c->cursor * XUM_ACTIONS + j) % C_LANES;
    if (runnable(c, n))
      issue(c, n);
  }
  c->cursor = (c->cursor + 1) % XUM_MAX;
}
bool coord_busy(const coordinator *c) {
  if (c->ready || c->incoming)
    return true;
  for (size_t n = 0; n < C_LANES; n++) {
    const lane *l = &c->lanes[n];
    if (runnable(c, n) || (l->arrived && can_settle(c, l->sent.inner)))
      return true;
  }
  return false;
}
