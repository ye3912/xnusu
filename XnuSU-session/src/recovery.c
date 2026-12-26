#include "coord_internal.h"
// A trusted host catalog gives each immutable build a stable 1-based key.
bool match_config(const coordinator *c, const xum_graph *g, xr_config cfg) {
  xum_set all = 0, selected = 0, enabled = 0;
  if (!cfg.id || g->selected >> c->m.count || g->enabled & ~g->selected)
    return false;
  for (size_t i = 0; i < c->m.count; i++) {
    cid k = c->keys[i];
    if (!k || k > XR_KEYS || (all & BIT(k - 1)))
      return false;
    all |= BIT(k - 1);
    if (g->selected & BIT(i)) {
      if (c->m.builds[i].state != XUM_INSTALLED)
        return false;
      selected |= BIT(k - 1);
    }
    if (g->enabled & BIT(i))
      enabled |= BIT(k - 1);
  }
  return selected == cfg.selected && enabled == cfg.enabled;
}
static bool settled(const coordinator *c) {
  if (c->incoming || c->ready || c->r.cleanup)
    return false;
  for (size_t i = 0; i < c->m.count; i++) {
    const xum_build *b = &c->m.builds[i];
    if (b->frozen)
      return false;
    for (size_t j = 0; j < XUM_ACTIONS; j++)
      if (b->unknown[j] || b->pending[j].id)
        return false;
  }
  return true;
}
static bool bound(const coordinator *c);
static xr_status run(coordinator *c, xr_event e) {
  record_step(c, e.boot, e.id);
  record_step(c, e.stage, e.config.id);
  c->invoked = true;
  c->recovery_status =
      xur_apply(&c->r, &c->rw, sizeof c->rw, c->disk, &e, c->now, &c->rr);
  record_step(c, 300u + (cid)e.op, c->recovery_status);
  return c->recovery_status;
}
xr_status coord_recovery(coordinator *c, xr_event e) {
  c->invoked = false;
  c->rr = (xr_result){0};
  xr_record *r = &c->r.rec;
  xum_store *m = &c->m;
  if (c->frozen || e.op == XR_COMMIT)
    return XR_DENIED;
  if (r->intent_boot && r->probe) {
    c->frozen = true;
    return XR_DENIED;
  }
  if (e.op == XR_RECOVER_INTENT) {
    // A surviving trial without a commit may only be rejected.
    if (!bound(c) || c->r.uncertain || m->phase != XUM_OBSERVING ||
        m->candidate != r->candidate || m->trial != r->trial || !settled(c) ||
        !match_config(c, &m->next, r->pending))
      return XR_DENIED;
    e.module =
        (xr_module_view){c->instance, m->candidate, m->trial, m->committed,
                         r->pending,  XR_OBSERVING, true,     true};
    return run(c, e);
  }
  if (r->pending.id && !c->r.restricted) {
    xr_phase phase = XR_NOT_READY;
    if (m->phase == XUM_OBSERVING)
      phase = XR_OBSERVING;
    if (m->phase == XUM_ROLLBACK)
      phase = XR_ROLLBACK;
    if (m->phase == XUM_DEGRADED)
      phase = m->reason == XUM_CAPACITY ? XR_RECOVERY_FULL : XR_CLEANUP;
    e.module = (xr_module_view){c->instance,
                                m->candidate,
                                m->trial,
                                m->committed,
                                r->pending,
                                phase,
                                match_config(c, &m->next, r->pending),
                                settled(c)};
  }
  if (e.op == XR_PREPARE_ACCEPT && (!coord_gate(c) || c->issued))
    return XR_DENIED;
  // Between OBSERVING and B5 the module has a trial but recovery has
  // not bound it yet. Do not invent a B5 or change the stored trial.
  cid pending = r->pending.id;
  bool gap = (e.op == XR_ABORT || e.op == XR_CANCEL) && pending &&
             coord_gate(c) && c->r.stage == 4 && !c->r.trial &&
             e.module.verified && m->phase == XUM_OBSERVING && m->trial &&
             e.module.trial == m->trial && e.module.candidate == m->candidate;
  xr_status rc = run(c, e);
  if (gap && rc == XR_OK && !c->rr.action && r->rejected == pending &&
      !r->pending.id) {
    c->rr.action = XR_REJECT;
    c->rr.candidate = m->candidate;
    c->rr.trial = m->trial;
  }
  if (rc == XR_OK && c->rr.action == XR_ACCEPT) {
    c->intent = (proof){c->r.boot,    c->epoch, c->instance, m->epoch,
                        m->candidate, m->trial, r->pending};
  }
  return rc;
}
static bool bound(const coordinator *c) {
  const proof *p = &c->intent;
  const xr_record *r = &c->r.rec;
  return !c->frozen && p->boot == c->r.boot && r->intent_boot == p->boot &&
         p->coord == c->epoch && p->instance == c->instance &&
         r->epoch == c->instance && p->epoch == c->m.epoch &&
         p->trial == r->trial && p->candidate == r->candidate &&
         p->target.id == r->pending.id &&
         p->target.selected == r->pending.selected &&
         p->target.enabled == r->pending.enabled;
}
bool coord_deliver(coordinator *c) {
  c->invoked = false;
  xr_result a = c->rr;
  xum_store *m = &c->m;
  if (c->frozen || !a.action || !m->candidate || m->candidate != a.candidate ||
      m->trial != a.trial || c->r.epoch != c->instance ||
      m->phase == XUM_ROLLBACK || m->phase == XUM_DEGRADED)
    return false;
  xum_op op = a.action == XR_REJECT ? XUM_REJECT : XUM_BOOT_FAILURE;
  if (a.action == XR_ACCEPT) {
    if (!bound(c) || c->issued || !coord_gate(c) || c->r.stage != 7 ||
        m->phase != XUM_OBSERVING ||
        !match_config(c, &m->next, c->intent.target))
      return false;
    op = XUM_ACCEPT;
    c->issued = true;
    c->accept_calls++;
  }
  c->rr.action = XR_ACTION_NONE;
  return mod_call(
      c, (xum_event){.op = op, .generation = a.candidate, .trial = a.trial});
}
bool coord_finalize(coordinator *c, xr_event e) {
  c->invoked = false;
  if (c->r.rec.probe && c->r.rec.intent_boot) {
    c->frozen = true;
    return false;
  }
  if (!bound(c) || !c->issued || c->r.uncertain || c->m.phase != XUM_IDLE ||
      c->m.committed != c->intent.candidate ||
      !match_config(c, &c->m.base, c->intent.target) || !settled(c))
    return false;
  e.op = XR_COMMIT;
  e.module = (xr_module_view){c->instance,
                              c->intent.candidate,
                              c->intent.trial,
                              c->m.committed,
                              c->intent.target,
                              XR_ACCEPTED,
                              true,
                              true};
  c->final_calls++;
  return run(c, e) == XR_OK;
}
static bool release_view(coordinator *c, cid key, xr_release *view,
                         size_t *slot) {
  c->invoked = false;
  if (c->frozen || !key || key > XR_KEYS || !settled(c) ||
      c->r.epoch != c->instance || !match_config(c, &c->m.base, c->r.rec.lkg))
    return false;
  size_t i = c->m.count;
  for (size_t j = 0; j < c->m.count; j++)
    if (c->keys[j] == key) {
      if (i != c->m.count)
        return false;
      i = j;
    }
  if (i == c->m.count)
    return false;
  const xum_build *b = &c->m.builds[i];
  xr_release q = {.key = key,
                  .epoch = c->instance,
                  .seq = c->r.rec.seq,
                  .verified = b->state == XUM_INSTALLED,
                  .selected =
                      ((c->m.base.selected | c->m.next.selected) & BIT(i)) != 0,
                  .inflight = b->gate || b->dirty || b->frozen};
  if (xur_release_check(&c->r, c->disk, &q) != XR_OK)
    return false;
  *view = q;
  *slot = i;
  return true;
}
bool coord_release_begin(coordinator *c, cid key, release_ticket *out) {
  xr_release q;
  size_t i;
  if (!out || c->serial == UINT64_MAX || !release_view(c, key, &q, &i))
    return false;
  if (c->releasing.action && c->releasing.seq == c->r.rec.seq)
    return false;
  c->release_calls++;
  if (!mod_call(c, (xum_event){.op = XUM_RELEASE, .slot = i}) &&
      c->raw != XUM_NO_CHANGE)
    return false;
  c->no_change = c->raw == XUM_NO_CHANGE;
  c->releasing = (release_ticket){c->r.boot, c->epoch,    ++c->serial, key,
                                  q.seq,     c->instance, c->m.epoch,  i};
  *out = c->releasing;
  return true;
}
bool coord_release_ack(coordinator *c, release_ticket a) {
  c->invoked = false;
  release_ticket b = c->releasing;
  if (!a.action || a.action != b.action || a.coord != b.coord ||
      a.boot != b.boot || a.key != b.key || a.seq != b.seq ||
      a.instance != b.instance || a.module_epoch != b.module_epoch ||
      a.slot != b.slot || a.coord != c->epoch || a.boot != c->r.boot ||
      a.seq != c->r.rec.seq || a.instance != c->instance ||
      a.module_epoch != c->m.epoch)
    return false;
  size_t i;
  xr_release q;
  if (!release_view(c, a.key, &q, &i) || i != a.slot || (c->m.refs & BIT(i)))
    return false;
  q.bit_clear = true;
  q.no_change = c->no_change;
  c->releasing = (release_ticket){0};
  c->invoked = true;
  c->recovery_status = xur_release_finish(&c->r, c->disk, &q);
  record_step(c, 399, c->recovery_status);
  return c->recovery_status == XR_OK;
}
bool coord_release(coordinator *c, cid key) {
  release_ticket a;
  return coord_release_begin(c, key, &a) && coord_release_ack(c, a);
}
