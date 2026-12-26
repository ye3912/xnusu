#include "internal.h"
static bool same(xr_config a, xr_config b) {
  return a.id == b.id && a.selected == b.selected && a.enabled == b.enabled;
}
static bool equal(const xr_event *a, const xr_event *b) {
  const xr_module_view *x = &a->module, *y = &b->module;
  return a->boot == b->boot && a->id == b->id && a->source == b->source &&
         a->op == b->op && a->stage == b->stage && a->seq == b->seq &&
         a->trial == b->trial && a->mode == b->mode &&
         a->healthy == b->healthy && a->verified == b->verified &&
         same(a->config, b->config) && x->epoch == y->epoch &&
         x->candidate == y->candidate && x->trial == y->trial &&
         x->committed == y->committed && same(x->config, y->config) &&
         x->phase == y->phase && x->verified == y->verified &&
         x->clean == y->clean;
}
xr_decision xur_arbitrate(xr_triggers t) {
  xr_mode order[] = {t.storage, t.boot_args, t.hardware, t.manual, t.automatic};
  xr_decision d = {XR_NORMAL, 0, 0};
  for (unsigned i = 0; i < 5; i++) {
    xr_mode m = (unsigned)order[i] > XR_DISABLED ? XR_SAFE : order[i];
    if (m != XR_NORMAL)
      d.mask |= 1u << i;
    if (m > d.mode) {
      d.mode = m;
      d.cause = i + 1;
    }
  }
  return d;
}
static void restrict_run(xr_store *s, xr_mode m) {
  if (s->mode < m)
    s->mode = m;
  s->restricted = true;
  s->probe = false;
  s->gate = false;
  s->ready = false;
}
static void freeze(xr_store *s, xr_status why) {
  restrict_run(s, XR_SAFE);
  s->uncertain = true;
  s->media = why;
}
const xr_store *xur_inspect(const xr_store *s) { return s; }
xr_status xur_reopen(xr_store *s, const xr_disk *d) {
  if (!s || !d)
    return XR_INVALID;
  int slot;
  xr_record r;
  xr_status rc = xur_read(d, &r, &slot);
  s->media_ro = d->readonly;
  if (rc != XR_OK) {
    freeze(s, rc);
    return rc;
  }
  if (r.seq < s->rec.seq || r.boot > s->boot) {
    freeze(s, XR_CORRUPT);
    return XR_CORRUPT;
  }
  s->rec = r;
  s->cleanup = s->cleanup || r.cleanup;
  s->uncertain = false;
  s->media = d->readonly ? XR_READ_ONLY : XR_OK;
  // Disk proves publication, never the mode actually exercised by this boot.
  if (d->readonly || r.intent_boot || s->cleanup)
    restrict_run(s, XR_SAFE);
  return s->media;
}
xr_status xur_init(xr_store *s, const xr_disk *d, xr_id boot, xr_id epoch,
                   xr_id window, xr_triggers t) {
  if (!s || !d || !boot || !epoch || !window)
    return XR_INVALID;
  *s = (xr_store){.boot = boot,
                  .epoch = epoch,
                  .window = window,
                  .mode = xur_arbitrate(t).mode};
  s->restricted = s->mode != XR_NORMAL;
  xr_status rc = xur_reopen(s, d);
  xr_record *r = &s->rec;
  if (rc != XR_OK)
    return rc;
  if (boot < r->boot) {
    freeze(s, XR_STALE);
    return XR_STALE;
  }
  if ((r->locked && !r->armed) || r->intent_boot ||
      (r->boot == boot && r->end != XR_NONE))
    restrict_run(s, XR_SAFE);
  return XR_OK;
}
static void discard(xr_record *r) {
  if (!r->pending.id)
    return;
  r->pending_release |= r->pending.selected & ~r->lkg.selected;
  r->rejected = r->pending.id;
  r->pending = (xr_config){0};
  r->intent_boot = r->candidate = r->trial = r->epoch = 0;
}
static void failed(xr_record *r) {
  if (r->mode != XR_NORMAL) {
    r->end = XR_ABORTED_RESTRICTED;
    return;
  }
  r->end = XR_FAILED;
  if (r->pending.id && r->attempt_gen == r->pending.id) {
    r->reverting = 1;
    discard(r);
    return;
  }
  if (r->failures < UINT64_MAX)
    r->failures++;
  if (r->failures >= 3 || r->probe || r->reverting)
    r->locked = 1;
}
static xr_status publish(xr_store *s, xr_disk *d) {
  if (s->uncertain && !d->readonly)
    return XR_RECONCILE_REQUIRED;
  xr_status rc = xr_publish(d, &s->rec);
  if (rc == XR_OK) {
    s->media = XR_OK;
    s->media_ro = false;
  }
  return rc;
}
static xr_status admit(xr_store *s, xr_disk *d) {
  xr_record *r = &s->rec;
  if (d->readonly)
    return XR_READ_ONLY;
  if (s->uncertain)
    return XR_RECONCILE_REQUIRED;
  if (r->boot == s->boot)
    return XR_STALE;
  if (r->end == XR_RUNNING)
    failed(r);
  s->previous = r->boot ? (xr_end)r->end : XR_UNOBSERVED;
  if (r->intent_boot || (r->locked && !r->armed))
    restrict_run(s, XR_SAFE);
  s->probe = r->armed && !s->restricted && !r->intent_boot && !r->pending.id;
  if (r->armed && !s->probe)
    restrict_run(s, XR_SAFE);
  r->armed = 0;
  r->probe = s->probe;
  r->mode = s->mode;
  r->boot = s->boot;
  r->end = XR_RUNNING;
  r->attempt_gen =
      s->restricted ? 0 : (r->pending.id ? r->pending.id : r->lkg.id);
  xr_status rc = publish(s, d);
  if (rc == XR_OK)
    s->gate = !s->restricted;
  return rc;
}
static bool live(const xr_store *s, const xr_module_view *v) {
  return v->epoch == s->epoch && v->phase == XR_OBSERVING && v->candidate &&
         v->trial && v->verified && v->clean && same(s->rec.pending, v->config);
}
static bool autonomous(xr_phase p) {
  return p == XR_ROLLBACK || p == XR_CLEANUP || p == XR_RECOVERY_FULL;
}
static xr_status sync_failure(xr_store *s, xr_disk *d,
                              const xr_module_view *v) {
  if (v->phase == XR_CALL_FULL)
    return XR_CAPACITY;
  if (v->epoch != s->epoch || !v->verified)
    return XR_STALE;
  if (s->cleanup && v->clean && v->phase == XR_NO_TRIAL && !s->rec.pending.id &&
      same(v->config, s->rec.lkg)) {
    s->rec.cleanup = 0;
    xr_status rc = publish(s, d);
    if (rc == XR_OK)
      s->cleanup = false;
    return rc;
  }
  if (!s->rec.pending.id || !autonomous(v->phase) || !v->verified ||
      !same(s->rec.pending, v->config) ||
      (s->candidate && v->candidate != s->candidate) || s->rec.intent_boot)
    return XR_STALE;
  s->cleanup = v->phase == XR_CLEANUP;
  s->rec.cleanup = s->cleanup;
  if (s->cleanup || v->phase == XR_RECOVERY_FULL)
    s->rec.locked = 1;
  s->ready = false;
  s->trial = 0;
  s->gate = false;
  s->rec.end = v->phase == XR_RECOVERY_FULL ? XR_RESOURCE_FAILURE : XR_FAILED;
  s->rec.reverting = v->phase == XR_ROLLBACK;
  discard(&s->rec);
  restrict_run(s, XR_SAFE);
  xr_status rc = publish(s, d);
  return rc == XR_OK ? XR_DEGRADED : rc;
}
static xr_status finish(xr_store *s, xr_disk *d, const xr_module_view *v) {
  xr_record *r = &s->rec;
  if (!r->intent_boot || v->epoch != r->epoch || r->epoch != s->epoch ||
      v->committed != r->candidate || !v->verified || !v->clean ||
      v->phase != XR_ACCEPTED || !same(v->config, r->pending))
    return XR_STALE;
  r->pending_release |= r->lkg.selected & ~r->pending.selected;
  r->lkg = r->pending;
  r->pending = (xr_config){0};
  r->intent_boot = r->candidate = r->trial = r->epoch = 0;
  r->end = XR_SUCCEEDED;
  r->failures = r->reverting = 0;
  xr_status rc = publish(s, d);
  s->accepted = rc == XR_OK;
  return rc;
}
static xr_status stable(xr_store *s, xr_disk *d, const xr_event *e) {
  xr_record *r = &s->rec;
  if (s->stage != 6 || !e->healthy || !s->healthy || s->now < s->window_start ||
      s->now - s->window_start < s->window)
    return XR_WAIT;
  if (s->uncertain)
    return XR_RECONCILE_REQUIRED;
  if (r->boot != s->boot || r->end != XR_RUNNING)
    return XR_STALE;
  s->stage = 7;
  if (s->restricted) {
    r->mode = s->mode;
    r->end = XR_SAFE_COMPLETED;
    if (r->probe) {
      r->locked = 1;
      r->armed = 0;
    }
    return publish(s, d);
  }
  if (!s->gate)
    return XR_DENIED;
  if (r->pending.id) {
    if (!s->ready || !live(s, &e->module) || e->module.trial != s->trial ||
        e->module.candidate != s->candidate) {
      s->stage = 6;
      return XR_STALE;
    }
    return XR_OK;
  }
  if (!e->verified || !same(e->config, r->lkg)) {
    s->stage = 6;
    return XR_WAIT;
  }
  if (r->reverting)
    s->attribution = XR_SUSPECTED;
  r->end = XR_SUCCEEDED;
  r->reverting = r->failures = 0;
  if (s->probe && r->probe)
    r->locked = 0;
  return publish(s, d);
}
static xr_status step(xr_store *s, xr_disk *d, const xr_event *e,
                      xr_result *out) {
  xr_record *r = &s->rec;
  const xr_module_view *v = &e->module;
  switch (e->op) {
  case XR_STAGE:
    if (e->stage > 6)
      return XR_ORDER;
    if (e->stage <= s->stage)
      return e->stage == s->stage ? XR_NO_CHANGE : XR_STALE;
    if (e->stage != s->stage + 1)
      return XR_ORDER;
    if (e->stage == 4) {
      s->stage = 4;
      return admit(s, d);
    }
    if (e->stage == 5 && !s->restricted) {
      if (!s->gate)
        return XR_DENIED;
      if (r->pending.id) {
        if (!live(s, v))
          return XR_WAIT;
        s->ready = true;
        s->candidate = v->candidate;
        s->trial = v->trial;
      } else if (!e->verified)
        return XR_WAIT;
    }
    if (e->stage == 6) {
      s->window_start = s->now;
      s->healthy = true;
    }
    s->stage = e->stage;
    return XR_OK;
  case XR_HEALTH_RESET:
    if (s->stage != 6)
      return XR_ORDER;
    s->healthy = e->healthy;
    s->window_start = s->now;
    return XR_OK;
  case XR_STABLE:
    return stable(s, d, e);
  case XR_TIGHTEN:
    if (e->mode <= s->mode)
      return XR_NO_CHANGE;
    restrict_run(s, e->mode);
    return XR_OK;
  case XR_MODULE_EXIT:
    if (!e->verified)
      return XR_INVALID;
    s->module_attribution = XR_CONFIRMED;
    return XR_OK;
  case XR_SYNC:
    return sync_failure(s, d, v);
  case XR_CANCEL:
  case XR_ABORT: {
    if (e->op == XR_CANCEL && !e->verified)
      return XR_DENIED;
    if (r->boot != s->boot || r->end != XR_RUNNING)
      return XR_STALE;
    if (r->pending.id && !s->restricted && autonomous(v->phase))
      return sync_failure(s, d, v);
    if (s->restricted)
      r->mode = s->mode;
    bool stop = r->pending.id && !s->restricted;
    if (e->op == XR_CANCEL) {
      r->end = XR_CANCELLED;
      if (stop)
        discard(r);
    } else
      failed(r);
    s->gate = false;
    s->ready = false;
    xr_status rc = publish(s, d);
    if (rc == XR_OK && stop && v->epoch == s->epoch && v->verified &&
        v->candidate &&
        (!s->candidate || v->candidate == s->candidate) &&
        v->trial == s->trial) {
      out->action = s->trial ? XR_REJECT : XR_BOOT_FAILURE;
      out->candidate = v->candidate;
      out->trial = v->trial;
    }
    return rc;
  }
  case XR_REGISTER: {
    if (d->readonly)
      return XR_READ_ONLY;
    if (!e->verified || !xr_config_valid(e->config))
      return XR_INVALID;
    if (s->restricted || s->uncertain || r->locked || r->intent_boot ||
        r->pending.id || r->reverting || e->config.id <= r->highest ||
        (s->stage >= 4 && r->end != XR_SUCCEEDED))
      return XR_DENIED;
    xr_id ids[XR_LISTS];
    if (xur_protected(d, ids) >= 3)
      return XR_CAPACITY;
    r->highest = e->config.id;
    r->pending = e->config;
    return publish(s, d);
  }
  case XR_PREPARE_ACCEPT:
    if (d->readonly)
      return XR_READ_ONLY;
    if (s->stage != 7 || !s->ready || s->restricted || !s->gate ||
        !e->healthy || r->intent_boot || r->end != XR_RUNNING)
      return XR_DENIED;
    if (!live(s, v) || v->trial != s->trial || v->candidate != s->candidate)
      return XR_STALE;
    r->intent_boot = s->boot;
    r->epoch = s->epoch;
    r->candidate = v->candidate;
    r->trial = v->trial;
    r->end = XR_AWAITING;
    {
      xr_status rc = publish(s, d);
      if (rc == XR_OK) {
        out->action = XR_ACCEPT;
        out->candidate = v->candidate;
        out->trial = v->trial;
      }
      return rc;
    }
  case XR_RECOVER_INTENT:
  case XR_COMMIT:
    if (d->readonly)
      return XR_READ_ONLY;
    if (!r->intent_boot || r->intent_boot != s->boot)
      return XR_STALE;
    if (v->phase == XR_NOT_READY)
      return XR_WAIT;
    if (e->op == XR_RECOVER_INTENT && live(s, v) && v->trial == r->trial &&
        v->candidate == r->candidate && r->epoch == s->epoch) {
      out->candidate = r->candidate;
      out->trial = r->trial;
      discard(r);
      r->end = XR_CANCELLED;
      restrict_run(s, XR_SAFE);
      xr_status rc = publish(s, d);
      if (rc == XR_OK)
        out->action = XR_REJECT;
      return rc;
    }
    return finish(s, d, v);
  case XR_RESOLVE:
  case XR_CLEAR:
    if (d->readonly)
      return XR_READ_ONLY;
    if (s->stage != 7 || !s->restricted || s->mode == XR_DISABLED ||
        !e->verified || s->cleanup || !v->clean || s->uncertain ||
        r->end != XR_SAFE_COMPLETED || !same(e->config, r->lkg) ||
        e->seq != r->seq)
      return XR_DENIED;
    if (e->op == XR_RESOLVE) {
      if (!r->intent_boot || e->trial != r->trial || !v->verified ||
          v->candidate != r->candidate)
        return XR_STALE;
      discard(r);
      r->locked = 1;
      r->armed = 0;
    } else {
      if (r->intent_boot || r->pending.id || !r->locked || !e->healthy)
        return XR_DENIED;
      if (r->armed)
        return XR_NO_CHANGE;
      if (r->probe_id == UINT64_MAX)
        return XR_OVERFLOW;
      r->armed = 1;
      r->probe_id++;
    }
    return publish(s, d);
  case XR_MIRROR:
    if (d->readonly)
      return XR_READ_ONLY;
    if (s->uncertain || r->intent_boot)
      return XR_DENIED;
    return publish(s, d);
  default:
    return XR_INVALID;
  }
}

static xr_status apply(xr_store *s, xr_store *w, size_t bytes, xr_disk *d,
                       const xr_event *e, xr_id now, xr_result *out) {
  if (!s || !w || w == s || !d || !e || !out || !e->id || !e->boot ||
      (unsigned)e->source >= XR_SOURCES ||
      (unsigned)e->op > XR_RECOVER_INTENT || (unsigned)e->mode > XR_DISABLED)
    return XR_INVALID;
  if (bytes < sizeof *w)
    return XR_CAPACITY;
  if (e->boot != s->boot || (e->module.epoch && e->module.epoch != s->epoch) ||
      (!e->module.epoch && (e->op == XR_RESOLVE || e->op == XR_CLEAR ||
                            e->op == XR_MODULE_EXIT || e->op == XR_SYNC)))
    return XR_STALE;
  if (now < s->now)
    return XR_CLOCK;
  const xr_event *last = &s->last[e->source];
  if (e->id < last->id)
    return XR_STALE;
  if (e->id == last->id)
    return equal(e, last) ? XR_NO_CHANGE : XR_CONFLICT;
  *w = *s;
  w->now = now;
  w->media_ro = d->readonly;
  xr_result result = {0};
  xr_status rc = step(w, d, e, &result);
  if (rc == XR_INVALID || rc == XR_CAPACITY || rc == XR_CLOCK ||
      rc == XR_OVERFLOW)
    return rc;
  if (rc == XR_READ_ONLY || rc == XR_INTERRUPTED || rc == XR_NO_SPACE ||
      rc == XR_RECONCILE_REQUIRED || rc == XR_CORRUPT || rc == XR_SCHEMA ||
      rc == XR_BLANK) {
    w->rec = s->rec;
    w->stage = e->op == XR_STAGE && e->stage == 4 ? 4 : s->stage;
    freeze(w, rc);
    result = (xr_result){0};
  }
  if (rc == XR_STALE || rc == XR_ORDER || rc == XR_DENIED || rc == XR_WAIT) {
    w->rec = s->rec;
    w->stage = s->stage;
    result = (xr_result){0};
  }
  // Only accepted events consume an ID. Storage faults latch separately.
  if (rc == XR_OK || rc == XR_NO_CHANGE || rc == XR_DEGRADED)
    w->last[e->source] = *e;
  w->log[w->log_next] = (xr_diag){
      s->boot, e->id, now, rc,
      e->op == XR_MODULE_EXIT ? w->module_attribution : w->attribution};
  w->log_next = (w->log_next + 1) % XR_LOG;
  if (w->log_count < XR_LOG)
    w->log_count++;
  result.can_load = w->gate;
  result.status = rc;
  *s = *w;
  *out = result;
  return rc;
}
xr_status xur_apply(xr_store *s, xr_store *w, size_t bytes, xr_disk *d,
                    const xr_event *e, xr_id now, xr_result *out) {
  if (!out)
    return XR_INVALID;
  *out = (xr_result){0};
  xr_status rc = apply(s, w, bytes, d, e, now, out);
  out->status = rc;
  return rc;
}
xr_status xur_release_check(const xr_store *s, const xr_disk *d,
                            const xr_release *q) {
  if (!s || !d || !q || !q->key || q->key > XR_KEYS)
    return XR_INVALID;
  if (d->readonly)
    return XR_READ_ONLY;
  if (d->full)
    return XR_NO_SPACE;
  if (s->uncertain || s->cleanup || q->epoch != s->epoch ||
      q->seq != s->rec.seq || !q->verified)
    return XR_STALE;
  if (q->selected || q->inflight)
    return XR_DENIED;
  if (s->rec.seq == UINT64_MAX)
    return XR_OVERFLOW;
  xr_id bit = UINT64_C(1) << (q->key - 1);
  if (!(s->rec.pending_release & bit))
    return XR_NO_CHANGE;
  xr_record latest;
  int slot;
  if (xur_read(d, &latest, &slot) != XR_OK || latest.seq != s->rec.seq)
    return XR_STALE;
  for (int i = 0; i < 2; i++) {
    xr_record r;
    if (xr_slot(d->slot[i], &r) != XR_OK || r.intent_boot ||
        ((r.lkg.selected | r.pending.selected) & bit) ||
        !(r.pending_release & bit))
      return XR_DENIED;
  }
  return XR_OK;
}
xr_status xur_release_finish(xr_store *s, xr_disk *d, const xr_release *q) {
  xr_status rc = xur_release_check(s, d, q);
  if (rc != XR_OK)
    return rc;
  if (!q->bit_clear)
    return XR_WAIT;
  xr_record r = s->rec;
  r.pending_release &= ~(UINT64_C(1) << (q->key - 1));
  rc = xr_publish(d, &r);
  if (rc == XR_OK)
    s->rec = r;
  else
    freeze(s, rc);
  return rc;
}
