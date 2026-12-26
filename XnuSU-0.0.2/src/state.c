#include "internal.h"
void xum_init(xum_store *s) {
  *s = (xum_store){.epoch = 1, .serial = 1, .committed = 1};
}
const xum_build *xum_inspect(const xum_store *s, size_t slot) {
  return s && slot < s->count ? &s->builds[slot] : NULL;
}
bool xum_matches(xum_ticket a, xum_ticket b) {
  return a.id && a.id == b.id && a.epoch == b.epoch &&
         a.activation == b.activation && a.instance == b.instance &&
         a.generation == b.generation && a.subject == b.subject &&
         a.kind == b.kind && a.slot == b.slot && a.full == b.full;
}
static xum_code stage(xum_store *s, const xum_manifest *m, xum_result *r) {
  if (!m || m->deps > XUM_KEYS || m->claims > XUM_KEYS ||
      m->optional > XUM_KEYS || m->required > XUM_KEYS ||
      !memchr(m->module, 0, 64) || !memchr(m->build, 0, 64))
    return XUM_INVALID;
  EACH(i) {
    const xum_manifest *a = &s->builds[i].manifest;
    if (!strcmp(m->module, a->module) && !strcmp(m->build, a->build)) {
      r->slot = i;
      return xum_same(m, a) ? XUM_NO_CHANGE : XUM_ID_CONFLICT;
    }
  }
  if (s->count == XUM_MAX)
    return XUM_CAPACITY;
  r->slot = s->count;
  s->builds[s->count++].manifest = *m;
  return XUM_OK;
}
static bool busy(const xum_build *b) {
  return b->pending[XUM_START].id || b->pending[XUM_STOP].id ||
         b->pending[XUM_REVOKE].id || b->frozen;
}
static void send(xum_store *s, size_t i, xum_action k, xum_id id, bool full) {
  xum_build *b = &s->builds[i];
  b->pending[k] = (xum_ticket){id,
                               s->epoch,
                               b->activation,
                               b->instance,
                               s->candidate ? s->candidate : s->committed,
                               i + 1,
                               k,
                               i,
                               full};
  b->unknown[k] = false;
}
// Each activation owns six consecutive IDs: activation, instance, start,
// initial stop, compensating stop and revoke.
static void cleanup(xum_store *s, size_t i) {
  xum_build *b = &s->builds[i];
  b->gate = false;
  if (b->dirty && !b->pending[XUM_REVOKE].id) {
    send(s, i, XUM_REVOKE, b->reserved + 5, false);
    b->dirty = false;
  }
  if ((b->runtime == XUM_ACTIVE || b->runtime == XUM_STARTING) &&
      !b->pending[XUM_STOP].id)
    send(s, i, XUM_STOP, b->reserved + 3, false);
  b->runtime = busy(b) ? XUM_STOPPING : XUM_STOPPED;
}
static void rollback(xum_store *s) {
  // A second rollback must not classify restored instances as candidates.
  if (s->phase == XUM_ROLLBACK || s->phase == XUM_DEGRADED)
    return;
  s->phase = XUM_ROLLBACK;
  s->trial = 0;
  s->reenable = 0;
  s->stopping = s->affected & s->next.enabled;
  EACH(i) if (s->builds[i].activation < s->candidate) s->stopping &= ~BIT(i);
  EACH(i) {
    xum_build *b = &s->builds[i];
    if (!(s->stopping & BIT(i)))
      continue;
    b->gate = false;
    if (b->dirty && !b->instance)
      cleanup(s, i);
    // A start can finish between rejection and the first reverse-order step.
    if (b->runtime == XUM_STARTING)
      cleanup(s, i);
  }
}
static void close_plan(xum_store *s) {
  s->phase = XUM_IDLE;
  s->reason = XUM_OK;
  s->candidate = s->trial = 0;
  s->affected = s->reenable = s->stopping = 0;
  s->next = (xum_graph){0};
}
static void isolate(xum_store *s, size_t i) {
  xum_build *b = &s->builds[i];
  b->isolated = true;
  const xum_graph *g = s->candidate ? &s->next : &s->base;
  xum_set group = xum_closure(s, g->enabled, BIT(i)) |
                  xum_closure(s, s->base.enabled, BIT(i));
  for (size_t j = g->n; j; --j) {
    size_t k = g->order[j - 1];
    if (group & BIT(k))
      cleanup(s, k);
  }
  for (size_t j = s->base.n; j; --j) {
    size_t k = s->base.order[j - 1];
    if ((group & BIT(k)) && !(g->enabled & BIT(k)))
      cleanup(s, k);
  }
  cleanup(s, i);
  EACH(k) if (group & BIT(k)) {
    xum_build *x = &s->builds[k];
    x->reason = k == i ? XUM_ISOLATED : XUM_DEPENDENCY;
    if (!busy(x))
      x->runtime = XUM_BLOCKED;
  }
  if (s->candidate) {
    s->affected |= group;
    rollback(s);
  }
}
static xum_code failure(xum_store *s, size_t i) {
  xum_build *b = &s->builds[i];
  if (b->failed)
    return XUM_NO_CHANGE;
  b->failed = true;
  b->runtime = XUM_STOPPED;
  if (++b->crashes >= 3) {
    isolate(s, i);
    return XUM_OK;
  }
  // Stop consumers on the first outage. Only the failed build accrues strikes.
  const xum_graph *g =
      s->candidate &&
              (s->phase == XUM_OBSERVING ||
               (s->phase == XUM_SWITCHING && b->activation > s->candidate))
          ? &s->next
          : &s->base;
  xum_set group = xum_closure(s, g->enabled, BIT(i));
  for (size_t j = g->n; j; --j) {
    size_t k = g->order[j - 1];
    if (k == i || !(group & BIT(k)))
      continue;
    xum_build *consumer = &s->builds[k];
    if (consumer->isolated || (consumer->locked && !(s->reenable & BIT(k))))
      continue;
    cleanup(s, k);
    consumer->reason = XUM_DEPENDENCY;
    if (!busy(consumer))
      consumer->runtime = XUM_BLOCKED;
  }
  cleanup(s, i);
  if (s->candidate && (group & (s->affected | s->next.enabled))) {
    s->affected |= group;
    rollback(s);
  }
  return XUM_OK;
}
static xum_code prepare(xum_store *s, size_t i) {
  xum_build *b = &s->builds[i];
  if (s->used >= XUM_HISTORY)
    return XUM_CAPACITY;
  if (busy(b) || b->dirty || b->gate || b->isolated ||
      (b->locked && !(s->reenable & BIT(i))))
    return XUM_INVALID_STATE;
  if (s->serial > UINT64_MAX - 6)
    return XUM_OVERFLOW;
  b->activation = b->reserved = s->serial + 1;
  s->serial += 6;
  b->instance = 0;
  b->dirty = true;
  b->failed = false;
  b->reason = XUM_OK;
  b->runtime = XUM_STOPPED;
  return XUM_OK;
}
static xum_code launch(xum_store *s, size_t i, const xum_event *e) {
  xum_build *b = &s->builds[i];
  if (busy(b))
    return XUM_WAIT;
  if (b->manifest.required && !(e->required_ok & BIT(i))) {
    b->runtime = XUM_BLOCKED;
    b->reason = XUM_POLICY;
    return XUM_POLICY;
  }
  if (!b->dirty) {
    xum_code rc = prepare(s, i);
    if (rc != XUM_OK)
      return rc;
  }
  b->limited = b->manifest.optional && !(e->optional_ok & BIT(i));
  b->runtime = XUM_STARTING;
  b->instance = b->reserved + 1;
  send(s, i, XUM_START, b->reserved + 2, false);
  return XUM_OK;
}
static xum_code advance(xum_store *s, const xum_event *e, xum_result *r) {
  bool back = s->phase == XUM_ROLLBACK || s->phase == XUM_DEGRADED;
  if (!back && s->phase != XUM_SWITCHING)
    return XUM_INVALID_STATE;
  const xum_graph *old = back ? &s->next : &s->base,
                  *goal = back ? &s->base : &s->next;
  // A rejected candidate with no live work and nothing to rebuild can
  // relinquish its selection. The unresolved revoke stays on the build.
  if (back && !(s->affected & s->base.enabled)) {
    bool orphan = false, pending = false;
    EACH(i) if (s->affected & BIT(i)) {
      const xum_build *b = &s->builds[i];
      if (b->unknown[XUM_REVOKE])
        orphan = true;
      if (b->gate || b->dirty || b->frozen || b->pending[XUM_START].id ||
          b->pending[XUM_STOP].id ||
          (b->pending[XUM_REVOKE].id && !b->unknown[XUM_REVOKE]))
        pending = true;
    }
    if (orphan && !pending) {
      close_plan(s);
      return XUM_UNKNOWN_CLEANUP;
    }
  }
  EACH(i) if (s->affected & BIT(i)) {
    xum_build *b = &s->builds[i];
    if (b->frozen || b->unknown[XUM_STOP] || b->unknown[XUM_REVOKE] ||
        b->unknown[XUM_START]) {
      if (!back)
        rollback(s);
      s->phase = XUM_DEGRADED;
      s->reason = XUM_UNKNOWN_CLEANUP;
      return s->reason;
    }
  }
  for (size_t j = old->n; j; j--) {
    size_t i = old->order[j - 1];
    if (!(s->stopping & BIT(i)))
      continue;
    xum_build *b = &s->builds[i];
    r->slot = i;
    if (b->runtime == XUM_STARTING || b->runtime == XUM_ACTIVE) {
      cleanup(s, i);
      return XUM_OK;
    }
    if (busy(b))
      return XUM_WAIT;
    s->stopping &= ~BIT(i);
  }
  EACH(i) if ((s->affected & BIT(i)) && busy(&s->builds[i])) return XUM_WAIT;
  xum_set excluded = 0;
  if (back) {
    EACH(i)
    if (s->builds[i].locked || s->builds[i].isolated)
      excluded |= BIT(i);
    excluded = xum_closure(s, goal->enabled, excluded);
  }
  for (size_t j = 0; j < goal->n; j++) {
    size_t i = goal->order[j];
    xum_build *b = &s->builds[i];
    if (excluded & BIT(i)) {
      b->runtime = XUM_BLOCKED;
      b->reason = b->locked ? XUM_MANUAL_LOCK
                            : (b->isolated ? XUM_ISOLATED : XUM_DEPENDENCY);
      continue;
    }
    if (b->gate)
      continue;
    r->slot = i;
    xum_code rc = launch(s, i, e);
    if (back && rc == XUM_CAPACITY) {
      s->phase = XUM_DEGRADED;
      s->reason = XUM_CAPACITY;
      return XUM_RECOVERY_CAPACITY;
    }
    if (rc == XUM_POLICY) {
      if (back) {
        s->phase = XUM_DEGRADED;
        s->reason = rc;
      } else
        rollback(s);
    }
    return rc;
  }
  if (back) {
    close_plan(s);
    return XUM_OK;
  }
  if (s->serial == UINT64_MAX)
    return XUM_OVERFLOW;
  s->phase = XUM_OBSERVING;
  s->trial = ++s->serial;
  return XUM_OK;
}
static xum_code receive(xum_store *s, const xum_event *e) {
  xum_ticket t = e->ticket;
  size_t i = t.slot;
  if (!t.id || i >= s->count || (unsigned)t.kind >= XUM_ACTIONS)
    return XUM_INVALID;
  xum_build *b = &s->builds[i];
  xum_action k = t.kind;
  if (k == XUM_REVOKE && t.epoch != s->epoch)
    return XUM_STALE;
  if (!xum_matches(t, b->pending[k])) {
    for (size_t j = 0; j <= XUM_ACTIONS; j++)
      if (xum_matches(b->completed[j], t))
        return e->op == XUM_TIMEOUT
                   ? XUM_STALE
                   : (b->outcome[j] == e->success ? XUM_NO_CHANGE
                                                  : XUM_RECEIPT_CONFLICT);
    for (size_t j = 0; j < s->used; j++)
      if (xum_matches(s->history[j].ticket, t))
        return e->op == XUM_TIMEOUT ? XUM_STALE
                                    : (s->history[j].success == e->success
                                           ? XUM_NO_CHANGE
                                           : XUM_RECEIPT_CONFLICT);
    return XUM_STALE;
  }
  if (e->op == XUM_TIMEOUT ||
      (!e->success && (k != XUM_START || e->op == XUM_RECONCILE))) {
    b->unknown[k] = true;
    if (k == XUM_START)
      cleanup(s, i);
    if (s->candidate && (s->affected & BIT(i)) && k != XUM_RETIRE) {
      rollback(s);
      s->phase = XUM_DEGRADED;
      s->reason = XUM_UNKNOWN_CLEANUP;
    }
    return XUM_UNKNOWN;
  }
  if (s->used < XUM_HISTORY)
    s->history[s->used++] = (xum_record){t, e->success};
  else {
    size_t pos = (size_t)k;
    if (k == XUM_STOP && t.id == b->reserved + 4)
      pos = XUM_ACTIONS;
    b->completed[pos] = t;
    b->outcome[pos] = e->success;
  }
  b->pending[k] = (xum_ticket){0};
  b->unknown[k] = false;
  if (k == XUM_START) {
    if (b->runtime == XUM_STARTING) {
      if (!e->success)
        return failure(s, i);
      b->runtime = XUM_ACTIVE;
      b->gate = true;
      return XUM_OK;
    }
    if (e->success && !b->pending[XUM_STOP].id)
      send(s, i, XUM_STOP, b->reserved + 4, false);
  }
  if (k == XUM_REVOKE && t.full)
    b->frozen = false;
  if (k == XUM_RETIRE) {
    b->state = XUM_REMOVED;
    b->pending[XUM_REVOKE] = (xum_ticket){0};
    b->unknown[XUM_REVOKE] = false;
    b->frozen = false;
  }
  if (!busy(b) && b->runtime == XUM_STOPPING)
    b->runtime = b->reason == XUM_OK ? XUM_STOPPED : XUM_BLOCKED;
  return XUM_OK;
}

static xum_code step(xum_store *s, const xum_event *e, xum_result *r) {
  size_t i = e->slot;
  switch (e->op) {
  case XUM_STAGE:
    return stage(s, e->manifest, r);
  case XUM_PLAN:
    return xum_plan(s, e, r);
  case XUM_TRIAL_START:
    if (s->phase != XUM_PREPARED || s->candidate != e->generation)
      return XUM_STALE;
    s->phase = XUM_SWITCHING;
    s->stopping = s->affected & s->base.enabled;
    return XUM_OK;
  case XUM_ADVANCE:
    return advance(s, e, r);
  case XUM_ACCEPT:
  case XUM_REJECT:
    if (!s->candidate || e->generation != s->candidate ||
        e->trial != s->trial || s->phase == XUM_ROLLBACK ||
        s->phase == XUM_DEGRADED)
      return XUM_STALE;
    if (e->op == XUM_REJECT) {
      rollback(s);
      return XUM_OK;
    }
    if (s->phase != XUM_OBSERVING)
      return XUM_INVALID_STATE;
    EACH(j) if (s->next.enabled & BIT(j)) {
      xum_build *x = &s->builds[j];
      if (!x->gate || busy(x) || x->isolated)
        return XUM_WAIT;
    }
    EACH(j) if (s->reenable & BIT(j)) s->builds[j].locked = false;
    s->refs |= s->base.selected;
    s->base = s->next;
    s->committed = s->candidate;
    close_plan(s);
    return XUM_OK;
  case XUM_ACK:
  case XUM_RECONCILE:
  case XUM_TIMEOUT:
    return receive(s, e);
  case XUM_BOOT_FAILURE:
    if (s->candidate)
      rollback(s);
    return XUM_OK;
  case XUM_RESTART:
    if (s->epoch == UINT64_MAX || s->serial > UINT64_MAX - s->count)
      return XUM_OVERFLOW;
    s->epoch++;
    EACH(j) {
      xum_build *x = &s->builds[j];
      if (x->state != XUM_INSTALLED && x->state != XUM_REMOVING)
        continue;
      cleanup(s, j);
      x->frozen = true;
      x->runtime = XUM_STOPPING;
      send(s, j, XUM_REVOKE, ++s->serial, true);
    }
    if (s->candidate) {
      s->affected = (BIT(s->count) - 1u);
      rollback(s);
    }
    return XUM_OK;
  default:
    break;
  }
  if (i >= s->count)
    return XUM_INVALID;
  xum_build *b = &s->builds[i];
  r->slot = i;
  switch (e->op) {
  case XUM_VERIFY:
    if (b->state != XUM_STAGED)
      return XUM_INVALID_STATE;
    b->state = xum_verify(&b->manifest) ? XUM_VERIFIED : XUM_REJECTED;
    return b->state == XUM_VERIFIED ? XUM_OK : XUM_INVALID_SPEC;
  case XUM_INSTALL:
    if (b->state != XUM_VERIFIED)
      return XUM_INVALID_STATE;
    b->state = XUM_INSTALLED;
    return XUM_OK;
  case XUM_DISCARD:
    if (b->state != XUM_VERIFIED && b->state != XUM_REJECTED &&
        b->state != XUM_STAGED)
      return XUM_INVALID_STATE;
    b->state = XUM_REMOVED;
    return XUM_OK;
  case XUM_RELEASE:
    if (!(s->refs & BIT(i)))
      return XUM_NO_CHANGE;
    s->refs &= ~BIT(i);
    return XUM_OK;
  case XUM_REMOVE:
    if (b->state == XUM_REMOVING)
      return XUM_NO_CHANGE;
    if (b->state != XUM_INSTALLED)
      return XUM_INVALID_STATE;
    if (((s->refs | s->base.selected | s->next.selected) & BIT(i)) || b->gate ||
        b->dirty || b->pending[XUM_STOP].id || b->pending[XUM_START].id ||
        (b->pending[XUM_REVOKE].id && !b->unknown[XUM_REVOKE]) || b->frozen)
      return XUM_IN_USE;
    if (s->serial == UINT64_MAX)
      return XUM_OVERFLOW;
    b->state = XUM_REMOVING;
    send(s, i, XUM_RETIRE, ++s->serial, false);
    return XUM_OK;
  case XUM_PREPARE:
    if (s->phase != XUM_PREPARED || s->candidate != e->generation ||
        !(s->affected & s->next.enabled & BIT(i)))
      return XUM_INVALID_STATE;
    return prepare(s, i);
  case XUM_QUARANTINE:
    if (b->state != XUM_INSTALLED)
      return XUM_INVALID_STATE;
    if (b->isolated)
      return XUM_NO_CHANGE;
    isolate(s, i);
    return XUM_OK;
  case XUM_CLEAR:
    if (!b->isolated || busy(b))
      return XUM_INVALID_STATE;
    b->locked = true;
    b->isolated = false;
    b->crashes = 0;
    b->reason = XUM_MANUAL_LOCK;
    return XUM_OK;
  case XUM_EXIT:
  case XUM_STABLE:
    if (!e->instance || e->instance != b->instance)
      return XUM_STALE;
    if (e->op == XUM_EXIT && b->failed)
      return XUM_NO_CHANGE;
    if (!b->gate)
      return XUM_STALE;
    if (e->op == XUM_STABLE) {
      b->crashes = 0;
      return XUM_OK;
    }
    return failure(s, i);
  case XUM_RETRY:
    if (s->candidate || !(s->base.enabled & BIT(i)) || b->locked ||
        b->isolated || b->gate)
      return XUM_INVALID_STATE;
    for (size_t j = 0; j < b->manifest.deps; j++) {
      bool ready = false;
      EACH(k)
      if (s->builds[k].gate &&
          !strcmp(s->builds[k].manifest.module, b->manifest.dep[j].name))
        ready = true;
      if (!ready)
        return XUM_DEPENDENCY;
    }
    return launch(s, i, e);
  default:
    return XUM_INVALID;
  }
}
xum_code xum_apply(xum_store *s, xum_store *w, size_t bytes, const xum_event *e,
                   xum_id now, xum_result *out) {
  if (!s || !w || w == s || !e || !out)
    return XUM_INVALID;
  if (bytes < sizeof *w)
    return XUM_CAPACITY;
  if (now < s->now)
    return XUM_CLOCK;
  *w = *s;
  xum_result r = {.slot = XUM_MAX, .other = XUM_MAX};
  xum_code rc = step(w, e, &r);
  if (rc == XUM_INVALID || rc == XUM_CLOCK || rc == XUM_OVERFLOW ||
      rc == XUM_CAPACITY)
    return rc;
  w->now = now;
  *s = *w;
  r.code = rc;
  *out = r;
  return rc;
}
