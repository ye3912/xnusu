#include "internal.h"
#include <string.h>
#define BAD XU_ERR_INVALID_ARGUMENT
static xu_status decide(xu_result *r, xu_decision d) {
  r->decision = d;
  return XU_OK;
}
static xu_grant *grant(xu_store *s, xu_id id) {
  for (size_t i = 0; i < s->ng; i++)
    if (s->grants[i].id == id)
      return &s->grants[i];
  return NULL;
}
static xu_request *req(xu_store *s, xu_id id) {
  for (size_t i = 0; i < s->nreq; i++)
    if (s->requests[i].id == id)
      return &s->requests[i];
  return NULL;
}
static xu_session *sess(xu_store *s, xu_id id) {
  for (size_t i = 0; i < s->ns; i++)
    if (s->sessions[i].id == id)
      return &s->sessions[i];
  return NULL;
}
static xu_subject *subject(xu_store *s, xu_id id) {
  for (size_t i = 0; i < s->nsub; i++)
    if (s->subjects[i].id == id)
      return &s->subjects[i];
  return NULL;
}
xu_status xu_init(xu_store *s, const xu_id *ids, size_t n, size_t limit) {
  return xu_init_limits(s, ids, n, limit, XU_MAX);
}
xu_status xu_init_limits(xu_store *s, const xu_id *ids, size_t n, size_t limit,
                         size_t history) {
  if (!s || !ids || !n || n > XU_MAX || !limit || limit > XU_MAX || !history ||
      history > XU_MAX)
    return BAD;
  xu_store t = {0};
  t.max_open_sessions = limit;
  t.history_limit = history;
  for (size_t i = 0; i < n; i++) {
    if (!ids[i] || subject(&t, ids[i]))
      return BAD;
    t.subjects[t.nsub++].id = ids[i];
  }
  *s = t;
  return XU_OK;
}
static void prompt(xu_result *r, xu_grant *g, xu_action a) {
  r->prompts[r->nprompts++] = (xu_prompt){a, g->target};
}
static void member(xu_result *r, xu_request *q, xu_decision d, bool retry) {
  q->state = d;
  r->members[r->nmembers++] = (xu_member){q->id, d, retry};
}
static void revise(xu_store *s, xu_grant *g, xu_result *r, xu_action a) {
  g->target.revision++;
  g->target.requested_kind = XU_REUSABLE;
  for (size_t i = 0; i < s->nreq; i++) {
    xu_request *q = &s->requests[i];
    if (q->grant_id == g->id && q->state == XU_PENDING &&
        q->requested_kind == XU_ONCE)
      g->target.requested_kind = XU_ONCE;
  }
  prompt(r, g, a);
}
static void end_batch(xu_store *s, xu_grant *g, xu_result *r, xu_decision d) {
  for (size_t i = 0; i < s->nreq; i++) {
    xu_request *q = &s->requests[i];
    if (q->grant_id != g->id || q->state != XU_PENDING)
      continue;
    bool follower = q->id != g->target.primary_request;
    bool skip = follower && d == XU_APPROVED && g->kind == XU_ONCE;
    member(r, q, skip ? XU_NOT_SELECTED : d, follower && d == XU_CANCELLED);
  }
  prompt(r, g, XU_DISMISS);
  g->target.revision++;
}
static xu_decision unavailable(xu_grant_state st) {
  switch (st) {
  case XU_G_EXPIRED:
    return XU_EXPIRED;
  case XU_G_CANCELLED:
    return XU_CANCELLED;
  case XU_G_REVOKED:
    return XU_REVOKED;
  case XU_G_CONSUMED:
    return XU_CONSUMED;
  default:
    return XU_DENIED;
  }
}
static xu_status request(xu_store *s, const xu_event *e, xu_result *r) {
  xu_subject *sub = subject(s, e->subject);
  if (!sub || !e->scope || !e->request_id ||
      (e->requested_kind != XU_ONCE && e->requested_kind != XU_REUSABLE) ||
      (e->grant_id && e->requested_kind != XU_REUSABLE))
    return BAD;
  xu_request *q = req(s, e->request_id);
  if (q && (q->subject != e->subject || q->scope != e->scope ||
            q->requested_kind != e->requested_kind ||
            q->input_grant_id != e->grant_id))
    return BAD;
  if (sub->retired)
    return decide(r, XU_STALE);
  if (q) {
    r->grant_id = q->grant_id;
    return decide(r, q->state);
  }
  xu_grant *g = NULL;
  bool fresh = false;
  if (e->grant_id) {
    g = grant(s, e->grant_id);
    if (!g || g->target.subject != e->subject || g->target.scope != e->scope ||
        g->kind != XU_REUSABLE)
      return decide(r, XU_DENIED);
    if (g->state != XU_G_ACTIVE)
      return decide(r, unavailable(g->state));
  } else {
    for (size_t i = 0; i < s->ng; i++) {
      xu_grant *p = &s->grants[i];
      if (p->state == XU_G_PENDING && p->target.subject == e->subject &&
          p->target.scope == e->scope) {
        g = p;
        break;
      }
    }
    if (!g) {
      if (s->ng == XU_MAX)
        return XU_ERR_CAPACITY;
      if (s->serial == UINT64_MAX)
        return XU_ERR_OVERFLOW;
      g = &s->grants[s->ng++];
      g->id = ++s->serial;
      g->target = (xu_approval_target){
          g->id, e->request_id, e->subject, e->scope, 0, e->requested_kind};
      g->kind = e->requested_kind;
      fresh = true;
    }
  }
  if (s->nreq == XU_MAX)
    return XU_ERR_CAPACITY;
  q = &s->requests[s->nreq++];
  *q = (xu_request){e->request_id,
                    e->subject,
                    e->scope,
                    e->grant_id,
                    g->id,
                    0,
                    e->requested_kind,
                    e->grant_id ? XU_APPROVED : XU_PENDING};
  if (!e->grant_id)
    revise(s, g, r, fresh ? XU_SHOW : XU_UPDATE);
  r->grant_id = g->id;
  return decide(r, q->state);
}
static xu_status approve(xu_store *s, const xu_event *e, xu_ms now,
                         xu_result *r) {
  xu_approval_target a = e->target;
  if (!a.batch || !a.primary_request || !a.subject || !a.scope || !a.revision ||
      (a.requested_kind != XU_ONCE && a.requested_kind != XU_REUSABLE))
    return BAD;
  if (e->op == XU_APPROVE_ONCE) {
    if (!e->claim_duration)
      return BAD;
    if (e->claim_duration > UINT64_MAX - now)
      return XU_ERR_OVERFLOW;
  }
  if (e->op == XU_APPROVE_REUSABLE && e->grant_until && e->grant_until <= now)
    return BAD;
  xu_grant *g = grant(s, a.batch);
  if (!g || g->state != XU_G_PENDING || a.revision != g->target.revision ||
      a.subject != g->target.subject || a.scope != g->target.scope ||
      a.primary_request != g->target.primary_request ||
      a.requested_kind != g->target.requested_kind)
    return decide(r, XU_STALE);
  r->grant_id = g->id;
  if (e->op == XU_DENY) {
    end_batch(s, g, r, XU_DENIED);
    g->state = XU_G_DENIED;
    return decide(r, XU_DENIED);
  }
  if (e->op == XU_APPROVE_ONCE) {
    g->kind = XU_ONCE;
    g->claim_until = now + e->claim_duration;
  } else {
    if (a.requested_kind == XU_ONCE)
      return BAD;
    g->kind = XU_REUSABLE;
    g->grant_until = e->grant_until;
  }
  end_batch(s, g, r, XU_APPROVED);
  g->state = XU_G_ACTIVE;
  return decide(r, XU_APPROVED);
}
static xu_status cancel(xu_store *s, const xu_event *e, xu_result *r) {
  if (!e->request_id)
    return BAD;
  xu_request *q = req(s, e->request_id);
  if (!q)
    return decide(r, XU_STALE);
  xu_grant *g = grant(s, q->grant_id);
  r->grant_id = g->id;
  if (q->state == XU_PENDING) {
    if (q->id == g->target.primary_request) {
      end_batch(s, g, r, XU_CANCELLED);
      g->state = XU_G_CANCELLED;
    } else {
      member(r, q, XU_CANCELLED, false);
      revise(s, g, r, XU_UPDATE);
    }
  } else if (q->state == XU_APPROVED && !q->session_id &&
             g->state == XU_G_ACTIVE) {
    member(r, q, XU_CANCELLED, false);
    if (g->kind == XU_ONCE)
      g->state = XU_G_CANCELLED;
  } else
    return decide(r, XU_NO_CHANGE);
  return decide(r, XU_CANCELLED);
}

static xu_status access_event(xu_store *s, const xu_event *e, xu_ms now,
                              xu_result *r) {
  if (!e->subject || !e->scope || !e->grant_id || !e->request_id)
    return BAD;
  if (e->op == XU_OPEN && (!e->idle_limit || !e->hard_duration))
    return BAD;
  if (e->op == XU_OPEN && e->hard_duration > UINT64_MAX - now)
    return XU_ERR_OVERFLOW;
  if (e->op == XU_USE && !e->session_id)
    return BAD;
  xu_grant *g = grant(s, e->grant_id);
  xu_request *q = req(s, e->request_id);
  if (!g || g->target.subject != e->subject || g->target.scope != e->scope ||
      (q && q->grant_id != g->id))
    return decide(r, XU_DENIED);
  xu_session *x = NULL;
  if (e->op == XU_USE) {
    x = sess(s, e->session_id);
    if (!x || !q || q->session_id != x->id || x->request_id != q->id ||
        x->grant_id != g->id ||
        (g->kind == XU_ONCE && g->bound_session_id != x->id))
      return decide(r, XU_DENIED);
  }
  r->grant_id = g->id;
  if (subject(s, e->subject)->retired || g->state == XU_G_REVOKED ||
      (x && x->reason == XU_BY_REVOKE))
    return decide(r, XU_REVOKED);
  if (!q)
    return decide(r, XU_DENIED);
  if (x) {
    if (x->state == XU_S_CLOSED)
      return decide(r, x->reason == XU_IDLE || x->reason == XU_HARD
                           ? XU_EXPIRED
                           : XU_CLOSED);
    if (g->kind == XU_ONCE
            ? g->state != XU_G_CONSUMED
            : (g->state != XU_G_ACTIVE && g->state != XU_G_EXPIRED))
      return decide(r, XU_DENIED);
    x->last_activity = now;
    return decide(r, XU_ALLOWED);
  }
  if (q->session_id)
    return decide(r, XU_DUPLICATE);
  if (q->state == XU_CANCELLED)
    return decide(r, XU_CANCELLED);
  if (g->state != XU_G_ACTIVE)
    return decide(r, unavailable(g->state));
  if (q->state != XU_APPROVED ||
      (g->kind == XU_ONCE && q->id != g->target.primary_request))
    return decide(r, XU_DENIED);
  if (s->serial == UINT64_MAX)
    return XU_ERR_OVERFLOW;
  if (s->active >= s->max_open_sessions || s->ns >= s->history_limit ||
      s->ns == XU_MAX)
    return XU_ERR_CAPACITY;
  x = &s->sessions[s->ns++];
  *x = (xu_session){
      ++s->serial, g->id,  q->id, e->subject,    e->scope,
      XU_S_OPEN,   now,    now,   e->idle_limit, now + e->hard_duration,
      0,           XU_NONE};
  s->active++;
  q->session_id = x->id;
  r->session_id = x->id;
  if (g->kind == XU_ONCE) {
    g->state = XU_G_CONSUMED;
    g->bound_session_id = x->id;
  }
  return decide(r, XU_OPENED);
}
static bool revoke(xu_store *s, xu_grant *g, xu_ms now, xu_result *r,
                   bool retire) {
  bool change = g->state == XU_G_ACTIVE || g->state == XU_G_PENDING ||
                g->state == XU_G_CONSUMED;
  if (g->state == XU_G_PENDING)
    end_batch(s, g, r, retire ? XU_STALE : XU_REVOKED);
  if (change)
    g->state = XU_G_REVOKED;
  // Expiry blocks admission, but may leave live sessions.
  for (size_t i = 0; i < s->ns; i++) {
    xu_session *x = &s->sessions[i];
    if (x->grant_id == g->id && x->state == XU_S_OPEN) {
      xu_finish(s, x, retire ? XU_SUBJECT_RETIRED : XU_BY_REVOKE, now);
      r->closed_sessions++;
      change = true;
    }
  }
  return change;
}
static xu_status step(xu_store *s, const xu_event *e, xu_ms now, xu_result *r) {
  switch (e->op) {
  case XU_REQUEST:
    return request(s, e, r);
  case XU_APPROVE_ONCE:
  case XU_APPROVE_REUSABLE:
  case XU_DENY:
    return approve(s, e, now, r);
  case XU_CANCEL:
    return cancel(s, e, r);
  case XU_OPEN:
  case XU_USE:
    return access_event(s, e, now, r);
  case XU_CLOSE: {
    if (!e->session_id)
      return BAD;
    xu_session *x = sess(s, e->session_id);
    if (!x)
      return decide(r, XU_STALE);
    if (x->state == XU_S_CLOSED)
      return decide(r, XU_NO_CHANGE);
    xu_finish(s, x, XU_MANUAL, now);
    r->closed_sessions = 1;
    return decide(r, XU_CLOSED);
  }
  case XU_REVOKE: {
    if (!e->grant_id)
      return BAD;
    xu_grant *g = grant(s, e->grant_id);
    if (!g)
      return decide(r, XU_STALE);
    r->grant_id = g->id;
    return decide(r, revoke(s, g, now, r, false) ? XU_REVOKED : XU_NO_CHANGE);
  }
  case XU_RETIRE_SUBJECT: {
    if (!e->subject)
      return BAD;
    xu_subject *p = subject(s, e->subject);
    if (!p)
      return decide(r, XU_STALE);
    if (p->retired)
      return decide(r, XU_NO_CHANGE);
    p->retired = true;
    for (size_t i = 0; i < s->ng; i++)
      if (s->grants[i].target.subject == p->id)
        revoke(s, &s->grants[i], now, r, true);
    return decide(r, XU_REVOKED);
  }
  case XU_TICK:
    return decide(r, XU_NO_CHANGE);
  default:
    return BAD;
  }
}
xu_status xu_apply_batch(xu_store *s, const xu_event *events, size_t n,
                         xu_ms now, xu_result *out) {
  if (!s || !events || !out || !n || n > XU_BATCH)
    return BAD;
  if (now < s->last_commit_ms)
    return XU_ERR_CLOCK_REGRESSION;
  // Stage both state and effects. A failed batch publishes neither.
  xu_store t = *s;
  xu_result tmp[XU_BATCH] = {0};
  size_t order = 0;
  xu_settle(&t, now);
  for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < n; i++) {
      const xu_event *e = &events[i];
      bool priority = e->op == XU_REVOKE || e->op == XU_RETIRE_SUBJECT;
      if (priority != (pass == 0))
        continue;
      tmp[i].exec_order = order++;
      xu_status status = step(&t, e, now, &tmp[i]);
      if (status != XU_OK)
        return status;
      if (tmp[i].grant_id)
        tmp[i].state = grant(&t, tmp[i].grant_id)->state;
    }
  t.last_commit_ms = now;
  *s = t;
  memcpy(out, tmp, n * sizeof(*tmp));
  return XU_OK;
}
xu_status xu_apply(xu_store *s, const xu_event *e, xu_ms now, xu_result *r) {
  return xu_apply_batch(s, e, 1, now, r);
}
xu_status xu_inspect(const xu_store *s, xu_key key, xu_ms now, xu_view *out) {
  if (!s || !out || !key.id)
    return BAD;
  if (now < s->last_commit_ms)
    return XU_ERR_CLOCK_REGRESSION;
  xu_store t = *s;
  if (key.type == XU_GRANT_KEY) {
    xu_grant *g = grant(&t, key.id);
    if (!g)
      return BAD;
    out->stored.grant = *g;
    xu_settle(&t, now);
    out->effective.grant = *g;
  } else if (key.type == XU_SESSION_KEY) {
    xu_session *x = sess(&t, key.id);
    if (!x)
      return BAD;
    out->stored.session = *x;
    xu_settle(&t, now);
    out->effective.session = *x;
  } else
    return BAD;
  return XU_OK;
}
