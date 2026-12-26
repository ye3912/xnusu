#include "xnusu/bridge.h"
#include <string.h>
bool xum_bridge_init(xum_bridge *b) {
  if (!b)
    return false;
  *b = (xum_bridge){.epoch = 1};
  xu_id ids[XU_MAX];
  for (size_t i = 0; i < XU_MAX; i++)
    ids[i] = i + 1;
  return xu_init(&b->policy, ids, XU_MAX, XU_MAX) == XU_OK;
}
static bool owns(const xum_bridge *b, xu_id grant, xum_id activation,
                 xu_id subject) {
  for (size_t i = 0; i < b->policy.ng; i++)
    if (b->policy.grants[i].id == grant)
      return b->owner[i] == activation &&
             b->policy.grants[i].target.subject == subject;
  return false;
}
xu_status xum_request(xum_bridge *b, const xum_store *s, size_t i,
                      xum_id activation, const xu_event *e, xu_result *r) {
  const xum_build *x = xum_inspect(s, i);
  if (!b || !x || !e || !r || !activation || !x->dirty || x->frozen ||
      s->epoch != b->epoch || activation != x->activation)
    return XU_ERR_INVALID_ARGUMENT;
  xu_id sub = i + 1;
  if ((s->stopping & (UINT32_C(1) << i)) && s->phase != XUM_PREPARED)
    return XU_ERR_INVALID_ARGUMENT;
  switch (e->op) {
  case XU_APPROVE_ONCE:
  case XU_APPROVE_REUSABLE:
  case XU_DENY:
    if (e->target.subject != sub || !owns(b, e->target.batch, activation, sub))
      return XU_ERR_INVALID_ARGUMENT;
    break;
  case XU_OPEN:
  case XU_USE:
    if (!x->gate || !owns(b, e->grant_id, activation, sub))
      return XU_ERR_INVALID_ARGUMENT;
  // fall through
  case XU_REQUEST:
    if (e->subject != sub ||
        (e->grant_id && !owns(b, e->grant_id, activation, sub)))
      return XU_ERR_INVALID_ARGUMENT;
    for (size_t j = 0; j < b->policy.nreq; j++)
      if (b->policy.requests[j].id == e->request_id &&
          !owns(b, b->policy.requests[j].grant_id, activation, sub))
        return XU_ERR_INVALID_ARGUMENT;
    break;
  default:
    return XU_ERR_INVALID_ARGUMENT;
  }
  size_t old = b->policy.ng;
  xu_status rc = xu_apply(&b->policy, e, s->now, r);
  if (rc == XU_OK && b->policy.ng > old)
    b->owner[old] = activation;
  return rc;
}
bool xum_clean(xum_bridge *b, const xum_store *s, xum_ticket t) {
  const xum_build *x = xum_inspect(s, t.slot);
  if (!b || !x || (t.kind != XUM_RETIRE && t.kind != XUM_REVOKE) ||
      !xum_matches(t, x->pending[t.kind]))
    return false;
  if (b->epoch != s->epoch) {
    memset(b->owner, 0, sizeof b->owner);
    b->epoch = s->epoch;
  }
  xu_result r;
  if (t.kind == XUM_RETIRE) {
    xu_event e = {.op = XU_RETIRE_SUBJECT, .subject = t.subject};
    if (xu_apply(&b->policy, &e, s->now, &r) != XU_OK ||
        !b->policy.subjects[t.slot].retired)
      return false;
  } else {
    for (size_t i = 0; i < b->policy.ng; i++) {
      const xu_grant *g = &b->policy.grants[i];
      if (g->target.subject != t.subject)
        continue;
      xu_event e = {.op = XU_REVOKE, .grant_id = g->id};
      if (xu_apply(&b->policy, &e, s->now, &r) != XU_OK)
        return false;
      b->owner[i] = 0;
    }
  }
  for (size_t i = 0; i < b->policy.ns; i++)
    if (b->policy.sessions[i].subject == t.subject &&
        b->policy.sessions[i].state == XU_S_OPEN)
      return false;
  return true;
}
