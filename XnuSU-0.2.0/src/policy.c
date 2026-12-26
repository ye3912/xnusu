#include "coord_internal.h"
static bool target(xu_approval_target a, xu_approval_target b) {
  return a.batch == b.batch && a.subject == b.subject && a.scope == b.scope &&
         a.primary_request == b.primary_request &&
         a.requested_kind == b.requested_kind && a.revision == b.revision;
}
static bool call(coordinator *c, xu_event e, cid now) {
  record_step(c, e.request_id, e.grant_id);
  record_step(c, e.target.batch, e.target.revision);
  c->invoked = true;
  c->pr = (xu_result){0};
  c->policy_status = xu_apply(&c->p, &e, now, &c->pr);
  record_step(c, 100u + (cid)e.op, c->policy_status);
  return c->policy_status == XU_OK;
}
bool coord_policy(coordinator *c, request q) {
  c->invoked = false;
  c->pr = (xu_result){0};
  size_t i = q.slot;
  xu_event e = q.event;
  if (!coord_gate(c) || c->r.rec.intent_boot || q.epoch != c->epoch ||
      q.instance != c->instance || i >= c->m.count || !q.connection || !q.key ||
      q.key != c->keys[i] || ((c->closed | c->session_hold) & BIT(i)))
    return false;
  const xum_build *b = &c->m.builds[i];
  if (!b->dirty || b->frozen || b->isolated || !q.activation ||
      q.activation != b->activation ||
      ((c->m.stopping & BIT(i)) && c->m.phase != XUM_PREPARED))
    return false;
  xu_store *p = &c->p;
  bool approval =
      e.op == XU_APPROVE_ONCE || e.op == XU_APPROVE_REUSABLE || e.op == XU_DENY;
  if (approval != (q.connection == c->manager))
    return false;
  cid rid = approval ? e.target.primary_request : e.request_id;
  cid gid = approval ? e.target.batch : e.grant_id;
  if (!rid || (approval ? e.target.subject : e.subject) != i + 1)
    return false;
  size_t j = 0;
  while (j < p->nreq && p->requests[j].id != rid)
    j++;
  if (j < p->nreq) {
    const binding *x = &c->clients[j];
    if (x->disconnected || (!approval && x->connection != q.connection) ||
        x->connection == c->manager || x->key != q.key ||
        x->activation != q.activation || p->requests[j].subject != i + 1)
      return false;
  } else if (e.op != XU_REQUEST)
    return false;
  if (approval || gid || e.op != XU_REQUEST) {
    size_t k = 0;
    while (k < p->ng && p->grants[k].id != gid)
      k++;
    if (k == p->ng || c->owner[k] != q.activation ||
        p->grants[k].target.subject != i + 1)
      return false;
    if (approval && (p->grants[k].state != XU_G_PENDING ||
                     !target(e.target, p->grants[k].target)))
      return false;
  }
  if (!approval && e.op != XU_REQUEST &&
      !((e.op == XU_OPEN || e.op == XU_USE) && b->gate))
    return false;
  size_t nr = p->nreq, ng = p->ng;
  if (!call(c, e, c->now))
    return false;
  if (p->ng > ng)
    c->owner[ng] = q.activation;
  if (p->nreq > nr)
    c->clients[nr] = (binding){q.connection, q.activation, q.key, false};
  return true;
}
bool coord_disconnect(coordinator *c, cid connection, cid id) {
  for (size_t j = 0; j < c->p.nreq; j++) {
    const xu_request *q = &c->p.requests[j];
    binding *b = &c->clients[j];
    if (q->id != id || b->connection != connection)
      continue;
    b->disconnected = true;
    xu_event e = {.op = q->session_id ? XU_CLOSE : XU_CANCEL,
                  .session_id = q->session_id,
                  .request_id = id};
    if (!call(c, e, c->now)) {
      c->frozen = true;
      return false;
    }
    return true;
  }
  return false;
}
bool clean(coordinator *c, size_t i, bool retire) {
  cid sub = i + 1;
  cid at = c->now;
  if (retire) {
    if (!call(c, (xu_event){.op = XU_RETIRE_SUBJECT, .subject = sub}, at) ||
        !c->p.subjects[i].retired)
      return false;
  } else
    for (size_t j = 0; j < c->p.ng; j++) {
      const xu_grant *g = &c->p.grants[j];
      if (g->target.subject != sub)
        continue;
      if (!call(c, (xu_event){.op = XU_REVOKE, .grant_id = g->id}, at))
        return false;
      c->owner[j] = 0;
    }
  for (size_t j = 0; j < c->p.ns; j++)
    if (c->p.sessions[j].subject == sub && c->p.sessions[j].state == XU_S_OPEN)
      return false;
  return true;
}
