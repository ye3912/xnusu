#include "xnusu/session.h"
#include "coord_internal.h"
static void wipe(void *ptr, size_t n) {
  volatile unsigned char *p = ptr;
  while (n--)
    *p++ = 0;
}
bool xd_open(const xd_host *d) {
  return d->inventory && coord_gate(&d->core) && !d->core.r.rec.intent_boot;
}
bool xd_init(xd_host *d, size_t n, bool inventory_verified) {
  if (!n || n > XU_MAX || !d->core.epoch || d->policy.nsub)
    return false;
  cid ids[XU_MAX];
  for (size_t i = 0; i < n; i++)
    ids[i] = i + 1;
  if (xu_init(&d->policy, ids, n, XU_MAX) != XU_OK)
    return false;
  d->approval = d->active = d->manager_gen = d->app = 1;
  d->inventory = true;
  if (!inventory_verified) {
    d->inventory = false;
    d->core.frozen = true;
  }
  return true;
}
static xd_peer *peer(xd_host *d, cid conn) {
  for (size_t i = 0; i < d->npeers; i++)
    if (d->peers[i].conn == conn)
      return &d->peers[i];
  return NULL;
}
bool xd_bind(xd_host *d, xd_peer p) {
  if (!p.conn || p.conn == d->core.manager || peer(d, p.conn) ||
      d->npeers == XD_PEERS || !p.subject || p.subject > d->policy.nsub ||
      !p.verified || !p.origin || p.conflict || p.dead ||
      (d->retired & BIT(p.subject - 1)))
    return false;
  d->peers[d->npeers++] = p;
  return true;
}
static bool eligible(const xd_host *d, cid sub) {
  return xd_open(d) && sub && sub <= d->policy.nsub &&
         !((d->blocked | d->retired) & BIT(sub - 1));
}
static xd_row *lookup(xd_host *d, cid id) {
  for (size_t i = 0; i < d->used; i++)
    if (d->rows[i].offer.scope == id)
      return &d->rows[i];
  return NULL;
}
static void bump(xd_host *d, cid *x) {
  if (*x == UINT64_MAX)
    d->core.frozen = true;
  else
    ++*x;
}
void xd_manager(xd_host *d, cid id) {
  bump(d, &d->manager_gen);
  bump(d, &d->approval);
  bump(d, &d->active);
  d->core.manager = id;
}
static void note(xd_host *d, xd_row *r, xd_state state) {
  if (state == XD_PENDING || r->state == XD_PENDING)
    bump(d, &d->approval);
  if (state != XD_PENDING)
    bump(d, &d->active);
  r->state = state;
  d->audit[d->logged++ % 32] = (xd_audit){
      r->offer.subject, r->session, d->core.now, state, r->end, d->app};
  record_step(&d->core, 500u + (cid)state, r->offer.scope);
}
static bool apply(xd_host *d, xu_event e, xu_result *out) {
  d->invoked = true;
  xu_status s = xu_apply(&d->policy, &e, d->core.now, out);
  record_step(&d->core, 600u + (cid)e.op, s);
  return s == XU_OK;
}
static void intent_put(uint8_t **p, cid v, unsigned width) {
  while (width) {
    width--;
    *(*p)++ = (uint8_t)(v >> (width * 8));
  }
}
#include "wire.h"
bool grant_ready(xd_host *d, size_t j) {
  xd_row *r = &d->rows[j];
  xu_view v;
  if (xu_inspect(&d->policy, (xu_key){XU_GRANT_KEY, r->offer.target.batch},
                 d->core.now, &v) != XU_OK)
    return false;
  xu_grant *g = &v.effective.grant;
  xu_approval_target t = r->offer.target, b = g->target;
  if (g->id != t.batch || g->kind != XU_ONCE || b.batch != t.batch ||
      /* end_batch dismisses the approved prompt and advances its revision once.
       */
      t.revision == UINT64_MAX || b.revision != t.revision + 1 ||
      b.subject != r->offer.subject || b.scope != r->offer.scope ||
      b.primary_request != t.primary_request ||
      b.requested_kind != t.requested_kind)
    return false;
  return g->state == XU_G_ACTIVE;
}
static bool encode(xd_intent *v, uint8_t digest[32]) {
  if ((unsigned)v->entry > XD_COMMAND || !v->claim || !v->hard || !v->profile ||
      v->length > XD_BYTES || v->command != (v->length != 0) ||
      (v->entry == XD_COMMAND && !v->command) ||
      (v->entry == XD_SHELL && v->command))
    return false;
  if (v->command)
    v->idle = v->hard;
  if (!v->idle)
    return false;
  if (!utf8(v->bytes, v->length))
    return false;
  uint8_t buf[XD_BYTES + 39], *p = buf;
  intent_put(&p, 1, 1);
  intent_put(&p, v->entry, 1);
  intent_put(&p, v->command, 1);
  intent_put(&p, v->length, 4);
  memcpy(p, v->bytes, v->length);
  p += v->length;
  intent_put(&p, v->profile, 8);
  intent_put(&p, v->claim, 8);
  intent_put(&p, v->idle, 8);
  intent_put(&p, v->hard, 8);
  xd_hash(buf, (size_t)(p - buf), digest);
  wipe(buf, sizeof buf);
  return true;
}
static bool same_intent(const xd_intent *a, const xd_intent *b) {
  return a->entry == b->entry && a->command == b->command &&
         a->length == b->length && a->profile == b->profile &&
         a->claim == b->claim && a->hard == b->hard && a->idle == b->idle &&
         !memcmp(a->bytes, b->bytes, a->length);
}
static xd_code ask(xd_host *d, xd_msg *m, xd_peer *p) {
  if (!p || p->dead || !m->tag || !eligible(d, p->subject) ||
      p->tool != (m->intent.entry != XD_DIRECT) ||
      (m->intent.entry == XD_SHELL && !p->terminal))
    return XD_REFUSED;
  if (!d->core.manager)
    return XD_UNAVAILABLE;
  uint8_t digest[32];
  if (!encode(&m->intent, digest))
    return XD_REFUSED;
  bool busy = false;
  for (size_t i = 0; i < d->used; i++) {
    xd_row *r = &d->rows[i];
    if (r->offer.conn == p->conn && r->tag == m->tag) {
      if (r->state != XD_CLOSED && !same_intent(&r->intent, &m->intent))
        return XD_REFUSED;
      d->result_scope = r->offer.scope;
      return XD_DUP;
    }
    if (r->offer.subject == p->subject && r->state <= XD_CLAIMABLE)
      busy = true;
  }
  if (busy)
    return XD_BUSY;
  if (d->scope == UINT64_MAX || d->used == XU_MAX)
    return XD_FULL;
  cid scope = ++d->scope;
  xu_result out;
  if (!apply(d,
             (xu_event){.op = XU_REQUEST,
                        .subject = p->subject,
                        .scope = scope,
                        .request_id = scope,
                        .requested_kind = XU_ONCE},
             &out) ||
      out.decision != XU_PENDING || out.nprompts != 1)
    return XD_REFUSED;
  xd_row *r = &d->rows[d->used++];
  r->pending_since = d->core.now;
  r->tag = m->tag;
  r->intent = m->intent;
  r->requested = m->intent.profile;
  r->external_done = true;
  r->offer = (xd_offer){
      XD_APP,     d->core.r.boot, d->core.epoch, d->core.instance,
      p->subject, p->conn,        scope,         out.prompts[0].target,
      {0}};
  memcpy(r->offer.digest, digest, 32);
  note(d, r, XD_PENDING);
  d->result_scope = scope;
  return XD_OK;
}
static bool match(const xd_offer *a, const xd_offer *b) {
  xu_approval_target x = a->target, y = b->target;
  return a->domain == b->domain && a->boot == b->boot && a->epoch == b->epoch &&
         a->instance == b->instance && a->conn == b->conn &&
         a->subject == b->subject && a->scope == b->scope &&
         x.batch == y.batch && x.subject == y.subject && x.scope == y.scope &&
         x.primary_request == y.primary_request && x.revision == y.revision &&
         x.requested_kind == y.requested_kind;
}
static void finish(xd_host *d, xd_row *r) {
  d->reserved -= r->budget;
  r->budget = 0;
  wipe(&r->intent, sizeof r->intent);
  wipe(r->offer.digest, 32);
  memset(r->lanes, 0, sizeof r->lanes);
  note(d, r, XD_CLOSED);
}
static xd_code process(xd_host *d, xd_msg *m) {
  coordinator *c = &d->core;
  xd_peer *p = peer(d, m->conn);
  if (m->op == XD_MODULE) {
    if (peer(d, m->module.connection) || !coord_policy(c, m->module))
      return XD_REFUSED;
    return XD_OK;
  }
  if (m->op == XD_REQUEST)
    return ask(d, m, p);
  xd_row *r = lookup(d, m->offer.scope);
  if (!r || !match(&r->offer, &m->offer) || !eligible(d, r->offer.subject) ||
      r->state >= XD_DRAINING)
    return XD_REFUSED;
  xd_peer *owner = peer(d, r->offer.conn);
  if (!owner || owner->dead)
    return XD_REFUSED;
  xu_result out;
  if (m->op == XD_DECIDE) {
    if (!m->conn || m->conn != c->manager || r->state != XD_PENDING)
      return XD_REFUSED;
    if (memcmp(r->offer.digest, m->offer.digest, 32) != 0)
      return XD_REFUSED;
    xu_event e = {.op = m->deny ? XU_DENY : XU_APPROVE_ONCE,
                  .target = r->offer.target,
                  .claim_duration = m->deny ? 0 : r->intent.claim};
    if (!apply(d, e, &out))
      return XD_REFUSED;
    if (out.decision == XU_DENIED) {
      r->end = XD_DENIAL;
      finish(d, r);
    } else if (out.decision == XU_APPROVED) {
      r->granted = r->requested;
      note(d, r, XD_CLAIMABLE);
    } else
      return XD_REFUSED;
    return XD_OK;
  }
  if (p != owner || m->intent.length || m->intent.profile || m->intent.claim ||
      m->intent.idle || m->intent.hard || m->intent.command ||
      m->intent.entry != XD_DIRECT)
    return XD_REFUSED;
  xu_event e = {.subject = p->subject,
                .request_id = r->offer.scope,
                .scope = r->offer.scope,
                .grant_id = r->offer.target.batch};
  if (m->op == XD_INPUT) {
    if (r->state != XD_RUNNING || r->intent.command || m->tag <= r->last_input)
      return XD_REFUSED;
    e.op = XU_USE;
    e.session_id = r->session;
    if (!apply(d, e, &out) || out.decision != XU_ALLOWED)
      return XD_REFUSED;
    r->last_input = m->tag;
    return XD_OK;
  }
  if (m->op != XD_CLAIM)
    return XD_REFUSED;
  if (r->session)
    return XD_DUP;
  if (r->state != XD_CLAIMABLE)
    return XD_REFUSED;
  if (UINT64_MAX - d->serial < d->reserved + 3)
    return XD_FULL;
  d->reserved += 3;
  r->budget = 3;
  e.op = XU_OPEN;
  e.idle_limit = r->intent.idle;
  e.hard_duration = r->intent.hard;
  if (!apply(d, e, &out) || out.decision != XU_OPENED) {
    d->reserved -= 3;
    r->budget = 0;
    return XD_REFUSED;
  }
  r->session = out.session_id;
  note(d, r, XD_STARTING);
  return XD_OK;
}
static bool live(xd_host *d, const xd_row *r) {
  xu_view view;
  return xu_inspect(&d->policy, (xu_key){XU_SESSION_KEY, r->session},
                    d->core.now, &view) == XU_OK &&
         view.effective.session.state == XU_S_OPEN;
}
static void drain(xd_host *d, xd_row *r) {
  if (r->state >= XD_DRAINING)
    return;
  d->blocked |= BIT(r->offer.subject - 1);
  d->core.session_hold |= d->linked[r->offer.subject - 1];
  if (r->end == XD_NONE)
    r->end = XD_CANCELLED;
  r->due = 0;
  note(d, r, XD_DRAINING);
}
void xd_retire(xd_host *d, cid sub) {
  if (!sub || sub > d->policy.nsub) {
    d->core.frozen = true;
    return;
  }
  uint32_t bit = BIT(sub - 1);
  d->retired |= bit;
  d->retiring |= bit;
  uint32_t modules = d->linked[sub - 1];
  d->core.closed |= modules;
  if (modules >> d->core.m.count)
    d->core.frozen = true;
}
bool xd_close(xd_host *d, cid conn, cid scope) {
  xd_row *r = lookup(d, scope);
  if (!r || !conn || (conn != d->core.manager && conn != r->offer.conn))
    return false;
  drain(d, r);
  return true;
}
void xd_disconnect(xd_host *d, cid conn) {
  if (!conn)
    return;
  xd_peer *p = peer(d, conn);
  if (p)
    p->dead = true;
  bool manager = conn == d->core.manager;
  if (manager)
    xd_manager(d, 0);
  for (size_t i = 0; i < d->used; i++) {
    xd_row *r = &d->rows[i];
    if (r->offer.conn == conn || (manager && r->state == XD_PENDING))
      drain(d, r);
  }
}
static void issue_app(xd_host *d, xd_row *r, xd_kind k) {
  if (!r->budget || !d->reserved || d->serial == UINT64_MAX ||
      r->lanes[k].ticket.action) {
    d->core.frozen = true;
    return;
  }
  --r->budget;
  --d->reserved;
  xd_ticket t = {XD_APP,
                 d->core.r.boot,
                 d->core.epoch,
                 d->core.instance,
                 r->offer.subject,
                 r->session,
                 ++d->serial,
                 k,
                 d->app};
  r->lanes[k] = (xd_lane){.ticket = t, .waiting = true};
  if (k == XD_START) {
    d->starts++;
    r->external_done = false;
  } else
    d->stops++;
  record_step(&d->core, 700u + (cid)k, t.action);
}
static bool ticket_equal(xd_ticket a, xd_ticket b) {
  return a.app == b.app && a.app && a.domain == b.domain && a.boot == b.boot &&
         a.epoch == b.epoch && a.instance == b.instance &&
         a.subject == b.subject && a.session == b.session && a.kind == b.kind &&
         a.action == b.action;
}
bool xd_current(const xd_host *d, xd_ticket t) {
  return t.app != 0 && t.app == d->app;
}
bool xd_receive(xd_host *d, xd_ticket t, xd_outcome o, cid effective) {
  if (!xd_current(d, t) || !t.action || (unsigned)t.kind > XD_STOP2 ||
      (unsigned)o > XD_UNCERTAIN ||
      (o != XD_UNCERTAIN && ((o == XD_STOPPED) != (t.kind != XD_START))))
    return false;
  for (size_t i = 0; i < d->used; i++) {
    xd_lane *l = &d->rows[i].lanes[t.kind];
    if (l->waiting && !l->arrived && ticket_equal(t, l->ticket)) {
      l->arrived = true;
      l->result = o;
      l->effective = effective;
      return true;
    }
  }
  return false;
}
bool xd_exit(xd_host *d, xd_ticket t, bool signal, int status) {
  if (!xd_current(d, t) || t.kind != XD_START || !t.action)
    return false;
  for (size_t i = 0; i < d->used; i++) {
    xd_row *r = &d->rows[i];
    if (r->state != XD_RUNNING || !ticket_equal(t, r->lanes[XD_START].ticket))
      continue;
    r->status = status;
    r->end = signal ? XD_SIGNAL : XD_EXIT;
    r->external_done = true;
    drain(d, r);
    return true;
  }
  return false;
}
static void settle(xd_host *d, xd_row *r, xd_lane *l) {
  l->arrived = false;
  d->settled++;
  if (l->result == XD_UNCERTAIN) {
    drain(d, r);
    note(d, r, XD_UNKNOWN);
    return;
  }
  l->waiting = false;
  if (l->result == XD_STOPPED) {
    // An early stop never settles an outstanding start.
    if (!r->lanes[XD_START].waiting)
      r->external_done = true;
    return;
  }
  if (l->result == XD_NOT_CREATED) {
    r->external_done = true;
    r->lanes[XD_STOP1] = (xd_lane){0};
    r->end = XD_FAILED;
    drain(d, r);
    return;
  }
  r->effective = l->effective;
  if (r->state == XD_STARTING && eligible(d, r->offer.subject) && live(d, r) &&
      r->effective == r->intent.profile && d->core.now <= UINT64_MAX - 3000) {
    if (r->intent.command) {
      r->timer = l->ticket;
      r->due = d->core.now + 3000;
    }
    r->delivered = true;
    d->deliveries++;
    note(d, r, XD_RUNNING);
  } else {
    drain(d, r);
    note(d, r, XD_DRAINING);
    r->lanes[XD_STOP1] = (xd_lane){0};
    issue_app(d, r, XD_STOP2);
  }
}
static void receipts(xd_host *d) {
  for (size_t j = 0; j < d->used; j++) {
    xd_row *r = &d->rows[(d->cursor + j) % d->used];
    for (unsigned k = 0; k < 3; k++)
      if (r->lanes[k].arrived)
        settle(d, r, &r->lanes[k]);
  }
}
static bool sealing(const xd_row *r) {
  return r->state == XD_DRAINING || r->state == XD_UNKNOWN;
}
static void cleanup(xd_host *d) {
  xu_result out;
  for (size_t j = 0; j < d->policy.nsub; j++) {
    size_t n = (d->cursor + j) % d->policy.nsub;
    if (!(d->retiring & BIT(n)))
      continue;
    for (size_t k = 0; k < d->core.m.count; k++)
      if (d->linked[n] & BIT(k)) {
        cid activation = d->core.m.builds[k].activation;
        if (activation && !coord_revoke(&d->core, k, activation))
          d->core.frozen = true;
      }
    if (apply(d, (xu_event){.op = XU_RETIRE_SUBJECT, .subject = n + 1}, &out))
      d->retiring &= ~BIT(n);
  }
  for (size_t j = 0; j < d->used; j++) {
    xd_row *r = &d->rows[(d->cursor + j) % d->used];
    if (r->state == XD_STARTING && !r->lanes[XD_START].waiting) {
      if (eligible(d, r->offer.subject) && live(d, r))
        issue_app(d, r, XD_START);
      else
        drain(d, r);
    }
    if (!sealing(r))
      continue;
    if (!r->clean) {
      d->attempts++;
      r->clean =
          apply(d,
                (xu_event){.op = XU_REVOKE, .grant_id = r->offer.target.batch},
                &out) &&
          (out.decision == XU_REVOKED || out.decision == XU_NO_CHANGE);
    }
    if (!r->external_done && !r->lanes[XD_STOP1].ticket.action &&
        !r->lanes[XD_STOP2].ticket.action)
      issue_app(d, r, XD_STOP1);
    if (r->clean && r->external_done)
      finish(d, r);
  }
  d->blocked = 0;
  d->core.session_hold = 0;
  for (size_t i = 0; i < d->used; i++)
    if (sealing(&d->rows[i])) {
      d->blocked |= BIT(d->rows[i].offer.subject - 1);
      d->core.session_hold |= d->linked[d->rows[i].offer.subject - 1];
    }
}
static bool busy(const xd_host *d) {
  if (d->retiring || coord_busy(&d->core))
    return true;
  for (size_t i = 0; i < d->used; i++) {
    const xd_row *r = &d->rows[i];
    if (sealing(r) && !r->clean)
      return true;
    for (unsigned k = 0; k < 3; k++)
      if (r->lanes[k].arrived)
        return true;
  }
  return false;
}
static bool enqueue(xd_host *d, const xd_msg *m) {
  if (!xd_open(d) || d->count == C_QUEUE || (unsigned)m->op > XD_MODULE)
    return false;
  d->queue[(d->head + d->count++) % C_QUEUE] = *m;
  return true;
}
void xd_step(xd_host *d, cid now) {
  coordinator *c = &d->core;
  d->invoked = false;
  d->result_scope = 0;
  d->result = XD_REFUSED;
  coord_time(c, now);
  coord_absorb(c);
  xu_result out;
  if (xu_apply(&d->policy, &(xu_event){.op = XU_TICK}, c->now, &out) != XU_OK)
    c->frozen = true;
  for (size_t j = 0; j < d->used; j++) {
    xd_row *r = &d->rows[j];
    if (r->state >= XD_DRAINING)
      continue;
    if ((r->state == XD_PENDING && c->now - r->pending_since >= 30000) ||
        (r->session && !live(d, r)) ||
        (r->state == XD_CLAIMABLE && !grant_ready(d, j)) ||
        (!r->session && !eligible(d, r->offer.subject)) ||
        (r->session && r->lanes[XD_START].ticket.action &&
         (!xd_open(d) || (d->retired & BIT(r->offer.subject - 1)))))
      drain(d, r);
  }
  for (size_t i = 0; i < d->used; i++) {
    xd_row *r = d->rows + i;
    if (!r->due || now < r->due)
      continue;
    r->due = 0;
    if (r->state == XD_RUNNING && r->delivered && xd_open(d) &&
        !r->lanes[XD_STOP1].ticket.action &&
        !r->lanes[XD_STOP2].ticket.action && live(d, r) &&
        xd_exit(d, r->timer, false, 0))
      continue;
    drain(d, r);
  }
  if (d->turn) {
    receipts(d);
    coord_receipts(c);
    cleanup(d);
    coord_cleanup(c);
  } else {
    coord_receipts(c);
    receipts(d);
    coord_cleanup(c);
    cleanup(d);
  }
  d->turn = !d->turn;
  d->cursor = (d->cursor + 1) % XU_MAX;
  if (!busy(d) && xd_open(d) && d->count) {
    xd_msg *m = &d->queue[d->head];
    d->ordinary++;
    d->invoked = false;
    if (!d->tomb[d->head]) {
      xd_row *row = lookup(d, m->offer.scope);
      if (m->op == XD_DECIDE &&
          (!m->conn || m->conn != c->manager || m->mg != d->manager_gen ||
           m->ag != d->approval || m->app != d->app || !row ||
           row->state != XD_PENDING || !match(&row->offer, &m->offer) ||
           memcmp(row->offer.digest, m->offer.digest, 32)))
        d->result = XD_STALE;
      else if (m->op == XD_REQUEST && d->maintenance)
        d->result = XD_UNAVAILABLE;
      else {
        d->entered++;
        d->result = process(d, m);
      }
    }
    d->tomb[d->head] = false;
    wipe(m, sizeof *m);
    d->head = (d->head + 1) % C_QUEUE;
    d->count--;
  }
  record_step(c, 800u + (cid)d->result, d->serial);
}

bool xd_post_module(xd_host *d, request m) {
  if (!m.connection || peer(d, m.connection))
    return false;
  return enqueue(d, &(xd_msg){.op = XD_MODULE, .module = m});
}
bool xd_post(xd_host *d, const xd_msg *m) {
  return m && m->op != XD_MODULE && enqueue(d, m);
}
