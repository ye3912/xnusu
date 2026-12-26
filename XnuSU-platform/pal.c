#include "pal.h"
static bool same(identity a, identity b) {
  return a.pid == b.pid && a.version == b.version &&
         !memcmp(a.token, b.token, sizeof a.token);
}
static void retire(watches *w, watch *v) {
  w->drops += v->refs;
  *v = (watch){0};
}
u64 pal_watch(watches *w, identity p, u64 conn, bool removed, bool rechecked) {
  if (!conn || !p.pid || !p.version)
    return 0;
  watch *free_slot = NULL;
  for (unsigned i = 0; i < CONNECTIONS; i++) {
    watch *v = &w->table[i];
    if (!v->id) {
      free_slot = v;
      continue;
    }
    if (v->who.pid != p.pid)
      continue;
    if (v->who.version == p.version) {
      if (v->isolated || !rechecked || !same(p, v->who))
        return 0;
      for (unsigned j = 0; j < v->refs; j++)
        if (v->conn[j] == conn)
          return v->id;
      if (v->refs == CONNECTIONS)
        return 0;
      v->conn[v->refs++] = conn;
      return v->id;
    }
    v->isolated = true;
    if (!removed)
      return 0;
    retire(w, v);
    free_slot = v;
    break;
  }
  if (!free_slot || w->next == UINT64_MAX)
    return 0;
  w->adds++;
  w->next++;
  if (!rechecked)
    return 0;
  *free_slot = (watch){.who = p, .id = w->next, .conn = {conn}, .refs = 1};
  return w->next;
}
void pal_unwatch(watches *w, u64 id, u64 conn) {
  for (unsigned i = 0; i < CONNECTIONS; i++) {
    watch *v = &w->table[i];
    if (v->id != id)
      continue;
    for (unsigned j = 0; j < v->refs; j++)
      if (v->conn[j] == conn) {
        v->conn[j] = v->conn[--v->refs];
        if (!v->refs)
          retire(w, v);
        return;
      }
  }
}
void pal_exit(watches *w, u64 id, observation result) {
  for (unsigned i = 0; i < CONNECTIONS; i++) {
    watch *v = &w->table[i];
    if (!id || v->id != id)
      continue;
    if (result == GONE || result == REPLACED)
      retire(w, v);
    else
      v->isolated = true;
  }
}

// Equivalent to the wide product using quotient and remainder in C11.
bool pal_now_ms(pal_clock *c, u64 ticks, uint32_t n, uint32_t d, u64 *out) {
  if (c->fault || !n || !d || ticks < c->prev ||
      (c->denom && (n != c->numer || d != c->denom)))
    goto fail;
  u64 q = ticks / d, rem = ticks % d, whole = q / 1000000;
  u64 frac = ((q % 1000000) * n + rem * n / d) / 1000000;
  if (whole > (UINT64_MAX - 1 - frac) / n)
    goto fail;
  *out = 1 + whole * n + frac;
  c->prev = ticks;
  c->numer = n;
  c->denom = d;
  return true;
fail:
  c->fault = true;
  return false;
}
bool pal_publish_fd(fd_log *l, bool nonblock, bool cloexec, bool nosigpipe) {
  if (!nonblock || !cloexec || !nosigpipe) {
    l->closed++;
    return false;
  }
  l->published++;
  return true;
}

static bool drop(channel *c) {
  clear_bytes(c->credential, sizeof c->credential);
  c->issued = c->bound = false;
  c->dead = true;
  return false;
}
static bool route(channel *c, proof p) {
  return !c->dead && p.duplex && p.reply_bound && p.origin && !p.tool &&
         p.generation == c->generation && p.manager == c->manager &&
         same(p.sender, c->peer) && same(p.sender, p.observed) && p.signed_role;
}
bool pal_issue(channel *c, proof p, u64 epoch, const byte data[60]) {
  if (c->dead || c->issued || c->bound || !epoch || !p.generation ||
      !p.sender.pid || !p.sender.version || p.tool || !p.origin)
    return false;
  if (!p.duplex || !p.reply_bound || !p.signed_role ||
      !same(p.sender, p.observed))
    return false;
  c->registrations++;
  c->peer = p.sender;
  c->manager = p.manager;
  c->epoch = epoch;
  c->generation = p.generation;
  memcpy(c->credential, data, 60);
  c->issued = true;
  c->sends++;
  return true;
}
bool pal_hello(channel *c, proof p, const byte data[60], unsigned keys) {
  if (!c->issued || !route(c, p) || keys != 1 ||
      memcmp(data, c->credential, 60))
    return drop(c);
  clear_bytes(c->credential, 60);
  c->issued = false;
  c->bound = true;
  return true;
}
bool pal_input(channel *c, proof p, const frame *f, unsigned keys) {
  if (!c->bound || !p.duplex || !same(p.sender, c->peer) || !p.origin ||
      p.tool || p.generation != c->generation || !p.reply_bound ||
      !same(p.sender, p.observed) || !p.signed_role ||
      p.manager != c->manager || keys != 1)
    return drop(c);
  c->parsed++;
  fields x;
  if (!decode(f, false, &x) || x.epoch != c->epoch || x.type == HELLO)
    return drop(c);
  if (x.type != STATUS &&
      c->manager != (x.type == NEXT || x.type == DECIDE ||
                     x.type == ACTIVE_NEXT || x.type == CHECK_PAGE ||
                     x.type == REVOKE))
    return drop(c);
  c->queued++;
  return true;
}
bool pal_send_page(channel *c, proof p) {
  if (!c->bound || !c->manager || !route(c, p))
    return drop(c);
  c->sends++;
  return true;
}
bool pal_status(health h, u64 corr, u64 epoch, frame *f) {
  if (!h.domain || !corr || !epoch)
    return false;
  unsigned tag = !h.inventory    ? 1u
                 : h.frozen      ? 2u
                 : h.maintenance ? 3u
                 : h.full        ? 4u
                 : !h.manager    ? 5u
                                 : 6u;
  begin(f, STATUS, true, corr, epoch);
  return number(f, 16, 0) && number(f, 17, tag == 6 ? 1u : 2u) &&
         number(f, 28, tag);
}
void pal_stage(run_state *r, unsigned b, bool available) {
  if (b == 4 && !available)
    r->safe = true;
  if (r->safe)
    r->probe = false;
}
void pal_started(run_state *r, u64 now, bool disconnected) {
  if (disconnected || now >= r->hard || r->safe)
    r->draining = true;
  if (r->draining) {
    if (!r->stop2 && r->stop1 < UINT64_MAX)
      r->stop2 = r->stop1 + 1;
    return;
  }
  r->delivered = true;
}
