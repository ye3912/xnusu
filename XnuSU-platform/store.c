#include "internal.h"
#include "pal.h"
#define TAIL (XR_BYTES - 1)

// The fixture keeps exact trusted copies in a separate rollback domain.
// One call is one indivisible transition of the simulated platform.
static bool eq(xid a, xid b) {
  return a.owner == b.owner && a.epoch == b.epoch && a.op == b.op && a.op;
}
static bool same_request(request a, request b) {
  return a.tx == b.tx && a.task == b.task && a.boot == b.boot &&
         a.expected == b.expected;
}
static bool head_ok(const platform *);
trust inspect_ro(const platform *p) {
  if (!p->independent)
    return ROLLBACK_UNKNOWN;
  const lease *l = &p->anchor.active;
  return p->conflict || !head_ok(p) ||
                 memcmp(p->anchor.lists, p->data.lists, sizeof p->data.lists) ||
                 !p->volume || !p->mount || !p->media ||
                 (l->epoch && (l->volume != p->volume || l->media != p->media))
             ? ROLLBACK_CONFLICT
             : VERIFIED;
}
static bool valid(const platform *p, const client *c) {
  lease a = p->anchor.active, b = c->hold;
  return !c->frozen && !p->readonly && !p->exited &&
         inspect_ro(p) == VERIFIED && a.owner && a.epoch &&
         a.owner == b.owner && a.epoch == b.epoch && a.task == b.task &&
         a.boot == b.boot && a.volume == b.volume && a.media == b.media &&
         a.mount == b.mount && b.mount == p->mount;
}
resolution resolve_epoch_ro(const platform *p, request q, lease *out) {
  const authority *a = &p->anchor;
  if (inspect_ro(p) != VERIFIED || !q.tx)
    return UNKNOWN;
  if (q.tx != a->last.tx)
    return q.tx < a->last.tx ? SUPERSEDED : NOT_FOUND;
  if (!same_request(a->last, q))
    return UNKNOWN;
  if (p->exited || p->mount != a->active.mount)
    return SUPERSEDED;
  *out = a->active;
  return CURRENT;
}
bool acquire_epoch(platform *p, client *c, request q, bool lost) {
  authority *a = &p->anchor;
  if (c->frozen || c->hold.owner || !q.tx || !q.boot || !q.task ||
      p->readonly || inspect_ro(p) != VERIFIED)
    return false;
  p->calls++;
  if (same_request(a->last, q))
    return resolve_epoch_ro(p, q, &c->hold) == CURRENT;
  if (q.tx <= a->last.tx || q.expected != a->active.epoch ||
      q.expected == UINT64_MAX || a->active.owner == UINT64_MAX || !p->exited ||
      !p->drained)
    return false;
  a->last = q;
  a->active = (lease){q.expected + 1, a->active.owner + 1, q.task,
                      q.boot,         p->volume,           p->mount,
                      p->media};
  p->exited = false;
  p->writes++;
  if (lost)
    return false;
  c->hold = a->active;
  return true;
}
static bool freeze(client *c) {
  c->frozen = true;
  c->restricted = true;
  c->release = (ticket){0};
  return false;
}
static u64 refs(const xr_record *r) {
  return r->lkg.selected | r->pending.selected;
}
static bool head_ok(const platform *p) {
  const head *h = &p->anchor.current;
  return (h->slot == 0 || h->slot == 1) && h->seq &&
         !memcmp(h->image, p->data.disk.slot[h->slot], XR_BYTES);
}
bool read_pair(const platform *p, client *c, xr_record *out) {
  const authority *a = &p->anchor;
  const pending *t = &a->prep;
  if (inspect_ro(p) != VERIFIED)
    return freeze(c);
  xr_disk copy = p->data.disk;
  int other = 1 - a->current.slot;
  if (t->step) {
    if (t->old.seq != a->current.seq || t->old.slot != a->current.slot ||
        memcmp(t->old.image, a->current.image, XR_BYTES) ||
        t->next.slot != other || t->next.seq != t->old.seq + 1)
      return freeze(c);
    const byte *expected =
        t->step <= INVALIDATED ? a->expected[other] : t->next.image;
    if (t->step != ABORT_CLEAR && memcmp(copy.slot[other], expected, TAIL))
      return freeze(c);
    if (t->step == ABORT_CLEAR &&
        memcmp(copy.slot[other], a->expected[other], TAIL) &&
        memcmp(copy.slot[other], t->next.image, TAIL))
      return freeze(c);
    byte mark = t->step == PLANNED  ? a->expected[other][TAIL]
                : t->step == MARKED ? 0xa5
                                    : 0;
    if (copy.slot[other][TAIL] != mark)
      return freeze(c);
    copy.slot[other][TAIL] = 0;
    c->restricted = true;
    c->refs |= t->refs;
  } else if (memcmp(copy.slot[other], a->expected[other], XR_BYTES))
    return freeze(c);
  int slot;
  xr_record r;
  if (xur_read(&copy, &r, &slot) != XR_OK)
    return freeze(c);
  c->first_selected = r.seq;
  if (slot != a->current.slot || r.seq != a->current.seq)
    return freeze(c);
  *out = r;
  c->refs |= a->retained | refs(&r);
  return true;
}
// A manifest is the immutable configuration triple and its payload length.
// Never evict a populated slot without an external reclamation proof.
static bool reserve_list(authority *a, xr_config cfg) {
  if (!cfg.id)
    return true;
  byte encoded[32];
  put(encoded, cfg.id, 8);
  put(encoded + 8, cfg.selected, 8);
  put(encoded + 16, cfg.enabled, 8);
  put(encoded + 24, 24, 8);
  unsigned free_slot = XR_LISTS;
  for (unsigned i = 0; i < XR_LISTS; i++) {
    u64 id = get(a->lists[i], 8);
    if (id == cfg.id)
      return !memcmp(encoded, a->lists[i], 32);
    if (!id && free_slot == XR_LISTS)
      free_slot = i;
  }
  if (free_slot == XR_LISTS)
    return false;
  memcpy(a->lists[free_slot], encoded, 32);
  return true;
}
bool prepare(platform *p, client *c, u64 op, const xr_record *next) {
  authority *a = &p->anchor;
  head h = a->current;
  xr_record r;
  if (!valid(p, c) || c->restricted || c->flight || a->prep.step ||
      op <= c->last_op || h.seq == UINT64_MAX || c->live != h.seq ||
      next->seq != h.seq + 1 || !read_pair(p, c, &r))
    return false;
  head target = {.seq = next->seq, .slot = 1 - h.slot};
  xr_encode(target.image, next);
  if (xr_slot(target.image, &r) != XR_OK)
    return false;
  authority candidate = *a;
  if (!reserve_list(&candidate, r.lkg) || !reserve_list(&candidate, r.pending))
    return false;
  xr_record previous;
  if (xr_slot(a->expected[target.slot], &previous) == XR_OK)
    c->refs |= refs(&previous);
  c->tx = (xid){c->hold.owner, c->hold.epoch, op};
  c->flight = true;
  c->last_op = op;
  c->refs |= refs(next);
  a->prep = (pending){PLANNED, c->tx, h, target, c->refs};
  // The simulator treats a durable list write as one transition.
  if (!p->sync_ok)
    return freeze(c);
  for (unsigned i = 0; i < XR_LISTS; i++)
    if (memcmp(candidate.lists[i], a->lists[i], 32)) {
      memcpy(p->data.lists[i], candidate.lists[i], 32);
      memcpy(a->lists[i], candidate.lists[i], 32);
    }
  p->writes++;
  return true;
}
bool publish_step(platform *p, client *c) {
  authority *a = &p->anchor;
  pending *t = &a->prep;
  xr_record checked;
  if (!c->flight || !eq(t->tx, c->tx))
    return false;
  if (!valid(p, c) || !p->sync_ok || !read_pair(p, c, &checked))
    return freeze(c);
  // Own transaction, not an inherited transaction.
  c->restricted = false;
  byte *dest = p->data.disk.slot[t->next.slot];
  switch (t->step) {
  case PLANNED:
    dest[TAIL] = 0;
    t->step = INVALIDATED;
    break;
  case INVALIDATED:
    memcpy(dest, t->next.image, TAIL);
    t->step = BODY_WRITTEN;
    break;
  case BODY_WRITTEN:
    dest[TAIL] = 0xa5;
    t->step = MARKED;
    break;
  case MARKED:
    if (memcmp(dest, t->next.image, XR_BYTES) ||
        xr_slot(dest, &checked) != XR_OK)
      return freeze(c);
    a->current = t->next;
    memcpy(a->expected[t->next.slot], dest, XR_BYTES);
    a->committed = t->tx;
    *t = (pending){0};
    break;
  default:
    return freeze(c);
  }
  p->writes++;
  return true;
}
bool abort_prepared(platform *p, client *c, xid original, u64 old) {
  authority *a = &p->anchor;
  pending *t = &a->prep;
  xr_record r;
  if (!valid(p, c) || c->flight || !t->step || !eq(original, t->tx) ||
      old != a->current.seq || original.owner >= c->hold.owner)
    return false;
  if (!p->sync_ok || !read_pair(p, c, &r))
    return freeze(c);
  byte *dest = p->data.disk.slot[t->next.slot];
  if (t->step != ABORT_CLEAR) {
    dest[TAIL] = 0;
    t->step = ABORT_CLEAR;
  } else {
    if (dest[TAIL])
      return freeze(c);
    memcpy(a->expected[t->next.slot], dest, XR_BYTES);
    a->aborted = t->tx;
    a->retained |= t->refs;
    *t = (pending){0};
  }
  p->writes++;
  return true;
}
bool resolve_ro(const platform *p, client *c, xid tx) {
  xr_record r;
  if (!eq(tx, p->anchor.committed) || !eq(tx, c->tx) || !read_pair(p, c, &r) ||
      r.seq < c->history)
    return false;
  c->history = r.seq;
  return true;
}
bool settle(const platform *p, client *c, xid tx, bool tightened) {
  if (tightened && c->flight)
    freeze(c);
  c->callback_frozen = c->frozen;
  if (!c->flight || !eq(tx, c->tx))
    return false;
  if (!valid(p, c))
    freeze(c);
  if (!resolve_ro(p, c, tx))
    return freeze(c);
  if (c->frozen)
    return false;
  c->live = c->history;
  c->flight = false;
  c->release = (ticket){0};
  return true;
}
bool release_ack(const platform *p, client *c, ticket incoming, bool refs_zero,
                 bool selected) {
  ticket t = c->release;
  xr_record r;
  if (!valid(p, c) || c->restricted || c->flight || !refs_zero || selected ||
      p->anchor.prep.step || !t.action || !t.key || !t.module || !t.instance ||
      t.boot != c->hold.boot || t.epoch != c->hold.epoch ||
      incoming.seq != t.seq || t.seq != p->anchor.current.seq ||
      t.seq != c->live || incoming.boot != t.boot ||
      incoming.epoch != t.epoch || incoming.action != t.action ||
      incoming.key != t.key || incoming.module != t.module ||
      incoming.slot != t.slot || incoming.instance != t.instance ||
      !read_pair(p, c, &r) || (p->anchor.retained & t.key))
    return false;
  for (int i = 0; i < 2; i++)
    if (xr_slot(p->data.disk.slot[i], &r) != XR_OK || (refs(&r) & t.key))
      return false;
  c->releases++;
  c->release = (ticket){0};
  return true;
}
