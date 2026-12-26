#include "internal.h"
static bool valid(const char *k) {
  size_t i = 0;
  bool dot = true;
  for (; i < 64 && k[i]; i++) {
    char c = k[i];
    bool plain = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    if (!plain && (!i || !k[i + 1 < 64 ? i + 1 : i] ||
                   (c != '.' && c != '-' && c != '_') || (dot && c == '.')))
      return false;
    dot = c == '.';
  }
  return i && i < 64;
}
static int cmp(xum_version a, xum_version b) {
  if (a.major != b.major)
    return a.major < b.major ? -1 : 1;
  if (a.minor != b.minor)
    return a.minor < b.minor ? -1 : 1;
  return (a.patch > b.patch) - (a.patch < b.patch);
}
static bool keys(const xum_name *k, size_t n) {
  for (size_t i = 0; i < n; i++)
    if (!valid(k[i]) || (i && strcmp(k[i - 1], k[i]) >= 0))
      return false;
  return true;
}
bool xum_verify(const xum_manifest *m) {
  if (!valid(m->module) || !valid(m->build) || m->spec != 1 ||
      m->api_major != 1 || m->min_minor ||
      (unsigned)m->kind > XUM_PERFORMANCE || !m->claims ||
      !keys(m->claim, m->claims) || !keys(m->need, m->required) ||
      !keys(m->want, m->optional))
    return false;
  for (size_t i = 0; i < m->required; i++)
    for (size_t j = 0; j < m->optional; j++)
      if (!strcmp(m->need[i], m->want[j]))
        return false;
  for (size_t i = 0; i < m->deps; i++) {
    const xum_dep *d = &m->dep[i];
    if (!valid(d->name) || !strcmp(m->module, d->name) ||
        cmp(d->min, d->max) >= 0 ||
        (i && strcmp(m->dep[i - 1].name, d->name) >= 0))
      return false;
  }
  return true;
}
// Compare fields, never struct padding.
bool xum_same(const xum_manifest *a, const xum_manifest *b) {
  if (a->kind != b->kind || a->spec != b->spec ||
      a->api_major != b->api_major || a->min_minor != b->min_minor ||
      cmp(a->version, b->version) || a->deps != b->deps ||
      a->claims != b->claims || a->optional != b->optional ||
      a->required != b->required)
    return false;
  for (size_t i = 0; i < a->deps; i++)
    if (strncmp(a->dep[i].name, b->dep[i].name, 64) ||
        cmp(a->dep[i].min, b->dep[i].min) || cmp(a->dep[i].max, b->dep[i].max))
      return false;
  for (size_t i = 0; i < a->claims; i++)
    if (strncmp(a->claim[i], b->claim[i], 64))
      return false;
  for (size_t i = 0; i < a->required; i++)
    if (strncmp(a->need[i], b->need[i], 64))
      return false;
  for (size_t i = 0; i < a->optional; i++)
    if (strncmp(a->want[i], b->want[i], 64))
      return false;
  return true;
}
#define M(i) (s->builds[i].manifest)
static size_t find(const xum_store *s, xum_set mask, const char *key) {
  EACH(i) if ((mask & BIT(i)) && !strcmp(M(i).module, key)) return i;
  return XUM_MAX;
}
static xum_set parents(const xum_store *s, xum_set mask, size_t i) {
  xum_set r = 0;
  for (size_t j = 0; j < M(i).deps; j++) {
    size_t k = find(s, mask, M(i).dep[j].name);
    if (k < XUM_MAX)
      r |= BIT(k);
  }
  return r;
}
xum_set xum_closure(const xum_store *s, xum_set mask, xum_set seeds) {
  xum_set old;
  do {
    old = seeds;
    EACH(i)
    if ((mask & BIT(i)) && (parents(s, mask, i) & seeds))
      seeds |= BIT(i);
  } while (old != seeds);
  return seeds;
}
static bool less(const xum_store *s, size_t i, size_t j) {
  if (j == XUM_MAX)
    return true;
  int c = strcmp(M(i).module, M(j).module);
  return c ? c < 0 : strcmp(M(i).build, M(j).build) < 0;
}
static size_t first(const xum_store *s, xum_set mask, xum_set pending) {
  size_t k = XUM_MAX;
  EACH(i)
  if ((mask & BIT(i)) && (!pending || !(parents(s, mask, i) & pending)) &&
      less(s, i, k))
    k = i;
  return k;
}
xum_code xum_plan(xum_store *s, const xum_event *e, xum_result *r) {
  if ((e->selected >> s->count) || (e->enabled & ~e->selected) ||
      (e->reenable & ~e->enabled))
    return XUM_INVALID;
  if (e->generation != s->committed)
    return XUM_STALE;
  if (s->phase != XUM_IDLE)
    return XUM_BUSY;
  xum_graph g = {.selected = e->selected, .enabled = e->enabled};
  for (xum_set m = g.selected; m;) {
    size_t i = first(s, m, 0);
    m ^= BIT(i);
    r->slot = i;
    const xum_build *b = &s->builds[i];
    if (b->state != XUM_INSTALLED || find(s, m, M(i).module) != XUM_MAX)
      return XUM_INVALID_STATE;
    if (g.enabled & BIT(i)) {
      if (b->isolated)
        return XUM_ISOLATED;
      if (b->locked != !!(e->reenable & BIT(i)))
        return XUM_MANUAL_LOCK;
      if (b->frozen || b->unknown[XUM_REVOKE])
        return XUM_UNKNOWN_CLEANUP;
    }
  }
  if (g.enabled == s->base.enabled && g.selected == s->base.selected &&
      !e->reenable)
    return XUM_NO_CHANGE;
  for (int pass = 0; pass < 2; pass++)
    for (xum_set m = g.enabled; m;) {
      size_t i = first(s, m, 0);
      m ^= BIT(i);
      for (size_t j = 0; j < M(i).deps; j++) {
        const xum_dep *d = &M(i).dep[j];
        size_t k = find(s, g.enabled, d->name);
        r->slot = i;
        r->other = k;
        memcpy(r->key, d->name, sizeof r->key);
        if (k == XUM_MAX)
          return XUM_MISSING_DEP;
        if (pass &&
            (cmp(M(k).version, d->min) < 0 || cmp(M(k).version, d->max) >= 0))
          return XUM_VERSION;
      }
    }
  for (xum_set m = g.enabled; m;) {
    size_t i = first(s, m, m);
    if (i == XUM_MAX) {
      r->slot = first(s, m, 0);
      return XUM_CYCLE;
    }
    g.order[g.n++] = i;
    m ^= BIT(i);
  }
  for (xum_set m = g.enabled; m;) {
    size_t i = first(s, m, 0);
    m ^= BIT(i);
    for (xum_set rest = m; rest;) {
      size_t j = first(s, rest, 0);
      rest ^= BIT(j);
      if (M(i).kind != M(j).kind)
        continue;
      for (size_t a = 0; a < M(i).claims; a++)
        for (size_t b = 0; b < M(j).claims; b++) {
          if (!strcmp(M(i).claim[a], M(j).claim[b])) {
            r->slot = i;
            r->other = j;
            memcpy(r->key, M(i).claim[a], sizeof r->key);
            return XUM_CONFLICT;
          }
        }
    }
  }
  if (s->serial == UINT64_MAX)
    return XUM_OVERFLOW;
  xum_set seeds = (g.selected ^ s->base.selected) |
                  (g.enabled ^ s->base.enabled) | e->reenable;
  s->affected =
      xum_closure(s, g.enabled, seeds) | xum_closure(s, s->base.enabled, seeds);
  s->candidate = ++s->serial;
  s->next = g;
  s->reenable = e->reenable;
  s->phase = XUM_PREPARED;
  return XUM_OK;
}
