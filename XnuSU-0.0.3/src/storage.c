#include "internal.h"
// Host fault model: the final marker is one independently atomic byte.
enum { MARK = 0xa5, SCHEMA = 1, BODY = XR_BYTES - 5 };
static void put(uint8_t *p, uint64_t n, unsigned bytes) {
  for (unsigned i = 0; i < bytes; i++) {
    p[i] = (uint8_t)(n & 255u);
    n >>= 8;
  }
}
static uint64_t get(const uint8_t *p, unsigned bytes) {
  uint64_t n = 0;
  while (bytes)
    n = (n << 8) | p[--bytes];
  return n;
}
static uint32_t checksum(const uint8_t *p) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < BODY; i++)
    h = (h ^ p[i]) * 16777619u;
  return h;
}
#define FIELDS(F)                                                              \
  F(seq)                                                                       \
  F(highest)                                                                   \
  F(boot)                                                                      \
  F(attempt_gen)                                                               \
  F(mode) F(end) F(failures) F(locked) F(armed) F(probe) F(probe_id)           \
      F(intent_boot) F(epoch) F(candidate) F(trial) F(rejected) F(reverting)   \
          F(pending_release) F(lkg.id) F(lkg.selected) F(lkg.enabled)          \
              F(pending.id) F(pending.selected) F(pending.enabled) F(cleanup)
void xr_encode(uint8_t *p, const xr_record *r) {
  memset(p, 0, XR_BYTES);
  memcpy(p, "XUR3", 4);
  p[4] = SCHEMA;
  put(p + 5, XR_BYTES, 2);
  size_t pos = 8;
#define WRITE(f)                                                               \
  put(p + pos, r->f, 8);                                                       \
  pos += 8;
  FIELDS(WRITE)
#undef WRITE
  put(p + BODY, checksum(p), 4);
  p[XR_BYTES - 1] = MARK;
}
bool xr_config_valid(xr_config c) {
  return c.id && !(c.selected & ~XR_ALL) && !(c.enabled & ~c.selected);
}
xr_status xr_slot(const uint8_t *p, xr_record *r) {
  if (!p[XR_BYTES - 1])
    return XR_BLANK;
  if (p[XR_BYTES - 1] != MARK || memcmp(p, "XUR3", 4))
    return XR_CORRUPT;
  if (p[4] != SCHEMA)
    return XR_SCHEMA;
  if (get(p + 5, 2) != XR_BYTES || checksum(p) != get(p + BODY, 4))
    return XR_CORRUPT;
  size_t pos = 8;
#define READ(f)                                                                \
  r->f = get(p + pos, 8);                                                      \
  pos += 8;
  FIELDS(READ)
#undef READ
  if (!r->seq || !xr_config_valid(r->lkg) || r->lkg.id > r->highest ||
      r->mode > XR_DISABLED || r->end > XR_UNOBSERVED || r->locked > 1 ||
      r->armed > 1 || r->probe > 1 || (r->armed && !r->locked) ||
      r->cleanup > 1 || (r->pending_release & ~XR_ALL))
    return XR_CORRUPT;
  if (r->pending.id &&
      (!xr_config_valid(r->pending) || r->pending.id != r->highest ||
       r->pending.id <= r->lkg.id))
    return XR_CORRUPT;
  if (r->intent_boot &&
      (!r->pending.id || !r->epoch || !r->trial || !r->candidate))
    return XR_CORRUPT;
  return XR_OK;
}
xr_status xur_read(const xr_disk *d, xr_record *out, int *slot) {
  if (!d || !out || !slot)
    return XR_INVALID;
  xr_record a[2] = {0};
  int newest = -1;
  for (int i = 0; i < 2; i++) {
    xr_status rc = xr_slot(d->slot[i], &a[i]);
    if (rc == XR_BLANK)
      continue;
    if (rc != XR_OK)
      return rc;
    if (newest < 0 || a[i].seq > a[newest].seq)
      newest = i;
    else if (a[i].seq == a[newest].seq &&
             memcmp(d->slot[0], d->slot[1], XR_BYTES))
      return XR_CORRUPT;
  }
  if (newest < 0)
    return XR_BLANK;
  *slot = newest;
  *out = a[newest];
  return XR_OK;
}
size_t xur_protected(const xr_disk *d, xr_id ids[XR_LISTS]) {
  size_t n = 0;
  for (int i = 0; i < 2; i++) {
    xr_record r;
    xr_status rc = xr_slot(d->slot[i], &r);
    if (rc == XR_BLANK)
      continue;
    if (rc != XR_OK)
      return XR_LISTS;
    xr_id pair[] = {r.lkg.id, r.pending.id};
    for (int j = 0; j < 2; j++) {
      size_t k = 0;
      while (k < n && ids[k] != pair[j])
        k++;
      if (pair[j] && k == n)
        ids[n++] = pair[j];
    }
  }
  return n;
}
xr_status xr_publish(xr_disk *d, xr_record *r) {
  if (d->readonly)
    return XR_READ_ONLY;
  if (d->full)
    return XR_NO_SPACE;
  int slot = 1;
  xr_record prev = {0};
  xr_status rc = xur_read(d, &prev, &slot);
  if (rc != XR_OK && !(rc == XR_BLANK && !r->seq))
    return rc;
  if (prev.seq != r->seq)
    return XR_RECONCILE_REQUIRED;
  if (r->seq == UINT64_MAX)
    return XR_OVERFLOW;
  xr_record next = *r;
  next.seq++;
  xr_encode(d->buffer, &next);
  uint8_t *p = d->slot[1 - slot];
  if (d->fault == XR_CUT_BEFORE)
    return XR_INTERRUPTED;
  p[XR_BYTES - 1] = 0;
  if (d->fault == XR_CUT_INVALIDATED)
    return XR_INTERRUPTED;
  if (d->fault == XR_SHORT) {
    size_t n = d->short_bytes < XR_BYTES ? d->short_bytes : XR_BYTES - 1;
    memcpy(p, d->buffer, n);
    return XR_INTERRUPTED;
  }
  memcpy(p, d->buffer, XR_BYTES - 1);
  if (d->fault == XR_CUT_BODY || memcmp(p, d->buffer, XR_BYTES - 1))
    return XR_INTERRUPTED;
  p[XR_BYTES - 1] = MARK;
  if (d->fault == XR_CUT_PUBLISHED || d->fault == XR_READBACK_LOST)
    return XR_RECONCILE_REQUIRED;
  xr_record check;
  if (xr_slot(p, &check) != XR_OK || check.seq != next.seq)
    return XR_RECONCILE_REQUIRED;
  *r = next;
  return XR_OK;
}
xr_status xur_factory_init(xr_disk *d) {
  if (!d)
    return XR_INVALID;
  if (d->readonly)
    return XR_READ_ONLY;
  for (size_t i = 0; i < sizeof d->slot; i++)
    if (((const uint8_t *)d->slot)[i])
      return XR_DENIED;
  xr_record r = {.lkg = {1, 0, 0}, .highest = 1};
  return xr_publish(d, &r);
}
