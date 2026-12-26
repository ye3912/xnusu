#include "xnusu/recovery_module.h"
#include <string.h>
xr_phase xur_module_phase(const xum_store *m, xum_code result) {
  if (result == XUM_CAPACITY)
    return XR_CALL_FULL;
  if (result == XUM_RECOVERY_CAPACITY ||
      (m->phase == XUM_DEGRADED && m->reason == XUM_CAPACITY))
    return XR_RECOVERY_FULL;
  if (m->phase == XUM_DEGRADED)
    return XR_CLEANUP;
  if (m->phase == XUM_ROLLBACK)
    return XR_ROLLBACK;
  if (m->phase == XUM_OBSERVING)
    return XR_OBSERVING;
  return m->phase == XUM_IDLE ? XR_ACCEPTED : XR_NOT_READY;
}
xr_status xur_deliver(const xr_store *s, const xr_result *r, xr_id epoch,
                      xum_store *m, xum_store *w, xum_code *code) {
  if (!s || !r || !m || !w || !code || r->action == XR_ACTION_NONE)
    return XR_INVALID;
  if (s->epoch != epoch || r->candidate != m->candidate || !m->candidate ||
      r->trial != m->trial || m->phase == XUM_ROLLBACK ||
      m->phase == XUM_DEGRADED)
    return XR_STALE;
  if (r->action == XR_ACCEPT &&
      (!s->gate || s->restricted || s->stage != 7 ||
       s->rec.candidate != r->candidate || s->rec.intent_boot != s->boot ||
       s->rec.epoch != epoch || r->trial != s->rec.trial || s->uncertain))
    return XR_DENIED;
  xum_event e = {
      .op = r->action == XR_ACCEPT
                ? XUM_ACCEPT
                : (r->action == XR_REJECT ? XUM_REJECT : XUM_BOOT_FAILURE),
      .generation = r->candidate,
      .trial = r->trial};
  *code = xum_apply(m, w, sizeof *w, &e, m->now, &(xum_result){0});
  return *code == XUM_OK ? XR_OK : XR_WAIT;
}
xr_status xur_release_module(xr_store *s, xr_disk *d, const xr_catalog *c,
                             xr_id key, xum_store *m, xum_store *w,
                             xum_code *code) {
  if (!s || !d || !c || !m || !w || !code || !key || key > c->n ||
      c->n > XR_KEYS)
    return XR_INVALID;
  size_t slot = m->count;
  for (size_t j = 0; j < m->count; j++) {
    const xum_manifest *a = &m->builds[j].manifest;
    if (!strncmp(a->module, c->module[key - 1], 64) &&
        !strncmp(a->build, c->build[key - 1], 64)) {
      if (slot != m->count)
        return XR_DENIED;
      slot = j;
    }
  }
  if (slot == m->count || c->epoch != s->epoch)
    return XR_STALE;
  const xum_build *b = &m->builds[slot];
  xum_set bit = UINT32_C(1) << slot;
  xr_release q = {.key = key,
                  .epoch = c->epoch,
                  .seq = s->rec.seq,
                  .verified = b->state == XUM_INSTALLED,
                  .selected =
                      ((m->base.selected | m->next.selected) & bit) != 0,
                  .inflight = b->gate || b->dirty || b->frozen};
  for (int i = 0; i < XUM_ACTIONS; i++)
    if (b->pending[i].id || b->unknown[i])
      q.inflight = true;
  xr_status rc = xur_release_check(s, d, &q);
  if (rc != XR_OK)
    return rc;
  xum_event e = {.op = XUM_RELEASE, .slot = slot};
  xum_result out;
  *code = xum_apply(m, w, sizeof *w, &e, m->now, &out);
  if (*code != XUM_OK && *code != XUM_NO_CHANGE)
    return XR_WAIT;
  q.no_change = *code == XUM_NO_CHANGE;
  q.bit_clear = (m->refs & bit) == 0;
  return xur_release_finish(s, d, &q);
}
