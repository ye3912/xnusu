#include "internal.h"
void xu_finish(xu_store *s, xu_session *x, xu_reason why, xu_ms at) {
  if (x->state == XU_S_CLOSED)
    return;
  x->state = XU_S_CLOSED;
  x->reason = why;
  x->closed_at = at;
  s->active--;
}
void xu_settle(xu_store *s, xu_ms now) {
  for (size_t i = 0; i < s->ng; i++) {
    xu_grant *g = &s->grants[i];
    xu_ms end = g->kind == XU_ONCE ? g->claim_until : g->grant_until;
    if (g->state == XU_G_ACTIVE && end && now >= end)
      g->state = XU_G_EXPIRED;
  }
  for (size_t i = 0; i < s->ns; i++) {
    xu_session *x = &s->sessions[i];
    if (x->state != XU_S_OPEN)
      continue;
    // Choose the first deadline even when the caller skips several ticks.
    bool hard = x->idle_limit >= x->hard_until - x->last_activity;
    xu_ms due = hard ? x->hard_until : x->last_activity + x->idle_limit;
    if (now >= due)
      xu_finish(s, x, hard ? XU_HARD : XU_IDLE, due);
  }
}
