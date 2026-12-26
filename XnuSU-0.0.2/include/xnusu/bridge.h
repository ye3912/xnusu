#ifndef XNUSU_BRIDGE_H
#define XNUSU_BRIDGE_H
#include "module.h"
#include "xnusu/policy.h"
// One fixture binds one module store to one sealed policy instance.
typedef struct {
  xu_store policy;
  xum_id epoch, owner[XU_MAX];
} xum_bridge;
bool xum_bridge_init(xum_bridge *);
xu_status xum_request(xum_bridge *, const xum_store *, size_t slot,
                      xum_id activation, const xu_event *, xu_result *);
bool xum_clean(xum_bridge *, const xum_store *, xum_ticket);
#endif
