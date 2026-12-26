#ifndef XNUSU_RECOVERY_MODULE_H
#define XNUSU_RECOVERY_MODULE_H
#include "recovery.h"
#include "xnusu/module.h"
// The trusted fixture maps stable numeric keys to immutable build names.
typedef struct {
  xr_id epoch;
  size_t n;
  xum_name module[XR_KEYS], build[XR_KEYS];
} xr_catalog;
xr_status xur_release_module(xr_store *, xr_disk *, const xr_catalog *,
                             xr_id key, xum_store *, xum_store *, xum_code *);
xr_status xur_deliver(const xr_store *, const xr_result *, xr_id epoch,
                      xum_store *, xum_store *, xum_code *);
xr_phase xur_module_phase(const xum_store *, xum_code);
#endif
