#include "xnusu/coordinator.h"
#include <string.h>
#define BIT(i) (UINT32_C(1) << (i))
bool mod_call(coordinator *, xum_event);
bool clean(coordinator *, size_t, bool);
void record_step(coordinator *, cid, cid);
bool match_config(const coordinator *, const xum_graph *, xr_config);
