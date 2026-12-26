#include "xnusu/module.h"
#include <string.h>
#define BIT(i) (UINT32_C(1) << (i))
#define EACH(i) for (size_t i = 0; i < s->count; i++)
bool xum_verify(const xum_manifest *);
bool xum_same(const xum_manifest *, const xum_manifest *);
xum_code xum_plan(xum_store *, const xum_event *, xum_result *);
xum_set xum_closure(const xum_store *, xum_set, xum_set);
