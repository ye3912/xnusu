#include <stddef.h>
#include <mach/message.h>
const size_t audit_layout[] = {sizeof(audit_token_t), _Alignof(audit_token_t),
                                offsetof(audit_token_t, val), sizeof(((audit_token_t *)0)->val)};
#include "xnusu/session.h"
#include "wire.h"
#define REPORT(T, F) const size_t T##_##F[] = {sizeof(T), _Alignof(T), offsetof(T, F)}
REPORT(xu_store, grants);
REPORT(xum_store, builds);
REPORT(xr_record, lkg);
REPORT(xr_disk, slot);
REPORT(xr_store, rec);
REPORT(coordinator, m);
REPORT(coordinator, r);
REPORT(coordinator, lanes);
REPORT(xd_host, policy);
REPORT(xd_host, rows);
REPORT(xd_host, queue);
REPORT(frame, n);
_Static_assert(sizeof(((xr_disk *)0)->slot[0]) == 320, "XUR3");
_Static_assert(HEAD == 32 && PAY == 1024 && FRAME == 1056, "v2");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "target ABI");
