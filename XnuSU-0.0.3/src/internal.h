#include "xnusu/recovery.h"
#include <string.h>
#define XR_ALL UINT64_C(65535)
xr_status xr_publish(xr_disk *, xr_record *);
xr_status xr_slot(const uint8_t *, xr_record *);
void xr_encode(uint8_t *, const xr_record *);
bool xr_config_valid(xr_config);
