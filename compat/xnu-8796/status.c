// Offline load witness. No listener, caller-provided media, or mutation.
#include "gates.h"
#include "xnusu/recovery.h"
#include <stdio.h>
int main(void) {
    const xr_disk empty={0};
    xr_record view={0};
    int slot=-1;
    if (xur_read(&empty,&view,&slot)!=XR_BLANK) return 1;
    puts("status-only CLOSED_GATE inventory=unknown storage=blank");
    return 0;
}
