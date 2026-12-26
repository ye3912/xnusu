#include "watch.h"
#include <sys/event.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>

static unsigned adds, deletes, checks;
static int add_err, del_err;
static bool ok;
static uintptr_t latest;
int kevent(int q, const struct kevent *k, int n, void *out, int m, void *t) {
    assert(q==9 && n==1 && !out && m==0 && !t);
    assert(k->filter==EVFILT_PROC && k->ident==42);
    if (k->flags == EV_DELETE) {
        assert((uintptr_t)k->udata==latest);
        ++deletes;
        errno=del_err;
    } else {
        assert(k->flags==(EV_ADD|EV_ENABLE) && k->fflags==NOTE_EXIT);
        ++adds;
        latest=(uintptr_t)k->udata;
        errno=add_err;
    }
    return errno ? -1 : 0;
}
static bool check(pid_t pid, uint64_t version, void *ctx) {
    assert(pid==42 && (version==3 || version==4) && ((watch_slot*)ctx)->state==PENDING);
    ++checks;
    return ok;
}
int main(void) {
    assert(!watch_remove(NULL));
    watch_slot s={0};
    assert(!watch_register_at(&s,1,0,9,42,3,1,check,&s));
    assert(deletes==1 && s.state==VACANT);
    assert(!watch_register_at(&s,1,0,9,42,3,1,check,&s) && adds==1);
    del_err=EPERM;
    assert(!watch_register_at(&s,1,0,9,42,3,2,check,&s));
    assert(s.state==QUARANTINED && deletes==2);
    assert(!watch_register_at(&s,1,0,9,42,3,3,check,&s) && adds==2);
    del_err=ENOENT;
    assert(watch_remove(&s) && s.state==VACANT);
    add_err=EINTR;
    assert(!watch_register_at(&s,1,0,9,42,3,3,check,&s) && checks==2 && deletes==4);
    add_err=del_err=0;
    ok=true;
    assert(watch_register_at(&s,1,0,9,42,3,4,check,&s) && s.state==LIVE);
    assert(watch_remove(&s) && watch_remove(&s) && deletes==5);
    watch_slot slots[2] = {0};
    ok=false;
    del_err=EINTR;
    assert(!watch_register_at(slots,2,0,9,42,3,5,check,&slots[0]));
    assert(deletes==6 && adds==5 && slots[0].state==QUARANTINED);
    assert(!watch_register_at(slots,2,1,9,42,4,6,check,&slots[1]));
    assert(adds==5 && slots[1].state==VACANT);
    del_err=0;
    assert(watch_remove(&slots[0]) && deletes==7);
    ok=true;
    assert(watch_register_at(slots,2,1,9,42,3,7,check,&slots[1]));
    assert(watch_remove(&slots[1]) && deletes==8);
    puts("PASS watch lifecycle");
}
