#include "watch.h"
#include <sys/event.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static unsigned adds, deletes, checks, closes;
static int add_err, del_err;
static uintptr_t latest, queued;
static bool available;
static watch_result verdict;
int fixture_queue(void) { return 9; }
int fixture_close(int fd) { assert(fd==9); ++closes; return 0; }
int kevent(int q,const struct kevent *k,int n,void *out,int m,void *t) {
    assert(q==9);
    if (!n) {
        assert(!k && m==1 && out && t);
        if (!available) return 0;
        available=false;
        struct kevent *event=out;
        EV_SET(event,42,EVFILT_PROC,0,NOTE_EXIT,0,(void *)queued);
        return 1;
    }
    assert(n==1 && !out && !m && !t && k->ident==42 && k->filter==EVFILT_PROC);
    if (k->flags==EV_DELETE) {
        assert((uintptr_t)k->udata==latest);
        ++deletes;
        errno=del_err;
    } else {
        assert(k->flags==(EV_ADD|EV_ENABLE) && k->fflags==NOTE_EXIT);
        ++adds;
        assert((uintptr_t)k->udata>latest);
        latest=(uintptr_t)k->udata;
        errno=add_err;
    }
    return errno ? -1 : 0;
}
static watch_result verify(pid_t pid,uint64_t version,void *ctx) {
    assert(pid==42 && (version==3 || version==4));
    assert(!watch_subscribe(*(watch_hub **)ctx,42,version));
    ++checks;
    return verdict;
}
static int send_exit(watch_hub *h, uintptr_t key, watch_batch *out) {
    available=true;
    queued=key;
    return watch_poll(h,out);
}
int main(void) {
    watch_hub *h=watch_create(verify,&h);
    assert(h);
    verdict=WATCH_DENIED;
    assert(!watch_subscribe(h,42,3) && deletes==1);
    del_err=EPERM;
    assert(!watch_subscribe(h,42,3) && deletes==2);
    assert(!watch_subscribe(h,42,4) && adds==2);
    del_err=ENOENT;
    assert(watch_retry(h) && deletes==3);
    add_err=EINTR;
    assert(!watch_subscribe(h,42,3) && checks==2 && deletes==4);
    add_err=del_err=0;
    verdict=WATCH_ALIVE;
    uint64_t a=watch_subscribe(h,42,3), b=watch_subscribe(h,42,3);
    uintptr_t old=latest;
    assert(a && b && a!=b && adds==4 && !watch_subscribe(h,42,4));
    assert(watch_release(h,a) && !watch_release(h,a) && deletes==4);
    del_err=EINTR;
    assert(watch_release(h,b) && deletes==5 && !watch_subscribe(h,42,4));
    assert(!watch_retry(h) && deletes==6 && adds==4);
    del_err=0;
    assert(watch_retry(h) && deletes==7);
    uint64_t c=watch_subscribe(h,42,4);
    assert(c && adds==5);
    puts("K05 PASS shared add, last release, quarantine and retry");
    watch_batch out;
    verdict=WATCH_GONE;
    assert(send_exit(h,old,&out)==0 && !out.count);
    old=latest;
    assert(watch_destroy(h) && closes==1);
    h=watch_create(verify,&h);
    verdict=WATCH_ALIVE;
    a=watch_subscribe(h,42,4);
    b=watch_subscribe(h,42,4);
    assert(a && b && !watch_release(h,c));
    verdict=WATCH_REPLACED;
    assert(send_exit(h,old,&out)==0 && !out.count);
    verdict=WATCH_TRANSIENT;
    assert(send_exit(h,latest,&out)==-1 && !out.count);
    assert(!watch_subscribe(h,42,4));
    verdict=WATCH_GONE;
    assert(watch_poll(h,&out)==1 && out.count==2 && out.ids[0]==a && out.ids[1]==b);
    assert(!watch_release(h,a) && send_exit(h,latest,&out)==0);
    assert(watch_destroy(h) && closes==2);
    puts("K06 PASS retired queue, stale events, recheck and fanout");
}
