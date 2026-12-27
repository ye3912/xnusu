#include "watch.h"
#include <fcntl.h>
#include <assert.h>
#include <sys/event.h>
#include <errno.h>
#include <stdio.h>
static int fail, reads, closes;
static uintptr_t event[40], gen[3];
static int num, pos;
static bool gone;
int fixture_queue(void){return 9;}
int fixture_close(int q){assert(q==9); ++closes; return 0;}
int fake_flags(int q,int op,...) {
    assert(q==9);
    if (op==F_SETFD) return fail==2?-1:0;
    ++reads;
    if (fail==1) return -1;
    return reads==1 || fail==3?0:FD_CLOEXEC;
}
int kevent(int q,const struct kevent *k,int n,void *out,int m,void *t) {
    assert(q==9);
    if (n) {
        if (k->flags!=EV_DELETE) gen[k->ident]=(uintptr_t)k->udata;
        return 0;
    }
    assert(m==1 && t);
    if(pos==num) return 0;
    uintptr_t key=event[pos++];
    struct kevent *e=out;
    EV_SET(e,key==gen[2]?2u:1u,EVFILT_PROC,0,NOTE_EXIT,0,(void *)key);
    return 1;
}
static watch_result check(pid_t p,uint64_t v,void *ctx){
    (void)p;(void)v;(void)ctx;
    return gone?WATCH_GONE:WATCH_ALIVE;
}
int main(void){
    for(fail=1; fail<=3; ++fail){
        reads=0;
        assert(!watch_create(check,NULL) && closes==fail && "RN03");
    }
    fail=reads=0;
    watch_hub *h=watch_create(check,NULL);
    assert(h && reads==2);
    uint64_t a=watch_subscribe(h,1,1), b=watch_subscribe(h,2,1);
    assert(a && b);
    watch_batch batch;
    assert(drain_step(h,&batch)==EMPTY);
    event[0]=gen[2]; event[1]=999; event[2]=gen[1]; num=3;
    gone=true;
    assert(drain_step(h,&batch)==PROGRESS && batch.count==1 && batch.ids[0]==b);
    assert(drain_step(h,&batch)==PROGRESS && !batch.count && "RN09");
    assert(drain_step(h,&batch)==PROGRESS && batch.count==1 && batch.ids[0]==a);
    assert(drain_step(h,&batch)==EMPTY);
    gone=false;
    assert(watch_subscribe(h,1,2));
    pos=0; num=33;
    for(int i=0;i<32;++i)event[i]=999;
    event[32]=gen[1];
    unsigned budget=32;
    assert(!drain_ready(h,&budget,NULL,NULL) && !budget && pos==32 && "RN10");
    budget=32;
    assert(!drain_ready(h,&budget,NULL,NULL) && !budget && watch_fault(h));
    assert(watch_destroy(h));
    puts("RDO06 RDO09 PASS simulated hub");
}
