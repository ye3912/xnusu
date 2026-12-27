#include "watch.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/event.h>

_Static_assert(sizeof(uintptr_t)==sizeof(uint64_t), "64-bit kevent cookie");
enum state { VACANT, PENDING, LIVE, RECHECK, QUARANTINED };
typedef struct {
    pid_t pid;
    uint64_t version, generation, instance;
    enum state state;
} slot;
typedef struct { uint64_t id; slot *target; } subscription;
struct watch_hub {
    bool fault;
    int queue;
    uint64_t instance, next_gen;
    slot slots[WATCH_LIMIT];
    subscription subs[WATCH_LIMIT];
    size_t cursor;
    watch_verify verify;
    void *ctx;
};

// Single owner. Burn IDs across queue rebuilds, including failed adds.
static uint64_t high;
static bool verifying;
static uint64_t mint(void) {
    return high==UINT64_MAX ? 0 : ++high;
}
watch_hub *watch_create(watch_verify verify, void *ctx) {
    if (verifying || !verify) return NULL;
    watch_hub *h=calloc(1,sizeof(*h));
    if (!h) return NULL;
    h->instance=mint();
    if (!h->instance || (h->queue=kqueue())<0) {
        free(h);
        return NULL;
    }
    int flags=fcntl(h->queue,F_GETFD);
    int readback;
    if (flags<0 || fcntl(h->queue,F_SETFD,flags|FD_CLOEXEC)<0 ||
        (readback=fcntl(h->queue,F_GETFD))<0 || !(readback & FD_CLOEXEC)) {
        (void)close(h->queue);
        free(h);
        return NULL;
    }
    h->verify=verify;
    h->ctx=ctx;
    return h;
}
bool watch_destroy(watch_hub *h) {
    if (!h || verifying) return false;
    if (close(h->queue)<0) {
        free(h); // consume the owner even on uncertain close, never retry a reused fd
        return false;
    }
    free(h);
    return true;
}
static watch_result check(watch_hub *h, slot *s) {
    verifying=true;
    watch_result r=h->verify(s->pid,s->version,h->ctx);
    verifying=false;
    return r;
}
static bool remove_slot(watch_hub *h, slot *s) {
    struct kevent k;
    s->state=QUARANTINED;
    EV_SET(&k,(uintptr_t)s->pid,EVFILT_PROC,EV_DELETE,0,0,(void *)(uintptr_t)s->generation);
    int rc=kevent(h->queue,&k,1,NULL,0,NULL);
    if (rc && !(rc<0 && errno==ENOENT)) return false;
    *s=(slot){0};
    return true;
}
bool watch_retry(watch_hub *h) {
    if (!h || verifying || h->queue<0) return false;
    bool ok=true;
    for (size_t i=0;i<WATCH_LIMIT;i++) {
        slot *s=&h->slots[i];
        if (s->state==QUARANTINED && !remove_slot(h,s)) ok=false;
    }
    return ok;
}
uint64_t watch_subscribe(watch_hub *h, pid_t pid, uint64_t version) {
    if (!h || verifying || h->queue<0 || pid<=0 || !version) return 0;
    slot *unused=NULL, *s=NULL;
    subscription *sub=NULL;
    for (size_t i=0;i<WATCH_LIMIT;i++) {
        if (!sub && !h->subs[i].id) sub=&h->subs[i];
        slot *p=&h->slots[i];
        if (p->state==VACANT) unused=p;
        else if (p->pid==pid) {
            if (p->state!=LIVE || p->version!=version) return 0;
            s=p;
        }
    }
    if (!sub || (!s && !unused)) return 0;
    uint64_t id=mint();
    if (!id) return 0;
    if (!s) {
        s=unused;
        h->next_gen=mint();
        if (!h->next_gen) return 0;
        *s=(slot){pid,version,h->next_gen,h->instance,PENDING};
        struct kevent k;
        EV_SET(&k,(uintptr_t)pid,EVFILT_PROC,EV_ADD|EV_ENABLE,NOTE_EXIT,0,
               (void *)(uintptr_t)s->generation);
        if (kevent(h->queue,&k,1,NULL,0,NULL)!=0 || check(h,s)!=WATCH_ALIVE) {
            (void)remove_slot(h,s);
            return 0;
        }
        s->state=LIVE;
    } else if (check(h,s)!=WATCH_ALIVE) {
        s->state=RECHECK;
        return 0;
    }
    *sub=(subscription){id,s};
    return id;
}
bool watch_release(watch_hub *h,uint64_t id) {
    if (!h || verifying || h->queue<0 || !id) return false;
    for (size_t i=0;i<WATCH_LIMIT;i++) {
        subscription *sub=&h->subs[i];
        if (sub->id!=id) continue;
        slot *s=sub->target;
        *sub=(subscription){0};
        for (size_t j=0;j<WATCH_LIMIT;j++)
            if (h->subs[j].target==s) return true;
        (void)remove_slot(h,s);
        return true;
    }
    return false;
}
static int settle(watch_hub *h,slot *s,watch_batch *out) {
    watch_result r=check(h,s);
    if (r!=WATCH_GONE && r!=WATCH_REPLACED) {
        s->state=RECHECK;
        return -1;
    }
    for (size_t j=0;j<WATCH_LIMIT;j++) {
        subscription *sub=&h->subs[j];
        if (sub->target==s) {
            out->ids[out->count++]=sub->id;
            *sub=(subscription){0};
        }
    }
    (void)remove_slot(h,s);
    return 1;
}
drain_result drain_step(watch_hub *h,watch_batch *out) {
    if (!out) return -1;
    *out=(watch_batch){0};
    if (!h || verifying || h->queue<0) return -1;
    struct kevent k;
    struct timespec zero={0};
    int rc=kevent(h->queue,NULL,0,&k,1,&zero);
    if (rc<0 || (rc && (k.flags & EV_ERROR))) return -1;
    if (rc && k.filter==EVFILT_PROC && (k.fflags & NOTE_EXIT)) {
        for (size_t i=0;i<WATCH_LIMIT;i++) {
            slot *s=&h->slots[i];
            if (s->instance==h->instance && s->state==LIVE &&
                (uintptr_t)s->pid==k.ident && s->generation==(uintptr_t)k.udata)
                s->state=RECHECK;
        }
    }
    for (size_t i=0;i<WATCH_LIMIT;i++) {
        slot *s=&h->slots[h->cursor];
        h->cursor=(h->cursor+1)%WATCH_LIMIT;
        if (s->state==RECHECK) return settle(h,s,out);
    }
    return rc ? PROGRESS : EMPTY;
}
int watch_poll(watch_hub *h,watch_batch *out) {
    return drain_step(h,out)==UNCERTAIN ? -1 : (int)(out->count!=0);
}
bool watch_fault(const watch_hub *h) { return h && h->fault; }
bool drain_ready(watch_hub *h,unsigned *budget,expired_fn expire,void *ctx) {
    if (!h) return true;
    if (h->fault || !budget) return false;
    while (*budget) {
        --*budget;
        watch_batch batch;
        drain_result r=drain_step(h,&batch);
        if (r==EMPTY) return true;
        if (r==UNCERTAIN) goto uncertain;
        for (size_t i=0;i<batch.count;++i)
            if (!expire || !expire(ctx,batch.ids[i])) goto uncertain;
    }
    return false; // exhausted
uncertain:
    h->fault=true;
    *budget=0;
    return false;
}
