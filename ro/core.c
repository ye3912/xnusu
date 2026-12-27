#include "core.h"
#include <errno.h>
#include <string.h>
#include <limits.h>

bool domain_ok(domain d) {
    return d.boot && d.epoch && d.instance && d.provider &&
           d.build && d.endpoint && d.service && d.exclusive;
}
bool token_ok(int level,int rc,size_t n) {
    return level==0 && rc==0 && n==32;
}
bool present(int fd,int id,uint64_t key,uint64_t cookie) {
    return fd>=0 && fd==id && key && key==cookie;
}
bool update(view *v,bool changed,bool trusted) {
    if (changed || !trusted) *v=(view){0,true};
    return trusted;
}
// The immutable provider attests the anchor, full digest, lists and transaction.
// No provider supplied by the deployment binary can currently attest them.
bool project(const snapshot *s,view *v,uint64_t *first) {
    *first=0;
    v->history=0;
    if (v->invalid || !s || !s->anchor || !s->digest || !s->lists ||
        !s->transaction || !s->revision || s->revision!=s->after ||
        !s->seq || (s->head!=0 && s->head!=1)) return false;
    xr_disk copy=s->disk;
    if (s->prepared) {
        if (!s->owned) return false;
        copy.slot[1-s->head][XR_BYTES-1]=0;
    }
    int chosen=-1;
    xr_record record={0};
    if (xur_read(&copy,&record,&chosen)!=XR_OK) return false;
    *first=record.seq;
    if (chosen!=s->head || record.seq!=s->seq) return false;
    v->history=record.seq;
    return true;
}
action incoming(client *c,ssize_t n,uint64_t now) {
    if (n<0 || c->rx>8 || (size_t)n>8-c->rx) return DROP;
    if (!n) {
        if (c->rx!=8) return DROP;
        c->done=true;
        return WANT_TX;
    }
    c->rx+=(size_t)n;
    if (memcmp(c->data,"XH01PING",c->rx)) return DROP;
    if (c->rx<8) return WAIT_RX;
    if (now>UINT64_MAX-500) return DROP;
    c->due=now+500<c->end ? now+500 : c->end;
    memcpy(c->reply,"XH01HOLD",8);
    return WANT_TX;
}
action written(client *c,ssize_t n,int err) {
    if (n<0) return err==EAGAIN || err==EWOULDBLOCK || err==EINTR ? WANT_TX:DROP;
    if (!n || c->tx>=8 || (size_t)n>8-c->tx) return DROP;
    c->tx+=(size_t)n;
    return c->tx==8 ? DROP:WANT_TX;
}
bool output_ok(const client *c,uint64_t now,bool stopped) {
    return !stopped && !c->dead && c->fd>=0 && c->rx==8 && c->tx<8 && now<c->due;
}
bool sample(uint64_t *last,uint64_t tick,uint32_t numer,uint32_t denom,uint64_t *ms) {
    if (!numer || !denom || tick<*last) return false;
    __uint128_t value=(__uint128_t)tick*numer/((uint64_t)denom*1000000u);
    if (value>=UINT64_MAX) return false;
    *ms=1+(uint64_t)value;
    *last=tick;
    return true;
}
bool startup(bool (*step)(void *,phase),void *ctx) {
    return step(ctx,MASK) && step(ctx,HANDLER) && step(ctx,REGISTER_SIGNALS) &&
           step(ctx,PENDING_SIGNALS) && step(ctx,UNMASK) && step(ctx,LATCH);
}
