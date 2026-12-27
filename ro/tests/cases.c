#include "core.h"
#include "internal.h"
#include "wire.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>

static unsigned calls;
static bool status(frame *f,u64 current,u64 epoch,bool inventory,unsigned reason) {
    if (!current || current!=epoch || reason==6) return false;
    ++calls;
    begin(f,STATUS,true,87,epoch);
    unsigned cause=inventory?2u:1u;
    return number(f,16,0) && number(f,17,2) && number(f,28,cause);
}
static bool phase_test(void *p,phase what) {
    unsigned *i=p;
    assert((unsigned)what==(*i)++ && "RN15");
    return true;
}
int main(void) {
    domain d={44,0,51,52,true,true,true,true};
    assert(!domain_ok(d) && "RN01");
    d.epoch=47;
    assert(domain_ok(d));
    d.service=false;
    assert(!domain_ok(d));
    assert(!token_ok(0,0,31) && !token_ok(0,0,33) && "RN13");
    assert(token_ok(0,0,32) && !token_ok(1,0,32) && !token_ok(0,-1,32));
    puts("RDO02 PASS admission");
    client c={.fd=4,.end=2500,.data="XH01PING"};
    assert(incoming(&c,3,1)==WAIT_RX && incoming(&c,5,4)==WANT_TX);
    assert(incoming(&c,0,5)==WANT_TX && c.done && "RN11");
    assert(incoming(&c,1,6)==DROP && c.due==504);
    client bad={.data="XNSU"};
    assert(incoming(&bad,4,7)==DROP && "RN02");
    assert(incoming(&bad,0,8)==DROP);
    assert(written(&c,2,0)==WANT_TX && c.tx==2);
    assert(written(&c,-1,EAGAIN)==WANT_TX && c.due==504);
    assert(written(&c,-1,EPIPE)==DROP && c.tx==2);
    assert(!present(4,4,3,2) && "RN04");
    assert(present(4,4,3,3) && !present(4,5,3,3));
    puts("RDO03 RDO04 RDO07 PASS state transitions");
    frame f;
    fields x;
    assert(!status(&f,0,0,false,1) && !status(&f,47,48,false,1) && !calls);
    begin(&f,STATUS,false,87,47);
    assert(f.n==32 && decode(&f,false,&x));
    assert(status(&f,47,47,false,2) && f.n==48 && decode(&f,true,&x));
    assert(val(&x,28)==1 && "RN08");
    assert(val(&x,17)==2 && x.corr==87 && x.epoch==47);
    assert(status(&f,47,47,true,2) && decode(&f,true,&x) && val(&x,28)==2);
    assert(!status(&f,47,47,true,6));
    puts("RDO05 PASS isolated Wire v2");
    uint64_t tick=0,now=0;
    assert(sample(&tick,0,1,1,&now) && now==1);
    assert(!sample(&tick,1,1,0,&now));
    assert(sample(&tick,1000000000,1,1,&now) && now==1001);
    assert(!sample(&tick,100,1,1,&now));
    assert(!sample(&tick,UINT64_MAX,UINT32_MAX,1,&now));
    assert(output_ok(&c,503,false) && !output_ok(&c,504,false) && !output_ok(&c,now,false));
    assert(!output_ok(&c,503,true) && "RN05");
    c.dead=true;
    assert(!output_ok(&c,503,false));
    unsigned i=0;
    assert(startup(phase_test,&i) && i==6);
    puts("RDO08 PASS signal order, time and stop priority");
    snapshot s={.revision=2,.after=2,.seq=10,.anchor=true,.digest=true,.lists=true,
                .transaction=true,.prepared=true,.owned=true};
    view v={0};
    uint64_t first;
    assert(!project(NULL,&v,&first) && !project(&s,&v,&first));
    xr_record record={.seq=10,.highest=8,.lkg={.id=8}};
    xr_encode(s.disk.slot[0],&record);
    record.seq=11;
    xr_encode(s.disk.slot[1],&record);
    snapshot saved=s;
    bool ok=project(&s,&v,&first);
    assert(first==10 && "RN06");
    assert(ok && v.history==10 && !memcmp(&s,&saved,sizeof(s)));
    s.anchor=false;
    assert(!project(&s,&v,&first) && !first);
    s=saved; s.lists=false;
    assert(!project(&s,&v,&first));
    s=saved; s.owned=false;
    assert(!project(&s,&v,&first));
    s=saved; s.disk.slot[0][0]=0;
    assert(!project(&s,&v,&first));
    s=saved; s.after++;
    assert(!project(&s,&v,&first));
    assert(project(&saved,&v,&first));
    assert(update(&v,true,true) && !v.history && v.invalid && "RN14");
    assert(!project(&saved,&v,&first));
    assert(!update(&v,true,false));
    puts("RDO10 RDO12 PASS projected history and invalidation");
}
