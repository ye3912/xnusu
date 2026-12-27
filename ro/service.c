#include "provider.h"
#include "gates.h"
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <mach/message.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/event.h>
#include <unistd.h>
#include <time.h>
#include <string.h>

_Static_assert(sizeof(audit_token_t)==32,"audit ABI");
_Static_assert(SOL_LOCAL==0,"local options");
enum { CAP=16, LIMIT=64 };
typedef struct {
    handoff port;
    mach_timebase_info_data_t tb;
    uint64_t last, high, retry;
    int q, error;
    sigset_t mask;
    bool listening, immediate;
    size_t cursor;
    watch_hub *hub;
    view history;
    client clients[CAP];
} service;

static volatile sig_atomic_t stopped;
static void stop(int sig) { (void)sig; stopped=1; }
static void scrub(void *p,size_t n) {
    volatile unsigned char *b=p;
    while(n--) *b++=0;
}
static void dispose(service *s,int fd) {
    if (fd>=0 && close(fd)<0) s->error=70;
}
static bool flags(int fd,int get,int set,int flag) {
    int before=fcntl(fd,get);
    if (before<0 || fcntl(fd,set,before|flag)<0) return false;
    int after=fcntl(fd,get);
    return after>=0 && (after & flag)==flag;
}
static bool options(int fd) {
    int yes=1, got=0;
    socklen_t n=sizeof(got);
    return flags(fd,F_GETFD,F_SETFD,FD_CLOEXEC) &&
           flags(fd,F_GETFL,F_SETFL,O_NONBLOCK) &&
           setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes))==0 &&
           getsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&got,&n)==0 && n==sizeof(got) && got!=0;
}
static bool listener(int fd) {
    struct sockaddr_un addr={0};
    socklen_t n=sizeof(addr);
    if (fd<3 || getsockname(fd,(struct sockaddr *)&addr,&n) ||
        n<offsetof(struct sockaddr_un,sun_path) || n>sizeof(addr) || addr.sun_family!=AF_UNIX)
        return false;
    int type=0, active=0;
    n=sizeof(type);
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n) || n!=sizeof(type) || type!=SOCK_STREAM) return false;
    n=sizeof(active);
    return getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&active,&n)==0 && n==sizeof(active) && active!=0;
}
static bool change(service *s,int fd,int16_t filter,uint16_t mode,uint64_t id) {
    struct kevent k;
    EV_SET(&k,(uintptr_t)fd,filter,mode,0,0,(void *)(uintptr_t)id);
    return kevent(s->q,&k,1,NULL,0,NULL)==0;
}
static bool setup(void *ctx,phase p) {
    service *s=ctx;
    sigset_t pending;
    struct sigaction sa={0};
    switch(p) {
    case MASK:
        return !sigemptyset(&s->mask) && !sigaddset(&s->mask,SIGINT) &&
               !sigaddset(&s->mask,SIGTERM) && !sigprocmask(SIG_BLOCK,&s->mask,NULL);
    case HANDLER:
        sa.sa_handler=stop;
        sa.sa_mask=s->mask;
        return !sigaction(SIGINT,&sa,NULL) && !sigaction(SIGTERM,&sa,NULL);
    case REGISTER_SIGNALS:
        s->q=kqueue();
        return s->q>=0 && flags(s->q,F_GETFD,F_SETFD,FD_CLOEXEC) &&
               change(s,SIGINT,EVFILT_SIGNAL,EV_ADD,0) &&
               change(s,SIGTERM,EVFILT_SIGNAL,EV_ADD,0);
    case PENDING_SIGNALS:
        if (sigpending(&pending)) return false;
        if (sigismember(&pending,SIGINT) || sigismember(&pending,SIGTERM)) stopped=1;
        return true;
    case UNMASK: return !sigprocmask(SIG_UNBLOCK,&s->mask,NULL);
    case LATCH: return !stopped;
    }
    return false;
}
static uint64_t clock_ms(service *s) {
    uint64_t now=0;
    if (!sample(&s->last,mach_continuous_time(),s->tb.numer,s->tb.denom,&now) ||
        now>UINT64_MAX-2500) s->error=70;
    return now;
}
static bool trusted(service *s) {
    bool changed=false;
    bool valid=still_valid(s->port.proof.provider,&changed);
    if (!update(&s->history,changed,valid)) s->error=77;
    return !s->error && !stopped;
}
static void drop(service *s,client *c) {
    if (c->fd<0) return;
    int fd=c->fd;
    c->fd=-1;
    if (c->subscription && !watch_release(s->hub,c->subscription)) s->error=70;
    // Exclusive fd, close detaches all its filters. Never reuse the slot in this batch.
    scrub(c,sizeof(*c));
    c->fd=-1;
    c->retired=true;
    dispose(s,fd);
}
static bool expire(void *ctx,uint64_t id) {
    service *s=ctx;
    for (size_t i=0;i<CAP;i++) {
        client *c=&s->clients[i];
        if (c->subscription==id) {
            c->subscription=0;
            drop(s,c);
            return true;
        }
    }
    return false;
}
static client *vacant(service *s) {
    for (size_t i=0;i<CAP;i++)
        if (s->clients[i].fd<0 && !s->clients[i].retired) return &s->clients[i];
    return NULL;
}
static void accept_pass(service *s,uint64_t now) {
    for (unsigned i=0;i<4 && !stopped && !s->error;++i) {
        client *c=vacant(s);
        if (!c) return;
        if (s->high==UINT64_MAX) {s->error=70; return;}
        int fd=accept(s->port.fd,NULL,NULL);
        if (fd<0) {
            if (errno!=EAGAIN && errno!=EINTR && errno!=EWOULDBLOCK) s->retry=now+100;
            return;
        }
        audit_token_t token={0};
        socklen_t n=sizeof(token);
        pid_t pid=0;
        uint64_t v=0;
        bool ok=fd>=3 && options(fd);
        if (ok) {
            int rc=getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&n);
            ok=token_ok(SOL_LOCAL,rc,n) && peer_allowed(&token,n,&pid,&v);
        }
        scrub(&token,sizeof(token));
        if (!ok) {dispose(s,fd); continue;}
        uint64_t sub=s->hub?watch_subscribe(s->hub,pid,v):0;
        if (s->hub && !sub) {dispose(s,fd); continue;}
        uint64_t key=++s->high;
        if (!change(s,fd,EVFILT_READ,EV_ADD,key)) {
            if (sub && !watch_release(s->hub,sub)) s->error=70;
            dispose(s,fd);
            continue;
        }
        *c=(client){.fd=fd,.key=key,.subscription=sub,.end=now+2500,.due=now+2000};
    }
}
static bool transient(void) {return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;}
static void read_one(service *s,client *c,uint64_t now) {
    bool full=c->rx==8;
    ssize_t n=recv(c->fd,c->data+c->rx,sizeof(c->data)-c->rx,0);
    if (n<0 && transient()) return;
    action a=incoming(c,n,now);
    if (a==DROP || (c->done && !change(s,c->fd,EVFILT_READ,EV_DELETE,c->key)) ||
        (!full && a==WANT_TX && !change(s,c->fd,EVFILT_WRITE,EV_ADD,c->key))) drop(s,c);
}
static void transmit(service *s,client *c) {
    if (!c->done) {
        unsigned char tail;
        ssize_t n=recv(c->fd,&tail,1,MSG_PEEK);
        if (n<0 && errno==EINTR) return;
        if (n>0 || (n<0 && !transient())) {drop(s,c);return;}
        if (n==0) {
            c->done=true;
            if (!change(s,c->fd,EVFILT_READ,EV_DELETE,c->key)) {drop(s,c);return;}
        }
    }
    if (!trusted(s)) return;
    uint64_t now=clock_ms(s);
    if (s->error || !output_ok(c,now,stopped!=0)) {drop(s,c);return;}
    ssize_t n=send(c->fd,c->reply+c->tx,8-c->tx,0);
    if (written(c,n,errno)==DROP) drop(s,c);
}
static bool drain(service *s,unsigned *budget) {
    if (drain_ready(s->hub,budget,expire,s)) return true;
    if (watch_fault(s->hub)) s->error=70;
    s->immediate=true;
    return false;
}
static void cycle(service *s) {
    uint64_t before=clock_ms(s);
    if (s->error) return;
    uint64_t until=before+(s->immediate?0u:50u);
    s->immediate=false;
    for (size_t i=0;i<CAP;i++) {
        client *c=&s->clients[i];
        c->reading=c->writing=c->retired=false;
        if (c->fd>=0 && c->due<until) until=c->due;
    }
    bool enable=vacant(s)!=NULL && before>=s->retry;
    if (enable!=s->listening) {
        if (!change(s,s->port.fd,EVFILT_READ,enable?EV_ADD:EV_DELETE,0)) {s->error=70;return;}
        s->listening=enable;
    }
    struct kevent list[LIMIT];
    struct timespec timeout={0,(long)(until>before?until-before:0)*1000000L};
    if (stopped) return;
    int count=kevent(s->q,NULL,0,list,LIMIT,&timeout);
    int fault=errno;
    uint64_t now=clock_ms(s);
    if (!trusted(s)) return;
    if (count<0) {if (fault!=EINTR) s->error=70;return;}
    bool accept_ready=false;
    for (int j=0;j<count;j++) {
        struct kevent e=list[j];
        if (e.filter==EVFILT_SIGNAL) {stopped=1;continue;}
        if (e.flags & EV_ERROR) {s->error=70;return;}
        if (!e.udata && e.ident==(uintptr_t)s->port.fd && e.filter==EVFILT_READ) {
            if (e.flags & EV_EOF) {s->error=70;return;}
            accept_ready=true;
            continue;
        }
        for (size_t i=0;i<CAP;i++) {
            client *c=&s->clients[i];
            if (e.ident>INT_MAX || !present(c->fd,(int)e.ident,c->key,(uintptr_t)e.udata)) continue;
            if (e.filter==EVFILT_WRITE) {
                c->writing=true;
                if (e.flags & EV_EOF) c->dead=true;
            }
            if (e.filter==EVFILT_READ) {
                c->reading=true;
                if ((e.flags & EV_EOF) && e.fflags) c->dead=true;
            }
        }
    }
    if (stopped) return;
    unsigned budget=WATCH_LIMIT;
    if (s->hub) (void)watch_retry(s->hub);
    bool clean=drain(s,&budget);
    for (size_t i=0;i<CAP;i++) {
        client *c=&s->clients[i];
        if (c->fd>=0 && (c->dead || now>=c->due)) drop(s,c);
    }
    if (!clean || s->error) return;
    if (accept_ready) accept_pass(s,now);
    for (size_t i=0;i<CAP;i++) {
        client *c=&s->clients[i];
        if (c->fd>=0 && c->reading && !c->done) read_one(s,c,now);
    }
    for (size_t i=0;i<CAP;i++) {
        client *c=&s->clients[s->cursor];
        s->cursor=(s->cursor+1)%CAP;
        if (c->fd<0 || !c->writing) continue;
        uint64_t key=c->key;
        if (drain(s,&budget) && c->fd>=0 && c->key==key) transmit(s,c);
        break;
    }
}
int main(void) {
    service s={.q=-1,.port=receive_listener()};
    for (size_t i=0;i<CAP;i++) s.clients[i].fd=-1;
    if (!listener(s.port.fd)) s.error=64;
    else if (!domain_ok(s.port.proof)) s.error=77;
    else if (!startup(setup,&s)) s.error=stopped?0:70;
    else if (!options(s.port.fd) || mach_timebase_info(&s.tb)!=0) s.error=70;
    else {
        uint64_t first;
        (void)project(s.port.media,&s.history,&first);
        if (s.port.verify && !(s.hub=watch_create(s.port.verify,NULL))) s.error=70;
        while (trusted(&s)) cycle(&s);
    }
    dispose(&s,s.port.fd);
    for (size_t i=0;i<CAP;i++) drop(&s,&s.clients[i]);
    if (s.hub && !watch_destroy(s.hub)) s.error=70;
    dispose(&s,s.q);
    return s.error;
}
