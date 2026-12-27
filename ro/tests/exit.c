// Private macOS process fixture. Only this test owns the child.
#include "watch.h"
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <assert.h>
static bool reaped;
static watch_result verify(pid_t p,uint64_t v,void *ctx) {
    (void)p;(void)v;(void)ctx;
    return reaped?WATCH_GONE:WATCH_ALIVE;
}
int main(void) {
    int f[2];
    assert(pipe(f)==0);
    pid_t p=fork();
    assert(p>=0);
    if (!p) {close(f[1]); char b; (void)read(f[0],&b,1); _exit(0);}
    close(f[0]);
    watch_hub *h=watch_create(verify,NULL);
    assert(h);
    uint64_t a=watch_subscribe(h,p,1), b=watch_subscribe(h,p,1);
    close(f[1]);
    int status;
    assert(waitpid(p,&status,0)==p && WIFEXITED(status));
    reaped=true;
    assert(a && b);
    watch_batch batch;
    for(int i=0;i<200;i++) {
        drain_result r=drain_step(h,&batch);
        assert(r!=UNCERTAIN);
        if (batch.count) break;
        usleep(5000);
    }
    assert(batch.count==2 && batch.ids[0]==a && batch.ids[1]==b);
    assert(watch_destroy(h));
    puts("RDO09 PASS real NOTE_EXIT, child reaped, two subscriptions");
}
