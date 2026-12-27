// This program alone owns the temporary path, client sockets and child.
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static struct sockaddr_un addr;
static int output[2];
static pid_t launch(const char *service,int listener) {
    int p[2];
    assert(pipe(p)==0);
    output[0]=p[0]; output[1]=p[1];
    sigset_t set,old;
    sigemptyset(&set); sigaddset(&set,SIGINT); sigaddset(&set,SIGTERM);
    assert(!sigprocmask(SIG_BLOCK,&set,&old));
    pid_t child=fork();
    assert(child>=0);
    if (!child) {
        signal(SIGPIPE,SIG_DFL);
        assert(dup2(p[1],1)==1 && dup2(p[1],2)==2);
        if(listener>=0) assert(dup2(listener,3)==3);
        else close(3);
        for(int i=4;i<256;i++) close(i);
        execl(service,service,(char *)NULL);
        _exit(111);
    }
    assert(!sigprocmask(SIG_SETMASK,&old,NULL));
    close(p[1]);
    if (listener>=0) close(listener);
    return child;
}
static void finish(pid_t child,int code) {
    int status;
    assert(waitpid(child,&status,0)==child);
    char b;
    assert(read(output[0],&b,1)==0);
    close(output[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status)!=code)
        fprintf(stderr,"child status=%d expected=%d\n",status,code);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==code);
}
static int connect_peer(void) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    assert(fd>=0);
    struct timeval tv={5,0};
    assert(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))==0);
    assert(connect(fd,(struct sockaddr *)&addr,sizeof(addr))==0);
    return fd;
}
static void exchange(int fd,const char *req,bool half,bool success) {
    size_t n=strlen(req);
    assert(send(fd,req,n,0)==(ssize_t)n);
    if(half) assert(shutdown(fd,SHUT_WR)==0 || errno==ENOTCONN);
    char buf[9]={0};
    size_t total=0;
    while(total<9) {
        ssize_t got=recv(fd,buf+total,9-total,0);
        if (got==0 || (got<0 && errno==ECONNRESET && !success)) break;
        if(got<0) perror("client recv");
        assert(got>0);
        total+=(size_t)got;
    }
    if (success) assert(total==8 && !memcmp(buf,"XH01HOLD",8));
    else assert(!total);
    close(fd);
}
int main(int argc,char **argv) {
    assert(argc==3);
    alarm(35);
    signal(SIGPIPE,SIG_IGN);
    finish(launch(argv[2],-1),64);
    finish(launch(argv[1],socket(AF_UNIX,SOCK_STREAM,0)),64);
    puts("RDO01 PASS absent and non-listening descriptor");
    char dir[]="/tmp/xnusu-ro.XXXXXX";
    assert(mkdtemp(dir));
    addr.sun_family=AF_UNIX;
    assert(snprintf(addr.sun_path,sizeof(addr.sun_path),"%s/s",dir)>0);
    for(int round=0;round<2;round++) {
        int server=socket(AF_UNIX,SOCK_STREAM,0);
        assert(server>=0 && !bind(server,(struct sockaddr *)&addr,sizeof(addr)));
        assert(!listen(server,32));
        pid_t child=launch(argv[1],server);
        int fd=connect_peer();
        assert(send(fd,"XH",2,0)==2);
        usleep(20000);
        exchange(fd,"01PING",false,true);
        exchange(connect_peer(),"XH01PING",true,true);
        exchange(connect_peer(),"XH01PIN",true,false);
        exchange(connect_peer(),"XH01PING!",false,false);
        exchange(connect_peer(),"XNSU",false,false);
        if (!round) {
            int load[16];
            for(int i=0;i<16;i++) load[i]=connect_peer();
            usleep(100000);
            exchange(load[15],"XH01PING",false,true);
            exchange(connect_peer(),"XH01PING",false,true);
            for(int i=0;i<15;i++) close(load[i]);
            exchange(connect_peer(),"XH",false,false);
        }
        assert(kill(child,round?SIGTERM:SIGINT)==0);
        finish(child,0);
        assert(!unlink(addr.sun_path));
    }
    assert(!rmdir(dir));
    puts("RDO03 RDO04 RDO07 RDO08 RDO12 PASS macOS socket, SHUT_WR, invalid input, load, timeout, signals, restart, silent stdout/stderr");
}
