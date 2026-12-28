#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

// Target B-driver: separate macOS multi-process fixture driver executable.
// Creates temp dir & AF_UNIX listener, spawns B-service / B-service-deny,
// verifies 0 B stdout/stderr, exercises real AF_UNIX streams, and cleans up.

static int make_listener(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(sa.sun_path, sock_path, strlen(sock_path) + 1u);
    if (bind(fd, (struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0 ||
        listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static size_t drain_pipe_count(int fd) {
    uint8_t buf[256];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0)
            total += (size_t)n;
        else if (n < 0 && errno == EINTR)
            continue;
        else
            break;
    }
    return total;
}

static void run_deny_check(const char *deny_bin) {
    int out_p[2], err_p[2];
    assert(pipe(out_p) == 0 && pipe(err_p) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        execl(deny_bin, deny_bin, (char *)NULL);
        _exit(127);
    }
    close(out_p[1]);
    close(err_p[1]);
    size_t out_n = drain_pipe_count(out_p[0]);
    size_t err_n = drain_pipe_count(err_p[0]);
    close(out_p[0]);
    close(err_p[0]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 77);
    assert(out_n == 0u && err_n == 0u);
}

static void client_ping_case(const char *sock_path, bool split, bool half_close) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, sock_path, strlen(sock_path) + 1u);
    assert(connect(fd, (struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == 0);

    const char *ping = "XH01PING";
    if (split) {
        assert(send(fd, ping, 4, 0) == 4);
        usleep(10000);
        assert(send(fd, ping + 4, 4, 0) == 4);
    } else {
        assert(send(fd, ping, 8, 0) == 8);
    }
    if (half_close)
        assert(shutdown(fd, SHUT_WR) == 0);

    uint8_t buf[16];
    size_t got = 0;
    for (;;) {
        ssize_t n = recv(fd, buf + got, sizeof(buf) - got, 0);
        if (n > 0)
            got += (size_t)n;
        else if (n == 0)
            break;
        else if (errno != EINTR)
            break;
    }
    assert(got == 8u && memcmp(buf, "XH01HOLD", 8u) == 0);
    close(fd);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <b-service> <b-service-deny>\n", argv[0]);
        return 2;
    }
    const char *svc_bin = argv[1];
    const char *deny_bin = argv[2];

    // 1. Verify B-service-deny exits 77 with 0 B stdout and 0 B stderr.
    run_deny_check(deny_bin);

    // 2. Create temp dir & AF_UNIX listener for B-service.
    char tmpl[] = "/tmp/xnusu-b-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char sock_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/s.sock", dir);
    int lfd = make_listener(sock_path);
    assert(lfd >= 3);

    int out_p[2], err_p[2];
    assert(pipe(out_p) == 0 && pipe(err_p) == 0);

    // §4.2.1: Mask SIGINT/SIGTERM before handing off execution to B-service.
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    assert(sigprocmask(SIG_BLOCK, &mask, &oldmask) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        // Clear CLOEXEC on inherited listener fd explicitly handed off.
        int fl = fcntl(lfd, F_GETFD);
        if (fl >= 0)
            (void)fcntl(lfd, F_SETFD, fl & ~FD_CLOEXEC);
        char fdbuf[32];
        snprintf(fdbuf, sizeof(fdbuf), "%d", lfd);
        setenv("XNUSU_FIXTURE_FD", fdbuf, 1);
        execl(svc_bin, svc_bin, (char *)NULL);
        _exit(127);
    }

    assert(sigprocmask(SIG_SETMASK, &oldmask, NULL) == 0);
    // §2.2: Driver closes its own copy of listener fd after handoff.
    close(lfd);
    close(out_p[1]);
    close(err_p[1]);

    usleep(50000);
    // RDO03: whole PING open write-end, split PING open write-end, PING + SHUT_WR.
    client_ping_case(sock_path, false, false);
    client_ping_case(sock_path, true, false);
    client_ping_case(sock_path, false, true);

    assert(kill(pid, SIGTERM) == 0);
    size_t out_n = drain_pipe_count(out_p[0]);
    size_t err_n = drain_pipe_count(err_p[0]);
    close(out_p[0]);
    close(err_p[0]);

    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(out_n == 0u && err_n == 0u);

    unlink(sock_path);
    rmdir(dir);
    puts("B-driver PASS real AF_UNIX streams, SIGTERM clean stop, 0B stdout/stderr");
    return 0;
}
