#pragma once
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach_time.h>
#endif

// Redirect POSIX & Darwin syscalls to Target C deterministic fault-injection shims.
int shim_kqueue(void);
int shim_kevent(int kq, const struct kevent *changelist, int nchanges,
                struct kevent *eventlist, int nevents,
                const struct timespec *timeout);
uint64_t shim_mach_continuous_time(void);
int shim_mach_timebase_info(mach_timebase_info_data_t *info);
int shim_fcntl(int fd, int cmd, ...);
int shim_getsockname(int fd, struct sockaddr *addr, socklen_t *len);
int shim_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen);
int shim_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen);
int shim_accept(int fd, struct sockaddr *addr, socklen_t *len);
ssize_t shim_recv(int fd, void *buf, size_t len, int flags);
ssize_t shim_send(int fd, const void *buf, size_t len, int flags);
int shim_close(int fd);
int shim_sigaction(int sig, const struct sigaction *act, struct sigaction *oldact);
int shim_sigprocmask(int how, const sigset_t *set, sigset_t *oldset);
int shim_sigpending(sigset_t *set);

void xn_shim_on_enter_wait(void);
void xn_shim_on_media_settled(bool has_history, size_t protected_count);
void xn_shim_on_stale_event_hit(void);

#define kqueue shim_kqueue
#define kevent(kq, cl, nc, el, ne, to) shim_kevent((kq), (cl), (nc), (el), (ne), (to))
#define mach_continuous_time shim_mach_continuous_time
#define mach_timebase_info shim_mach_timebase_info
#define fcntl shim_fcntl
#define getsockname shim_getsockname
#define getsockopt shim_getsockopt
#define setsockopt shim_setsockopt
#define accept shim_accept
#define recv shim_recv
#define send shim_send
#define close shim_close
#define sigaction(s, a, o) shim_sigaction((s), (a), (o))
#define sigprocmask shim_sigprocmask
#define sigpending shim_sigpending
