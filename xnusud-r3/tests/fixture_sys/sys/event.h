#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

// Darwin kqueue/kevent & Mach/LOCAL_PEERTOKEN definitions for Target C shim on Linux.
enum {
    EVFILT_READ = -1,
    EVFILT_WRITE = -2,
    EVFILT_PROC = -5,
    EVFILT_SIGNAL = -6
};

enum {
    EV_ADD = 0x0001,
    EV_DELETE = 0x0002,
    EV_ENABLE = 0x0004,
    EV_DISABLE = 0x0008,
    EV_EOF = 0x8000,
    EV_ERROR = 0x4000
};

#define NOTE_EXIT 0x80000000u

struct kevent {
    uintptr_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    intptr_t data;
    void *udata;
};

#define EV_SET(kevp, a, b, c, d, e, f)                                         \
    do {                                                                       \
        *(kevp) = (struct kevent){(uintptr_t)(a), (int16_t)(b), (uint16_t)(c), \
                                  (uint32_t)(d), (intptr_t)(e), (void *)(f)};  \
    } while (0)

#ifndef SOL_LOCAL
#define SOL_LOCAL 0
#endif
#ifndef LOCAL_PEERTOKEN
#define LOCAL_PEERTOKEN 0x006
#endif
#ifndef SO_NOSIGPIPE
#define SO_NOSIGPIPE 0x1022
#endif

typedef struct {
    uint32_t val[8];
} audit_token_t;

typedef struct {
    uint32_t numer;
    uint32_t denom;
} mach_timebase_info_data_t;

int kqueue(void);
int kevent(int kq, const struct kevent *changelist, int nchanges,
           struct kevent *eventlist, int nevents,
           const struct timespec *timeout);
uint64_t mach_continuous_time(void);
int mach_timebase_info(mach_timebase_info_data_t *info);
