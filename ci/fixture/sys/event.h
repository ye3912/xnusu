// Host test double. Does not represent the binary layout of Darwin kevent.
#pragma once
#include <stdint.h>
#include <stddef.h>
enum {EVFILT_PROC = -5, EV_ADD = 1, EV_ENABLE = 4, EV_DELETE = 2, NOTE_EXIT = 8};
struct kevent {uintptr_t ident; int filter, flags, fflags, data; void *udata;};
#define EV_SET(k,i,f,g,h,d,u) (*(k)=(struct kevent){i,f,g,h,d,u})
int kevent(int,const struct kevent*,int,void*,int,void*);
enum { EV_ERROR = 16 };
int fixture_queue(void);
int fixture_close(int);
#define kqueue fixture_queue
#define close fixture_close
