#pragma once
#include "core.h"
#include "watch.h"
typedef struct {
    int fd;
    domain proof;
    const snapshot *media;
    watch_verify verify;
} handoff;
handoff receive_listener(void);
bool peer_allowed(const void *,size_t,pid_t *,uint64_t *);
bool still_valid(uint64_t,bool *);
