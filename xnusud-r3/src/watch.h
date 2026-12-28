#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// New independent copy of sealed compat/xnu-8796 watch_hub with:
// - P3-1: FD_CLOEXEC set + readback inside watch_create()
// - r3 §4.3: watch_drain_step() returning PROGRESS / EMPTY / UNCERTAIN
typedef struct watch_hub watch_hub;
typedef enum {
    WATCH_ALIVE,
    WATCH_GONE,
    WATCH_REPLACED,
    WATCH_DENIED,
    WATCH_TRANSIENT
} watch_result;
typedef watch_result (*watch_verify)(pid_t, uint64_t, void *);
enum { WATCH_LIMIT = 32 };
typedef struct {
    size_t count;
    uint64_t ids[WATCH_LIMIT];
} watch_batch;

typedef enum {
    WATCH_PROGRESS = 1,
    WATCH_EMPTY = 2,
    WATCH_UNCERTAIN = 3
} watch_drain_status;

watch_hub *watch_create(watch_verify, void *);
bool watch_destroy(watch_hub *);
uint64_t watch_subscribe(watch_hub *, pid_t, uint64_t);
bool watch_release(watch_hub *, uint64_t);
bool watch_retry(watch_hub *);
// Preserved sealed ABI: 1 = confirmed exits, 0 = none, -1 = unresolved.
int watch_poll(watch_hub *, watch_batch *);
// §4.3 bounded drain step: distinguishes stale consumption (PROGRESS) from true EMPTY.
watch_drain_status watch_drain_step(watch_hub *, watch_batch *);
