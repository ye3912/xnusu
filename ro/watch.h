#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// Single reactor per process. No concurrent calls or reentry from verify.
// Even a failed close during destroy invalidates all pointers and subscriptions.
typedef struct watch_hub watch_hub;
typedef enum { WATCH_ALIVE, WATCH_GONE, WATCH_REPLACED, WATCH_DENIED,
               WATCH_TRANSIENT } watch_result;
typedef watch_result (*watch_verify)(pid_t, uint64_t, void *);
enum { WATCH_LIMIT = 32 };
typedef struct { size_t count; uint64_t ids[WATCH_LIMIT]; } watch_batch;

watch_hub *watch_create(watch_verify, void *);
bool watch_destroy(watch_hub *);
uint64_t watch_subscribe(watch_hub *, pid_t, uint64_t);
// True consumes the subscription even if deletion needs later retries.
bool watch_release(watch_hub *, uint64_t);
bool watch_retry(watch_hub *);
// One nonblocking event and one pending recheck per pass.
// 1 = confirmed exits, 0 = none, -1 = unresolved (keep gate closed).
int watch_poll(watch_hub *, watch_batch *);

typedef enum { UNCERTAIN=-1, EMPTY=0, PROGRESS=1 } drain_result;
typedef bool (*expired_fn)(void *, uint64_t);
drain_result drain_step(watch_hub *, watch_batch *);
bool drain_ready(watch_hub *, unsigned *, expired_fn, void *);
bool watch_fault(const watch_hub *);
