#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>

enum watch_state { VACANT, PENDING, LIVE, QUARANTINED };
typedef struct {
    int queue;
    pid_t pid;
    uint64_t version, generation;
    enum watch_state state;
} watch_slot;
typedef bool (*verify_peer)(pid_t, uint64_t, void *);
// Pass the complete stable slot table of one dedicated kqueue, serialized
// by its owner. QUARANTINED reserves the whole (queue, pid) key across
// slots and pidversions. Never clear it by recycling a slot or a queue fd.
// Retry watch_remove in a later reactor pass, including after EINTR.
// Alternatively retire the entire queue and discard its outstanding events.
// The owner supplies increasing generation IDs and never reenters from verify.
bool watch_register_at(watch_slot *, size_t count, size_t index, int queue,
                       pid_t, uint64_t, uint64_t, verify_peer, void *);
bool watch_remove(watch_slot *);
