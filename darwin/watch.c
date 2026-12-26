#include "watch.h"
#include <errno.h>
#include <sys/event.h>

_Static_assert(sizeof(uintptr_t) == sizeof(uint64_t), "64-bit watch id");

// An uncertain delete blocks all reuse. Only the owning reactor may
// reconcile or close the entire queue and retire the slot.
bool watch_remove(watch_slot *slot) {
    if (!slot)
        return false;
    if (slot->state == VACANT)
        return true;
    slot->state = QUARANTINED;
    struct kevent change;
    EV_SET(&change, (uintptr_t)slot->pid, EVFILT_PROC, EV_DELETE,
           0, 0, (void *)(uintptr_t)slot->generation);
    int rc = kevent(slot->queue, &change, 1, NULL, 0, NULL);
    if (rc != 0 && !(rc < 0 && errno == ENOENT))
        return false;
    slot->state = VACANT;
    return true;
}

bool watch_register_at(watch_slot *slots, size_t count, size_t index, int queue,
                       pid_t pid, uint64_t version, uint64_t id,
                       verify_peer verify, void *ctx) {
    if (!slots || index >= count || slots[index].state != VACANT ||
        queue < 0 || pid <= 0 || !version || !verify)
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (id <= slots[i].generation)
            return false;
        if (slots[i].state != VACANT &&
            (slots[i].queue != queue || (slots[i].pid == pid)))
            return false;
    }
    watch_slot *slot = &slots[index];
    *slot = (watch_slot){queue, pid, version, id, PENDING};
    struct kevent change;
    EV_SET(&change, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ENABLE,
           NOTE_EXIT, 0, (void *)(uintptr_t)id);
    if (kevent(queue, &change, 1, NULL, 0, NULL) != 0 ||
        !verify(pid, version, ctx)) {
        (void)watch_remove(slot);
        return false;
    }
    slot->state = LIVE;
    return true;
}
