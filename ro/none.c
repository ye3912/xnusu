#include "provider.h"
handoff receive_listener(void) { return (handoff){.fd=-1}; }
bool peer_allowed(const void *token,size_t n,pid_t *pid,uint64_t *v) {
    (void)token; (void)n; (void)pid; (void)v;
    return false;
}
bool still_valid(uint64_t generation,bool *changed) {
    (void)generation;
    *changed=true;
    return false;
}
