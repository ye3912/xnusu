// B-service only. A test-only inherited listener in a private temporary directory.
#include "provider.h"
handoff receive_listener(void) {
    return (handoff){.fd=3,.proof={71,83,97,101,true,true,true,true}};
}
bool peer_allowed(const void *token,size_t n,pid_t *pid,uint64_t *v) {
    (void)pid; (void)v;
    return token && n==32;
}
bool still_valid(uint64_t generation,bool *changed) {
    *changed=false;
    return generation==101;
}
