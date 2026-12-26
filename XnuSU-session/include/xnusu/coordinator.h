#ifndef XNUSU_COORDINATOR_H
#define XNUSU_COORDINATOR_H
#include "xnusu/module.h"
#include "xnusu/policy.h"
#include "xnusu/recovery.h"
typedef uint64_t cid;
enum { C_QUEUE = 16, C_MIN_STACK = 262144, C_LANES = XUM_MAX * XUM_ACTIONS };
typedef struct {
  cid epoch;
  bool trusted;
  cid manager; // Trusted per-instance approval connection, zero disables it.
} supervisor;
typedef struct {
  cid boot, coord, action, key, seq, instance;
  xum_ticket inner;
} receipt;
typedef struct {
  cid boot, coord, action, key, seq, instance, module_epoch;
  size_t slot;
} release_ticket;
typedef struct {
  receipt sent;
  bool waiting, arrived;
} lane;
typedef struct {
  cid epoch, instance, activation, connection, key;
  size_t slot;
  xu_event event;
} request;
typedef struct {
  cid connection, activation, key;
  bool disconnected;
} binding;
typedef struct {
  cid boot, coord, instance, epoch, candidate, trial;
  xr_config target;
} proof;
typedef struct {
  xu_store p;
  xum_store m, mw;
  xr_store r, rw;
  xr_disk *disk;
  cid manager;
  cid now, epoch, instance, serial, keys[XUM_MAX], owner[XU_MAX];
  binding clients[XU_MAX];
  bool frozen, invoked, issued;
  xum_code raw;
  xu_status policy_status;
  xr_status recovery_status;
  xu_result pr;
  xr_result rr;
  proof intent;
  release_ticket releasing;
  bool no_change;
  request queue[C_QUEUE];
  size_t head, count, cursor;
  uint32_t incoming, ready, closed, session_hold;
  cid rev_activation[XUM_MAX];
  lane lanes[C_LANES];
  unsigned processed, attempts, ordinary, final_calls, release_calls,
      accept_calls;
  cid trace;
} coordinator;
// Serialized host API. Inputs and operator roles are authenticated by the
// fixture.
bool coord_init(coordinator *, supervisor *, xr_disk *, cid, cid);
bool coord_time(coordinator *, cid);
bool coord_gate(const coordinator *);
bool coord_module(coordinator *, xum_event);
bool coord_policy(coordinator *, request);
bool coord_disconnect(coordinator *, cid, cid);
bool coord_busy(const coordinator *);
bool coord_revoke(coordinator *, size_t, cid);
bool coord_receive(coordinator *, receipt);
void coord_absorb(coordinator *);
void coord_receipts(coordinator *);
void coord_cleanup(coordinator *);
xr_status coord_recovery(coordinator *, xr_event);
bool coord_deliver(coordinator *);
bool coord_finalize(coordinator *, xr_event);
bool coord_release_begin(coordinator *, cid, release_ticket *);
bool coord_release_ack(coordinator *, release_ticket);
bool coord_release(coordinator *, cid);
bool coord_stack(size_t);
#endif
