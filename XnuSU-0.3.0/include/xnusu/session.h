#ifndef XNUSU_SESSION_H
#define XNUSU_SESSION_H
#include "xnusu/coordinator.h"
// Host-only authenticated ingress. Never decode untrusted bytes into these
// structs.
enum { XD_APP = 2, XD_BYTES = 256, XD_PEERS = 32 };
typedef enum { XD_DIRECT, XD_SHELL, XD_COMMAND } xd_entry;
typedef enum { XD_REQUEST, XD_DECIDE, XD_CLAIM, XD_INPUT, XD_MODULE } xd_op;
typedef enum {
  XD_PENDING,
  XD_CLAIMABLE,
  XD_STARTING,
  XD_RUNNING,
  XD_DRAINING,
  XD_UNKNOWN,
  XD_CLOSED
} xd_state;
typedef enum { XD_START, XD_STOP1, XD_STOP2 } xd_kind;
typedef enum {
  XD_STARTED,
  XD_NOT_CREATED,
  XD_STOPPED,
  XD_UNCERTAIN
} xd_outcome;
typedef enum {
  XD_REFUSED,
  XD_OK,
  XD_BUSY,
  XD_FULL,
  XD_DUP,
  XD_UNAVAILABLE,
  XD_STALE
} xd_code;
typedef enum {
  XD_NONE,
  XD_DENIAL,
  XD_FAILED,
  XD_EXIT,
  XD_SIGNAL,
  XD_CANCELLED
} xd_end;
typedef struct {
  cid conn, subject, terminal;
  bool verified, tool, origin, conflict, dead;
} xd_peer;
typedef struct {
  xd_entry entry;
  bool command;
  uint32_t length;
  uint8_t bytes[XD_BYTES];
  cid profile, claim, idle, hard;
} xd_intent;
typedef struct {
  cid domain, boot, epoch, instance, subject, conn, scope;
  xu_approval_target target;
  uint8_t digest[32];
} xd_offer;
typedef struct {
  xd_op op;
  cid mg, ag, app;
  cid conn, tag;
  xd_intent intent;
  xd_offer offer;
  bool deny;
  request module;
} xd_msg;
typedef struct {
  cid domain, boot, epoch, instance, subject, session, action;
  xd_kind kind;
  cid app;
} xd_ticket;
typedef struct {
  xd_ticket ticket;
  bool waiting, arrived;
  xd_outcome result;
  cid effective;
} xd_lane;
typedef struct {
  xd_state state;
  cid due, requested, granted;
  xd_ticket timer;
  xd_end end;
  int status;
  xd_intent intent;
  xd_offer offer;
  cid pending_since, tag, session, last_input, effective;
  unsigned budget;
  bool clean, external_done, delivered;
  xd_lane lanes[3];
} xd_row;
typedef struct {
  cid subject, session, ms;
  xd_state state;
  xd_end result;
  cid app;
} xd_audit;
typedef struct {
  coordinator core;
  cid approval, active, manager_gen, app;
  bool maintenance;
  xu_store policy;
  xd_peer peers[XD_PEERS];
  size_t npeers;
  uint32_t linked[XU_MAX], retired, retiring, blocked;
  xd_row rows[XU_MAX];
  size_t used;
  cid scope, serial, reserved;
  bool inventory, turn, invoked;
  size_t cursor, head, count;
  xd_msg queue[C_QUEUE];
  bool tomb[C_QUEUE];
  unsigned entered;
  xd_code result;
  cid result_scope;
  xd_audit audit[32];
  unsigned logged;
  unsigned ordinary, starts, stops, deliveries, settled, attempts;
} xd_host;
bool grant_ready(xd_host *, size_t);
void xd_hash(const uint8_t *, size_t, uint8_t[32]);
// Initialize after coord_init on a zeroed, preallocated host. Subject IDs
// are 1..subjects.
bool xd_init(xd_host *, size_t subjects, bool inventory_verified);
bool xd_bind(xd_host *, xd_peer);
bool xd_post(xd_host *, const xd_msg *);
// Only the trusted module adapter may call this separate ingress.
bool xd_post_module(xd_host *, request);
void xd_step(xd_host *, cid now);
bool xd_current(const xd_host *, xd_ticket);
bool xd_receive(xd_host *, xd_ticket, xd_outcome, cid effective);
void xd_disconnect(xd_host *, cid);
void xd_retire(xd_host *, cid);
bool xd_close(xd_host *, cid conn, cid scope);
bool xd_exit(xd_host *, xd_ticket, bool signaled, int status);
void xd_manager(xd_host *, cid);
bool xd_open(const xd_host *);
#endif
