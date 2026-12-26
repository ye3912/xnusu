#pragma once
#include "wire.h"
#include "xnusu/recovery.h"

enum { CONNECTIONS = 16 };
typedef struct {
  u64 pid, version;
  byte token[32];
} identity;
typedef struct {
  identity who;
  u64 id, conn[CONNECTIONS];
  unsigned refs;
  bool isolated;
} watch;
typedef struct {
  watch table[CONNECTIONS];
  u64 next;
  unsigned adds, drops;
} watches;
typedef enum { ALIVE, GONE, REPLACED, PERMISSION, TRANSIENT } observation;
u64 pal_watch(watches *, identity, u64, bool, bool);
void pal_unwatch(watches *, u64, u64);
void pal_exit(watches *, u64, observation);

typedef struct {
  u64 prev;
  uint32_t numer, denom;
  bool fault;
} pal_clock;
bool pal_now_ms(pal_clock *, u64, uint32_t, uint32_t, u64 *);
typedef struct {
  unsigned closed, published;
} fd_log;
bool pal_publish_fd(fd_log *, bool, bool, bool);

typedef struct {
  identity peer;
  u64 generation, epoch;
  bool manager, issued, bound, dead;
  unsigned registrations, sends, parsed, queued;
  byte credential[60];
} channel;
typedef struct {
  identity sender, observed;
  u64 generation;
  bool duplex, reply_bound, signed_role, origin, tool, manager;
} proof;
bool pal_issue(channel *, proof, u64, const byte[60]);
bool pal_hello(channel *, proof, const byte[60], unsigned);
bool pal_input(channel *, proof, const frame *, unsigned);
bool pal_send_page(channel *, proof);
typedef struct {
  bool domain, inventory, frozen, maintenance, full, manager;
} health;
bool pal_status(health, u64, u64, frame *);
typedef struct {
  bool safe, probe, draining, delivered;
  u64 hard, stop1, stop2;
} run_state;
void pal_stage(run_state *, unsigned, bool);
void pal_started(run_state *, u64, bool);

typedef struct {
  u64 tx, task, boot, expected;
} request;
typedef struct {
  u64 epoch, owner, task, boot, volume, mount, media;
} lease;
typedef struct {
  u64 owner, epoch, op;
} xid;
typedef enum {
  CLEAN,
  PLANNED,
  INVALIDATED,
  BODY_WRITTEN,
  MARKED,
  ABORT_CLEAR
} stage;
typedef struct {
  u64 seq;
  int slot;
  byte image[XR_BYTES];
} head;
typedef struct {
  stage step;
  xid tx;
  head old, next;
  u64 refs;
} pending;
typedef struct {
  xr_disk disk;
  byte lists[XR_LISTS][32];
} medium;
typedef struct {
  lease active;
  request last;
  head current;
  pending prep;
  xid committed, aborted;
  byte expected[2][XR_BYTES], lists[XR_LISTS][32];
  u64 retained;
} authority;
typedef struct {
  medium data;
  authority anchor;
  u64 volume, mount, media;
  bool independent, conflict, exited, drained, sync_ok, readonly;
  unsigned calls, writes;
} platform;
typedef struct {
  u64 boot, epoch, instance, action, key, seq, module, slot;
} ticket;
typedef struct {
  lease hold;
  bool frozen, flight, callback_frozen, restricted;
  xid tx;
  u64 live, history, refs, last_op, first_selected;
  ticket release;
  unsigned releases;
} client;
typedef enum { CURRENT, SUPERSEDED, NOT_FOUND, UNKNOWN } resolution;
typedef enum { VERIFIED, ROLLBACK_UNKNOWN, ROLLBACK_CONFLICT } trust;
trust inspect_ro(const platform *);
resolution resolve_epoch_ro(const platform *, request, lease *);
bool acquire_epoch(platform *, client *, request, bool);
bool read_pair(const platform *, client *, xr_record *);
bool prepare(platform *, client *, u64, const xr_record *);
bool publish_step(platform *, client *);
bool abort_prepared(platform *, client *, xid, u64);
bool resolve_ro(const platform *, client *, xid);
bool settle(const platform *, client *, xid, bool);
bool release_ack(const platform *, client *, ticket, bool, bool);
