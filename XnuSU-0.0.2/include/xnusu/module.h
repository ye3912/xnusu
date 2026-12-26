#ifndef XNUSU_MODULE_H
#define XNUSU_MODULE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
enum { XUM_MAX = 16, XUM_KEYS = 8, XUM_HISTORY = 128 };
typedef uint64_t xum_id;
typedef uint32_t xum_set;
typedef char xum_name[64];
typedef struct {
  uint32_t major, minor, patch;
} xum_version;
typedef struct {
  xum_name name;
  xum_version min, max;
} xum_dep;
typedef enum {
  XUM_RESOURCE,
  XUM_SERVICE,
  XUM_PROVIDER,
  XUM_PERFORMANCE
} xum_kind;
typedef struct {
  xum_name module, build;
  xum_kind kind;
  uint32_t spec, api_major, min_minor;
  xum_version version;
  size_t deps, claims, required, optional;
  xum_dep dep[XUM_KEYS];
  xum_name claim[XUM_KEYS], need[XUM_KEYS], want[XUM_KEYS];
} xum_manifest;
typedef enum {
  XUM_STAGED,
  XUM_VERIFIED,
  XUM_INSTALLED,
  XUM_REJECTED,
  XUM_REMOVING,
  XUM_REMOVED
} xum_state;
typedef enum {
  XUM_IDLE,
  XUM_PREPARED,
  XUM_SWITCHING,
  XUM_OBSERVING,
  XUM_ROLLBACK,
  XUM_DEGRADED
} xum_phase;
typedef enum {
  XUM_STOPPED,
  XUM_STARTING,
  XUM_ACTIVE,
  XUM_STOPPING,
  XUM_BLOCKED
} xum_runtime;
typedef enum {
  XUM_STAGE,
  XUM_VERIFY,
  XUM_INSTALL,
  XUM_DISCARD,
  XUM_PLAN,
  XUM_PREPARE,
  XUM_TRIAL_START,
  XUM_ADVANCE,
  XUM_ACCEPT,
  XUM_REJECT,
  XUM_EXIT,
  XUM_STABLE,
  XUM_QUARANTINE,
  XUM_CLEAR,
  XUM_RETRY,
  XUM_RELEASE,
  XUM_REMOVE,
  XUM_RESTART,
  XUM_ACK,
  XUM_TIMEOUT,
  XUM_RECONCILE,
  XUM_BOOT_FAILURE
} xum_op;
typedef enum {
  XUM_START,
  XUM_STOP,
  XUM_REVOKE,
  XUM_RETIRE,
  XUM_ACTIONS
} xum_action;
typedef enum {
  XUM_OK,
  XUM_INVALID,
  XUM_CLOCK,
  XUM_OVERFLOW,
  XUM_CAPACITY,
  XUM_NO_CHANGE,
  XUM_STALE,
  XUM_BUSY,
  XUM_IN_USE,
  XUM_INVALID_STATE,
  XUM_INVALID_SPEC,
  XUM_ID_CONFLICT,
  XUM_MISSING_DEP,
  XUM_VERSION,
  XUM_CYCLE,
  XUM_CONFLICT,
  XUM_RECEIPT_CONFLICT,
  XUM_UNKNOWN,
  XUM_WAIT,
  XUM_POLICY,
  XUM_DEPENDENCY,
  XUM_MANUAL_LOCK,
  XUM_ISOLATED,
  XUM_UNKNOWN_CLEANUP,
  /* Recovery committed DEGRADED with reason XUM_CAPACITY. */
  XUM_RECOVERY_CAPACITY
} xum_code;
typedef struct {
  xum_id id, epoch, activation, instance, generation, subject;
  xum_action kind;
  size_t slot;
  bool full;
} xum_ticket;
typedef struct {
  xum_set selected, enabled;
  size_t n, order[XUM_MAX];
} xum_graph;
typedef struct {
  xum_manifest manifest;
  xum_state state;
  xum_runtime runtime;
  xum_code reason;
  bool locked, isolated, frozen, gate, limited, failed, dirty;
  unsigned crashes;
  xum_id activation, instance, reserved;
  xum_ticket pending[XUM_ACTIONS];
  xum_ticket completed[XUM_ACTIONS + 1];
  bool outcome[XUM_ACTIONS + 1];
  bool unknown[XUM_ACTIONS];
} xum_build;
typedef struct {
  xum_ticket ticket;
  bool success;
} xum_record;
typedef struct {
  xum_id now, epoch, serial, committed, candidate, trial;
  xum_phase phase;
  xum_code reason;
  xum_graph base, next;
  xum_set refs, affected, reenable, stopping;
  size_t count, used;
  xum_build builds[XUM_MAX];
  xum_record history[XUM_HISTORY];
} xum_store;
typedef struct {
  xum_op op;
  size_t slot;
  const xum_manifest *manifest;
  xum_id generation, trial, instance;
  xum_set selected, enabled, reenable;
  xum_ticket ticket;
  bool success;
  // Trusted fixture inputs for the next activation, indexed by build slot.
  xum_set required_ok, optional_ok;
} xum_event;
typedef struct {
  xum_code code;
  size_t slot, other;
  xum_name key;
} xum_result;
void xum_init(xum_store *);
xum_code xum_apply(xum_store *, xum_store *scratch, size_t bytes,
                   const xum_event *, xum_id now, xum_result *);
const xum_build *xum_inspect(const xum_store *, size_t slot);
bool xum_matches(xum_ticket, xum_ticket);
#endif
