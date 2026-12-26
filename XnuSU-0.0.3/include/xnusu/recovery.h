#ifndef XNUSU_RECOVERY_H
#define XNUSU_RECOVERY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t xr_id;
enum { XR_KEYS = 16, XR_LISTS = 4, XR_LOG = 32, XR_BYTES = 320 };
typedef enum {
  XR_OK,
  XR_INVALID,
  XR_CLOCK,
  XR_OVERFLOW,
  XR_CAPACITY,
  XR_STALE,
  XR_CONFLICT,
  XR_NO_CHANGE,
  XR_ORDER,
  XR_WAIT,
  XR_DENIED,
  XR_READ_ONLY,
  XR_NO_SPACE,
  XR_INTERRUPTED,
  XR_RECONCILE_REQUIRED,
  XR_CORRUPT,
  XR_BLANK,
  XR_SCHEMA,
  XR_DEGRADED
} xr_status;
typedef enum { XR_NORMAL, XR_SAFE, XR_RECOVERY, XR_DISABLED } xr_mode;
typedef enum {
  XR_BOOT_STAGE,
  XR_MODULE,
  XR_STORAGE,
  XR_OPERATOR,
  XR_WATCHDOG,
  XR_SOURCES
} xr_source;
typedef enum {
  XR_NONE,
  XR_RUNNING,
  XR_SUCCEEDED,
  XR_FAILED,
  XR_CANCELLED,
  XR_ABORTED_RESTRICTED,
  XR_SAFE_COMPLETED,
  XR_AWAITING,
  XR_RESOURCE_FAILURE,
  XR_UNOBSERVED
} xr_end;
typedef enum { XR_UNKNOWN, XR_SUSPECTED, XR_CONFIRMED } xr_confidence;
typedef enum {
  XR_STAGE,
  XR_HEALTH_RESET,
  XR_STABLE,
  XR_ABORT,
  XR_CANCEL,
  XR_CLEAR,
  XR_RESOLVE,
  XR_PREPARE_ACCEPT,
  XR_COMMIT,
  XR_SYNC,
  XR_MIRROR,
  XR_REGISTER,
  XR_TIGHTEN,
  XR_MODULE_EXIT,
  XR_RECOVER_INTENT
} xr_op;
typedef enum {
  XR_ACTION_NONE,
  XR_ACCEPT,
  XR_REJECT,
  XR_BOOT_FAILURE
} xr_action;
typedef enum {
  XR_NO_TRIAL,
  XR_OBSERVING,
  XR_ROLLBACK,
  XR_CLEANUP,
  XR_RECOVERY_FULL,
  XR_CALL_FULL,
  XR_ACCEPTED,
  XR_NOT_READY
} xr_phase;

// Bits name immutable fixture build keys, never module store slots.
typedef struct {
  xr_id id, selected, enabled;
} xr_config;
typedef struct {
  xr_id epoch, candidate, trial, committed;
  xr_config config;
  xr_phase phase;
  bool verified, clean;
} xr_module_view;
typedef struct {
  xr_id seq, highest, boot, attempt_gen, mode, end, failures, locked, armed,
      probe, probe_id;
  xr_id intent_boot, epoch, candidate, trial, rejected, reverting,
      pending_release, cleanup;
  xr_config lkg, pending;
} xr_record;
typedef enum {
  XR_WRITE_OK,
  XR_CUT_BEFORE,
  XR_CUT_INVALIDATED,
  XR_SHORT,
  XR_CUT_BODY,
  XR_CUT_PUBLISHED,
  XR_READBACK_LOST
} xr_fault;
typedef struct {
  uint8_t slot[2][XR_BYTES], buffer[XR_BYTES];
  bool readonly, full;
  xr_fault fault;
  size_t short_bytes;
} xr_disk;
typedef struct {
  xr_source source;
  xr_id boot, id;
  xr_op op;
  unsigned stage;
  xr_id seq, trial;
  xr_mode mode;
  bool healthy, verified;
  xr_config config;
  xr_module_view module;
} xr_event;
typedef struct {
  xr_status status;
  xr_action action;
  xr_id candidate, trial;
  bool can_load;
} xr_result;
typedef struct {
  xr_id boot, event, at;
  xr_status status;
  xr_confidence confidence;
} xr_diag;
typedef struct {
  xr_record rec;
  xr_id boot, epoch, now, window, window_start;
  xr_mode mode;
  unsigned stage;
  bool gate, probe, restricted, uncertain, cleanup, ready, accepted, healthy,
      media_ro;
  xr_id candidate, trial;
  xr_status media;
  xr_end previous;
  xr_confidence attribution, module_attribution;
  xr_event last[XR_SOURCES];
  xr_diag log[XR_LOG];
  size_t log_next, log_count;
} xr_store;
typedef struct {
  xr_mode boot_args, hardware, manual, automatic, storage;
} xr_triggers;
typedef struct {
  xr_mode mode;
  unsigned cause, mask;
} xr_decision;
typedef struct {
  xr_id key, epoch, seq;
  bool verified, selected, inflight, bit_clear, no_change;
} xr_release;
xr_decision xur_arbitrate(xr_triggers);
xr_status xur_factory_init(xr_disk *);
xr_status xur_init(xr_store *, const xr_disk *, xr_id boot, xr_id epoch,
                   xr_id window, xr_triggers);
xr_status xur_reopen(xr_store *, const xr_disk *);
xr_status xur_apply(xr_store *, xr_store *scratch, size_t bytes, xr_disk *,
                    const xr_event *, xr_id now, xr_result *);
const xr_store *xur_inspect(const xr_store *);
xr_status xur_read(const xr_disk *, xr_record *, int *slot);
size_t xur_protected(const xr_disk *, xr_id ids[XR_LISTS]);
xr_status xur_release_check(const xr_store *, const xr_disk *,
                            const xr_release *);
xr_status xur_release_finish(xr_store *, xr_disk *, const xr_release *);
#endif
