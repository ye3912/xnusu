#ifndef XNUSU_POLICY_H
#define XNUSU_POLICY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
enum { XU_MAX = 16, XU_BATCH = 16 };
typedef uint64_t xu_id;
typedef uint64_t xu_ms;
typedef enum {
  XU_OK,
  XU_ERR_INVALID_ARGUMENT,
  XU_ERR_CLOCK_REGRESSION,
  XU_ERR_OVERFLOW,
  XU_ERR_CAPACITY
} xu_status;
typedef enum {
  XU_PENDING,
  XU_APPROVED,
  XU_NOT_SELECTED,
  XU_DENIED,
  XU_CANCELLED,
  XU_STALE,
  XU_DUPLICATE,
  XU_OPENED,
  XU_ALLOWED,
  XU_CONSUMED,
  XU_EXPIRED,
  XU_REVOKED,
  XU_CLOSED,
  XU_NO_CHANGE
} xu_decision;
typedef enum { XU_ONCE, XU_REUSABLE } xu_grant_kind;
typedef enum {
  XU_G_PENDING,
  XU_G_ACTIVE,
  XU_G_CONSUMED,
  XU_G_EXPIRED,
  XU_G_DENIED,
  XU_G_CANCELLED,
  XU_G_REVOKED
} xu_grant_state;
typedef enum { XU_S_OPEN, XU_S_CLOSED } xu_session_state;
typedef enum {
  XU_NONE,
  XU_MANUAL,
  XU_IDLE,
  XU_HARD,
  XU_BY_REVOKE,
  XU_SUBJECT_RETIRED
} xu_reason;
typedef enum {
  XU_REQUEST,
  XU_APPROVE_ONCE,
  XU_APPROVE_REUSABLE,
  XU_DENY,
  XU_CANCEL,
  XU_OPEN,
  XU_USE,
  XU_CLOSE,
  XU_REVOKE,
  XU_RETIRE_SUBJECT,
  XU_TICK
} xu_op;
typedef struct {
  xu_id batch, primary_request, subject, scope;
  uint64_t revision;
  xu_grant_kind requested_kind;
} xu_approval_target;
typedef struct {
  xu_id id, subject, scope, input_grant_id, grant_id, session_id;
  xu_grant_kind requested_kind;
  xu_decision state;
} xu_request;
/* A grant owns exactly one batch. Pending members are the ordered request rows.
 */
typedef struct {
  xu_id id;
  xu_approval_target target;
  xu_grant_state state;
  xu_grant_kind kind;
  xu_ms claim_until, grant_until;
  xu_id bound_session_id;
} xu_grant;
typedef struct {
  xu_id id, grant_id, request_id, subject, scope;
  xu_session_state state;
  xu_ms opened_at, last_activity, idle_limit, hard_until, closed_at;
  xu_reason reason;
} xu_session;
typedef struct {
  xu_id id;
  bool retired;
} xu_subject;
typedef struct {
  xu_ms last_commit_ms;
  xu_id serial;
  size_t nsub, nreq, ng, ns, active, max_open_sessions, history_limit;
  xu_subject subjects[XU_MAX];
  xu_request requests[XU_MAX];
  xu_grant grants[XU_MAX];
  xu_session sessions[XU_MAX];
} xu_store;
typedef struct {
  xu_op op;
  xu_id subject, scope, request_id, grant_id, session_id;
  xu_grant_kind requested_kind;
  xu_approval_target target;
  xu_ms claim_duration, grant_until, idle_limit, hard_duration;
} xu_event;
typedef struct {
  xu_id id;
  xu_decision decision;
  bool retryable;
} xu_member;
typedef enum { XU_SHOW, XU_UPDATE, XU_DISMISS } xu_action;
typedef struct {
  xu_action action;
  xu_approval_target target;
} xu_prompt;
typedef struct {
  xu_decision decision;
  xu_id grant_id, session_id;
  xu_grant_state state;
  size_t exec_order, closed_sessions, nmembers, nprompts;
  xu_member members[XU_MAX];
  xu_prompt prompts[XU_MAX];
} xu_result;
typedef enum { XU_GRANT_KEY, XU_SESSION_KEY } xu_type;
typedef struct {
  xu_type type;
  xu_id id;
} xu_key;
typedef union {
  xu_grant grant;
  xu_session session;
} xu_record;
typedef struct {
  xu_record stored, effective;
} xu_view;
/* Single writer. Inputs/outputs must not alias the store. IDs are
 * instance-local. */
xu_status xu_init(xu_store *, const xu_id *, size_t, size_t);
xu_status xu_init_limits(xu_store *, const xu_id *, size_t, size_t max_open,
                         size_t history_limit);
xu_status xu_apply(xu_store *, const xu_event *, xu_ms, xu_result *);
/* Only XU_OK publishes count results. Deliver actions by exec_order, not array
 * index. */
xu_status xu_apply_batch(xu_store *, const xu_event *, size_t, xu_ms,
                         xu_result *);
/* Caller enforces monotonic time across reads. Only last_commit_ms is checked.
 */
xu_status xu_inspect(const xu_store *, xu_key, xu_ms, xu_view *);
#endif
