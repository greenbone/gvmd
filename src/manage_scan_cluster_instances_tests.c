/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Instance ownership and normal-path orchestration tests.
 */
#include "manage_scan_cluster_instances.c"
#include "manage_sql.h"
#include "manage_sql_report_common.h"
#include "manage_sql_scan_cluster.h"
#include "sql.h"
#include "utils.h"

#include <cgreen/cgreen.h>
#include <fcntl.h>
#include <stdarg.h>
#include <unistd.h>

#define TASK 42
#define REPORT 84
#define INSTANCE "33333333-3333-4333-8333-333333333333"

static scan_cluster_operation_t record, saved;
static gboolean exists, transaction, stop, deleted, assigned;
static int created, polled, canceled, claims, finishes, yields, lock_result;
static int descriptor, lock_step, table_lock_result;
static gboolean acquiring, create_fails;
static gboolean store_fails, yield_fails, claim_fails, running, stop_on_cancel;
static int processing_calls, removals;
static report_t latest_report;
static gboolean report_ended;
static int running_notifications;
static scan_cluster_readiness_result_t creation_result, readiness_result;
static scan_cluster_cancel_result_t cancel_result;
static gchar *creation_key;
static gvm_scan_node_manager_error_t creation_error;

Describe (manage_scan_cluster_instances);
BeforeEach (manage_scan_cluster_instances)
{
  memset (&record, 0, sizeof (record));
  exists = transaction = stop = deleted = assigned = FALSE;
  created = polled = canceled = claims = finishes = yields = lock_result = 0;
  store_fails = yield_fails = claim_fails = running = stop_on_cancel = FALSE;
  processing_calls = removals = 0;
  latest_report = REPORT;
  report_ended = FALSE;
  running_notifications = 0;
  descriptor = -1;
  table_lock_result = 1;
  acquiring = create_fails = FALSE;
  assert_that (scan_cluster_handler, is_null);
  creation_result = SCAN_CLUSTER_READINESS_PENDING;
  readiness_result = SCAN_CLUSTER_READINESS_READY;
  cancel_result = SCAN_CLUSTER_CANCEL_ACCEPTED;
  creation_key = NULL;
  creation_error = GVM_SCAN_NODE_MANAGER_OK;
}
AfterEach (manage_scan_cluster_instances)
{
  assert_that (transaction, is_false);
  scan_cluster_handler_release ();
  if (descriptor >= 0)
    assert_that (fcntl (descriptor, F_GETFD), is_equal_to (-1));
  g_free (creation_key);
}

void
__wrap_sql_begin_immediate (void)
{
  assert_that (transaction, is_false);
  transaction = TRUE;
  saved = record;
  lock_step = 0;
}
void
__wrap_sql_commit (void)
{
  assert_that (transaction, is_true);
  if (acquiring)
    {
      assert_that (scan_cluster_handler, is_null);
      acquiring = FALSE;
    }
  transaction = FALSE;
}
void
__wrap_sql_rollback (void)
{
  assert_that (transaction, is_true);
  record = saved;
  if (acquiring)
    {
      assert_that (scan_cluster_handler, is_null);
      acquiring = FALSE;
    }
  transaction = FALSE;
}
int
__wrap_sql_table_shared_lock_wait (const char *table, int timeout)
{
  assert_that (transaction, is_true);
  assert_that (lock_step, is_equal_to (0));
  assert_that (table, is_equal_to_string ("reports"));
  assert_that (timeout, is_equal_to (LOCK_TIMEOUT));
  return table_lock_result;
}
void
__wrap_sql (const char *format, ...)
{
  assert_that (transaction, is_true);
  assert_that (format, contains_string ("FOR UPDATE"));
  const char *tables[] = {"FROM tasks", "FROM reports",
                          "FROM scan_cluster_start_operations",
                          "FROM scan_cluster_instances"};
  assert_that (lock_step < 4, is_true);
  assert_that (format, contains_string (tables[lock_step++]));
}
scan_cluster_sql_result_t
__wrap_scan_cluster_handler_unclaim (resource_t operation)
{
  (void) operation;
  assert_that (transaction, is_true);
  record.handler_state = SCAN_CLUSTER_HANDLER_WAITING;
  return SCAN_CLUSTER_SQL_OK;
}
int
__wrap_lockfile_lock_nb (lockfile_t *lock, const gchar *name)
{
  assert_that (transaction, is_false);
  assert_that (scan_cluster_handler, is_null);
  assert_that (name, begins_with_string ("gvm-scan-cluster-start-"));
  assert_that (name, ends_with_string (".lock"));
  if (lock_result)
    return lock_result;
  gchar *path;
  descriptor = g_file_open_tmp ("gvmd-cluster-lock-test-XXXXXX", &path, NULL);
  unlink (path);
  g_free (path);
  lock->fd = descriptor;
  lock->name = g_strdup (name);
  acquiring = descriptor >= 0;
  return descriptor < 0 ? -1 : 0;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_operation_for_report (report_t report,
                                          scan_cluster_operation_t *out)
{
  assert_that (report, is_equal_to (REPORT));
  *out = record;
  return exists && !deleted ? SCAN_CLUSTER_SQL_OK : SCAN_CLUSTER_SQL_NOT_FOUND;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_operation_get (resource_t id, scan_cluster_operation_t *out)
{
  assert_that (id, is_equal_to (7));
  *out = record;
  if (deleted)
    out->report = 0;
  return exists ? SCAN_CLUSTER_SQL_OK : SCAN_CLUSTER_SQL_NOT_FOUND;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_start_create (task_t task, report_t report,
                                  const char *uuid, const char *key,
                                  resource_t *id)
{
  assert_that (transaction, is_true);
  assert_that (lock_step, is_equal_to (2));
  assert_that (scan_cluster_handler, is_null);
  if (create_fails)
    return SCAN_CLUSTER_SQL_CONFLICT;
  assert_that (task, is_equal_to (TASK));
  assert_that (report, is_equal_to (REPORT));
  assert_that (gvm_scan_node_manager_instance_id_valid (uuid), is_true);
  assert_that (gvm_scan_node_manager_instance_id_valid (key), is_true);
  assert_that (strcmp (uuid, key) != 0, is_true);
  record.id = *id = 7;
  record.report = REPORT;
  g_strlcpy (record.uuid, uuid, sizeof (record.uuid));
  g_strlcpy (record.idempotency_key, key, sizeof (record.idempotency_key));
  record.start_state = SCAN_CLUSTER_START_INSTANCE_SETUP;
  record.handler_state = SCAN_CLUSTER_HANDLER_HANDLING;
  record.cleanup_state = -1;
  exists = TRUE;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_start_store_instance (
  resource_t id, const gvm_scan_cluster_instance_t *instance)
{
  assert_that (transaction, is_true);
  assert_that (id, is_equal_to (7));
  assert_that (instance->instance_id, is_equal_to_string (INSTANCE));
  if (store_fails)
    return SCAN_CLUSTER_SQL_ERROR;
  g_strlcpy (record.instance_id, instance->instance_id,
             sizeof (record.instance_id));
  assigned = TRUE;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_start_mark_ready (
  resource_t id, const gvm_scan_cluster_instance_t *instance)
{
  assert_that (transaction, is_true);
  assert_that (id, is_equal_to (7));
  assert_that (assigned, is_true);
  assert_that (instance->state,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE));
  record.start_state = SCAN_CLUSTER_START_SCAN_START;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_start_finish (resource_t id,
                                  scan_cluster_start_state_t expected,
                                  scan_cluster_start_state_t state)
{
  assert_that (transaction, is_true);
  assert_that (id, is_equal_to (7));
  assert_that (record.start_state, is_equal_to (expected));
  record.start_state = state;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_handler_claim (resource_t id, task_t task, report_t report)
{
  (void) task;
  (void) report;
  assert_that (transaction, is_true);
  assert_that (id, is_equal_to (7));
  assert_that (scan_cluster_handler, is_null);
  assert_that (lock_step, is_equal_to (2));
  claims++;
  if (claim_fails || record.handler_state != SCAN_CLUSTER_HANDLER_WAITING)
    return SCAN_CLUSTER_SQL_CONFLICT;
  record.handler_state = SCAN_CLUSTER_HANDLER_HANDLING;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_handler_yield (resource_t id, task_t task, report_t report)
{
  (void) id;
  (void) task;
  (void) report;
  assert_that (transaction, is_true);
  yields++;
  if (yield_fails || stop)
    return SCAN_CLUSTER_SQL_CONFLICT;
  record.handler_state = SCAN_CLUSTER_HANDLER_WAITING;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_handler_finish (resource_t id,
                                    scan_cluster_start_state_t expected)
{
  assert_that (transaction, is_true);
  assert_that (id, is_equal_to (7));
  assert_that (record.start_state, is_equal_to (expected));
  assert_that (!*record.instance_id
                 || record.cleanup_state == SCAN_CLUSTER_CLEANUP_ACCEPTED
                 || record.cleanup_state == SCAN_CLUSTER_CLEANUP_FAILED,
               is_true);
  record.handler_state = SCAN_CLUSTER_HANDLER_FINISHED;
  finishes++;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_cleanup_require (resource_t id)
{
  (void) id;
  assert_that (transaction, is_true);
  if (record.cleanup_state < 0)
    record.cleanup_state = SCAN_CLUSTER_CLEANUP_PENDING;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_cleanup_begin (resource_t id)
{
  (void) id;
  assert_that (transaction, is_true);
  assert_that (record.cleanup_state,
               is_equal_to (SCAN_CLUSTER_CLEANUP_PENDING));
  record.cleanup_state = SCAN_CLUSTER_CLEANUP_IN_PROGRESS;
  return SCAN_CLUSTER_SQL_OK;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_cleanup_finish (resource_t id,
                                    scan_cluster_cleanup_state_t state)
{
  (void) id;
  assert_that (transaction, is_true);
  record.cleanup_state = state;
  return SCAN_CLUSTER_SQL_OK;
}
int
__wrap_report_task (report_t report, task_t *task)
{
  assert_that (report, is_equal_to (REPORT));
  *task = TASK;
  return deleted ? -1 : 0;
}
int
__wrap_report_scan_run_status (report_t report, task_status_t *status)
{
  (void) report;
  *status = stop      ? TASK_STATUS_STOP_REQUESTED
            : running ? TASK_STATUS_RUNNING
                      : TASK_STATUS_REQUESTED;
  return deleted ? -1 : 0;
}
int
__wrap_resource_with_id_exists (const char *type, resource_t id)
{
  (void) type;
  (void) id;
  return !deleted;
}
report_t
__wrap_task_running_report (task_t task)
{
  (void) task;
  return !deleted && !stop && !report_ended ? latest_report : 0;
}
int
__wrap_task_last_report_any_status (task_t task, report_t *report)
{
  (void) task;
  *report = deleted ? 0 : latest_report;
  return 0;
}
task_status_t
__wrap_task_run_status (task_t task)
{
  (void) task;
  return stop      ? TASK_STATUS_STOP_REQUESTED
         : running ? TASK_STATUS_RUNNING
                   : TASK_STATUS_REQUESTED;
}
static gvm_scan_node_manager_response_t *
instance_response (gvm_scan_cluster_instance_state_t state)
{
  gvm_scan_node_manager_response_t *response =
    g_new0 (gvm_scan_node_manager_response_t, 1);
  response->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
  response->data.instance = gvm_scan_cluster_instance_new ();
  response->data.instance->instance_id = g_strdup (INSTANCE);
  response->data.instance->state = state;
  response->data.instance->instance_type =
    GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;
  response->data.instance->base_url = g_strdup ("https://scanner.example/");
  return response;
}
scan_cluster_readiness_result_t
__wrap_scan_cluster_node_manager_create_instance (
  const char *key, scan_cluster_request_check_t check, gpointer context,
  gvm_scan_node_manager_response_t **response)
{
  assert_that (transaction, is_false);
  assert_that (exists, is_true);
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
  assert_that (check (context), is_true);
  g_free (creation_key);
  creation_key = g_strdup (key);
  assert_that (key, is_equal_to_string (record.idempotency_key));
  created++;
  *response = instance_response (GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED);
  (*response)->error = creation_error;
  return creation_result;
}
scan_cluster_readiness_result_t
__wrap_scan_cluster_node_manager_wait_for_readiness (
  const char *id, scan_cluster_request_check_t check, gpointer context,
  gvm_scan_node_manager_response_t **response)
{
  assert_that (transaction, is_false);
  assert_that (assigned, is_true);
  assert_that (id, is_equal_to_string (INSTANCE));
  assert_that (check (context), is_true);
  polled++;
  *response = instance_response (GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE);
  if (readiness_result == SCAN_CLUSTER_READINESS_ABORTED)
    stop = TRUE;
  return readiness_result;
}
scan_cluster_cancel_result_t
__wrap_scan_cluster_node_manager_cancel_instance (
  const char *id, scan_cluster_request_check_t check, gpointer context,
  gvm_scan_node_manager_response_t **response)
{
  assert_that (transaction, is_false);
  assert_that (id, is_equal_to_string (INSTANCE));
  if (assigned)
    assert_that (record.cleanup_state,
                 is_equal_to (SCAN_CLUSTER_CLEANUP_IN_PROGRESS));
  assert_that (check (context), is_true);
  canceled++;
  if (stop_on_cancel)
    stop = TRUE;
  *response = NULL;
  return cancel_result;
}

void
__wrap_report_set_processing_required (report_t report, int required,
                                       int assets)
{
  assert_that (transaction, is_true);
  assert_that (report, is_equal_to (REPORT));
  assert_that (required, is_equal_to (1));
  assert_that (assets, is_equal_to (1));
  processing_calls++;
}
void
__wrap_scan_queue_remove (report_t report)
{
  assert_that (transaction, is_true);
  assert_that (report, is_equal_to (REPORT));
  removals++;
}

/**
 * @brief Prepare persisted handover state without exercising instance requests.
 */
static void
prepare_handed_over_operation (void)
{
  assert_that (scan_cluster_handler_create (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_ACQUIRED));
  record.start_state = SCAN_CLUSTER_START_HANDED_OVER;
  running = TRUE;
}

static void
start (void)
{
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_READY));
  assert_that (scan_cluster_handler_begin_submission (), is_true);
  assert_that (scan_cluster_handler_started (), is_true);
  assert_that (transaction, is_true);
  sql_commit ();
  running = TRUE;
}
Ensure (manage_scan_cluster_instances, failed_queue_fork_restores_waiting)
{
  prepare_handed_over_operation ();
  assert_that (scan_cluster_handler_yield_owned (), is_true);
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (0));
  stop = TRUE;
  scan_cluster_handler_fork_failed ();
  assert_that (record.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_WAITING));
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
}

Ensure (manage_scan_cluster_instances, failed_claim_and_yield_roll_back)
{
  prepare_handed_over_operation ();
  yield_fails = TRUE;
  assert_that (scan_cluster_handler_yield_owned (), is_false);
  assert_that (record.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
  yield_fails = FALSE;
  assert_that (scan_cluster_handler_yield_owned (), is_true);
  claim_fails = TRUE;
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (-1));
  assert_that (record.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_WAITING));
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
}

Ensure (manage_scan_cluster_instances,
        missing_queue_operation_does_not_acquire_ownership)
{
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_NOT_FOUND));
  assert_that (scan_cluster_handler, is_null);
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
  assert_that (descriptor, is_equal_to (-1));
  assert_that (transaction, is_false);
}

Ensure (manage_scan_cluster_instances,
        create_never_adopts_an_existing_operation)
{
  prepare_handed_over_operation ();
  assert_that (scan_cluster_handler_create (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_BUSY));
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
  scan_cluster_handler_release ();
  assert_that (scan_cluster_handler_create (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_ERROR));
  assert_that (scan_cluster_handler, is_null);
  assert_that (claims, is_equal_to (0));
}

Ensure (manage_scan_cluster_instances, failed_creation_leaves_no_active_context)
{
  create_fails = TRUE;
  assert_that (scan_cluster_handler_create (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_ERROR));
  assert_that (scan_cluster_handler, is_null);
  assert_that (transaction, is_false);
  assert_that (exists, is_false);
  assert_that (fcntl (descriptor, F_GETFD), is_equal_to (-1));
}

Ensure (manage_scan_cluster_instances,
        failed_table_lock_leaves_no_active_context)
{
  table_lock_result = 0;
  assert_that (scan_cluster_handler_create (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_ERROR));
  assert_that (scan_cluster_handler, is_null);
  assert_that (transaction, is_false);
  assert_that (exists, is_false);
  assert_that (fcntl (descriptor, F_GETFD), is_equal_to (-1));
}

Ensure (manage_scan_cluster_instances,
        repeated_claim_preserves_the_active_context)
{
  prepare_handed_over_operation ();
  scan_cluster_handler_t *owner = scan_cluster_handler;
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_BUSY));
  assert_that (scan_cluster_handler, is_equal_to (owner));
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
  assert_that (scan_cluster_handler_owned (REPORT + 1), is_false);
  assert_that (claims, is_equal_to (0));
}

Ensure (manage_scan_cluster_instances,
        stop_update_accepts_the_current_stopping_report)
{
  prepare_handed_over_operation ();
  stop = TRUE;
  assert_that (task_running_report (TASK), is_equal_to (0));
  assert_that (scan_cluster_handler_begin_update (TRUE), is_true);
  if (transaction)
    sql_commit ();
}

Ensure (manage_scan_cluster_instances, file_lock_failure_leaves_no_operation)
{
  for (int result = -1; result <= 1; result += 2)
    {
      lock_result = result;
      assert_that (scan_cluster_handler_create (TASK, REPORT),
                   is_equal_to (result == 1 ? SCAN_CLUSTER_HANDLER_BUSY
                                            : SCAN_CLUSTER_HANDLER_ERROR));
      assert_that (scan_cluster_handler, is_null);
      assert_that (exists, is_false);
    }
}

Ensure (manage_scan_cluster_instances, release_preserves_persisted_ownership)
{
  prepare_handed_over_operation ();
  scan_cluster_handler_release ();
  scan_cluster_handler_release ();
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
  assert_that (record.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
  assert_that (record.start_state,
               is_equal_to (SCAN_CLUSTER_START_HANDED_OVER));
}

Ensure (manage_scan_cluster_instances, ended_report_keeps_update_ownership)
{
  prepare_handed_over_operation ();
  report_ended = TRUE;
  assert_that (task_running_report (TASK), is_equal_to (0));
  assert_that (scan_cluster_handler_begin_update (FALSE), is_true);
  if (transaction)
    sql_commit ();
}

Ensure (manage_scan_cluster_instances, old_report_cannot_update_a_newer_run)
{
  prepare_handed_over_operation ();
  latest_report = REPORT + 1;
  assert_that (scan_cluster_handler_begin_update (FALSE), is_false);
  assert_that (transaction, is_false);
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
}

Ensure (manage_scan_cluster_instances, update_rejects_stop_and_deleted_reports)
{
  prepare_handed_over_operation ();
  stop = TRUE;
  assert_that (scan_cluster_handler_begin_update (FALSE), is_false);
  stop = FALSE;
  deleted = TRUE;
  assert_that (scan_cluster_handler_begin_update (FALSE), is_false);
  assert_that (transaction, is_false);
}

Ensure (manage_scan_cluster_instances, ownership_change_prevents_updates)
{
  prepare_handed_over_operation ();
  record.handler_state = SCAN_CLUSTER_HANDLER_WAITING;
  assert_that (scan_cluster_handler_begin_update (FALSE), is_false);
  assert_that (transaction, is_false);
}

Ensure (manage_scan_cluster_instances, assignment_survives_queue_handover)
{
  start ();
  assert_that (scan_cluster_handler_yield_owned (), is_true);
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
  assert_that (canceled, is_equal_to (0));
  assert_that (record.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_WAITING));
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (0));
  scan_cluster_handler_finish_owned (FALSE);
  assert_that (created, is_equal_to (1));
  assert_that (polled, is_equal_to (1));
  assert_that (claims, is_equal_to (1));
  assert_that (canceled, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
  assert_that (record.start_state,
               is_equal_to (SCAN_CLUSTER_START_HANDED_OVER));
}

Ensure (manage_scan_cluster_instances, stopping_setup_cleans_known_instance)
{
  readiness_result = SCAN_CLUSTER_READINESS_ABORTED;
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  scan_cluster_handler_finish_owned (TRUE);
  assert_that (canceled, is_equal_to (1));
  assert_that (record.start_state, is_equal_to (SCAN_CLUSTER_START_CANCELED));
}

Ensure (manage_scan_cluster_instances,
        cleanup_failure_is_final_without_later_retries)
{
  start ();
  cancel_result = SCAN_CLUSTER_CANCEL_FAILED;
  scan_cluster_handler_cleanup ();
  scan_cluster_handler_cleanup ();
  scan_cluster_handler_finish_owned (FALSE);
  scan_cluster_handler_finish_owned (FALSE);
  assert_that (canceled, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
  assert_that (record.cleanup_state, is_equal_to (SCAN_CLUSTER_CLEANUP_FAILED));
}

Ensure (manage_scan_cluster_instances,
        deletion_preserves_owned_cleanup_identity)
{
  start ();
  deleted = TRUE;
  scan_cluster_handler_finish_owned (TRUE);
  assert_that (canceled, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
}

Ensure (manage_scan_cluster_instances, setup_failure_cleans_assignment)
{
  readiness_result = SCAN_CLUSTER_READINESS_FAILED;
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_FAILED));
  scan_cluster_handler_finish_owned (FALSE);
  assert_that (record.start_state, is_equal_to (SCAN_CLUSTER_START_FAILED));
  assert_that (canceled, is_equal_to (1));
}

Ensure (manage_scan_cluster_instances, file_lock_failure_prevents_requests)
{
  for (int result = -1; result <= 1; result += 2)
    {
      lock_result = result;
      assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
                   is_equal_to (result == 1 ? SCAN_CLUSTER_READINESS_ABORTED
                                            : SCAN_CLUSTER_READINESS_ERROR));
      assert_that (created, is_equal_to (0));
      assert_that (exists, is_false);
    }
}

Ensure (manage_scan_cluster_instances, stop_prevents_running_handoff)
{
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_READY));
  assert_that (scan_cluster_handler_begin_submission (), is_true);
  stop = TRUE;
  assert_that (scan_cluster_handler_started (), is_false);
  assert_that (record.start_state, is_equal_to (SCAN_CLUSTER_START_SCAN_START));
  scan_cluster_handler_finish_owned (TRUE);
  assert_that (canceled, is_equal_to (1));
}

Ensure (manage_scan_cluster_instances,
        queue_completion_commits_processing_and_cleanup)
{
  start ();
  report_ended = TRUE;
  assert_that (task_running_report (TASK), is_equal_to (0));
  assert_that (scan_cluster_handler_complete_queue (TRUE, FALSE, 1), is_true);
  assert_that (processing_calls, is_equal_to (1));
  assert_that (removals, is_equal_to (1));
  assert_that (canceled, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
  assert_that (scan_cluster_handler_owned (REPORT), is_false);
}

Ensure (manage_scan_cluster_instances,
        stop_during_cleanup_prevents_processing_handoff)
{
  start ();
  stop_on_cancel = TRUE;
  assert_that (scan_cluster_handler_complete_queue (TRUE, FALSE, 1), is_false);
  assert_that (processing_calls, is_equal_to (0));
  assert_that (removals, is_equal_to (0));
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
  scan_cluster_handler_finish_owned (TRUE);
  assert_that (canceled, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
}

Ensure (manage_scan_cluster_instances,
        persistence_failure_cancels_known_unassigned_instance)
{
  store_fails = TRUE;
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (assigned, is_false);
  assert_that (polled, is_equal_to (0));
  assert_that (canceled, is_equal_to (1));
  scan_cluster_handler_finish_owned (FALSE);
  assert_that (finishes, is_equal_to (1));
}

Ensure (manage_scan_cluster_instances,
        setup_reports_capacity_and_readiness_timeout)
{
  const char *error;
  creation_result = SCAN_CLUSTER_READINESS_FAILED;
  creation_error = GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE;
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, &error),
               is_equal_to (SCAN_CLUSTER_READINESS_FAILED));
  assert_that (error, contains_string ("capacity is unavailable"));
  scan_cluster_handler_finish_owned (FALSE);

  exists = assigned = FALSE;
  memset (&record, 0, sizeof (record));
  creation_result = SCAN_CLUSTER_READINESS_PENDING;
  creation_error = GVM_SCAN_NODE_MANAGER_OK;
  readiness_result = SCAN_CLUSTER_READINESS_TIMED_OUT;
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, &error),
               is_equal_to (SCAN_CLUSTER_READINESS_TIMED_OUT));
  assert_that (error, contains_string ("readiness timed out"));
  scan_cluster_handler_finish_owned (FALSE);
}

Ensure (manage_scan_cluster_instances,
        completed_old_report_cannot_process_a_newer_run)
{
  start ();
  report_ended = TRUE;
  latest_report = REPORT + 1;
  assert_that (scan_cluster_handler_complete_queue (TRUE, FALSE, 1), is_false);
  assert_that (processing_calls, is_equal_to (0));
  assert_that (removals, is_equal_to (0));
  assert_that (scan_cluster_handler_owned (REPORT), is_true);
}

Ensure (manage_scan_cluster_instances,
        submission_tracking_survives_queue_claim_and_clears_after_requests)
{
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_false);
  start ();
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_true);
  assert_that (scan_cluster_handler_scan_requested (REPORT + 1), is_false);
  assert_that (scan_cluster_handler_yield_owned (), is_true);
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_false);
  assert_that (scan_cluster_handler_claim_queued (TASK, REPORT),
               is_equal_to (SCAN_CLUSTER_HANDLER_ACQUIRED));
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_true);
  scan_cluster_handler_scan_quiesced ();
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_false);
}

Ensure (manage_scan_cluster_instances,
        partial_submission_is_tracked_before_handover)
{
  assert_that (scan_cluster_handler_prepare_instance (TASK, REPORT, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_READY));
  assert_that (scan_cluster_handler_started (), is_false);
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_false);
  assert_that (scan_cluster_handler_begin_submission (), is_true);
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_true);
  assert_that (record.start_state, is_equal_to (SCAN_CLUSTER_START_SCAN_START));
  scan_cluster_handler_scan_quiesced ();
  stop = TRUE;
  assert_that (scan_cluster_handler_begin_submission (), is_false);
  assert_that (scan_cluster_handler_scan_requested (REPORT), is_false);
}

Ensure (manage_scan_cluster_instances,
        fast_completion_can_handoff_processing_while_requested)
{
  start ();
  running = FALSE;
  report_ended = TRUE;
  assert_that (scan_cluster_handler_complete_queue (TRUE, FALSE, 1), is_true);
  assert_that (processing_calls, is_equal_to (1));
  assert_that (removals, is_equal_to (1));
  assert_that (finishes, is_equal_to (1));
  assert_that (running, is_true);
  assert_that (running_notifications, is_equal_to (1));
}

void
__wrap_set_task_run_status_no_notify (task_t task, task_status_t status)
{
  assert_that (transaction, is_true);
  assert_that (task, is_equal_to (TASK));
  assert_that (status, is_equal_to (TASK_STATUS_RUNNING));
  running = TRUE;
}

void
__wrap_set_report_scan_run_status (report_t report, task_status_t status)
{
  assert_that (transaction, is_true);
  assert_that (report, is_equal_to (REPORT));
  assert_that (status, is_equal_to (TASK_STATUS_RUNNING));
}

void
__wrap_notify_task_run_status_changed (task_t task, task_status_t status)
{
  assert_that (transaction, is_false);
  assert_that (scan_cluster_handler, is_null);
  assert_that (task, is_equal_to (TASK));
  assert_that (status, is_equal_to (TASK_STATUS_RUNNING));
  running_notifications++;
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
#define ADD(name) \
  add_test_with_context (suite, manage_scan_cluster_instances, name)
  ADD (failed_queue_fork_restores_waiting);
  ADD (failed_claim_and_yield_roll_back);
  ADD (missing_queue_operation_does_not_acquire_ownership);
  ADD (create_never_adopts_an_existing_operation);
  ADD (failed_creation_leaves_no_active_context);
  ADD (failed_table_lock_leaves_no_active_context);
  ADD (repeated_claim_preserves_the_active_context);
  ADD (stop_update_accepts_the_current_stopping_report);
  ADD (file_lock_failure_leaves_no_operation);
  ADD (release_preserves_persisted_ownership);
  ADD (ended_report_keeps_update_ownership);
  ADD (old_report_cannot_update_a_newer_run);
  ADD (update_rejects_stop_and_deleted_reports);
  ADD (ownership_change_prevents_updates);
  ADD (assignment_survives_queue_handover);
  ADD (stopping_setup_cleans_known_instance);
  ADD (cleanup_failure_is_final_without_later_retries);
  ADD (deletion_preserves_owned_cleanup_identity);
  ADD (setup_failure_cleans_assignment);
  ADD (file_lock_failure_prevents_requests);
  ADD (stop_prevents_running_handoff);
  ADD (queue_completion_commits_processing_and_cleanup);
  ADD (stop_during_cleanup_prevents_processing_handoff);
  ADD (persistence_failure_cancels_known_unassigned_instance);
  ADD (setup_reports_capacity_and_readiness_timeout);
  ADD (completed_old_report_cannot_process_a_newer_run);
  ADD (submission_tracking_survives_queue_claim_and_clears_after_requests);
  ADD (partial_submission_is_tracked_before_handover);
  ADD (fast_completion_can_handoff_processing_while_requested);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
