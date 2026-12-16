/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Scan cluster handler ownership tests.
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

static scan_cluster_operation_t record, saved;
static gboolean exists, transaction, stop, deleted, running;
static int claims, yields, lock_result;
static int descriptor, lock_step, table_lock_result;
static gboolean acquiring, create_fails, yield_fails, claim_fails;
static report_t latest_report;
static gboolean report_ended;

Describe (manage_scan_cluster_instances);
BeforeEach (manage_scan_cluster_instances)
{
  memset (&record, 0, sizeof (record));
  exists = transaction = stop = deleted = running = FALSE;
  claims = yields = lock_result = 0;
  yield_fails = claim_fails = FALSE;
  latest_report = REPORT;
  report_ended = FALSE;
  descriptor = -1;
  table_lock_result = 1;
  acquiring = create_fails = FALSE;
  assert_that (scan_cluster_handler, is_null);
}
AfterEach (manage_scan_cluster_instances)
{
  assert_that (transaction, is_false);
  scan_cluster_handler_release ();
  if (descriptor >= 0)
    assert_that (fcntl (descriptor, F_GETFD), is_equal_to (-1));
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
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
