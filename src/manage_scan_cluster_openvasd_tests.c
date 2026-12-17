/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_scan_cluster_openvasd.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>
#include <string.h>

#define TEST_TASK 42
#define TEST_REPORT 84
#define TEST_SCAN_ID "scan-id"

static task_status_t task_status, report_status, status_during_sleep;
static report_t latest_report;
static gboolean report_ended;
static gboolean discovery;
static int progress, sleeps, change_at_sleep, sleep_error, report_missing;
static int task_missing;
static int starts, ends, modifications, queue_length, cleared_end_time;
static int finalizer_calls;
static gboolean handler_owned, instance_transaction, stop_during_cleanup;
static scan_cluster_readiness_result_t setup_result;
static int instance_finishes, instance_cleanups, error_results;
static gboolean own_after_setup, existing_operation, stop_before_operation;
static int delete_calls, delete_result, hidden, deletion_begins;
static int deletion_commits, deletion_rollbacks, lock_calls, lock_result;
static gboolean deleted_ultimate, transaction_open, wrong_report_task;
static task_status_t saved_task_status, saved_report_status;
static GPtrArray *deletion_locks;
static scanner_type_t deletion_scanner_type;
static int remote_stops, remote_stop_code, saved_max_table_retries;
static int remote_delete_result;
static GArray *progress_updates;
static int probe_connections, probe_frees, preferences_calls, preferences_result;
static int preference_frees;
static gboolean probe_connection_fails, preferences_nonempty;
static gboolean change_during_setup, change_during_preferences;
static task_status_t status_during_probe;
static gchar *last_error;

void
__real_http_scanner_param_free (http_scanner_param_t *);

scan_lifecycle_result_t
__real_handle_openvasd_scan_end (task_t, scan_lifecycle_result_t, gboolean);

/* Instance ownership is exercised by manage-scan-cluster-instances-test. These
 * tests retain their focus on backend lifecycle and shared deletion behavior.
 */
scan_cluster_readiness_result_t
__wrap_scan_cluster_handler_prepare_instance (task_t task, report_t report,
                                              const char **error)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  handler_owned = own_after_setup;
  if (change_during_setup)
    task_status = report_status = status_during_probe;
  if (stop_before_operation)
    task_status = report_status = TASK_STATUS_STOP_REQUESTED;
  *error = "Scan cluster instance setup failed.";
  return setup_result;
}

void
__wrap_set_task_interrupted (task_t task, const gchar *message)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (message, is_non_null);
  task_status = TASK_STATUS_INTERRUPTED;
  error_results++;
}

void
__wrap_set_task_run_status_no_notify (task_t task, task_status_t status)
{
  assert_that (task, is_equal_to (TEST_TASK));
  task_status = status;
}
void
__wrap_notify_task_run_status_changed (task_t task, task_status_t status)
{
  (void) status;
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (transaction_open, is_false);
}
result_t
__wrap_make_result (task_t task, const char *subnet, const char *host,
                    const char *hostname, const char *port, const char *type,
                    const char *description, const char *oid)
{
  (void) subnet;
  (void) host;
  (void) hostname;
  (void) port;
  (void) oid;
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (type, is_equal_to_string ("Error Message"));
  assert_that (description, is_non_null);
  error_results++;
  g_free (last_error);
  last_error = g_strdup (description);
  return 1;
}
void
__wrap_report_add_result (report_t report, result_t result)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (result, is_equal_to (1));
}

gboolean
__wrap_scan_cluster_handler_begin_update (gboolean stopping)
{
  (void) stopping;
  assert_that (transaction_open, is_false);
  transaction_open = instance_transaction = TRUE;
  return TRUE;
}
gboolean
__wrap_scan_cluster_handler_started (void)
{
  return __wrap_scan_cluster_handler_begin_update (FALSE);
}
gboolean
__wrap_scan_cluster_handler_owned (report_t report)
{
  (void) report;
  return handler_owned;
}
void
__wrap_scan_cluster_handler_cleanup (void)
{
  assert_that (transaction_open, is_false);
  instance_cleanups++;
  if (stop_during_cleanup)
    {
      task_status = report_status = TASK_STATUS_STOP_REQUESTED;
      stop_during_cleanup = FALSE;
    }
}
void
__wrap_scan_cluster_handler_finish_owned (gboolean canceled)
{
  (void) canceled;
  handler_owned = FALSE;
  instance_finishes++;
}

Describe (manage_scan_cluster_openvasd);
BeforeEach (manage_scan_cluster_openvasd)
{
  task_status = report_status = TASK_STATUS_REQUESTED;
  status_during_sleep = TASK_STATUS_STOP_REQUESTED;
  latest_report = global_current_report = TEST_REPORT;
  report_ended = FALSE;
  current_scanner_task = TEST_TASK;
  discovery = TRUE;
  progress = -1;
  sleeps = change_at_sleep = sleep_error = report_missing = 0;
  task_missing = 0;
  starts = ends = modifications = queue_length = cleared_end_time = 0;
  finalizer_calls = 0;
  handler_owned = own_after_setup = TRUE;
  existing_operation = stop_before_operation = FALSE;
  instance_transaction = stop_during_cleanup = FALSE;
  setup_result = SCAN_CLUSTER_READINESS_READY;
  instance_finishes = instance_cleanups = error_results = 0;
  delete_calls = delete_result = hidden = deletion_begins = 0;
  deletion_commits = deletion_rollbacks = lock_calls = 0;
  lock_result = 1;
  deleted_ultimate = transaction_open = wrong_report_task = FALSE;
  deletion_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  remote_stops = 0;
  remote_stop_code = 200;
  remote_delete_result = 0;
  saved_max_table_retries = get_max_table_lock_retries ();
  set_max_table_lock_retries (1);
  deletion_locks = g_ptr_array_new_with_free_func (g_free);
  current_credentials.uuid = g_strdup ("test-user");
  progress_updates = g_array_new (FALSE, FALSE, sizeof (int));
  probe_connections = probe_frees = preferences_calls = preferences_result = 0;
  preference_frees = 0;
  probe_connection_fails = preferences_nonempty = FALSE;
  change_during_setup = change_during_preferences = FALSE;
  status_during_probe = TASK_STATUS_STOP_REQUESTED;
  last_error = NULL;
}
AfterEach (manage_scan_cluster_openvasd)
{
  g_array_free (progress_updates, TRUE);
  g_free (last_error);
  global_current_report = 0;
  current_scanner_task = 0;
  g_ptr_array_free (deletion_locks, TRUE);
  g_clear_pointer (&current_credentials.uuid, g_free);
  set_max_table_lock_retries (saved_max_table_retries);
}

void
__wrap_sql_begin_immediate (void)
{
  assert_that (transaction_open, is_false);
  transaction_open = TRUE;
  saved_task_status = task_status;
  saved_report_status = report_status;
  deletion_begins++;
}

void
__wrap_sql_commit (void)
{
  assert_that (transaction_open, is_true);
  transaction_open = FALSE;
  if (!instance_transaction)
    deletion_commits++;
  instance_transaction = FALSE;
}

void
__wrap_sql_rollback (void)
{
  assert_that (transaction_open, is_true);
  task_status = saved_task_status;
  report_status = saved_report_status;
  transaction_open = FALSE;
  deletion_rollbacks++;
}

void
__wrap_sql (const char *format, ...)
{
  va_list args;
  va_start (args, format);
  gchar *statement = g_strdup_vprintf (format, args);
  va_end (args);
  assert_that (transaction_open, is_true);
  assert_that (statement, contains_string ("FOR UPDATE"));
  assert_that (lock_calls > 0 && lock_result > 0, is_true);
  g_ptr_array_add (deletion_locks, statement);
}

int
__wrap_sql_int (const char *format, ...)
{
  assert_that (transaction_open, is_true);
  assert_that (format, contains_string ("SELECT hidden FROM tasks"));
  return hidden;
}

int
__wrap_sql_table_lock_wait (const char *table, int timeout)
{
  assert_that (transaction_open, is_true);
  assert_that (table, is_equal_to_string ("reports"));
  assert_that (timeout, is_equal_to (LOCK_TIMEOUT));
  assert_that (deletion_locks->len, is_equal_to (0));
  lock_calls++;
  return lock_result;
}

int
__wrap_sql_table_shared_lock_wait (const char *table, int timeout)
{
  (void) timeout;
  assert_that (transaction_open, is_true);
  assert_that (table, is_equal_to_string ("reports"));
  lock_calls++;
  return 1;
}
scan_cluster_sql_result_t
__wrap_scan_cluster_operation_for_report (report_t report,
                                          scan_cluster_operation_t *operation)
{
  (void) operation;
  assert_that (report, is_equal_to (TEST_REPORT));
  return existing_operation ? SCAN_CLUSTER_SQL_OK : SCAN_CLUSTER_SQL_NOT_FOUND;
}

int
__wrap_report_task (report_t report, task_t *task)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  *task = wrong_report_task ? TEST_TASK + 1 : TEST_TASK;
  return 0;
}

scanner_t
__wrap_task_scanner (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return 12;
}

scanner_type_t
__wrap_scanner_type (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (12));
  return deletion_scanner_type;
}

char *
__wrap_report_uuid (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  return g_strdup (TEST_SCAN_ID);
}

http_scanner_connector_t
__wrap_http_scanner_connect (scanner_t scanner, const char *scan_id)
{
  if (deletion_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      assert_that (handler_owned, is_true);
      assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
      assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
      probe_connections++;
      if (probe_connection_fails)
        return NULL;
    }
  else
    assert_that (deletion_scanner_type == SCANNER_TYPE_OPENVASD
                   || deletion_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR,
                 is_true);
  assert_that (scanner, is_equal_to (12));
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (transaction_open, is_false);
  return (http_scanner_connector_t) g_malloc0 (1);
}

http_scanner_resp_t
__wrap_http_scanner_stop_scan (http_scanner_connector_t connector)
{
  assert_that (connector, is_not_null);
  assert_that (transaction_open, is_false);
  assert_that (task_status_deleting (task_status), is_true);
  remote_stops++;
  http_scanner_resp_t response = g_malloc0 (sizeof (*response));
  response->code = remote_stop_code;
  return response;
}

int
__wrap_delete_http_scanner_scan_with_retry (http_scanner_connector_t connector,
                                           const char *scan_id)
{
  assert_that (connector, is_not_null);
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (transaction_open, is_false);
  assert_that (task_status_deleting (task_status), is_true);
  /* The existing delete retry helper reports HTTP 404 as failure. */
  return remote_stop_code == 404 ? -1 : remote_delete_result;
}

http_scanner_error_t
__wrap_http_scanner_connector_free (http_scanner_connector_t connector)
{
  if (deletion_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    probe_frees++;
  g_free (connector);
  return HTTP_SCANNER_OK;
}

int
__wrap_http_scanner_parsed_scans_preferences (http_scanner_connector_t connector,
                                               GSList **preferences)
{
  assert_that (connector, is_non_null);
  assert_that (transaction_open, is_false);
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (*preferences, is_null);
  preferences_calls++;
  if (preferences_nonempty)
    {
      http_scanner_param_t *parameter = g_new0 (http_scanner_param_t, 1);
      parameter->id = g_strdup ("test-preference");
      *preferences = g_slist_append (*preferences, parameter);
    }
  if (change_during_preferences)
    task_status = report_status = status_during_probe;
  return preferences_result;
}

void
__wrap_http_scanner_param_free (http_scanner_param_t *parameter)
{
  preference_frees++;
  __real_http_scanner_param_free (parameter);
}

int
__wrap_delete_task (task_t task, int ultimate)
{
  assert_that (transaction_open, is_true);
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  if (!report_missing)
    assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (lock_calls > 0, is_true);
  if (deletion_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD && handler_owned)
    assert_that (instance_cleanups > 0, is_true);
  delete_calls++;
  deleted_ultimate = ultimate;
  if (delete_result == 0)
    {
      if (ultimate)
        task_missing = report_missing = 1;
      else
        hidden = 2;
    }
  return delete_result;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan_end (task_t task, scan_lifecycle_result_t rc,
                                 gboolean discovery_scan)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (rc, is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (discovery_scan, is_equal_to (discovery));
  assert_that (global_current_report, is_equal_to (TEST_REPORT));
  finalizer_calls++;
  task_status = report_status = TASK_STATUS_DONE;
  report_ended = TRUE;
  global_current_report = current_scanner_task = 0;
  return rc;
}

task_status_t
__wrap_task_run_status (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return task_status;
}

gboolean
__wrap_resource_with_id_exists (const char *type, resource_t resource)
{
  if (strcmp (type, "task") == 0)
    {
      assert_that (resource, is_equal_to (TEST_TASK));
      return !task_missing;
    }
  assert_that (type, is_equal_to_string ("report"));
  assert_that (resource, is_equal_to (TEST_REPORT));
  return !report_missing;
}

int
__wrap_report_scan_run_status (report_t report, task_status_t *status)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  *status = report_status;
  return report_missing;
}

report_t
__wrap_task_running_report (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return !report_ended
             && (task_status == TASK_STATUS_REQUESTED
                 || task_status == TASK_STATUS_RUNNING
                 || task_status == TASK_STATUS_QUEUED)
           ? latest_report
           : 0;
}

int
__wrap_task_last_report_any_status (task_t task, report_t *report)
{
  assert_that (task, is_equal_to (TEST_TASK));
  *report = task_missing || report_missing ? 0 : latest_report;
  return 0;
}

void
__wrap_set_task_run_status (task_t task, task_status_t status)
{
  assert_that (task, is_equal_to (TEST_TASK));
  task_status = status;
}

void
__wrap_set_report_scan_run_status (report_t report, task_status_t status)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  report_status = status;
}

void
__wrap_set_task_start_time_epoch (task_t task, int timestamp)
{
  (void) timestamp;
  assert_that (task, is_equal_to (TEST_TASK));
  starts++;
}

void
__wrap_set_scan_start_time_epoch (report_t report, time_t timestamp)
{
  (void) timestamp;
  assert_that (report, is_equal_to (TEST_REPORT));
  starts++;
}

void
__wrap_set_task_end_time_epoch (task_t task, time_t timestamp)
{
  (void) timestamp;
  assert_that (task, is_equal_to (TEST_TASK));
  ends++;
}

void
__wrap_set_task_end_time (task_t task, char *timestamp)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (timestamp, is_null);
  cleared_end_time++;
}

void
__wrap_set_scan_end_time_epoch (report_t report, time_t timestamp)
{
  (void) timestamp;
  report_ended = TRUE;
  assert_that (report, is_equal_to (TEST_REPORT));
  ends++;
}

int
__wrap_set_report_slave_progress (report_t report, int value)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  progress = value;
  g_array_append_val (progress_updates, value);
  return 0;
}

void
__wrap_update_report_modification_time (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  modifications++;
}

int
__wrap_report_progress (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  return progress;
}

int
__wrap_gvm_sleep (unsigned int seconds)
{
  assert_that (seconds, is_equal_to (5));
  sleeps++;
  if (sleeps == change_at_sleep)
    task_status = report_status = status_during_sleep;
  return sleep_error;
}

int
__wrap_scan_queue_length (void)
{
  return queue_length;
}

int
__wrap_get_max_active_scan_handlers (void)
{
  return 3;
}

Ensure (manage_scan_cluster_openvasd, completed_scan_leaves_status_for_processing)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (progress, is_equal_to (0));
  assert_that (discovery, is_false);
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (sleeps, is_equal_to (5));
  assert_that (starts, is_equal_to (2));
  assert_that (cleared_end_time, is_equal_to (1));
  assert_that (ends, is_equal_to (2));
  assert_that (modifications, is_equal_to (4));
  assert_that (progress_updates->len, is_equal_to (5));
  for (int i = 0; i < 5; i++)
    assert_that (g_array_index (progress_updates, int, i),
                 is_equal_to (i * 25));
}

Ensure (manage_scan_cluster_openvasd, queue_handover_keeps_progress)
{
  queue_length = 4;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, TRUE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (discovery, is_false);
  for (int step = 1; step <= 4; step++)
    {
      assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                      TEST_SCAN_ID, 1),
                   is_equal_to (step == 4 ? SCAN_LIFECYCLE_FINISHED
                                          : SCAN_LIFECYCLE_ACTIVE));
      assert_that (progress, is_equal_to (step * 25));
      assert_that (sleeps, is_equal_to (step + 1));
    }
  assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (ends, is_equal_to (2));
}

Ensure (manage_scan_cluster_openvasd, stop_during_start_prevents_handover)
{
  change_at_sleep = 1;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (starts, is_equal_to (0));
  assert_that (ends, is_equal_to (2));
}

Ensure (manage_scan_cluster_openvasd, stop_during_scan_keeps_partial_progress)
{
  change_at_sleep = 3;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress, is_equal_to (25));
  assert_that (sleeps, is_equal_to (3));
}

Ensure (manage_scan_cluster_openvasd, queued_stop_is_handled_before_sleep)
{
  task_status = report_status = TASK_STATUS_STOP_REQUESTED;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 1),
    is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, stop_entry_point_requests_local_stop)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (stop_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT),
               is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress, is_equal_to (0));
  assert_that (sleeps, is_equal_to (1));
  assert_that (stop_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT),
               is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, deletion_during_start_is_completed)
{
  change_at_sleep = 1;
  status_during_sleep = TASK_STATUS_DELETE_ULTIMATE_WAITING;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_DELETED));
  assert_that (task_missing, is_equal_to (1));
  assert_that (report_missing, is_equal_to (1));
  assert_that (delete_calls, is_equal_to (1));
  assert_that (deleted_ultimate, is_true);
  assert_that (deletion_commits, is_equal_to (1));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (ends, is_equal_to (2));
}

static void
reset_deletion_case (task_status_t status, scanner_type_t type)
{
  task_status = report_status = status;
  deletion_scanner_type = type;
  task_missing = report_missing = hidden = 0;
  current_scanner_task = TEST_TASK;
  global_current_report = latest_report = TEST_REPORT;
  report_ended = FALSE;
  sleeps = change_at_sleep = starts = ends = 0;
  delete_calls = deletion_begins = deletion_commits = deletion_rollbacks = 0;
  lock_calls = remote_stops = 0;
  progress = -1;
  g_array_set_size (progress_updates, 0);
  g_ptr_array_set_size (deletion_locks, 0);
}

Ensure (manage_scan_cluster_openvasd, queue_and_fork_paths_complete_all_deletion_states)
{
  const task_status_t statuses[] = {
    TASK_STATUS_DELETE_REQUESTED, TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED, TASK_STATUS_DELETE_ULTIMATE_WAITING,
  };
  for (size_t status = 0; status < G_N_ELEMENTS (statuses); status++)
    for (int queued = 0; queued <= 1; queued++)
      for (int phase = 0; phase < 4; phase++)
        {
          reset_deletion_case (TASK_STATUS_REQUESTED,
                               SCANNER_TYPE_SCAN_CLUSTER_OPENVASD);
          status_during_sleep = statuses[status];
          if (phase == 0)
            task_status = report_status = statuses[status];
          else if (phase == 1)
            change_at_sleep = 1;

          scan_lifecycle_result_t rc = handle_scan_cluster_openvasd_scan_start (
            TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery);
          if (phase >= 2)
            {
              assert_that (rc, is_equal_to (SCAN_LIFECYCLE_STARTED));
              if (phase == 2)
                task_status = report_status = statuses[status];
              else
                change_at_sleep = 2;
              rc = handle_scan_cluster_openvasd_scan (
                TEST_TASK, TEST_REPORT, TEST_SCAN_ID, queued ? 1 : 0);
            }
          assert_that (rc, is_equal_to (SCAN_LIFECYCLE_DELETED));
          assert_that (delete_calls, is_equal_to (1));
          assert_that (remote_stops, is_equal_to (0));
          assert_that (deleted_ultimate, is_equal_to (status >= 2));
          assert_that (task_missing, is_equal_to (status >= 2));
          assert_that (report_missing, is_equal_to (status >= 2));
          assert_that (hidden, is_equal_to (status >= 2 ? 0 : 2));
          assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
          assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
          assert_that (deletion_begins, is_equal_to (1));
          assert_that (deletion_commits, is_equal_to (1));
          assert_that (deletion_rollbacks, is_equal_to (0));
          assert_that (ends, is_equal_to (2));
          assert_that (progress_updates->len, is_equal_to (phase >= 2 ? 1 : 0));
          assert_that (deletion_locks->len, is_equal_to (2));
          assert_that ((char *) g_ptr_array_index (deletion_locks, 0),
                       contains_string ("FROM tasks"));
          assert_that ((char *) g_ptr_array_index (deletion_locks, 1),
                       contains_string ("FROM reports"));
        }
}

Ensure (manage_scan_cluster_openvasd, direct_handlers_quiesce_then_delete_without_recreating_rows)
{
  const task_status_t statuses[] = {
    TASK_STATUS_DELETE_REQUESTED, TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED, TASK_STATUS_DELETE_ULTIMATE_WAITING,
  };
  const scanner_type_t types[] = {SCANNER_TYPE_OPENVASD,
                                  SCANNER_TYPE_OPENVASD_SENSOR};
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (size_t status = 0; status < G_N_ELEMENTS (statuses); status++)
      for (int queued = 0; queued <= 1; queued++)
        for (int starting = 0; starting <= 1; starting++)
          {
            reset_deletion_case (statuses[status], types[type]);
            report_status = TASK_STATUS_STOP_REQUESTED;
            scan_lifecycle_result_t rc =
              starting ? handle_openvasd_scan_start (
                           TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery)
                       : handle_openvasd_scan (TEST_TASK, TEST_REPORT,
                                               TEST_SCAN_ID, queued ? 1 : 0);
            assert_that (rc, is_equal_to (SCAN_LIFECYCLE_DELETED));
            assert_that (remote_stops, is_equal_to (1));
            assert_that (delete_calls, is_equal_to (1));
            assert_that (deleted_ultimate, is_equal_to (status >= 2));
            assert_that (deletion_commits, is_equal_to (1));
            assert_that (deletion_rollbacks, is_equal_to (0));
            assert_that (task_missing, is_equal_to (status >= 2));
            assert_that (hidden, is_equal_to (status >= 2 ? 0 : 2));
            assert_that (global_current_report, is_equal_to (0));
            assert_that (current_scanner_task, is_equal_to (0));
            assert_that (__real_handle_openvasd_scan_end (TEST_TASK, rc, FALSE),
                         is_equal_to (rc));
            assert_that (ends, is_equal_to (2));
          }
}

Ensure (manage_scan_cluster_openvasd, quiescing_failure_does_not_block_task_deletion)
{
  for (int stop_failure = 0; stop_failure <= 1; stop_failure++)
    for (int ultimate = 0; ultimate <= 1; ultimate++)
      {
        reset_deletion_case (ultimate ? TASK_STATUS_DELETE_ULTIMATE_REQUESTED
                                      : TASK_STATUS_DELETE_REQUESTED,
                             SCANNER_TYPE_OPENVASD);
        report_status = TASK_STATUS_STOP_REQUESTED;
        remote_stop_code = stop_failure ? -1 : 200;
        remote_delete_result = stop_failure ? 0 : -1;
        assert_that (
          handle_pending_openvasd_task_deletion (TEST_TASK, TEST_REPORT),
          is_equal_to (SCAN_LIFECYCLE_DELETED));
        assert_that (remote_stops, is_equal_to (1));
        assert_that (delete_calls, is_equal_to (1));
        assert_that (deletion_commits, is_equal_to (1));
        assert_that (deletion_rollbacks, is_equal_to (0));
        assert_that (task_missing, is_equal_to (ultimate));
        assert_that (report_missing, is_equal_to (ultimate));
        assert_that (hidden, is_equal_to (ultimate ? 0 : 2));
        assert_that (global_current_report, is_equal_to (0));
        assert_that (current_scanner_task, is_equal_to (0));
        assert_that (__real_handle_openvasd_scan_end (
                       TEST_TASK, SCAN_LIFECYCLE_DELETED, FALSE),
                     is_equal_to (SCAN_LIFECYCLE_DELETED));
        assert_that (ends, is_equal_to (2));
      }
}

Ensure (manage_scan_cluster_openvasd, absent_remote_scan_does_not_block_task_deletion)
{
  reset_deletion_case (TASK_STATUS_DELETE_ULTIMATE_REQUESTED,
                       SCANNER_TYPE_OPENVASD);
  remote_stop_code = 404;
  assert_that (handle_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID, 0,
                                           FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_DELETED));
  assert_that (remote_stops, is_equal_to (1));
  assert_that (delete_calls, is_equal_to (1));
  assert_that (task_missing, is_equal_to (1));
  assert_that (report_missing, is_equal_to (1));
  assert_that (deletion_commits, is_equal_to (1));
}

Ensure (manage_scan_cluster_openvasd, failed_deletion_preserves_pending_request)
{
  task_status = TASK_STATUS_DELETE_ULTIMATE_REQUESTED;
  report_status = TASK_STATUS_STOP_REQUESTED;
  delete_result = -1;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_DELETION_FAILED));
  assert_that (delete_calls, is_equal_to (1));
  assert_that (deletion_rollbacks, is_equal_to (1));
  assert_that (deletion_commits, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_DELETE_ULTIMATE_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (task_missing, is_equal_to (0));
  assert_that (report_missing, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, deletion_lock_failure_does_not_change_scan)
{
  task_status = TASK_STATUS_DELETE_REQUESTED;
  report_status = TASK_STATUS_STOP_REQUESTED;
  lock_result = 0;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 1),
    is_equal_to (SCAN_LIFECYCLE_DELETION_FAILED));
  assert_that (lock_calls, is_equal_to (2));
  assert_that (deletion_locks->len, is_equal_to (0));
  assert_that (delete_calls, is_equal_to (0));
  assert_that (deletion_rollbacks, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_DELETE_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (ends, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, deletion_rejects_another_tasks_report)
{
  task_status = TASK_STATUS_DELETE_REQUESTED;
  wrong_report_task = TRUE;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_DELETION_FAILED));
  assert_that (delete_calls, is_equal_to (0));
  assert_that (deletion_begins, is_equal_to (0));
  assert_that (deletion_rollbacks, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_DELETE_REQUESTED));
  assert_that (ends, is_equal_to (0));
  assert_that (instance_cleanups, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, deletion_completes_when_report_is_missing)
{
  task_status = TASK_STATUS_DELETE_ULTIMATE_REQUESTED;
  report_missing = 1;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_DELETED));
  assert_that (delete_calls, is_equal_to (1));
  assert_that (deleted_ultimate, is_true);
  assert_that (task_missing, is_equal_to (1));
  assert_that (deletion_commits, is_equal_to (1));
  assert_that (instance_cleanups, is_equal_to (1));
}

Ensure (manage_scan_cluster_openvasd, missing_or_replaced_report_is_not_updated)
{
  report_missing = 1;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_INVALID_CONTEXT));
  report_missing = 0;
  task_missing = 1;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_INVALID_CONTEXT));
  task_missing = 0;
  latest_report = TEST_REPORT + 1;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_INVALID_CONTEXT));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, terminal_status_is_preserved)
{
  task_status = report_status = TASK_STATUS_DONE;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_INVALID_CONTEXT));
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_FINISHED));
  task_status = report_status = TASK_STATUS_STOPPED;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, sleep_error_interrupts_active_scan)
{
  sleep_error = -1;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_INTERRUPTED));
  assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (progress_updates->len, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, successful_end_uses_openvasd_processing)
{
  for (int flag = 0; flag <= 1; flag++)
    {
      discovery = flag;
      global_current_report = TEST_REPORT;
      current_scanner_task = TEST_TASK;
      assert_that (handle_scan_cluster_openvasd_scan_end (
                     TEST_TASK, SCAN_LIFECYCLE_FINISHED, discovery),
                   is_equal_to (SCAN_LIFECYCLE_FINISHED));
      assert_that (finalizer_calls, is_equal_to (flag + 1));
      assert_that (global_current_report, is_equal_to (0));
      assert_that (current_scanner_task, is_equal_to (0));
    }
}

Ensure (manage_scan_cluster_openvasd, unsuccessful_end_preserves_outcome_and_code)
{
  const task_status_t statuses[] = {
    TASK_STATUS_STOPPED, TASK_STATUS_INTERRUPTED,
    TASK_STATUS_DELETE_REQUESTED, TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED, TASK_STATUS_DELETE_ULTIMATE_WAITING,
  };
  const scan_lifecycle_result_t outcomes[] = {
    SCAN_LIFECYCLE_POLL_FAILED,     SCAN_LIFECYCLE_STOPPED,
    SCAN_LIFECYCLE_DELETED,         SCAN_LIFECYCLE_INTERRUPTED,
    SCAN_LIFECYCLE_LOCAL_STOP,      SCAN_LIFECYCLE_DELETION_FAILED,
    SCAN_LIFECYCLE_INVALID_CONTEXT,
  };
  for (size_t status = 0; status < G_N_ELEMENTS (statuses); status++)
    for (size_t outcome = 0; outcome < G_N_ELEMENTS (outcomes); outcome++)
      {
        task_status = report_status = statuses[status];
        global_current_report = TEST_REPORT;
        current_scanner_task = TEST_TASK;
        assert_that (
          handle_scan_cluster_openvasd_scan_end (TEST_TASK, outcomes[outcome],
                                                  FALSE),
          is_equal_to (outcomes[outcome]));
        assert_that (task_status, is_equal_to (statuses[status]));
        assert_that (report_status, is_equal_to (statuses[status]));
        assert_that (finalizer_calls, is_equal_to (0));
        assert_that (ends, is_equal_to (0));
        assert_that (global_current_report, is_equal_to (0));
        assert_that (current_scanner_task, is_equal_to (0));
      }
}

Ensure (manage_scan_cluster_openvasd,
        setup_cancellation_and_failure_preserve_outcomes)
{
  const scan_cluster_readiness_result_t results[] = {
    SCAN_CLUSTER_READINESS_CANCELED, SCAN_CLUSTER_READINESS_FAILED,
    SCAN_CLUSTER_READINESS_TIMED_OUT, SCAN_CLUSTER_READINESS_ERROR};
  for (size_t i = 0; i < G_N_ELEMENTS (results); i++)
    for (int queued = 0; queued <= 1; queued++)
      {
        task_status = report_status = TASK_STATUS_REQUESTED;
        setup_result = results[i];
        instance_finishes = error_results = sleeps = 0;
        handler_owned = TRUE;
        scan_lifecycle_result_t rc = handle_scan_cluster_openvasd_scan_start (
          TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery);
        gboolean canceled = setup_result == SCAN_CLUSTER_READINESS_CANCELED;
        assert_that (rc, is_equal_to (canceled ? SCAN_LIFECYCLE_STOPPED
                                               : SCAN_LIFECYCLE_START_FAILED));
        assert_that (task_status,
                     is_equal_to (canceled ? TASK_STATUS_STOPPED
                                           : TASK_STATUS_INTERRUPTED));
        assert_that (report_status, is_equal_to (task_status));
        assert_that (error_results, is_equal_to (!canceled));
        assert_that (sleeps, is_equal_to (0));
        assert_that (instance_finishes, is_equal_to (!queued));
      }
}

Ensure (manage_scan_cluster_openvasd,
        stop_during_cleanup_prevents_synchronous_processing)
{
  task_status = report_status = TASK_STATUS_RUNNING;
  stop_during_cleanup = TRUE;
  assert_that (handle_scan_cluster_openvasd_scan_end (
                 TEST_TASK, SCAN_LIFECYCLE_FINISHED, FALSE),
               is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (finalizer_calls, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (instance_finishes, is_equal_to (1));
}

Ensure (manage_scan_cluster_openvasd,
        ownership_failure_only_interrupts_an_unclaimed_start)
{
  own_after_setup = FALSE;
  setup_result = SCAN_CLUSTER_READINESS_ERROR;
  for (int other_owner = 0; other_owner <= 1; other_owner++)
    {
      existing_operation = other_owner;
      task_status = report_status = TASK_STATUS_REQUESTED;
      error_results = 0;
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                   is_equal_to (other_owner ? SCAN_LIFECYCLE_INVALID_CONTEXT
                                            : SCAN_LIFECYCLE_START_FAILED));
      assert_that (task_status,
                   is_equal_to (other_owner ? TASK_STATUS_REQUESTED
                                            : TASK_STATUS_INTERRUPTED));
      assert_that (error_results, is_equal_to (!other_owner));
    }
}

Ensure (manage_scan_cluster_openvasd,
        stop_before_operation_is_not_a_setup_error)
{
  own_after_setup = FALSE;
  stop_before_operation = TRUE;
  setup_result = SCAN_CLUSTER_READINESS_ABORTED;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (error_results, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd,
        completed_report_reaches_processing_and_operation_finish)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (report_ended, is_true);
  assert_that (task_running_report (TEST_TASK), is_equal_to (0));
  assert_that (handle_scan_cluster_openvasd_scan_end (
                 TEST_TASK, SCAN_LIFECYCLE_FINISHED, discovery),
               is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (finalizer_calls, is_equal_to (1));
  assert_that (instance_finishes, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_DONE));
  assert_that (report_status, is_equal_to (TASK_STATUS_DONE));
}

static void
reset_dummy_connection_check (void)
{
  reset_deletion_case (TASK_STATUS_REQUESTED, SCANNER_TYPE_SCAN_CLUSTER_OPENVASD);
  handler_owned = own_after_setup = TRUE;
  instance_finishes = instance_cleanups = error_results = 0;
  probe_connections = probe_frees = preferences_calls = preferences_result = 0;
  preference_frees = 0;
  probe_connection_fails = preferences_nonempty = FALSE;
  change_during_setup = change_during_preferences = FALSE;
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_check_accepts_empty_and_nonempty_preferences)
{
  for (int queued = 0; queued <= 1; queued++)
    for (int nonempty = 0; nonempty <= 1; nonempty++)
      {
        reset_dummy_connection_check ();
        preferences_nonempty = nonempty;
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_STARTED));
        assert_that (preferences_calls, is_equal_to (1));
        assert_that (probe_connections, is_equal_to (1));
        assert_that (probe_frees, is_equal_to (1));
        assert_that (preference_frees, is_equal_to (nonempty));
        assert_that (handler_owned, is_true);
        assert_that (instance_finishes, is_equal_to (0));
        assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
        assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
      }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_failure_interrupts_start)
{
  for (int queued = 0; queued <= 1; queued++)
    {
      reset_dummy_connection_check ();
      probe_connection_fails = TRUE;
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
      assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
      assert_that (report_status, is_equal_to (TASK_STATUS_INTERRUPTED));
      assert_that (preferences_calls, is_equal_to (0));
      assert_that (error_results, is_equal_to (1));
      assert_that (last_error, contains_string ("Could not connect"));
      assert_that (instance_finishes, is_equal_to (!queued));
      assert_that (sleeps, is_equal_to (0));
      assert_that (starts, is_equal_to (0));
    }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_preferences_failure_frees_partial_preferences_and_interrupts)
{
  /* Request and parsing errors are exposed through the same helper result.
   * Reject positive error results too, rather than accepting anything >= 0. */
  const int failures[] = {-1, 1};
  for (int queued = 0; queued <= 1; queued++)
    for (size_t i = 0; i < G_N_ELEMENTS (failures); i++)
      {
        reset_dummy_connection_check ();
        preferences_result = failures[i];
        preferences_nonempty = TRUE;
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_START_FAILED));
        assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
        assert_that (report_status, is_equal_to (TASK_STATUS_INTERRUPTED));
        assert_that (preferences_calls, is_equal_to (1));
        assert_that (probe_frees, is_equal_to (1));
        assert_that (preference_frees, is_equal_to (1));
        assert_that (error_results, is_equal_to (1));
        assert_that (last_error, contains_string ("retrieve scan preferences"));
        assert_that (instance_finishes, is_equal_to (!queued));
        assert_that (sleeps, is_equal_to (0));
        assert_that (starts, is_equal_to (0));
      }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_check_honors_stop_before_request)
{
  for (int queued = 0; queued <= 1; queued++)
    {
      reset_dummy_connection_check ();
      change_during_setup = TRUE;
      status_during_probe = TASK_STATUS_STOP_REQUESTED;
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_STOPPED));
      assert_that (preferences_calls, is_equal_to (0));
      assert_that (probe_connections, is_equal_to (0));
      assert_that (error_results, is_equal_to (0));
      assert_that (instance_finishes, is_equal_to (!queued));
    }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_check_honors_stop_during_failed_request)
{
  for (int queued = 0; queued <= 1; queued++)
    {
      reset_dummy_connection_check ();
      change_during_preferences = TRUE;
      status_during_probe = TASK_STATUS_STOP_REQUESTED;
      preferences_result = -1;
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_STOPPED));
      assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
      assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
      assert_that (probe_frees, is_equal_to (1));
      assert_that (error_results, is_equal_to (0));
      assert_that (instance_finishes, is_equal_to (!queued));
      assert_that (sleeps, is_equal_to (0));
    }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_check_honors_deletion_during_failed_request)
{
  const task_status_t statuses[] = {
    TASK_STATUS_DELETE_REQUESTED, TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED, TASK_STATUS_DELETE_ULTIMATE_WAITING};
  for (int queued = 0; queued <= 1; queued++)
    for (size_t i = 0; i < G_N_ELEMENTS (statuses); i++)
      {
        reset_dummy_connection_check ();
        change_during_preferences = TRUE;
        status_during_probe = statuses[i];
        preferences_result = -1;
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_DELETED));
        assert_that (probe_frees, is_equal_to (1));
        assert_that (delete_calls, is_equal_to (1));
        gboolean ultimate = i >= 2;
        assert_that (deleted_ultimate, is_equal_to (ultimate));
        assert_that (task_missing, is_equal_to (ultimate));
        assert_that (report_missing, is_equal_to (ultimate));
        assert_that (hidden, is_equal_to (ultimate ? 0 : 2));
        assert_that (error_results, is_equal_to (0));
        assert_that (sleeps, is_equal_to (0));
      }
}

Ensure (manage_scan_cluster_openvasd,
        dummy_connection_check_honors_deletion_before_request)
{
  const task_status_t statuses[] = {TASK_STATUS_DELETE_REQUESTED,
                                     TASK_STATUS_DELETE_ULTIMATE_REQUESTED};
  for (int queued = 0; queued <= 1; queued++)
    for (size_t i = 0; i < G_N_ELEMENTS (statuses); i++)
      {
        reset_dummy_connection_check ();
        change_during_setup = TRUE;
        status_during_probe = statuses[i];
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_DELETED));
        assert_that (probe_connections, is_equal_to (0));
        assert_that (preferences_calls, is_equal_to (0));
        assert_that (delete_calls, is_equal_to (1));
        assert_that (error_results, is_equal_to (0));
      }
}

Ensure (manage_scan_cluster_openvasd, deletion_requester_leaves_instance_cleanup_to_owner)
{
  task_status = report_status = TASK_STATUS_DELETE_ULTIMATE_REQUESTED;
  handler_owned = FALSE;
  assert_that (handle_pending_openvasd_task_deletion (TEST_TASK, TEST_REPORT),
               is_equal_to (SCAN_LIFECYCLE_DELETED));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (remote_stops, is_equal_to (0));
  assert_that (delete_calls, is_equal_to (1));
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         completed_report_reaches_processing_and_operation_finish);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_before_operation_is_not_a_setup_error);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         ownership_failure_only_interrupts_an_unclaimed_start);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_during_cleanup_prevents_synchronous_processing);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         setup_cancellation_and_failure_preserve_outcomes);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_check_accepts_empty_and_nonempty_preferences);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_failure_interrupts_start);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_preferences_failure_frees_partial_preferences_and_interrupts);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_check_honors_stop_before_request);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_check_honors_stop_during_failed_request);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_check_honors_deletion_during_failed_request);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         dummy_connection_check_honors_deletion_before_request);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         deletion_requester_leaves_instance_cleanup_to_owner);
  TestReporter *reporter = create_text_reporter ();
  int result;

  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         completed_scan_leaves_status_for_processing);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         queue_handover_keeps_progress);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_during_start_prevents_handover);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_during_scan_keeps_partial_progress);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         queued_stop_is_handled_before_sleep);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_entry_point_requests_local_stop);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         deletion_during_start_is_completed);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         queue_and_fork_paths_complete_all_deletion_states);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         direct_handlers_quiesce_then_delete_without_recreating_rows);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         quiescing_failure_does_not_block_task_deletion);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         absent_remote_scan_does_not_block_task_deletion);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         failed_deletion_preserves_pending_request);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         deletion_lock_failure_does_not_change_scan);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         deletion_rejects_another_tasks_report);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         deletion_completes_when_report_is_missing);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         missing_or_replaced_report_is_not_updated);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         terminal_status_is_preserved);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         sleep_error_interrupts_active_scan);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         successful_end_uses_openvasd_processing);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         unsuccessful_end_preserves_outcome_and_code);
  result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
