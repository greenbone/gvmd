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

scan_lifecycle_result_t
__real_handle_openvasd_scan (task_t, report_t, const char *, time_t);

static task_status_t task_status, report_status;
static report_t latest_report;
static gboolean report_ended;
static gboolean discovery;
static int progress, report_missing;
static int task_missing;
static int ends;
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
static gchar *last_error;
static gboolean scan_requested, handed_over, handover_fails,
  submission_guard_fails;
static gboolean change_before_create, change_before_start, change_after_submit;
static gboolean change_during_poll;
static task_status_t changed_status;
static scan_lifecycle_result_t submit_result, activation_result, poll_result;
static int submissions, activation_calls, poll_calls, remote_quiesces;
static int quiesce_result, results_ingested;
static time_t passed_yield_time;
static GString *request_order;

static gint64 vt_now, vt_request_duration;
static int vt_timeout, vt_interval, vt_requests, vt_pending_requests, vt_sleeps;
static long vt_code, vt_request_timeout_ms;
static int vt_stream_resets;
static const char *vt_body, *vt_version;
static gboolean vt_connect_fails, vt_timeout_option_fails, vt_sleep_fails;
static task_status_t vt_status_after_request, vt_status_during_sleep;

static void
reset_vt_feed_case (void)
{
  vt_now = vt_request_duration = 0;
  vt_timeout = 5;
  vt_interval = 2;
  vt_requests = vt_pending_requests = vt_sleeps = vt_stream_resets = 0;
  vt_code = 200;
  vt_body = "[\"1.3.6.1.4.1.25623.1.0.100001\"]";
  vt_version = "202612180001";
  vt_connect_fails = vt_timeout_option_fails = vt_sleep_fails = FALSE;
  vt_status_after_request = vt_status_during_sleep = TASK_STATUS_REQUESTED;
}

int
__wrap_get_vt_feed_timeout (void)
{
  return vt_timeout;
}

int
__wrap_get_vt_feed_poll_interval (void)
{
  return vt_interval;
}

gint64
__wrap_g_get_monotonic_time (void)
{
  return vt_now;
}

int
__wrap_gvm_usleep (unsigned int duration)
{
  assert_that (transaction_open, is_false);
  assert_that (duration <= G_TIME_SPAN_SECOND, is_true);
  vt_now += duration;
  vt_sleeps++;
  task_status = report_status = vt_status_during_sleep;
  return vt_sleep_fails;
}

http_scanner_error_t
__wrap_http_scanner_connector_builder (http_scanner_connector_t connector,
                                       http_scanner_conn_opt_t option,
                                       const void *value)
{
  assert_that (connector, is_not_null);
  assert_that (option, is_equal_to (HTTP_SCANNER_REQUEST_TIMEOUT_MS));
  vt_request_timeout_ms = *(const long *) value;
  assert_that (vt_request_timeout_ms > 0, is_true);
  assert_that (vt_request_timeout_ms * 1000
                 <= (gint64) vt_timeout * G_TIME_SPAN_SECOND - vt_now,
               is_true);
  return vt_timeout_option_fails ? HTTP_SCANNER_INVALID_OPT : HTTP_SCANNER_OK;
}

void
__wrap_http_scanner_reset_stream (http_scanner_connector_t connector)
{
  assert_that (connector, is_not_null);
  assert_that (vt_stream_resets, is_equal_to (vt_requests - 1));
  vt_stream_resets++;
}

http_scanner_resp_t
__wrap_http_scanner_send_request (http_scanner_connector_t connector,
                                  http_scanner_method_t method,
                                  const gchar *path, const gchar *data,
                                  const gchar *header)
{
  assert_that (connector, is_not_null);
  assert_that (method, is_equal_to (HTTP_SCANNER_GET));
  assert_that (path, is_equal_to_string ("/vts"));
  assert_that (data, is_null);
  assert_that (header, is_equal_to_string ("feed-version"));
  assert_that (transaction_open, is_false);
  assert_that (handler_owned, is_true);
  assert_that (scan_requested, is_false);
  assert_that (submissions, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (vt_stream_resets, is_equal_to (vt_requests));
  vt_requests++;
  vt_now += MIN (vt_request_duration, (gint64) vt_request_timeout_ms * 1000);
  task_status = report_status = vt_status_after_request;
  if (vt_code == 0)
    return NULL;

  http_scanner_resp_t response = g_malloc0 (sizeof (*response));
  response->code = vt_pending_requests-- > 0 ? 503 : vt_code;
  response->body = g_strdup (vt_body);
  response->header = g_strdup (vt_version);
  return response;
}

int __real_quiesce_openvasd_scan (task_t, report_t, gboolean);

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
  assert_that (submissions, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  if (handover_fails)
    return FALSE;
  handed_over = TRUE;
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
  assert_that (scan_requested, is_false);
  g_string_append (request_order, "instance;");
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
  assert_that (scan_requested, is_false);
  handler_owned = FALSE;
  instance_finishes++;
}

Describe (manage_scan_cluster_openvasd);
BeforeEach (manage_scan_cluster_openvasd)
{
  reset_vt_feed_case ();
  task_status = report_status = TASK_STATUS_REQUESTED;
  latest_report = global_current_report = TEST_REPORT;
  report_ended = FALSE;
  current_scanner_task = TEST_TASK;
  discovery = TRUE;
  progress = -1;
  report_missing = 0;
  task_missing = 0;
  ends = 0;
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
  last_error = NULL;
  scan_requested = handed_over = handover_fails = submission_guard_fails =
    FALSE;
  change_before_create = change_before_start = change_after_submit = FALSE;
  change_during_poll = FALSE;
  changed_status = TASK_STATUS_STOP_REQUESTED;
  submit_result = SCAN_LIFECYCLE_STARTED;
  activation_result = poll_result = SCAN_LIFECYCLE_ACTIVE;
  submissions = activation_calls = poll_calls = remote_quiesces = 0;
  quiesce_result = results_ingested = 0;
  passed_yield_time = 0;
  request_order = g_string_new (NULL);
}
AfterEach (manage_scan_cluster_openvasd)
{
  g_free (last_error);
  g_string_free (request_order, TRUE);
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
  assert_that (deletion_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
                 || deletion_scanner_type == SCANNER_TYPE_OPENVASD
                 || deletion_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR,
               is_true);
  assert_that (scanner, is_equal_to (12));
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (transaction_open, is_false);
  return vt_connect_fails ? NULL : (http_scanner_connector_t) g_malloc0 (1);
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
  g_free (connector);
  return HTTP_SCANNER_OK;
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
  if (deletion_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
      && handler_owned)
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
__wrap_set_task_end_time_epoch (task_t task, time_t timestamp)
{
  (void) timestamp;
  assert_that (task, is_equal_to (TEST_TASK));
  ends++;
}

void
__wrap_set_scan_end_time_epoch (report_t report, time_t timestamp)
{
  (void) timestamp;
  report_ended = TRUE;
  assert_that (report, is_equal_to (TEST_REPORT));
  ends++;
}

gboolean
__wrap_scan_cluster_handler_begin_submission (void)
{
  assert_that (handler_owned, is_true);
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (transaction_open, is_false);
  if (submission_guard_fails)
    return FALSE;
  scan_requested = TRUE;
  return TRUE;
}

gboolean
__wrap_scan_cluster_handler_scan_requested (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  return handler_owned && scan_requested;
}

void
__wrap_scan_cluster_handler_scan_quiesced (void)
{
  scan_requested = FALSE;
}

scan_lifecycle_result_t
__wrap_submit_openvasd_scan (task_t task, target_t target, const char *scan_id,
                             int from, char **error, gboolean *discovery_out,
                             openvasd_scan_lifecycle_check_t lifecycle_check)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (target, is_equal_to (77));
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (from, is_equal_to (0));
  assert_that (transaction_open, is_false);
  if (change_before_create)
    task_status = report_status = changed_status;
  scan_lifecycle_result_t rc = lifecycle_check (task, TEST_REPORT);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;
  assert_that (scan_requested, is_true);
  submissions++;
  g_string_append (request_order, "create;");
  if (change_before_start)
    task_status = report_status = changed_status;
  rc = lifecycle_check (task, TEST_REPORT);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;
  g_string_append (request_order, "start;");
  *discovery_out = TRUE;
  if (submit_result != SCAN_LIFECYCLE_STARTED)
    *error = g_strdup ("Scanner scan start failed.");
  if (change_after_submit)
    task_status = report_status = changed_status;
  return submit_result;
}

scan_lifecycle_result_t
__wrap_wait_for_openvasd_scan_activation (task_t task, report_t report,
                                          const char *scan_id)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (transaction_open, is_false);
  assert_that (handed_over, is_true);
  activation_calls++;
  if (activation_result == SCAN_LIFECYCLE_ACTIVE)
    task_status = report_status = TASK_STATUS_QUEUED;
  if (activation_result == SCAN_LIFECYCLE_FINISHED)
    {
      results_ingested++;
      report_ended = TRUE;
    }
  return activation_result;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan (task_t task, report_t report, const char *scan_id,
                             time_t yield_time)
{
  if (deletion_scanner_type != SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    return __real_handle_openvasd_scan (task, report, scan_id, yield_time);
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (scan_id, is_equal_to_string (TEST_SCAN_ID));
  assert_that (transaction_open, is_false);
  poll_calls++;
  passed_yield_time = yield_time;
  if (poll_result == SCAN_LIFECYCLE_ACTIVE)
    {
      task_status = report_status = TASK_STATUS_RUNNING;
      progress = 73;
    }
  if (poll_result == SCAN_LIFECYCLE_FINISHED)
    {
      progress = 100;
      report_ended = TRUE;
      results_ingested++;
      g_string_append (request_order, "results;");
    }
  if (poll_result == SCAN_LIFECYCLE_POLL_FAILED
      || poll_result == SCAN_LIFECYCLE_INTERRUPTED)
    error_results++;
  if (change_during_poll)
    task_status = report_status = changed_status;
  return poll_result;
}

int
__wrap_quiesce_openvasd_scan (task_t task, report_t report,
                              gboolean request_stop)
{
  if (deletion_scanner_type != SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    return __real_quiesce_openvasd_scan (task, report, request_stop);
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (request_stop, is_false);
  assert_that (transaction_open, is_false);
  assert_that (scan_requested, is_true);
  remote_quiesces++;
  g_string_append (request_order, "scanner;");
  return quiesce_result;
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
  ends = 0;
  delete_calls = deletion_begins = deletion_commits = deletion_rollbacks = 0;
  lock_calls = remote_stops = 0;
  progress = -1;
  g_ptr_array_set_size (deletion_locks, 0);
}

Ensure (manage_scan_cluster_openvasd,
        direct_handlers_quiesce_then_delete_without_recreating_rows)
{
  const task_status_t statuses[] = {
    TASK_STATUS_DELETE_REQUESTED,
    TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED,
    TASK_STATUS_DELETE_ULTIMATE_WAITING,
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

Ensure (manage_scan_cluster_openvasd,
        quiescing_failure_does_not_block_task_deletion)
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

Ensure (manage_scan_cluster_openvasd,
        absent_remote_scan_does_not_block_task_deletion)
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
  assert_that (task_status,
               is_equal_to (TASK_STATUS_DELETE_ULTIMATE_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (task_missing, is_equal_to (0));
  assert_that (report_missing, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd,
        deletion_lock_failure_does_not_change_scan)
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

Ensure (manage_scan_cluster_openvasd,
        deletion_requester_leaves_instance_cleanup_to_owner)
{
  task_status = report_status = TASK_STATUS_DELETE_ULTIMATE_REQUESTED;
  handler_owned = FALSE;
  assert_that (handle_pending_openvasd_task_deletion (TEST_TASK, TEST_REPORT),
               is_equal_to (SCAN_LIFECYCLE_DELETED));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (remote_stops, is_equal_to (0));
  assert_that (delete_calls, is_equal_to (1));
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
}

Ensure (manage_scan_cluster_openvasd,
        unsuccessful_end_preserves_outcome_and_code)
{
  const task_status_t statuses[] = {
    TASK_STATUS_STOPPED,
    TASK_STATUS_INTERRUPTED,
    TASK_STATUS_DELETE_REQUESTED,
    TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED,
    TASK_STATUS_DELETE_ULTIMATE_WAITING,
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
        assert_that (handle_scan_cluster_openvasd_scan_end (
                       TEST_TASK, outcomes[outcome], FALSE),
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
        instance_finishes = error_results = 0;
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

        assert_that (instance_finishes, is_equal_to (!queued));
      }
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

static void
reset_real_scan_case (void)
{
  reset_vt_feed_case ();
  reset_deletion_case (TASK_STATUS_REQUESTED,
                       SCANNER_TYPE_SCAN_CLUSTER_OPENVASD);
  handler_owned = own_after_setup = TRUE;
  instance_finishes = instance_cleanups = error_results = 0;
  scan_requested = handed_over = handover_fails = submission_guard_fails =
    FALSE;
  change_before_create = change_before_start = change_after_submit = FALSE;
  change_during_poll = FALSE;
  submissions = activation_calls = poll_calls = remote_quiesces = 0;
  quiesce_result = results_ingested = 0;
  submit_result = SCAN_LIFECYCLE_STARTED;
  activation_result = poll_result = SCAN_LIFECYCLE_ACTIVE;
  g_string_truncate (request_order, 0);
}

static void
prepare_submitted_scan (void)
{
  task_status = report_status = TASK_STATUS_RUNNING;
  handed_over = scan_requested = TRUE;
}

Ensure (manage_scan_cluster_openvasd,
        real_submission_preserves_requested_until_scanner_status)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (request_order->str, is_equal_to_string ("create;start;"));
  assert_that (handed_over, is_true);
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (discovery, is_true);
  assert_that (activation_calls, is_equal_to (0));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (progress, is_equal_to (-1));
}

Ensure (manage_scan_cluster_openvasd,
        queued_activation_uses_shared_scanner_status)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, TRUE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_ACTIVE));
  assert_that (activation_calls, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_QUEUED));
  assert_that (report_status, is_equal_to (TASK_STATUS_QUEUED));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (handed_over, is_true);
}

Ensure (manage_scan_cluster_openvasd,
        completion_during_activation_preserves_results_and_processing)
{
  activation_result = SCAN_LIFECYCLE_FINISHED;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, TRUE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (results_ingested, is_equal_to (1));
  assert_that (instance_cleanups, is_equal_to (1));
  assert_that (remote_quiesces, is_equal_to (0));
  assert_that (handle_scan_cluster_openvasd_scan_end (
                 TEST_TASK, SCAN_LIFECYCLE_FINISHED, discovery),
               is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (finalizer_calls, is_equal_to (1));
  assert_that (instance_finishes, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_DONE));
}

Ensure (manage_scan_cluster_openvasd,
        failed_submission_and_handover_quiesce_before_cancel)
{
  for (int queued = 0; queued <= 1; queued++)
    for (int handover_failure = 0; handover_failure <= 1; handover_failure++)
      {
        reset_real_scan_case ();
        handover_fails = handover_failure;
        submit_result = handover_failure ? SCAN_LIFECYCLE_STARTED
                                         : SCAN_LIFECYCLE_START_FAILED;
        quiesce_result = -1;
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_START_FAILED));
        assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
        assert_that (report_status, is_equal_to (TASK_STATUS_INTERRUPTED));
        assert_that (error_results, is_equal_to (1));
        assert_that (request_order->str,
                     is_equal_to_string ("create;start;scanner;instance;"));
        assert_that (remote_quiesces, is_equal_to (1));
        assert_that (instance_finishes, is_equal_to (!queued));
      }
}

Ensure (manage_scan_cluster_openvasd,
        lifecycle_requests_before_and_during_submission_take_priority)
{
  const task_status_t statuses[] = {TASK_STATUS_STOP_REQUESTED,
                                    TASK_STATUS_DELETE_REQUESTED,
                                    TASK_STATUS_DELETE_ULTIMATE_REQUESTED};
  for (int queued = 0; queued <= 1; queued++)
    for (int phase = 0; phase < 3; phase++)
      for (size_t i = 0; i < G_N_ELEMENTS (statuses); i++)
        {
          reset_real_scan_case ();
          changed_status = statuses[i];
          change_before_create = phase == 0;
          change_before_start = phase == 1;
          change_after_submit = phase == 2;
          assert_that (handle_scan_cluster_openvasd_scan_start (
                         TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                       is_equal_to (i == 0 ? SCAN_LIFECYCLE_STOPPED
                                           : SCAN_LIFECYCLE_DELETED));
          assert_that (submissions, is_equal_to (phase != 0));
          assert_that (remote_quiesces, is_equal_to (phase != 0));
          assert_that (error_results, is_equal_to (0));
          assert_that (handed_over, is_false);
          if (phase != 2)
            assert_that (strstr (request_order->str, "start;"), is_null);
          if (i)
            assert_that (delete_calls, is_equal_to (1));
        }
}

Ensure (manage_scan_cluster_openvasd,
        polling_delegates_results_progress_and_queue_slice)
{
  prepare_submitted_scan ();
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 123),
               is_equal_to (SCAN_LIFECYCLE_ACTIVE));
  assert_that (poll_calls, is_equal_to (1));
  assert_that (passed_yield_time, is_equal_to (123));
  assert_that (progress, is_equal_to (73));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (submissions, is_equal_to (0));
  poll_result = SCAN_LIFECYCLE_RETRY;
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 123),
               is_equal_to (SCAN_LIFECYCLE_ACTIVE));
  assert_that (instance_cleanups, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd,
        real_completion_ingests_before_cancel_and_processes_once)
{
  prepare_submitted_scan ();
  poll_result = SCAN_LIFECYCLE_FINISHED;
  assert_that (
    handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT, TEST_SCAN_ID, 0),
    is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (request_order->str, is_equal_to_string ("results;instance;"));
  assert_that (progress, is_equal_to (100));
  assert_that (report_ended, is_true);
  assert_that (remote_quiesces, is_equal_to (0));
  assert_that (handle_scan_cluster_openvasd_scan_end (
                 TEST_TASK, SCAN_LIFECYCLE_FINISHED, TRUE),
               is_equal_to (SCAN_LIFECYCLE_FINISHED));
  assert_that (finalizer_calls, is_equal_to (1));
  assert_that (instance_finishes, is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_DONE));
}

Ensure (manage_scan_cluster_openvasd,
        polling_failures_keep_shared_error_results_and_finalize)
{
  const scan_lifecycle_result_t results[] = {
    SCAN_LIFECYCLE_POLL_FAILED, SCAN_LIFECYCLE_INTERRUPTED,
    SCAN_LIFECYCLE_STOPPED, SCAN_LIFECYCLE_LOCAL_STOP};
  for (size_t i = 0; i < G_N_ELEMENTS (results); i++)
    {
      reset_real_scan_case ();
      prepare_submitted_scan ();
      poll_result = results[i];
      quiesce_result = -1;
      scan_lifecycle_result_t expected =
        i >= 2 ? SCAN_LIFECYCLE_STOPPED : results[i];
      assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                      TEST_SCAN_ID, 0),
                   is_equal_to (expected));
      assert_that (task_status, is_equal_to (i >= 2 ? TASK_STATUS_STOPPED
                                                    : TASK_STATUS_INTERRUPTED));
      assert_that (error_results, is_equal_to (i < 2));
      assert_that (remote_quiesces, is_equal_to (1));
      assert_that (instance_cleanups, is_equal_to (1));
      assert_that (
        handle_scan_cluster_openvasd_scan_end (TEST_TASK, expected, FALSE),
        is_equal_to (expected));
      assert_that (instance_finishes, is_equal_to (1));
    }
}

Ensure (manage_scan_cluster_openvasd,
        pending_requests_after_polling_precede_instance_cancel)
{
  for (int deleting = 0; deleting <= 1; deleting++)
    {
      reset_real_scan_case ();
      prepare_submitted_scan ();
      change_during_poll = TRUE;
      changed_status = deleting ? TASK_STATUS_DELETE_ULTIMATE_REQUESTED
                                : TASK_STATUS_STOP_REQUESTED;
      assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                      TEST_SCAN_ID, 10),
                   is_equal_to (deleting ? SCAN_LIFECYCLE_DELETED
                                         : SCAN_LIFECYCLE_STOPPED));
      assert_that (request_order->str,
                   is_equal_to_string ("scanner;instance;"));
      assert_that (remote_quiesces, is_equal_to (1));
      assert_that (error_results, is_equal_to (0));
    }
}

Ensure (manage_scan_cluster_openvasd,
        stop_requester_defers_remote_work_to_owner)
{
  prepare_submitted_scan ();
  handler_owned = FALSE;
  assert_that (stop_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT),
               is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (handle_scan_cluster_openvasd_scan_end (
                 TEST_TASK, SCAN_LIFECYCLE_STOPPED, FALSE),
               is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (remote_quiesces, is_equal_to (0));
  assert_that (instance_cleanups, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
}

Ensure (manage_scan_cluster_openvasd,
        owning_end_callback_honors_late_stop_and_deletion)
{
  for (int deleting = 0; deleting <= 1; deleting++)
    {
      reset_real_scan_case ();
      prepare_submitted_scan ();
      task_status = report_status = deleting
                                      ? TASK_STATUS_DELETE_ULTIMATE_REQUESTED
                                      : TASK_STATUS_STOP_REQUESTED;
      assert_that (handle_scan_cluster_openvasd_scan_end (
                     TEST_TASK, SCAN_LIFECYCLE_STOPPED, FALSE),
                   is_equal_to (deleting ? SCAN_LIFECYCLE_DELETED
                                         : SCAN_LIFECYCLE_STOPPED));
      assert_that (remote_quiesces, is_equal_to (1));
      assert_that (instance_finishes, is_equal_to (1));
      assert_that (error_results, is_equal_to (0));
      if (deleting)
        assert_that (delete_calls, is_equal_to (1));
      else
        assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
    }
}

Ensure (manage_scan_cluster_openvasd,
        failed_submission_guard_reports_error_without_scanner_requests)
{
  submission_guard_fails = TRUE;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (error_results, is_equal_to (1));
  assert_that (submissions, is_equal_to (0));
  assert_that (remote_quiesces, is_equal_to (0));
  assert_that (instance_cleanups, is_equal_to (1));
  assert_that (instance_finishes, is_equal_to (1));
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_precedes_submission)
{
  vt_pending_requests = 2;
  assert_that (handle_scan_cluster_openvasd_scan_start (
                 TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (vt_requests, is_equal_to (3));
  assert_that (vt_now, is_equal_to (4 * G_TIME_SPAN_SECOND));
  assert_that (vt_request_timeout_ms, is_equal_to (1000));
  assert_that (submissions, is_equal_to (1));
  assert_that (instance_cleanups, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_bounds_requests_and_delays)
{
  const long codes[] = {200, 503, 408, 429, 500, -1, 0};
  for (guint i = 0; i < G_N_ELEMENTS (codes); i++)
    for (int stalled = 0; stalled <= 1; stalled++)
      {
        reset_real_scan_case ();
        vt_code = codes[i];
        vt_body = "[]";
        vt_interval = 10;
        vt_request_duration = stalled ? 10 * G_TIME_SPAN_SECOND : 0;
        assert_that (handle_scan_cluster_openvasd_scan_start (
                       TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                     is_equal_to (SCAN_LIFECYCLE_START_FAILED));
        assert_that (vt_now, is_equal_to (5 * G_TIME_SPAN_SECOND));
        assert_that (vt_requests, is_equal_to (1));
        assert_that (submissions, is_equal_to (0));
        assert_that (remote_quiesces, is_equal_to (0));
        assert_that (instance_cleanups, is_equal_to (1));
        assert_that (instance_finishes, is_equal_to (1));
        assert_that (task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
        assert_that (error_results, is_equal_to (1));
        assert_that (strstr (last_error, "Timed out"), is_not_null);
      }
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_rejects_bad_responses)
{
  const char *bodies[] = {
    NULL, "", "{", "{}", "[42]", "[\"\"]", "[\"oid\"] trailing"};
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      reset_real_scan_case ();
      vt_body = bodies[i];
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
      assert_that (vt_requests, is_equal_to (1));
      assert_that (submissions, is_equal_to (0));
      assert_that (instance_cleanups, is_equal_to (1));
      assert_that (strstr (last_error, "Invalid VT list"), is_not_null);
    }

  const long codes[] = {201, 301, 401, 403, 404};
  for (guint i = 0; i < G_N_ELEMENTS (codes); i++)
    {
      reset_real_scan_case ();
      vt_code = codes[i];
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
      assert_that (vt_requests, is_equal_to (1));
      assert_that (submissions, is_equal_to (0));
      assert_that (instance_cleanups, is_equal_to (1));
      assert_that (strstr (last_error, "HTTP status"), is_not_null);
    }
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_requires_available_version)
{
  const char *versions[] = {NULL, "", "unavailable"};
  for (guint i = 0; i < G_N_ELEMENTS (versions); i++)
    {
      reset_real_scan_case ();
      vt_version = versions[i];
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
      assert_that (vt_requests, is_equal_to (3));
      assert_that (submissions, is_equal_to (0));
      assert_that (instance_cleanups, is_equal_to (1));
    }
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_honors_stop_and_deletion)
{
  const task_status_t statuses[] = {TASK_STATUS_STOP_REQUESTED,
                                    TASK_STATUS_DELETE_REQUESTED,
                                    TASK_STATUS_DELETE_ULTIMATE_REQUESTED};
  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    for (int during_request = 0; during_request <= 1; during_request++)
      for (int queued = 0; queued <= 1; queued++)
        {
          reset_real_scan_case ();
          vt_code = 503;
          if (during_request)
            {
              vt_status_after_request = statuses[i];
              /* Pending lifecycle requests win even over timeout/errors. */
              vt_request_duration = 10 * G_TIME_SPAN_SECOND;
              vt_code = 403;
            }
          else
            vt_status_during_sleep = statuses[i];
          assert_that (handle_scan_cluster_openvasd_scan_start (
                         TEST_TASK, 77, TEST_SCAN_ID, 0, queued, &discovery),
                       is_equal_to (i == 0 ? SCAN_LIFECYCLE_STOPPED
                                           : SCAN_LIFECYCLE_DELETED));
          assert_that (vt_requests, is_equal_to (1));
          assert_that (vt_sleeps, is_equal_to (during_request ? 0 : 1));
          assert_that (submissions, is_equal_to (0));
          assert_that (remote_quiesces, is_equal_to (0));
          assert_that (instance_cleanups, is_equal_to (1));
          assert_that (error_results, is_equal_to (0));
          assert_that (delete_calls, is_equal_to (i == 0 ? 0 : 1));
        }
}

Ensure (manage_scan_cluster_openvasd, vt_feed_wait_handles_local_failures)
{
  for (int failure = 0; failure < 5; failure++)
    {
      reset_real_scan_case ();
      vt_connect_fails = failure == 0;
      vt_timeout_option_fails = failure == 1;
      vt_sleep_fails = failure == 2;
      if (failure == 2)
        vt_code = 503;
      if (failure == 3)
        vt_timeout = 0;
      if (failure == 4)
        vt_interval = 0;
      assert_that (handle_scan_cluster_openvasd_scan_start (
                     TEST_TASK, 77, TEST_SCAN_ID, 0, FALSE, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
      assert_that (submissions, is_equal_to (0));
      assert_that (instance_cleanups, is_equal_to (1));
      assert_that (error_results, is_equal_to (1));
    }
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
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
                         deletion_requester_leaves_instance_cleanup_to_owner);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         missing_or_replaced_report_is_not_updated);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         terminal_status_is_preserved);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         unsuccessful_end_preserves_outcome_and_code);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         setup_cancellation_and_failure_preserve_outcomes);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         ownership_failure_only_interrupts_an_unclaimed_start);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_before_operation_is_not_a_setup_error);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_during_cleanup_prevents_synchronous_processing);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    real_submission_preserves_requested_until_scanner_status);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         queued_activation_uses_shared_scanner_status);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    completion_during_activation_preserves_results_and_processing);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         failed_submission_and_handover_quiesce_before_cancel);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    lifecycle_requests_before_and_during_submission_take_priority);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         polling_delegates_results_progress_and_queue_slice);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    real_completion_ingests_before_cancel_and_processes_once);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    polling_failures_keep_shared_error_results_and_finalize);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    pending_requests_after_polling_precede_instance_cancel);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         stop_requester_defers_remote_work_to_owner);

  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         owning_end_callback_honors_late_stop_and_deletion);
  add_test_with_context (
    suite, manage_scan_cluster_openvasd,
    failed_submission_guard_reports_error_without_scanner_requests);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_precedes_submission);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_bounds_requests_and_delays);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_rejects_bad_responses);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_requires_available_version);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_honors_stop_and_deletion);
  add_test_with_context (suite, manage_scan_cluster_openvasd,
                         vt_feed_wait_handles_local_failures);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
