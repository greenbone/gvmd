/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_scan_cluster_openvasd.c"

#include <cgreen/cgreen.h>
#include <string.h>

#define TEST_TASK 42
#define TEST_REPORT 84
#define TEST_SCAN_ID "scan-id"

static task_status_t task_status, report_status, status_during_sleep;
static report_t running_report;
static gboolean discovery;
static int progress, sleeps, change_at_sleep, sleep_error, report_missing;
static int task_missing;
static int starts, ends, modifications, queue_length, cleared_end_time;
static int finalizer_calls;
static GArray *progress_updates;

Describe (manage_scan_cluster_openvasd);
BeforeEach (manage_scan_cluster_openvasd)
{
  task_status = report_status = TASK_STATUS_REQUESTED;
  status_during_sleep = TASK_STATUS_STOP_REQUESTED;
  running_report = global_current_report = TEST_REPORT;
  current_scanner_task = TEST_TASK;
  discovery = TRUE;
  progress = -1;
  sleeps = change_at_sleep = sleep_error = report_missing = 0;
  task_missing = 0;
  starts = ends = modifications = queue_length = cleared_end_time = 0;
  finalizer_calls = 0;
  progress_updates = g_array_new (FALSE, FALSE, sizeof (int));
}
AfterEach (manage_scan_cluster_openvasd)
{
  g_array_free (progress_updates, TRUE);
  global_current_report = 0;
  current_scanner_task = 0;
}

int
__wrap_handle_openvasd_scan_end (task_t task, int rc, gboolean discovery_scan)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (rc, is_equal_to (0));
  assert_that (discovery_scan, is_equal_to (discovery));
  assert_that (global_current_report, is_equal_to (TEST_REPORT));
  finalizer_calls++;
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
  return running_report;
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
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (progress, is_equal_to (0));
  assert_that (discovery, is_false);
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (0));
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
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, TRUE, &discovery),
               is_equal_to (0));
  assert_that (discovery, is_false);
  for (int step = 1; step <= 4; step++)
    {
      assert_that (
        handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                           TEST_SCAN_ID, 1),
        is_equal_to (step == 4 ? 0 : 2));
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
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (-2));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (starts, is_equal_to (0));
  assert_that (ends, is_equal_to (2));
}

Ensure (manage_scan_cluster_openvasd, stop_during_scan_keeps_partial_progress)
{
  change_at_sleep = 3;
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (0));
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (-2));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress, is_equal_to (25));
  assert_that (sleeps, is_equal_to (3));
}

Ensure (manage_scan_cluster_openvasd, queued_stop_is_handled_before_sleep)
{
  task_status = report_status = TASK_STATUS_STOP_REQUESTED;
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 1),
               is_equal_to (-2));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, stop_entry_point_requests_local_stop)
{
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (0));
  assert_that (stop_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT),
               is_equal_to (1));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (-2));
  assert_that (task_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (report_status, is_equal_to (TASK_STATUS_STOPPED));
  assert_that (progress, is_equal_to (0));
  assert_that (sleeps, is_equal_to (1));
  assert_that (stop_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT),
               is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, deletion_during_wait_is_preserved)
{
  change_at_sleep = 1;
  status_during_sleep = TASK_STATUS_DELETE_ULTIMATE_WAITING;
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (-2));
  assert_that (task_status, is_equal_to (TASK_STATUS_DELETE_ULTIMATE_WAITING));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (ends, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, missing_or_replaced_report_is_not_updated)
{
  report_missing = 1;
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (-3));
  report_missing = 0;
  task_missing = 1;
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (-3));
  task_missing = 0;
  running_report = TEST_REPORT + 1;
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (-3));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, terminal_status_is_preserved)
{
  task_status = report_status = TASK_STATUS_DONE;
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (0));
  task_status = report_status = TASK_STATUS_STOPPED;
  assert_that (handle_scan_cluster_openvasd_scan (TEST_TASK, TEST_REPORT,
                                                  TEST_SCAN_ID, 0),
               is_equal_to (-2));
  assert_that (progress_updates->len, is_equal_to (0));
  assert_that (sleeps, is_equal_to (0));
}

Ensure (manage_scan_cluster_openvasd, sleep_error_interrupts_active_scan)
{
  sleep_error = -1;
  assert_that (handle_scan_cluster_openvasd_scan_start (TEST_TASK, 77, TEST_SCAN_ID,
                                                        0, FALSE, &discovery),
               is_equal_to (-3));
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
      assert_that (handle_scan_cluster_openvasd_scan_end (TEST_TASK, 0, discovery),
                   is_equal_to (0));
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
  const int outcomes[] = {-1, -2, -3, -4};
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

int
main (void)
{
  TestSuite *suite = create_test_suite ();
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
                         deletion_during_wait_is_preserved);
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
