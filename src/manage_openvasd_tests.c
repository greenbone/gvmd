/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_openvasd.c"

#include <cgreen/cgreen.h>

#define TEST_TASK 42
#define TEST_REPORT 84

static task_status_t task_status, report_status;
static scan_lifecycle_result_t deletion_result;
static int raw_progress, updates, modifications, deletes, processing, end_times;
static int begin_result, end_result, deletion_at, deletion_checks,
  resume_result;
static gboolean connection_fails;
static char connector_token;

Describe (manage_openvasd);
BeforeEach (manage_openvasd)
{
  task_status = report_status = TASK_STATUS_RUNNING;
  deletion_result = SCAN_LIFECYCLE_CONTINUE;
  raw_progress = updates = modifications = deletes = processing = end_times = 0;
  begin_result = end_result = deletion_at = deletion_checks = resume_result = 0;
  connection_fails = FALSE;
  current_scanner_task = TEST_TASK;
  global_current_report = TEST_REPORT;
}
AfterEach (manage_openvasd)
{
  current_scanner_task = global_current_report = 0;
}

scan_lifecycle_result_t
__wrap_handle_pending_openvasd_task_deletion (task_t task, report_t report)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  deletion_checks++;
  return deletion_at && deletion_checks >= deletion_at
           ? deletion_result
           : SCAN_LIFECYCLE_CONTINUE;
}

config_t
__wrap_task_config (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return 7;
}

scanner_t
__wrap_task_scanner (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return 12;
}

http_scanner_connector_t
__wrap_http_scanner_connect (scanner_t scanner, const char *scan_id)
{
  assert_that (scanner, is_equal_to (12));
  assert_that (scan_id, is_equal_to_string ("scan-id"));
  return connection_fails ? NULL : (http_scanner_connector_t) &connector_token;
}

http_scanner_error_t
__wrap_http_scanner_connector_free (http_scanner_connector_t connector)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  return 0;
}

int
__wrap_prepare_http_scanner_scan_for_resume (http_scanner_connector_t connector,
                                             char **error)
{
  (void) connector;
  if (resume_result < 0)
    *error = g_strdup ("resume failed");
  return resume_result;
}

task_status_t
__wrap_task_run_status (task_t task)
{
  assert_that (task, is_equal_to (TEST_TASK));
  return task_status;
}

int
__wrap_scan_semaphore_update_start (int openvasd, task_t task, report_t report)
{
  assert_that (openvasd, is_true);
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  return begin_result;
}

int
__wrap_scan_semaphore_update_end (int openvasd, task_t task, report_t report)
{
  assert_that (openvasd, is_true);
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  return end_result;
}

int
__wrap_update_http_scanner_scan (http_scanner_connector_t connector,
                                 task_t task, report_t report,
                                 void (*parse) (task_t, report_t, GSList *,
                                                time_t, time_t),
                                 int *retry, int *queued, int *started)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (parse == parse_http_scanner_report, is_true);
  *retry =
    -1; /* A retry may surface when the retry budget or queue slice ends. */
  *queued = *started = raw_progress == 2;
  updates++;
  return raw_progress;
}

void
__wrap_update_report_modification_time (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  modifications++;
}

http_scanner_resp_t
__wrap_http_scanner_delete_scan (http_scanner_connector_t connector)
{
  (void) connector;
  deletes++;
  return NULL;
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
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (timestamp > 0, is_true);
  end_times++;
}

void
__wrap_set_scan_end_time_epoch (report_t report, time_t timestamp)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (timestamp > 0, is_true);
  end_times++;
}

result_t
__wrap_make_osp_result (task_t task, const char *subnet, const char *host,
                        const char *port, const char *type,
                        const char *description, const char *oid,
                        const char *severity, int qod, const char *qod_type,
                        const char *hostname)
{
  (void) task;
  (void) subnet;
  (void) host;
  (void) port;
  (void) type;
  (void) oid;
  (void) severity;
  (void) qod;
  (void) qod_type;
  (void) hostname;
  assert_that (description, is_equal_to_string ("resume failed"));
  return 99;
}

void
__wrap_report_add_result (report_t report, result_t result)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (result, is_equal_to (99));
}

void
__wrap_hosts_set_identifiers (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  assert_that (task_status, is_equal_to (TASK_STATUS_PROCESSING));
  assert_that (report_status, is_equal_to (TASK_STATUS_PROCESSING));
  processing++;
}

void
__wrap_hosts_set_max_severity (report_t report, int *total, int *done)
{
  (void) report;
  (void) total;
  (void) done;
}

void
__wrap_hosts_set_details (report_t report)
{
  (void) report;
}

void
__wrap_asset_snapshots_target (report_t report, task_t task, gboolean discovery)
{
  (void) report;
  (void) task;
  (void) discovery;
}

int
__wrap_feature_enabled (feature_id_t feature)
{
  (void) feature;
  return FALSE;
}

int
__wrap_get_max_active_scan_handlers (void)
{
  return 1;
}

int
__wrap_scan_queue_length (void)
{
  return 2;
}

Ensure (manage_openvasd,
        polling_maps_http_results_without_changing_shared_updater)
{
  const struct
  {
    int raw;
    scan_lifecycle_result_t outcome;
  } cases[] = {
    {0, SCAN_LIFECYCLE_FINISHED},    {1, SCAN_LIFECYCLE_RETRY},
    {2, SCAN_LIFECYCLE_ACTIVE},      {-1, SCAN_LIFECYCLE_POLL_FAILED},
    {-2, SCAN_LIFECYCLE_STOPPED},    {-3, SCAN_LIFECYCLE_INTERRUPTED},
    {-4, SCAN_LIFECYCLE_LOCAL_STOP}, {99, SCAN_LIFECYCLE_POLL_FAILED},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      raw_progress = cases[i].raw;
      updates = modifications = 0;
      assert_that (handle_openvasd_scan (TEST_TASK, TEST_REPORT, "scan-id", 1),
                   is_equal_to (cases[i].outcome));
      assert_that (updates, is_equal_to (1));
      assert_that (modifications,
                   is_equal_to (raw_progress == 0 || raw_progress == 2));
    }
}

Ensure (manage_openvasd,
        activation_keeps_submission_completion_and_failure_distinct)
{
  const struct
  {
    int raw;
    scan_lifecycle_result_t outcome;
  } cases[] = {
    {0, SCAN_LIFECYCLE_FINISHED},      {1, SCAN_LIFECYCLE_RETRY},
    {2, SCAN_LIFECYCLE_ACTIVE},        {-1, SCAN_LIFECYCLE_START_FAILED},
    {-2, SCAN_LIFECYCLE_START_FAILED}, {-3, SCAN_LIFECYCLE_START_FAILED},
    {-4, SCAN_LIFECYCLE_START_FAILED},
  };
  gboolean discovery = FALSE;
  assert_that (
    handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1, FALSE, &discovery),
    is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (updates, is_equal_to (0));
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      raw_progress = cases[i].raw;
      assert_that (handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1,
                                               TRUE, &discovery),
                   is_equal_to (cases[i].outcome));
    }
  resume_result = -1;
  assert_that (
    handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1, FALSE, &discovery),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (task_status, is_equal_to (TASK_STATUS_DONE));
  assert_that (report_status, is_equal_to (TASK_STATUS_DONE));
}

Ensure (manage_openvasd, local_stop_and_semaphore_failure_keep_phase_semantics)
{
  gboolean discovery = FALSE;
  task_status = TASK_STATUS_STOP_REQUESTED;
  assert_that (handle_openvasd_scan (TEST_TASK, TEST_REPORT, "scan-id", 0),
               is_equal_to (SCAN_LIFECYCLE_LOCAL_STOP));
  assert_that (
    handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1, TRUE, &discovery),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  task_status = TASK_STATUS_RUNNING;
  for (int end = 0; end <= 1; end++)
    {
      begin_result = end ? 0 : -1;
      end_result = end ? -1 : 0;
      assert_that (handle_openvasd_scan (TEST_TASK, TEST_REPORT, "scan-id", 0),
                   is_equal_to (SCAN_LIFECYCLE_INTERRUPTED));
      assert_that (handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1,
                                               TRUE, &discovery),
                   is_equal_to (SCAN_LIFECYCLE_START_FAILED));
    }
  assert_that (deletes, is_equal_to (4));
  assert_that (end_times, is_equal_to (0));
}

Ensure (manage_openvasd, deletion_outcomes_override_start_poll_and_end)
{
  const scan_lifecycle_result_t outcomes[] = {
    SCAN_LIFECYCLE_DELETED,
    SCAN_LIFECYCLE_DELETION_FAILED,
  };
  for (size_t i = 0; i < G_N_ELEMENTS (outcomes); i++)
    for (int check = 1; check <= 4; check++)
      {
        gboolean discovery = FALSE;
        deletion_result = outcomes[i];
        deletion_at = check;
        deletion_checks = 0;
        assert_that (handle_openvasd_scan_start (TEST_TASK, 77, "scan-id", 1,
                                                 TRUE, &discovery),
                     is_equal_to (deletion_result));
        if (check <= 3)
          {
            deletion_checks = 0;
            assert_that (
              handle_openvasd_scan (TEST_TASK, TEST_REPORT, "scan-id", 0),
              is_equal_to (deletion_result));
          }
        deletion_at = 1;
        global_current_report = TEST_REPORT;
        current_scanner_task = TEST_TASK;
        assert_that (
          handle_openvasd_scan_end (TEST_TASK, SCAN_LIFECYCLE_FINISHED, FALSE),
          is_equal_to (deletion_result));
        assert_that (global_current_report, is_equal_to (0));
        assert_that (current_scanner_task, is_equal_to (0));
        assert_that (processing, is_equal_to (0));
        assert_that (end_times, is_equal_to (0));
        global_current_report = TEST_REPORT;
        current_scanner_task = TEST_TASK;
      }
}

Ensure (manage_openvasd,
        finalization_preserves_direct_status_and_processing_policy)
{
  const struct
  {
    scan_lifecycle_result_t outcome;
    task_status_t status;
  } cases[] = {
    {SCAN_LIFECYCLE_FINISHED, TASK_STATUS_DONE},
    {SCAN_LIFECYCLE_POLL_FAILED, TASK_STATUS_STOPPED},
    {SCAN_LIFECYCLE_STOPPED, TASK_STATUS_STOPPED},
    {SCAN_LIFECYCLE_INTERRUPTED, TASK_STATUS_INTERRUPTED},
    {SCAN_LIFECYCLE_LOCAL_STOP, TASK_STATUS_STOP_REQUESTED},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      current_scanner_task = TEST_TASK;
      global_current_report = TEST_REPORT;
      task_status = report_status = TASK_STATUS_STOP_REQUESTED;
      processing = end_times = 0;
      assert_that (
        handle_openvasd_scan_end (TEST_TASK, cases[i].outcome, FALSE),
        is_equal_to (cases[i].outcome));
      assert_that (task_status, is_equal_to (cases[i].status));
      assert_that (report_status, is_equal_to (cases[i].status));
      assert_that (processing,
                   is_equal_to (cases[i].outcome == SCAN_LIFECYCLE_FINISHED));
      assert_that (end_times, is_equal_to (2));
      assert_that (global_current_report, is_equal_to (0));
      assert_that (current_scanner_task, is_equal_to (0));
      assert_that (
        handle_openvasd_scan_end (TEST_TASK, cases[i].outcome, FALSE),
        is_equal_to (cases[i].outcome));
      assert_that (end_times, is_equal_to (2));
    }
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (
    suite, manage_openvasd,
    polling_maps_http_results_without_changing_shared_updater);
  add_test_with_context (
    suite, manage_openvasd,
    activation_keeps_submission_completion_and_failure_distinct);
  add_test_with_context (suite, manage_openvasd,
                         local_stop_and_semaphore_failure_keep_phase_semantics);
  add_test_with_context (suite, manage_openvasd,
                         deletion_outcomes_override_start_poll_and_end);
  add_test_with_context (
    suite, manage_openvasd,
    finalization_preserves_direct_status_and_processing_policy);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
