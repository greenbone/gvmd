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
static int create_code, start_code, create_requests, start_requests;
static int response_frees, resume_calls;
static gboolean missing_create_response, missing_start_response;
static int remote_stops, remote_deletes, connector_calls, connector_frees;
static int remote_stop_code, remote_delete_result;
static gboolean missing_stop_response, report_uuid_missing;
static task_status_t expected_quiesce_status;
static GString *quiesce_order;
static int submission_checks, abort_submission_at;

void __real_http_scanner_response_cleanup (http_scanner_resp_t);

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
  create_code = 201;
  start_code = 204;
  create_requests = start_requests = response_frees = resume_calls = 0;
  missing_create_response = missing_start_response = FALSE;
  remote_stops = remote_deletes = connector_calls = connector_frees = 0;
  remote_stop_code = 200;
  remote_delete_result = 0;
  missing_stop_response = report_uuid_missing = FALSE;
  expected_quiesce_status = TASK_STATUS_RUNNING;
  quiesce_order = g_string_new (NULL);
  submission_checks = abort_submission_at = 0;
}
AfterEach (manage_openvasd)
{
  current_scanner_task = global_current_report = 0;
  g_string_free (quiesce_order, TRUE);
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
  connector_calls++;
  return connection_fails ? NULL : (http_scanner_connector_t) &connector_token;
}

http_scanner_error_t
__wrap_http_scanner_connector_free (http_scanner_connector_t connector)
{
  if (connector)
    {
      assert_that (connector,
                   is_equal_to ((http_scanner_connector_t) &connector_token));
      connector_frees++;
      g_string_append (quiesce_order, "free;");
    }
  return 0;
}

http_scanner_resp_t
__wrap_http_scanner_create_scan (http_scanner_connector_t connector,
                                 char *scan_config)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  assert_that (scan_config, is_equal_to_string ("{}"));
  create_requests++;
  if (missing_create_response)
    return NULL;
  http_scanner_resp_t response = g_new0 (struct http_scanner_response, 1);
  response->code = create_code;
  return response;
}

http_scanner_resp_t
__wrap_http_scanner_start_scan (http_scanner_connector_t connector)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  assert_that (create_requests, is_equal_to (1));
  start_requests++;
  if (missing_start_response)
    return NULL;
  http_scanner_resp_t response = g_new0 (struct http_scanner_response, 1);
  response->code = start_code;
  return response;
}

void
__wrap_http_scanner_response_cleanup (http_scanner_resp_t response)
{
  if (response)
    response_frees++;
  __real_http_scanner_response_cleanup (response);
}

char *
__wrap_report_uuid (report_t report)
{
  assert_that (report, is_equal_to (TEST_REPORT));
  return report_uuid_missing ? NULL : g_strdup ("scan-id");
}

http_scanner_resp_t
__wrap_http_scanner_stop_scan (http_scanner_connector_t connector)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  assert_that (task_status, is_equal_to (expected_quiesce_status));
  remote_stops++;
  g_string_append (quiesce_order, "stop;");
  if (missing_stop_response)
    return NULL;
  http_scanner_resp_t response = g_new0 (struct http_scanner_response, 1);
  response->code = remote_stop_code;
  return response;
}

int
__wrap_delete_http_scanner_scan_with_retry (http_scanner_connector_t connector,
                                            const char *scan_id)
{
  assert_that (connector,
               is_equal_to ((http_scanner_connector_t) &connector_token));
  assert_that (scan_id, is_equal_to_string ("scan-id"));
  assert_that (task_status, is_equal_to (expected_quiesce_status));
  remote_deletes++;
  g_string_append (quiesce_order, "delete;");
  return remote_delete_result;
}

int
__wrap_prepare_http_scanner_scan_for_resume (http_scanner_connector_t connector,
                                             char **error)
{
  (void) connector;
  resume_calls++;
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

Ensure (manage_openvasd, submission_requires_create_and_start_acceptance)
{
  const struct
  {
    int create, start;
    gboolean accepted;
    const char *failed_action;
  } cases[] = {
    {200, 200, TRUE, NULL},      {201, 202, TRUE, NULL},
    {299, 204, TRUE, NULL},      {-1, 204, FALSE, "create"},
    {199, 204, FALSE, "create"}, {300, 204, FALSE, "create"},
    {400, 204, FALSE, "create"}, {503, 204, FALSE, "create"},
    {201, -1, FALSE, "start"},   {201, 199, FALSE, "start"},
    {201, 300, FALSE, "start"},  {201, 401, FALSE, "start"},
    {201, 500, FALSE, "start"},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      char *error = NULL;
      create_requests = start_requests = response_frees = 0;
      create_code = cases[i].create;
      start_code = cases[i].start;
      assert_that (create_and_start_openvasd_scan (
                     (http_scanner_connector_t) &connector_token, "{}", &error,
                     TEST_TASK, TEST_REPORT, NULL),
                   is_equal_to (cases[i].accepted
                                  ? SCAN_LIFECYCLE_STARTED
                                  : SCAN_LIFECYCLE_START_FAILED));
      gboolean created = create_code >= 200 && create_code < 300;
      assert_that (create_requests, is_equal_to (1));
      assert_that (start_requests, is_equal_to (created));
      assert_that (response_frees, is_equal_to (created ? 2 : 1));
      if (cases[i].accepted)
        assert_that (error, is_null);
      else
        assert_that (error, contains_string (cases[i].failed_action));
      assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
      assert_that (report_status, is_equal_to (TASK_STATUS_RUNNING));
      assert_that (updates, is_equal_to (0));
      g_free (error);
    }
}

Ensure (manage_openvasd, missing_configuration_or_response_fails_submission)
{
  char *error = NULL;
  assert_that (
    create_and_start_openvasd_scan ((http_scanner_connector_t) &connector_token,
                                    NULL, &error, TEST_TASK, TEST_REPORT, NULL),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (error, contains_string ("configuration"));
  assert_that (create_requests, is_equal_to (0));
  g_clear_pointer (&error, g_free);

  missing_create_response = TRUE;
  assert_that (
    create_and_start_openvasd_scan ((http_scanner_connector_t) &connector_token,
                                    "{}", &error, TEST_TASK, TEST_REPORT, NULL),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (error, contains_string ("create"));
  assert_that (start_requests, is_equal_to (0));
  assert_that (response_frees, is_equal_to (0));
  g_clear_pointer (&error, g_free);

  missing_create_response = FALSE;
  missing_start_response = TRUE;
  create_requests = 0;
  assert_that (
    create_and_start_openvasd_scan ((http_scanner_connector_t) &connector_token,
                                    "{}", &error, TEST_TASK, TEST_REPORT, NULL),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (error, contains_string ("start"));
  assert_that (start_requests, is_equal_to (1));
  assert_that (response_frees, is_equal_to (1));
  g_free (error);
}

Ensure (manage_openvasd, submission_leaves_outcome_policy_to_its_caller)
{
  char *error = NULL;
  gboolean discovery = TRUE;
  task_status = report_status = TASK_STATUS_REQUESTED;
  assert_that (submit_openvasd_scan (TEST_TASK, 77, "scan-id", 1, &error,
                                     &discovery, NULL),
               is_equal_to (SCAN_LIFECYCLE_STARTED));
  assert_that (resume_calls, is_equal_to (1));
  assert_that (error, is_null);
  assert_that (discovery, is_true);
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));

  resume_result = -1;
  assert_that (submit_openvasd_scan (TEST_TASK, 77, "scan-id", 1, &error,
                                     &discovery, NULL),
               is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (error, is_equal_to_string ("resume failed"));
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (updates, is_equal_to (0));
  assert_that (end_times, is_equal_to (0));
  g_free (error);
}

Ensure (manage_openvasd, activation_wait_can_follow_a_separate_handover)
{
  const struct
  {
    int raw;
    scan_lifecycle_result_t outcome;
  } cases[] = {{0, SCAN_LIFECYCLE_FINISHED},
               {2, SCAN_LIFECYCLE_ACTIVE},
               {1, SCAN_LIFECYCLE_RETRY},
               {-1, SCAN_LIFECYCLE_START_FAILED}};
  task_status = report_status = TASK_STATUS_REQUESTED;
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      raw_progress = cases[i].raw;
      assert_that (
        wait_for_openvasd_scan_activation (TEST_TASK, TEST_REPORT, "scan-id"),
        is_equal_to (cases[i].outcome));
    }
  assert_that (resume_calls, is_equal_to (0));
  assert_that (create_requests, is_equal_to (0));
  assert_that (start_requests, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (report_status, is_equal_to (TASK_STATUS_REQUESTED));
  connection_fails = TRUE;
  assert_that (
    wait_for_openvasd_scan_activation (TEST_TASK, TEST_REPORT, "scan-id"),
    is_equal_to (SCAN_LIFECYCLE_START_FAILED));
  assert_that (end_times, is_equal_to (0));
}

Ensure (manage_openvasd, shared_quiesce_stops_deletes_and_closes)
{
  for (int request_stop = 0; request_stop <= 1; request_stop++)
    {
      task_status = TASK_STATUS_RUNNING;
      expected_quiesce_status =
        request_stop ? TASK_STATUS_STOP_REQUESTED : TASK_STATUS_RUNNING;
      g_string_truncate (quiesce_order, 0);
      assert_that (quiesce_openvasd_scan (TEST_TASK, TEST_REPORT, request_stop),
                   is_equal_to (0));
      assert_that (quiesce_order->str,
                   is_equal_to_string ("stop;delete;free;"));
      assert_that (task_status, is_equal_to (expected_quiesce_status));
      assert_that (current_scanner_task, is_equal_to (TEST_TASK));
      assert_that (global_current_report, is_equal_to (TEST_REPORT));
      assert_that (end_times, is_equal_to (0));
      assert_that (processing, is_equal_to (0));
    }
}

Ensure (manage_openvasd, shared_quiesce_preserves_deletion_and_stopping_states)
{
  const task_status_t statuses[] = {
    TASK_STATUS_DELETE_REQUESTED, TASK_STATUS_DELETE_WAITING,
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED, TASK_STATUS_DELETE_ULTIMATE_WAITING,
    TASK_STATUS_STOP_REQUESTED};
  for (size_t i = 0; i < G_N_ELEMENTS (statuses); i++)
    for (int failure = 0; failure < 3; failure++)
      {
        task_status = report_status = expected_quiesce_status = statuses[i];
        remote_stop_code = failure == 1 ? -1 : 200;
        remote_delete_result = failure == 2 ? -1 : 0;
        g_string_truncate (quiesce_order, 0);
        assert_that (quiesce_openvasd_scan (TEST_TASK, TEST_REPORT, FALSE),
                     is_equal_to (failure ? -1 : 0));
        assert_that (task_status, is_equal_to (statuses[i]));
        assert_that (report_status, is_equal_to (statuses[i]));
        assert_that (quiesce_order->str,
                     is_equal_to_string (failure == 1 ? "stop;free;"
                                                      : "stop;delete;free;"));
        assert_that (end_times, is_equal_to (0));
      }
}

Ensure (manage_openvasd, shared_quiesce_returns_failures_without_finalizing)
{
  const struct
  {
    gboolean connect_error, missing_response;
    int stop_code, delete_result, expected;
  } cases[] = {{TRUE, FALSE, 200, 0, -1}, {FALSE, TRUE, 200, 0, -1},
               {FALSE, FALSE, -1, 0, -1}, {FALSE, FALSE, 200, -1, -1},
               {FALSE, FALSE, 200, 4, 4}, {FALSE, FALSE, 500, 0, 0}};
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      task_status = report_status = expected_quiesce_status =
        TASK_STATUS_DELETE_REQUESTED;
      connection_fails = cases[i].connect_error;
      missing_stop_response = cases[i].missing_response;
      remote_stop_code = cases[i].stop_code;
      remote_delete_result = cases[i].delete_result;
      remote_stops = remote_deletes = connector_frees = 0;
      assert_that (quiesce_openvasd_scan (TEST_TASK, TEST_REPORT, FALSE),
                   is_equal_to (cases[i].expected));
      assert_that (remote_stops, is_equal_to (!cases[i].connect_error));
      assert_that (remote_deletes, is_equal_to (i >= 3));
      assert_that (connector_frees, is_equal_to (!cases[i].connect_error));
      assert_that (task_status, is_equal_to (TASK_STATUS_DELETE_REQUESTED));
      assert_that (report_status, is_equal_to (TASK_STATUS_DELETE_REQUESTED));
      assert_that (processing, is_equal_to (0));
      assert_that (end_times, is_equal_to (0));
    }
}

Ensure (manage_openvasd, shared_quiesce_accepts_absent_scan_during_deletion)
{
  task_status = report_status = expected_quiesce_status =
    TASK_STATUS_DELETE_ULTIMATE_REQUESTED;
  remote_stop_code = 404;
  assert_that (quiesce_openvasd_scan (TEST_TASK, TEST_REPORT, FALSE),
               is_equal_to (0));
  assert_that (quiesce_order->str, is_equal_to_string ("stop;free;"));
  assert_that (remote_deletes, is_equal_to (0));
  assert_that (task_status,
               is_equal_to (TASK_STATUS_DELETE_ULTIMATE_REQUESTED));
  assert_that (report_status,
               is_equal_to (TASK_STATUS_DELETE_ULTIMATE_REQUESTED));
}

Ensure (manage_openvasd, shared_quiesce_needs_an_existing_report_uuid)
{
  report_uuid_missing = TRUE;
  assert_that (quiesce_openvasd_scan (TEST_TASK, TEST_REPORT, TRUE),
               is_equal_to (-1));
  assert_that (connector_calls, is_equal_to (0));
  assert_that (remote_stops, is_equal_to (0));
  assert_that (remote_deletes, is_equal_to (0));
  assert_that (task_status, is_equal_to (TASK_STATUS_RUNNING));
  assert_that (end_times, is_equal_to (0));
}

static scan_lifecycle_result_t
check_submission_request (task_t task, report_t report)
{
  assert_that (task, is_equal_to (TEST_TASK));
  assert_that (report, is_equal_to (TEST_REPORT));
  submission_checks++;
  return submission_checks == abort_submission_at ? SCAN_LIFECYCLE_DELETED
                                                  : SCAN_LIFECYCLE_CONTINUE;
}

Ensure (manage_openvasd, submission_rechecks_lifecycle_before_each_http_request)
{
  for (int abort_at = 0; abort_at <= 2; abort_at++)
    {
      char *error = NULL;
      submission_checks = create_requests = start_requests = response_frees = 0;
      abort_submission_at = abort_at;
      assert_that (create_and_start_openvasd_scan (
                     (http_scanner_connector_t) &connector_token, "{}", &error,
                     TEST_TASK, TEST_REPORT, check_submission_request),
                   is_equal_to (abort_at ? SCAN_LIFECYCLE_DELETED
                                         : SCAN_LIFECYCLE_STARTED));
      assert_that (submission_checks, is_equal_to (abort_at == 1 ? 1 : 2));
      assert_that (create_requests, is_equal_to (abort_at != 1));
      assert_that (start_requests, is_equal_to (abort_at == 0));
      assert_that (response_frees, is_equal_to (abort_at == 0   ? 2
                                                : abort_at == 1 ? 0
                                                                : 1));
      assert_that (error, is_null);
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
  add_test_with_context (suite, manage_openvasd,
                         submission_requires_create_and_start_acceptance);
  add_test_with_context (suite, manage_openvasd,
                         missing_configuration_or_response_fails_submission);
  add_test_with_context (suite, manage_openvasd,
                         submission_leaves_outcome_policy_to_its_caller);
  add_test_with_context (suite, manage_openvasd,
                         activation_wait_can_follow_a_separate_handover);
  add_test_with_context (suite, manage_openvasd,
                         shared_quiesce_stops_deletes_and_closes);
  add_test_with_context (suite, manage_openvasd,
                         shared_quiesce_preserves_deletion_and_stopping_states);
  add_test_with_context (suite, manage_openvasd,
                         shared_quiesce_returns_failures_without_finalizing);
  add_test_with_context (suite, manage_openvasd,
                         shared_quiesce_accepts_absent_scan_during_deletion);
  add_test_with_context (suite, manage_openvasd,
                         shared_quiesce_needs_an_existing_report_uuid);
  add_test_with_context (
    suite, manage_openvasd,
    submission_rechecks_lifecycle_before_each_http_request);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
