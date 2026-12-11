/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_scan_handler.c"

#include <cgreen/cgreen.h>

static scanner_type_t mocked_scanner_type;
static scan_lifecycle_result_t scan_result;
static int removed, requeued, processing_calls, in_assets;
static task_status_t mocked_task_status;
static gboolean mocked_discovery, saved_discovery;
static int start_calls, scan_calls, discovery_calls, expected_start_from;
static int osp_result;

Describe (manage_scan_handler);
BeforeEach (manage_scan_handler)
{
  mocked_scanner_type = SCANNER_TYPE_OPENVASD;
  scan_result = SCAN_LIFECYCLE_FINISHED;
  removed = requeued = processing_calls = 0;
  in_assets = 1;
  mocked_task_status = TASK_STATUS_RUNNING;
  mocked_discovery = saved_discovery = FALSE;
  start_calls = scan_calls = discovery_calls = expected_start_from = 0;
  osp_result = 0;
}
AfterEach (manage_scan_handler)
{
  g_free (current_credentials.uuid);
  g_free (current_credentials.username);
  current_credentials.uuid = current_credentials.username = NULL;
  current_scanner_task = 0;
  global_current_report = 0;
}

char *
__wrap_user_uuid (user_t user)
{
  assert_that (user, is_equal_to (7));
  return g_strdup ("owner-uuid");
}

gchar *
__wrap_user_name (const char *uuid)
{
  assert_that (uuid, is_equal_to_string ("owner-uuid"));
  return g_strdup ("owner");
}

void
__wrap_manage_session_init (const char *uuid)
{
  assert_that (uuid, is_equal_to_string ("owner-uuid"));
}

scanner_t
__wrap_task_scanner (task_t task)
{
  assert_that (task, is_equal_to (42));
  return 12;
}

scanner_type_t
__wrap_scanner_type (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (12));
  return mocked_scanner_type;
}

task_status_t
__wrap_task_run_status (task_t task)
{
  assert_that (task, is_equal_to (42));
  return mocked_task_status;
}

target_t
__wrap_task_target (task_t task)
{
  assert_that (task, is_equal_to (42));
  return 77;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan_start (task_t task, target_t target,
                                   const char *scan_id, int start_from,
                                   gboolean wait_until_active,
                                   gboolean *discovery)
{
  assert_that (mocked_scanner_type == SCANNER_TYPE_OPENVASD
               || mocked_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR, is_true);
  assert_that (task, is_equal_to (42));
  assert_that (target, is_equal_to (77));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (start_from, is_equal_to (expected_start_from));
  assert_that (wait_until_active, is_true);
  *discovery = mocked_discovery;
  start_calls++;
  return scan_result;
}

void
__wrap_report_set_discovery (report_t report, gboolean discovery)
{
  assert_that (report, is_equal_to (84));
  saved_discovery = discovery;
  discovery_calls++;
}

int
__wrap_target_alive_tests (target_t target)
{
  assert_that (target, is_equal_to (77));
  return 0;
}

int
__wrap_handle_osp_scan_start (task_t task, target_t target, const char *scan_id,
                              int from, gboolean wait, gboolean *discovery)
{
  assert_that (task, is_equal_to (42));
  assert_that (target, is_equal_to (77));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (from, is_equal_to (0));
  assert_that (wait, is_true);
  *discovery = TRUE;
  start_calls++;
  return osp_result;
}

int
__wrap_handle_osp_scan (task_t task, report_t report, const char *scan_id,
                        time_t yield_time)
{
  assert_that (task, is_equal_to (42));
  assert_that (report, is_equal_to (84));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (yield_time > time (NULL), is_true);
  scan_calls++;
  return osp_result;
}

int
__wrap_get_scan_handler_active_time (void)
{
  return 60;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan (task_t task, report_t report, const char *scan_id,
                             time_t yield_time)
{
  assert_that (mocked_scanner_type == SCANNER_TYPE_OPENVASD
               || mocked_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR, is_true);
  assert_that (task, is_equal_to (42));
  assert_that (report, is_equal_to (84));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (yield_time > time (NULL), is_true);
  scan_calls++;
  return scan_result;
}

#if ENABLE_SCAN_CLUSTER
scan_lifecycle_result_t
__wrap_handle_scan_cluster_openvasd_scan_start (task_t task, target_t target,
                                                const char *scan_id,
                                                int start_from,
                                                gboolean wait_until_active,
                                                gboolean *discovery)
{
  assert_that (mocked_scanner_type,
               is_equal_to (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
  assert_that (task, is_equal_to (42));
  assert_that (target, is_equal_to (77));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (start_from, is_equal_to (expected_start_from));
  assert_that (wait_until_active, is_true);
  *discovery = mocked_discovery;
  start_calls++;
  return scan_result;
}

scan_lifecycle_result_t
__wrap_handle_scan_cluster_openvasd_scan (task_t task, report_t report,
                                          const char *scan_id,
                                          time_t yield_time)
{
  assert_that (mocked_scanner_type,
               is_equal_to (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
  assert_that (task, is_equal_to (42));
  assert_that (report, is_equal_to (84));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  assert_that (yield_time > time (NULL), is_true);
  scan_calls++;
  return scan_result;
}
#endif

void
__wrap_scan_queue_remove (report_t report)
{
  assert_that (report, is_equal_to (84));
  removed++;
}

void
__wrap_scan_queue_move_to_end (report_t report)
{
  assert_that (report, is_equal_to (84));
  requeued++;
}

char *
__wrap_task_preference_value (task_t task, const char *name)
{
  assert_that (task, is_equal_to (42));
  assert_that (name, is_equal_to_string ("in_assets"));
  return g_strdup (in_assets ? "1" : "0");
}

void
__wrap_report_set_processing_required (report_t report, int required,
                                       int add_to_assets)
{
  assert_that (report, is_equal_to (84));
  assert_that (required, is_equal_to (1));
  assert_that (add_to_assets, is_equal_to (in_assets));
  assert_that (removed, is_equal_to (1));
  assert_that (global_current_report, is_equal_to (0));
  assert_that (current_scanner_task, is_equal_to (0));
  processing_calls++;
}

Ensure (manage_scan_handler, queue_completion_only_processes_successful_scans)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD,
    SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  const scan_lifecycle_result_t outcomes[] = {
    SCAN_LIFECYCLE_FINISHED,    SCAN_LIFECYCLE_ACTIVE,
    SCAN_LIFECYCLE_RETRY,       SCAN_LIFECYCLE_STOPPED,
    SCAN_LIFECYCLE_DELETED,     SCAN_LIFECYCLE_INTERRUPTED,
    SCAN_LIFECYCLE_POLL_FAILED, SCAN_LIFECYCLE_DELETION_FAILED,
    SCAN_LIFECYCLE_LOCAL_STOP,  SCAN_LIFECYCLE_INVALID_CONTEXT,
  };

  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (size_t outcome = 0; outcome < G_N_ELEMENTS (outcomes); outcome++)
      for (in_assets = 0; in_assets <= 1; in_assets++)
        {
          mocked_scanner_type = types[type];
          scan_result = outcomes[outcome];
          removed = requeued = processing_calls = 0;
          start_calls = scan_calls = discovery_calls = 0;
          assert_that (handle_scan_queue_entry ("report-uuid", 84, 42, 7, 0),
                       is_equal_to (0));
          assert_that (processing_calls,
                       is_equal_to (scan_result == SCAN_LIFECYCLE_FINISHED));
          assert_that (removed,
                       is_equal_to (scan_result != SCAN_LIFECYCLE_ACTIVE));
          assert_that (requeued,
                       is_equal_to (scan_result == SCAN_LIFECYCLE_ACTIVE));
          assert_that (scan_calls, is_equal_to (1));
          assert_that (start_calls, is_equal_to (0));
          assert_that (discovery_calls, is_equal_to (0));
          assert_that (global_current_report, is_equal_to (0));
          assert_that (current_scanner_task, is_equal_to (0));
          g_free (current_credentials.uuid);
          g_free (current_credentials.username);
          current_credentials.uuid = current_credentials.username = NULL;
        }
}

Ensure (manage_scan_handler, queue_start_shares_discovery_and_handover)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD, SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  const scan_lifecycle_result_t outcomes[] = {
    SCAN_LIFECYCLE_STARTED,         SCAN_LIFECYCLE_FINISHED,
    SCAN_LIFECYCLE_ACTIVE,          SCAN_LIFECYCLE_RETRY,
    SCAN_LIFECYCLE_START_FAILED,    SCAN_LIFECYCLE_STOPPED,
    SCAN_LIFECYCLE_DELETED,         SCAN_LIFECYCLE_DELETION_FAILED,
    SCAN_LIFECYCLE_INVALID_CONTEXT,
  };
  mocked_task_status = TASK_STATUS_REQUESTED;

  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (size_t outcome = 0; outcome < G_N_ELEMENTS (outcomes); outcome++)
      for (int discovery = 0; discovery <= 1; discovery++)
        {
          mocked_scanner_type = types[type];
          scan_result = outcomes[outcome];
          mocked_discovery = discovery;
          start_calls = scan_calls = discovery_calls = 0;
          expected_start_from =
            mocked_scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD ? 0 : 1;
          assert_that (
            handle_queued_scan ("report-uuid", 84, 42, 12, expected_start_from),
            is_equal_to ((scan_result == SCAN_LIFECYCLE_STARTED
                          || scan_result == SCAN_LIFECYCLE_FINISHED)
                           ? SCAN_LIFECYCLE_ACTIVE
                           : scan_result));
          assert_that (start_calls, is_equal_to (1));
          assert_that (scan_calls, is_equal_to (0));
          assert_that (discovery_calls,
                       is_equal_to (scan_result == SCAN_LIFECYCLE_STARTED
                                    || scan_result == SCAN_LIFECYCLE_FINISHED
                                    || scan_result == SCAN_LIFECYCLE_ACTIVE));
          if (discovery_calls)
            assert_that (saved_discovery, is_equal_to (mocked_discovery));
        }
}

Ensure (manage_scan_handler,
        osp_queue_preserves_raw_outcomes_and_start_discovery)
{
  const scanner_type_t types[] = {SCANNER_TYPE_OPENVAS,
                                  SCANNER_TYPE_OSP_SENSOR};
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
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
      {
        mocked_scanner_type = types[type];
        osp_result = cases[i].raw;
        mocked_task_status = TASK_STATUS_REQUESTED;
        discovery_calls = start_calls = scan_calls = 0;
        assert_that (handle_queued_scan ("report-uuid", 84, 42, 12, 0),
                     is_equal_to (osp_result == 0 ? SCAN_LIFECYCLE_ACTIVE
                                                  : cases[i].outcome));
        assert_that (discovery_calls, is_equal_to (1));
        assert_that (saved_discovery, is_true);
        assert_that (start_calls, is_equal_to (1));
        mocked_task_status = TASK_STATUS_RUNNING;
        removed = requeued = processing_calls = 0;
        assert_that (handle_scan_queue_entry ("report-uuid", 84, 42, 7, 0),
                     is_equal_to (0));
        assert_that (processing_calls, is_equal_to (osp_result == 0));
        assert_that (requeued, is_equal_to (osp_result == 2));
        assert_that (removed, is_equal_to (osp_result != 2));
        assert_that (scan_calls, is_equal_to (1));
        g_clear_pointer (&current_credentials.uuid, g_free);
        g_clear_pointer (&current_credentials.username, g_free);
      }
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  TestReporter *reporter = create_text_reporter ();
  add_test_with_context (suite, manage_scan_handler,
                         queue_completion_only_processes_successful_scans);
  add_test_with_context (suite, manage_scan_handler,
                         queue_start_shares_discovery_and_handover);
  add_test_with_context (suite, manage_scan_handler,
                         osp_queue_preserves_raw_outcomes_and_start_discovery);
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
