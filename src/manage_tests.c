/* Copyright (C) 2019-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage.c"

#include <cgreen/cgreen.h>
#include <setjmp.h>

static gboolean mock_scan_setup, saved_use_scan_queue;
static gchar *saved_openvasd_feature_env, *saved_scan_cluster_feature_env;
static int queued_reports, expected_start_from, report_setup_result, fork_calls;
static int report_setup_calls;
static int error_results;
static report_t status_update_report;
static report_t mocked_running_report;
static task_status_t mocked_task_status, last_report_status;
static pid_t mocked_fork_result;
static scanner_type_t mocked_scanner_type;
static int mocked_stop_code, mocked_delete_result, stop_calls, delete_calls;
static int end_time_updates;
static gboolean connection_fails, missing_stop_response;
static jmp_buf handler_exit;
static gboolean capture_handler_exit, backend_discovery;
static int handler_exit_status;
static scan_lifecycle_result_t start_result, poll_result, finalizer_result;
static int start_calls, poll_calls, finalizer_calls, reinit_calls, session_calls;
static int sentry_closes;
static gboolean mock_owner_window;
static const char *active_window_user;
#if ENABLE_SCAN_CLUSTER
static gboolean mocked_cluster_config_ready;
static int cluster_readiness_checks;
#endif

Describe (manage);
BeforeEach (manage)
{
  mock_scan_setup = FALSE;
  queued_reports = expected_start_from = report_setup_result = fork_calls = 0;
  report_setup_calls = 0;
  error_results = 0;
  status_update_report = 0;
  mocked_running_report = 84;
  mocked_task_status = TASK_STATUS_REQUESTED;
  last_report_status = TASK_STATUS_NEW;
  mocked_fork_result = 1234;
  mocked_scanner_type = SCANNER_TYPE_OPENVASD;
  mocked_stop_code = 200;
  mocked_delete_result = stop_calls = delete_calls = end_time_updates = 0;
  connection_fails = missing_stop_response = FALSE;
  capture_handler_exit = backend_discovery = FALSE;
  handler_exit_status = 0;
  start_result = SCAN_LIFECYCLE_STARTED;
  poll_result = finalizer_result = SCAN_LIFECYCLE_FINISHED;
  start_calls = poll_calls = finalizer_calls = reinit_calls = session_calls = 0;
  sentry_closes = 0;
  mock_owner_window = FALSE;
  active_window_user = NULL;
#if ENABLE_SCAN_CLUSTER
  mocked_cluster_config_ready = TRUE;
  cluster_readiness_checks = 0;
#endif
  saved_openvasd_feature_env = g_strdup (g_getenv ("GVMD_ENABLE_OPENVASD"));
  saved_scan_cluster_feature_env = g_strdup (g_getenv ("GVMD_ENABLE_SCAN_CLUSTER"));
  saved_use_scan_queue = get_use_scan_queue ();
}
AfterEach (manage)
{
  if (mock_scan_setup)
    {
      global_current_report = 0;
      current_scanner_task = 0;
      if (saved_openvasd_feature_env)
        g_setenv ("GVMD_ENABLE_OPENVASD", saved_openvasd_feature_env, TRUE);
      else
        g_unsetenv ("GVMD_ENABLE_OPENVASD");
      if (saved_scan_cluster_feature_env)
        g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", saved_scan_cluster_feature_env, TRUE);
      else
        g_unsetenv ("GVMD_ENABLE_SCAN_CLUSTER");
      runtime_flags_init ();
      set_use_scan_queue (saved_use_scan_queue);
    }
  g_free (saved_openvasd_feature_env);
  g_free (saved_scan_cluster_feature_env);
  capture_handler_exit = FALSE;
}

int __real_run_osp_scan_get_report (task_t, int, char **);
gboolean __real_find_resource_no_acl (const char *, const char *, resource_t *);
gboolean __real_find_resource_with_permission (const char *, const char *,
                                              resource_t *, const char *, int);
gchar *__real_resource_uuid (const gchar *, resource_t);
char *__real_task_owner_uuid (task_t);
char *__real_setting_maintenance_window_for_user (const char *);
char *__real_setting_timezone_for_user (const char *);
void __real_scan_queue_add (report_t);
void __real_set_task_run_status (task_t, task_status_t);
void __real_set_report_scan_run_status (report_t, task_status_t);
report_t __real_task_running_report (task_t);
target_t __real_task_target (task_t);
pid_t __real_fork (void);
result_t __real_make_result (task_t, const char *, const char *, const char *,
                              const char *, const char *, const char *,
                              const char *);
void __real_report_add_result (report_t, result_t);
gboolean __real_resource_with_id_exists (const char *, resource_t);
scanner_t __real_task_scanner (task_t);
scanner_type_t __real_scanner_type (scanner_t);
task_status_t __real_task_run_status (task_t);
char *__real_report_uuid (report_t);
void __real_set_task_end_time_epoch (task_t, time_t);
void __real_set_scan_end_time_epoch (report_t, time_t);
http_scanner_connector_t __real_http_scanner_connect (scanner_t, const char *);
http_scanner_resp_t __real_http_scanner_stop_scan (http_scanner_connector_t);
int __real_delete_http_scanner_scan_with_retry (http_scanner_connector_t,
                                                const char *);
http_scanner_error_t __real_http_scanner_connector_free (http_scanner_connector_t);
int __real_init_sentry (void);
void __real_gvm_close_sentry (void);
void __real_reinit_manage_process (void);
void __real_manage_session_init (const char *);
void __real_exit (int) __attribute__ ((noreturn));
scan_lifecycle_result_t
__real_handle_openvasd_scan_start (task_t, target_t, const char *, int,
                                   gboolean, gboolean *);
scan_lifecycle_result_t
__real_handle_openvasd_scan (task_t, report_t, const char *, time_t);
scan_lifecycle_result_t
__real_handle_openvasd_scan_end (task_t, scan_lifecycle_result_t, gboolean);
#if ENABLE_SCAN_CLUSTER
gboolean
__real_scan_cluster_config_ready (void);

gboolean
__wrap_scan_cluster_config_ready (void)
{
  if (!mock_scan_setup)
    return __real_scan_cluster_config_ready ();
  cluster_readiness_checks++;
  return mocked_cluster_config_ready;
}

scan_lifecycle_result_t
__real_handle_scan_cluster_openvasd_scan_start (task_t, target_t, const char *,
                                                int, gboolean, gboolean *);
scan_lifecycle_result_t
__real_handle_scan_cluster_openvasd_scan (task_t, report_t, const char *,
                                          time_t);
scan_lifecycle_result_t
__real_handle_scan_cluster_openvasd_scan_end (task_t, scan_lifecycle_result_t,
                                                gboolean);
#endif

int
__wrap_run_osp_scan_get_report (task_t task, int from, char **uuid)
{
  if (!mock_scan_setup)
    return __real_run_osp_scan_get_report (task, from, uuid);
  report_setup_calls++;
  assert_that (global_current_report, is_equal_to (0));
  assert_that (from, is_equal_to (expected_start_from));
  if (report_setup_result)
    return report_setup_result;
  global_current_report = 84 + queued_reports;
  *uuid = g_strdup_printf ("report-%d", queued_reports);
  return 0;
}

gboolean
__wrap_find_resource_with_permission (const char *type, const char *uuid,
                                      resource_t *resource,
                                      const char *permission, int trash)
{
  if (!mock_owner_window)
    return __real_find_resource_with_permission (type, uuid, resource,
                                                 permission, trash);
  *resource = 0;
  if (strcmp (type, "task") == 0)
    *resource = 42;
  else if (strcmp (type, "scanner") == 0)
    *resource = 12;
  return FALSE;
}

gchar *
__wrap_resource_uuid (const gchar *type, resource_t resource)
{
  if (!mock_owner_window)
    return __real_resource_uuid (type, resource);
  return g_strdup ("scanner-uuid");
}

char *
__wrap_task_owner_uuid (task_t task)
{
  if (!mock_owner_window)
    return __real_task_owner_uuid (task);
  return g_strdup ("task-owner");
}

char *
__wrap_setting_timezone_for_user (const char *uuid)
{
  if (!mock_owner_window)
    return __real_setting_timezone_for_user (uuid);
  return g_strdup ("UTC");
}

char *
__wrap_setting_maintenance_window_for_user (const char *uuid)
{
  if (!mock_owner_window)
    return __real_setting_maintenance_window_for_user (uuid);
  if (g_strcmp0 (uuid, active_window_user) != 0)
    return NULL;
  return g_strdup ("BEGIN:VEVENT\nUID:active-maintenance-window\n"
                   "DTSTART:20200101T000000Z\nEND:VEVENT\n");
}

gboolean
__wrap_find_resource_no_acl (const char *type, const char *uuid,
                             resource_t *resource)
{
  if (!mock_scan_setup)
    return __real_find_resource_no_acl (type, uuid, resource);
  assert_that (type, is_equal_to_string ("report"));
  *resource = global_current_report;
  return FALSE;
}

void
__wrap_scan_queue_add (report_t report)
{
  if (!mock_scan_setup)
    {
      __real_scan_queue_add (report);
      return;
    }
  assert_that (report, is_equal_to (global_current_report));
  queued_reports++;
}

void
__wrap_set_task_run_status (task_t task, task_status_t status)
{
  if (!mock_scan_setup)
    {
      __real_set_task_run_status (task, status);
      return;
    }
  assert_that (task, is_equal_to (42));
  mocked_task_status = status;
}

void
__wrap_set_report_scan_run_status (report_t report, task_status_t status)
{
  if (!mock_scan_setup)
    {
      __real_set_report_scan_run_status (report, status);
      return;
    }
  assert_that (report, is_equal_to (global_current_report));
  last_report_status = status;
  status_update_report = report;
}

result_t
__wrap_make_result (task_t task, const char *subnet, const char *host,
                    const char *port, const char *nvt, const char *type,
                    const char *description, const char *qod_type)
{
  if (!mock_scan_setup)
    return __real_make_result (task, subnet, host, port, nvt, type, description,
                               qod_type);
  assert_that (task, is_equal_to (42));
  assert_that (current_scanner_task, is_equal_to (42));
  assert_that (global_current_report, is_equal_to (84));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (type, is_equal_to_string ("Error Message"));
  assert_that (description, contains_string ("Error forking scan handler"));
  return 99;
}

void
__wrap_report_add_result (report_t report, result_t result)
{
  if (!mock_scan_setup)
    {
      __real_report_add_result (report, result);
      return;
    }
  assert_that (report, is_equal_to (84));
  assert_that (global_current_report, is_equal_to (report));
  assert_that (result, is_equal_to (99));
  error_results++;
}

report_t
__wrap_task_running_report (task_t task)
{
  if (!mock_scan_setup)
    return __real_task_running_report (task);
  assert_that (task, is_equal_to (42));
  return mocked_running_report;
}

gboolean
__wrap_resource_with_id_exists (const char *type, resource_t resource)
{
  if (!mock_scan_setup)
    return __real_resource_with_id_exists (type, resource);
  assert_that (resource, is_equal_to (strcmp (type, "task") == 0 ? 42 : 84));
  return TRUE;
}

scanner_t
__wrap_task_scanner (task_t task)
{
  if (!mock_scan_setup)
    return __real_task_scanner (task);
  assert_that (task, is_equal_to (42));
  return 12;
}

scanner_type_t
__wrap_scanner_type (scanner_t scanner)
{
  if (!mock_scan_setup)
    return __real_scanner_type (scanner);
  assert_that (scanner, is_equal_to (12));
  return mocked_scanner_type;
}

task_status_t
__wrap_task_run_status (task_t task)
{
  if (!mock_scan_setup)
    return __real_task_run_status (task);
  assert_that (task, is_equal_to (42));
  return mocked_task_status;
}

char *
__wrap_report_uuid (report_t report)
{
  if (!mock_scan_setup)
    return __real_report_uuid (report);
  assert_that (report, is_equal_to (84));
  return g_strdup ("report-uuid");
}

void
__wrap_set_task_end_time_epoch (task_t task, time_t timestamp)
{
  if (!mock_scan_setup)
    {
      __real_set_task_end_time_epoch (task, timestamp);
      return;
    }
  assert_that (task, is_equal_to (42));
  end_time_updates++;
}

void
__wrap_set_scan_end_time_epoch (report_t report, time_t timestamp)
{
  if (!mock_scan_setup)
    {
      __real_set_scan_end_time_epoch (report, timestamp);
      return;
    }
  assert_that (report, is_equal_to (84));
  end_time_updates++;
}

http_scanner_connector_t
__wrap_http_scanner_connect (scanner_t scanner, const char *scan_id)
{
  if (!mock_scan_setup)
    return __real_http_scanner_connect (scanner, scan_id);
  assert_that (scanner, is_equal_to (12));
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  return connection_fails ? NULL : (http_scanner_connector_t) g_malloc0 (1);
}

http_scanner_resp_t
__wrap_http_scanner_stop_scan (http_scanner_connector_t connector)
{
  if (!mock_scan_setup)
    return __real_http_scanner_stop_scan (connector);
  assert_that (connector, is_not_null);
  assert_that (current_scanner_task, is_equal_to (42));
  assert_that (global_current_report, is_equal_to (84));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  stop_calls++;
  if (missing_stop_response)
    return NULL;
  http_scanner_resp_t response = g_malloc0 (sizeof (*response));
  response->code = mocked_stop_code;
  return response;
}

int
__wrap_delete_http_scanner_scan_with_retry (http_scanner_connector_t connector,
                                           const char *scan_id)
{
  if (!mock_scan_setup)
    return __real_delete_http_scanner_scan_with_retry (connector, scan_id);
  assert_that (connector, is_not_null);
  assert_that (scan_id, is_equal_to_string ("report-uuid"));
  delete_calls++;
  return mocked_delete_result;
}

http_scanner_error_t
__wrap_http_scanner_connector_free (http_scanner_connector_t connector)
{
  if (!mock_scan_setup)
    return __real_http_scanner_connector_free (connector);
  g_free (connector);
  return HTTP_SCANNER_OK;
}

int
__wrap_init_sentry (void)
{
  return mock_scan_setup ? 0 : __real_init_sentry ();
}

void
__wrap_gvm_close_sentry (void)
{
  if (!mock_scan_setup)
    __real_gvm_close_sentry ();
  else
    sentry_closes++;
}

void
__wrap_reinit_manage_process (void)
{
  if (!mock_scan_setup)
    __real_reinit_manage_process ();
  else
    reinit_calls++;
}

void
__wrap_manage_session_init (const char *uuid)
{
  if (!mock_scan_setup)
    __real_manage_session_init (uuid);
  else
    {
      assert_that (reinit_calls, is_equal_to (1));
      session_calls++;
    }
}

void __attribute__ ((noreturn))
__wrap_exit (int status)
{
  if (!capture_handler_exit)
    __real_exit (status);
  handler_exit_status = status;
  longjmp (handler_exit, 1);
}

static scan_lifecycle_result_t
mock_scan_start (task_t task, target_t target, const char *scan_id, int from,
                 gboolean wait_until_active, gboolean *discovery)
{
  assert_that (task, is_equal_to (42));
  assert_that (target, is_equal_to (77));
  assert_that (scan_id, is_equal_to_string ("report-0"));
  assert_that (from, is_equal_to (expected_start_from));
  assert_that (wait_until_active, is_false);
  assert_that (current_scanner_task, is_equal_to (42));
  assert_that (global_current_report, is_equal_to (84));
  assert_that (session_calls, is_equal_to (1));
  *discovery = backend_discovery;
  start_calls++;
  return start_result;
}

static scan_lifecycle_result_t
mock_scan_poll (task_t task, report_t report, const char *scan_id,
                time_t yield_time)
{
  assert_that (task, is_equal_to (42));
  assert_that (report, is_equal_to (84));
  assert_that (scan_id, is_equal_to_string ("report-0"));
  assert_that (yield_time, is_equal_to (0));
  poll_calls++;
  return poll_result;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan_start (task_t task, target_t target,
                                   const char *scan_id, int from,
                                   gboolean wait_until_active,
                                   gboolean *discovery)
{
  if (!mock_scan_setup)
    return __real_handle_openvasd_scan_start (task, target, scan_id, from,
                                              wait_until_active, discovery);
  assert_that (mocked_scanner_type == SCANNER_TYPE_OPENVASD
               || mocked_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR, is_true);
  return mock_scan_start (task, target, scan_id, from, wait_until_active, discovery);
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan (task_t task, report_t report, const char *scan_id,
                             time_t yield_time)
{
  if (!mock_scan_setup)
    return __real_handle_openvasd_scan (task, report, scan_id, yield_time);
  assert_that (mocked_scanner_type == SCANNER_TYPE_OPENVASD
               || mocked_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR, is_true);
  return mock_scan_poll (task, report, scan_id, yield_time);
}

static scan_lifecycle_result_t
mock_scan_end (task_t task, scan_lifecycle_result_t rc, gboolean discovery)
{
  assert_that (task, is_equal_to (42));
  assert_that (global_current_report, is_equal_to (84));
  assert_that (rc, is_equal_to (poll_result));
  assert_that (discovery, is_equal_to (backend_discovery));
  finalizer_calls++;
  return finalizer_result;
}

static void
check_stop_end (task_t task, scan_lifecycle_result_t rc, gboolean discovery)
{
  assert_that (task, is_equal_to (42));
  assert_that (current_scanner_task, is_equal_to (42));
  assert_that (global_current_report, is_equal_to (84));
  assert_that (rc, is_equal_to (SCAN_LIFECYCLE_STOPPED));
  assert_that (discovery, is_false);
  finalizer_calls++;
}

scan_lifecycle_result_t
__wrap_handle_openvasd_scan_end (task_t task, scan_lifecycle_result_t rc,
                                 gboolean discovery)
{
  if (!mock_scan_setup)
    return __real_handle_openvasd_scan_end (task, rc, discovery);
  assert_that (mocked_scanner_type == SCANNER_TYPE_OPENVASD
               || mocked_scanner_type == SCANNER_TYPE_OPENVASD_SENSOR, is_true);
  if (!capture_handler_exit)
    {
      check_stop_end (task, rc, discovery);
      return __real_handle_openvasd_scan_end (task, rc, discovery);
    }
  return mock_scan_end (task, rc, discovery);
}

#if ENABLE_SCAN_CLUSTER
scan_lifecycle_result_t
__wrap_handle_scan_cluster_openvasd_scan_start (task_t task, target_t target,
                                                const char *scan_id, int from,
                                                gboolean wait_until_active,
                                                gboolean *discovery)
{
  if (!mock_scan_setup)
    return __real_handle_scan_cluster_openvasd_scan_start (
      task, target, scan_id, from, wait_until_active, discovery);
  assert_that (mocked_scanner_type,
               is_equal_to (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
  return mock_scan_start (task, target, scan_id, from, wait_until_active, discovery);
}

scan_lifecycle_result_t
__wrap_handle_scan_cluster_openvasd_scan (task_t task, report_t report,
                                          const char *scan_id,
                                          time_t yield_time)
{
  if (!mock_scan_setup)
    return __real_handle_scan_cluster_openvasd_scan (task, report, scan_id,
                                                     yield_time);
  assert_that (mocked_scanner_type,
               is_equal_to (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
  return mock_scan_poll (task, report, scan_id, yield_time);
}

scan_lifecycle_result_t
__wrap_handle_scan_cluster_openvasd_scan_end (task_t task,
                                              scan_lifecycle_result_t rc,
                                              gboolean discovery)
{
  if (!mock_scan_setup)
    return __real_handle_scan_cluster_openvasd_scan_end (task, rc, discovery);
  assert_that (mocked_scanner_type,
               is_equal_to (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
  if (!capture_handler_exit)
    {
      check_stop_end (task, rc, discovery);
      return __real_handle_scan_cluster_openvasd_scan_end (task, rc, discovery);
    }
  return mock_scan_end (task, rc, discovery);
}
#endif

pid_t
__wrap_fork (void)
{
  if (!mock_scan_setup)
    return __real_fork ();
  fork_calls++;
  if (mocked_fork_result < 0)
    errno = EAGAIN;
  return mocked_fork_result;
}

target_t
__wrap_task_target (task_t task)
{
  if (!mock_scan_setup)
    return __real_task_target (task);
  assert_that (task, is_equal_to (42));
  return 0;
}

Ensure (manage, direct_fork_returns_report_and_releases_parent_context)
{
  char *uuid = NULL;
  mock_scan_setup = TRUE;
  assert_that (fork_openvasd_scan_handler (42, 77, 0, &uuid), is_equal_to (0));
  assert_that (uuid, is_equal_to_string ("report-0"));
  assert_that (global_current_report, is_equal_to (0));
  assert_that (current_scanner_task, is_equal_to (0));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (fork_calls, is_equal_to (1));
  g_free (uuid);
}

Ensure (manage, failed_fork_interrupts_report_and_records_error)
{
  char *uuid = NULL;
  mock_scan_setup = TRUE;
  mocked_fork_result = -1;
  assert_that (fork_openvasd_scan_handler (42, 77, 0, &uuid), is_equal_to (-9));
  assert_that (uuid, is_null);
  assert_that (report_setup_calls, is_equal_to (1));
  assert_that (fork_calls, is_equal_to (1));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (last_report_status, is_equal_to (TASK_STATUS_INTERRUPTED));
  assert_that (status_update_report, is_equal_to (84));
  assert_that (error_results, is_equal_to (1));
  assert_that (current_scanner_task, is_equal_to (0));
  assert_that (global_current_report, is_equal_to (0));
}

Ensure (manage, failed_report_setup_does_not_fork)
{
  char *uuid = NULL;
  mock_scan_setup = TRUE;
  report_setup_result = -1;
  assert_that (fork_openvasd_scan_handler (42, 77, 0, &uuid), is_equal_to (-1));
  assert_that (uuid, is_null);
  assert_that (fork_calls, is_equal_to (0));
  assert_that (current_scanner_task, is_equal_to (0));
  assert_that (global_current_report, is_equal_to (0));
}

static void
run_mock_scan_child (void)
{
  capture_handler_exit = TRUE;
  if (setjmp (handler_exit) == 0)
    {
      fork_openvasd_scan_handler (42, 77, expected_start_from, NULL);
      assert_that (FALSE, is_true);
    }
  capture_handler_exit = FALSE;
}

Ensure (manage, forked_handler_selects_backend_and_finalization)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD,
    SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  const struct
  {
    scan_lifecycle_result_t start, poll, end;
    int exit_code;
  } cases[] = {
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED,
     0},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_STOPPED, SCAN_LIFECYCLE_STOPPED,
     -2},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_DELETED, SCAN_LIFECYCLE_DELETED,
     -2},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_INTERRUPTED,
     SCAN_LIFECYCLE_INTERRUPTED, -3},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_DELETION_FAILED,
     SCAN_LIFECYCLE_DELETION_FAILED, -3},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_INVALID_CONTEXT,
     SCAN_LIFECYCLE_INVALID_CONTEXT, -3},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_POLL_FAILED,
     SCAN_LIFECYCLE_POLL_FAILED, -1},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_LOCAL_STOP,
     SCAN_LIFECYCLE_LOCAL_STOP, -4},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_RETRY, SCAN_LIFECYCLE_RETRY, 1},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_ACTIVE, SCAN_LIFECYCLE_ACTIVE, 2},
    {SCAN_LIFECYCLE_START_FAILED, SCAN_LIFECYCLE_FINISHED,
     SCAN_LIFECYCLE_FINISHED, -1},
    {SCAN_LIFECYCLE_STOPPED, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED,
     -1},
    {SCAN_LIFECYCLE_DELETED, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED,
     -1},
    {SCAN_LIFECYCLE_DELETION_FAILED, SCAN_LIFECYCLE_FINISHED,
     SCAN_LIFECYCLE_FINISHED, -1},
    {SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED,
     -1},
    {SCAN_LIFECYCLE_ACTIVE, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_FINISHED,
     -1},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_FINISHED, SCAN_LIFECYCLE_DELETED,
     -2},
    {SCAN_LIFECYCLE_STARTED, SCAN_LIFECYCLE_FINISHED,
     SCAN_LIFECYCLE_DELETION_FAILED, -3},
  };
  mock_scan_setup = TRUE;
  mocked_fork_result = 0;
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (size_t outcome = 0; outcome < G_N_ELEMENTS (cases); outcome++)
      for (int discovery = 0; discovery <= 1; discovery++)
        {
          gboolean cluster = types[type] == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
          mocked_scanner_type = types[type];
          backend_discovery = discovery;
          expected_start_from = cluster ? 0 : 1;
          start_result = cases[outcome].start;
          poll_result = cases[outcome].poll;
          finalizer_result = cases[outcome].end;
          current_scanner_task = 0;
          global_current_report = 0;
          start_calls = poll_calls = finalizer_calls = 0;
          reinit_calls = session_calls = sentry_closes = fork_calls = 0;
          handler_exit_status = -99;
          run_mock_scan_child ();
          assert_that (handler_exit_status,
                       is_equal_to (cases[outcome].exit_code));
          assert_that (start_calls, is_equal_to (1));
          assert_that (poll_calls,
                       is_equal_to (start_result == SCAN_LIFECYCLE_STARTED));
          assert_that (finalizer_calls,
                       is_equal_to (start_result == SCAN_LIFECYCLE_STARTED));
          assert_that (reinit_calls, is_equal_to (1));
          assert_that (session_calls, is_equal_to (1));
          assert_that (sentry_closes, is_equal_to (1));
          assert_that (fork_calls, is_equal_to (1));
        }
}

Ensure (manage, pre_run_decisions_map_to_run_request_results)
{
  const struct
  {
    scan_pre_run_result_t pre_run;
    run_task_return_t request;
  } cases[] = {
    {SCAN_PRE_RUN_OK, RUN_TASK_OK_REQUESTED},
    {SCAN_PRE_RUN_ACTIVE, RUN_TASK_ACTIVE},
    {SCAN_PRE_RUN_RESUME_UNSUPPORTED, RUN_TASK_RESUME_UNSUPPORTED},
    {SCAN_PRE_RUN_ERROR, RUN_TASK_INTERNAL_ERROR},
    {SCAN_PRE_RUN_NOT_CONFIGURED, RUN_TASK_SCAN_CLUSTER_NOT_CONFIGURED},
    {SCAN_PRE_RUN_FEATURE_DISABLED, RUN_TASK_FEATURE_DISABLED},
    {SCAN_PRE_RUN_DELETION_IN_PROGRESS, RUN_TASK_DELETION_IN_PROGRESS},
    {(scan_pre_run_result_t) 42, RUN_TASK_INTERNAL_ERROR},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    assert_that (map_scan_pre_run_result_to_run_task_result (cases[i].pre_run),
                 is_equal_to (cases[i].request));
}

Ensure (manage, pre_run_checks_select_scanner_policy_before_dispatch)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD, SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  mock_scan_setup = TRUE;
  set_use_scan_queue (TRUE);
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (int openvasd = 0; openvasd <= 1; openvasd++)
      for (int cluster = 0; cluster <= 1; cluster++)
        for (expected_start_from = 0; expected_start_from <= 1;
             expected_start_from++)
          {
            char *uuid = NULL;
            gboolean cluster_scan = types[type] == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
            mocked_scanner_type = types[type];
            g_setenv ("GVMD_ENABLE_OPENVASD", openvasd ? "1" : "0", TRUE);
            g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", cluster ? "1" : "0", TRUE);
            runtime_flags_init ();
            queued_reports = fork_calls = 0;
            current_scanner_task = 0;
            global_current_report = 0;
            mocked_task_status = TASK_STATUS_NEW;
            last_report_status = TASK_STATUS_NEW;
            run_task_return_t expected = cluster_scan && expected_start_from
              ? RUN_TASK_RESUME_UNSUPPORTED
              : !openvasd || (cluster_scan && !cluster)
                  ? RUN_TASK_FEATURE_DISABLED : RUN_TASK_OK_REQUESTED;
            assert_that (run_openvasd_task (42, expected_start_from, &uuid),
                         is_equal_to (expected));
            assert_that (uuid != NULL, is_equal_to (expected == 0));
            assert_that (queued_reports, is_equal_to (expected == 0));
            assert_that (fork_calls, is_equal_to (0));
            assert_that (global_current_report, is_equal_to (0));
            assert_that (mocked_task_status,
                         is_equal_to (expected ? TASK_STATUS_NEW
                                               : TASK_STATUS_REQUESTED));
            assert_that (last_report_status,
                         is_equal_to (expected ? TASK_STATUS_NEW
                                               : TASK_STATUS_REQUESTED));
            g_free (uuid);
          }
}

#if ENABLE_AGENTS || ENABLE_CONTAINER_SCANNING || ENABLE_WEB_APPLICATION_SCANNING
Ensure (manage, optional_scanner_requests_report_disabled_features)
{
  const struct
  {
    scanner_type_t type;
    const char *env;
    stop_task_return_t (*stop) (task_t);
  } cases[] = {
#if ENABLE_AGENTS
    {SCANNER_TYPE_AGENT_CONTROLLER, "GVMD_ENABLE_AGENTS", NULL},
#endif
#if ENABLE_CONTAINER_SCANNING
    {SCANNER_TYPE_CONTAINER_IMAGE, "GVMD_ENABLE_CONTAINER_SCANNING",
     stop_container_image_task},
#endif
#if ENABLE_WEB_APPLICATION_SCANNING
    {SCANNER_TYPE_WEB_APPLICATION, "GVMD_ENABLE_WEB_APPLICATION_SCANNING",
     stop_web_application_task},
#endif
  };
  mock_scan_setup = TRUE;
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gchar *saved_env = g_strdup (g_getenv (cases[i].env));
      char *uuid = NULL;
      run_task_return_t result = RUN_TASK_INTERNAL_ERROR;
      g_setenv (cases[i].env, "0", TRUE);
      runtime_flags_init ();
      switch (cases[i].type)
        {
#if ENABLE_AGENTS
          case SCANNER_TYPE_AGENT_CONTROLLER:
            result = run_agent_control_task (42, &uuid);
            break;
#endif
#if ENABLE_CONTAINER_SCANNING
          case SCANNER_TYPE_CONTAINER_IMAGE:
            result = run_container_image_task (42, 0, &uuid);
            break;
#endif
#if ENABLE_WEB_APPLICATION_SCANNING
          case SCANNER_TYPE_WEB_APPLICATION:
            result = run_web_application_task (42, 0, &uuid);
            break;
#endif
          default:
            assert (0);
        }
      assert_that (result, is_equal_to (RUN_TASK_FEATURE_DISABLED));
      assert_that (uuid, is_null);
      if (cases[i].stop)
        {
          assert_that (cases[i].stop (42),
                       is_equal_to (STOP_TASK_FEATURE_DISABLED));
          assert_that (stop_calls, is_equal_to (0));
          assert_that (end_time_updates, is_equal_to (0));
        }
      assert_that (report_setup_calls, is_equal_to (0));
      assert_that (queued_reports, is_equal_to (0));
      assert_that (fork_calls, is_equal_to (0));
      if (saved_env)
        g_setenv (cases[i].env, saved_env, TRUE);
      else
        g_unsetenv (cases[i].env);
      g_free (saved_env);
    }
  runtime_flags_init ();
}
#endif

Ensure (manage, osp_stop_protocol_results_map_to_request_results)
{
  const struct
  {
    int protocol_result;
    stop_task_return_t request_result;
  } cases[] = {
    {-1, STOP_TASK_INTERNAL_ERROR},
    {0, STOP_TASK_OK_STOPPED},
    {1, STOP_TASK_SEND_INTERNAL_ERROR},
    {2, STOP_TASK_SEND_TIMEOUT},
    {3, STOP_TASK_RECEIVE_TIMEOUT},
    {4, STOP_TASK_DELETE_FAILED},
    {-2, STOP_TASK_INTERNAL_ERROR},
    {99, STOP_TASK_INTERNAL_ERROR},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    assert_that (map_stop_osp_task_rc_to_stop_task_rc (cases[i].protocol_result),
                 is_equal_to (cases[i].request_result));
}

Ensure (manage, openvasd_stop_results_map_to_request_results)
{
  assert_that (map_stop_openvasd_task_rc_to_stop_task_rc (0),
               is_equal_to (STOP_TASK_OK_STOPPED));
  assert_that (map_stop_openvasd_task_rc_to_stop_task_rc (1),
               is_equal_to (STOP_TASK_OK_STOP_REQUESTED));
  assert_that (map_stop_openvasd_task_rc_to_stop_task_rc (-1),
               is_equal_to (STOP_TASK_INTERNAL_ERROR));
  assert_that (map_stop_openvasd_task_rc_to_stop_task_rc (STOP_TASK_FEATURE_DISABLED),
               is_equal_to (STOP_TASK_FEATURE_DISABLED));
  assert_that (map_stop_openvasd_task_rc_to_stop_task_rc (4),
               is_equal_to (STOP_TASK_INTERNAL_ERROR));
}

Ensure (manage, report_preparation_failure_remains_generic_start_failure)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD, SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  mock_scan_setup = TRUE;
  set_use_scan_queue (TRUE);
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", "1", TRUE);
  runtime_flags_init ();
  report_setup_result = -1;
  mocked_task_status = TASK_STATUS_NEW;
  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      char *uuid = NULL;
      mocked_scanner_type = types[i];
      assert_that (run_openvasd_task (42, 0, &uuid),
                   is_equal_to (RUN_TASK_INTERNAL_ERROR));
      assert_that (uuid, is_null);
      assert_that (mocked_task_status, is_equal_to (TASK_STATUS_NEW));
      assert_that (queued_reports, is_equal_to (0));
      assert_that (fork_calls, is_equal_to (0));
      assert_that (global_current_report, is_equal_to (0));
      assert_that (current_scanner_task, is_equal_to (0));
    }
}

Ensure (manage, task_status_categories)
{
  const struct
  {
    task_status_t status;
    gboolean stopping, terminal, active, deleting;
  } cases[] = {
    {TASK_STATUS_NEW, FALSE, FALSE, FALSE, FALSE},
    {TASK_STATUS_REQUESTED, FALSE, FALSE, TRUE, FALSE},
    {TASK_STATUS_QUEUED, FALSE, FALSE, TRUE, FALSE},
    {TASK_STATUS_RUNNING, FALSE, FALSE, TRUE, FALSE},
    {TASK_STATUS_PROCESSING, FALSE, FALSE, TRUE, FALSE},
    {TASK_STATUS_STOP_REQUESTED, TRUE, FALSE, TRUE, FALSE},
    {TASK_STATUS_STOP_WAITING, TRUE, FALSE, TRUE, FALSE},
    {TASK_STATUS_DONE, FALSE, TRUE, FALSE, FALSE},
    {TASK_STATUS_STOPPED, FALSE, TRUE, FALSE, FALSE},
    {TASK_STATUS_INTERRUPTED, FALSE, TRUE, FALSE, FALSE},
    {TASK_STATUS_DELETE_REQUESTED, FALSE, FALSE, FALSE, TRUE},
    {TASK_STATUS_DELETE_WAITING, FALSE, FALSE, FALSE, TRUE},
    {TASK_STATUS_DELETE_ULTIMATE_REQUESTED, FALSE, FALSE, FALSE, TRUE},
    {TASK_STATUS_DELETE_ULTIMATE_WAITING, FALSE, FALSE, FALSE, TRUE},
    {(task_status_t) -1, FALSE, FALSE, FALSE, FALSE},
    {(task_status_t) 15, FALSE, FALSE, FALSE, FALSE},
  };

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      assert_that (task_status_stopping (cases[i].status),
                   is_equal_to (cases[i].stopping));
      assert_that (task_status_terminal (cases[i].status),
                   is_equal_to (cases[i].terminal));
      assert_that (task_status_active (cases[i].status),
                   is_equal_to (cases[i].active));
      assert_that (task_status_deleting (cases[i].status),
                   is_equal_to (cases[i].deleting));
    }
}

#if ENABLE_SCAN_CLUSTER
Ensure (manage, cluster_configuration_checked_before_report_setup)
{
  const scanner_type_t types[] = {SCANNER_TYPE_OPENVASD,
                                  SCANNER_TYPE_OPENVASD_SENSOR,
                                  SCANNER_TYPE_SCAN_CLUSTER_OPENVASD};
  mock_scan_setup = TRUE;
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", "1", TRUE);
  runtime_flags_init ();
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (int ready = 0; ready <= 1; ready++)
      for (int use_queue = 0; use_queue <= 1; use_queue++)
        {
          char *uuid = NULL;
          mocked_scanner_type = types[type];
          mocked_cluster_config_ready = ready;
          set_use_scan_queue (use_queue);
          mocked_task_status = last_report_status = TASK_STATUS_NEW;
          current_scanner_task = global_current_report = 0;
          report_setup_calls = queued_reports = fork_calls = 0;
          cluster_readiness_checks = 0;
          run_task_return_t expected =
            !ready && types[type] == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
              ? RUN_TASK_SCAN_CLUSTER_NOT_CONFIGURED
              : RUN_TASK_OK_REQUESTED;
          /* Successful dispatch uses the queue fixture. Rejected starts must
           * also precede target/report setup on the fork path. */
          if (expected == RUN_TASK_OK_REQUESTED && !use_queue)
            continue;
          assert_that (run_openvasd_task (42, 0, &uuid),
                       is_equal_to (expected));
          assert_that (uuid != NULL,
                       is_equal_to (expected == RUN_TASK_OK_REQUESTED));
          assert_that (report_setup_calls,
                       is_equal_to (expected == RUN_TASK_OK_REQUESTED));
          assert_that (queued_reports,
                       is_equal_to (expected == RUN_TASK_OK_REQUESTED));
          assert_that (fork_calls, is_equal_to (0));
          assert_that (
            cluster_readiness_checks,
            is_equal_to (types[type] == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD));
          assert_that (mocked_task_status,
                       is_equal_to (expected == RUN_TASK_OK_REQUESTED
                                      ? TASK_STATUS_REQUESTED
                                      : TASK_STATUS_NEW));
          assert_that (last_report_status, is_equal_to (mocked_task_status));
          assert_that (current_scanner_task, is_equal_to (0));
          assert_that (global_current_report, is_equal_to (0));
          g_free (uuid);
        }

  mocked_cluster_config_ready = FALSE;
  cluster_readiness_checks = 0;
  assert_that (pre_run_scan_cluster_openvasd_scan (42, 1),
               is_equal_to (SCAN_PRE_RUN_RESUME_UNSUPPORTED));
  g_setenv ("GVMD_ENABLE_OPENVASD", "0", TRUE);
  runtime_flags_init ();
  assert_that (pre_run_scan_cluster_openvasd_scan (42, 0),
               is_equal_to (SCAN_PRE_RUN_FEATURE_DISABLED));
  assert_that (cluster_readiness_checks, is_equal_to (0));
}

Ensure (manage, cluster_pre_run_rejects_active_and_deleting_tasks)
{
  const struct
  {
    task_status_t status;
    int result;
  } cases[] = {
    {TASK_STATUS_REQUESTED, 1},
    {TASK_STATUS_QUEUED, 1},
    {TASK_STATUS_RUNNING, 1},
    {TASK_STATUS_PROCESSING, 1},
    {TASK_STATUS_STOP_REQUESTED, 1},
    {TASK_STATUS_STOP_WAITING, 1},
    {TASK_STATUS_DELETE_REQUESTED, RUN_TASK_DELETION_IN_PROGRESS},
    {TASK_STATUS_DELETE_WAITING, RUN_TASK_DELETION_IN_PROGRESS},
    {TASK_STATUS_DELETE_ULTIMATE_REQUESTED, RUN_TASK_DELETION_IN_PROGRESS},
    {TASK_STATUS_DELETE_ULTIMATE_WAITING, RUN_TASK_DELETION_IN_PROGRESS},
  };
  const task_status_t inactive[] = {
    TASK_STATUS_NEW, TASK_STATUS_DONE, TASK_STATUS_STOPPED, TASK_STATUS_INTERRUPTED,
  };
  mock_scan_setup = TRUE;
  mocked_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  mocked_cluster_config_ready = FALSE;
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", "1", TRUE);
  runtime_flags_init ();

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    for (int use_queue = 0; use_queue <= 1; use_queue++)
      {
        char *uuid = NULL;
        set_use_scan_queue (use_queue);
        mocked_task_status = cases[i].status;
        current_scanner_task = 7;
        global_current_report = 8;
        assert_that (run_openvasd_task (42, 0, &uuid),
                     is_equal_to (cases[i].result));
        assert_that (uuid, is_null);
        assert_that (mocked_task_status, is_equal_to (cases[i].status));
        assert_that (last_report_status, is_equal_to (TASK_STATUS_NEW));
        assert_that (report_setup_calls, is_equal_to (0));
        assert_that (queued_reports, is_equal_to (0));
        assert_that (fork_calls, is_equal_to (0));
        assert_that (current_scanner_task, is_equal_to (7));
        assert_that (global_current_report, is_equal_to (8));
      }
  assert_that (cluster_readiness_checks, is_equal_to (0));
  mocked_cluster_config_ready = TRUE;
  for (size_t i = 0; i < G_N_ELEMENTS (inactive); i++)
    {
      mocked_task_status = inactive[i];
      assert_that (pre_run_scan_cluster_openvasd_scan (42, 0),
                   is_equal_to (SCAN_PRE_RUN_OK));
      assert_that (mocked_task_status, is_equal_to (inactive[i]));
    }
}

Ensure (manage, cluster_inactive_stop_preserves_context)
{
  mock_scan_setup = TRUE;
  mocked_running_report = 0;
  mocked_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  runtime_flags_init ();
  current_scanner_task = 7;
  global_current_report = 8;
  assert_that (stop_openvasd_task (42), is_equal_to (0));
  assert_that (current_scanner_task, is_equal_to (7));
  assert_that (global_current_report, is_equal_to (8));
  assert_that (finalizer_calls, is_equal_to (0));
}

Ensure (manage, cluster_stop_leaves_finalization_to_scan_handler)
{
  mock_scan_setup = TRUE;
  mocked_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  mocked_task_status = TASK_STATUS_RUNNING;
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  runtime_flags_init ();
  current_scanner_task = 7;
  global_current_report = 8;
  assert_that (stop_openvasd_task (42), is_equal_to (1));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (last_report_status, is_equal_to (TASK_STATUS_STOP_REQUESTED));
  assert_that (end_time_updates, is_equal_to (0));
  assert_that (stop_calls, is_equal_to (0));
  assert_that (delete_calls, is_equal_to (0));
  assert_that (current_scanner_task, is_equal_to (7));
  assert_that (global_current_report, is_equal_to (8));
  assert_that (finalizer_calls, is_equal_to (1));
}
#endif

Ensure (manage, disabled_openvasd_stop_preserves_task_and_context)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD, SCANNER_TYPE_OPENVASD_SENSOR,
#if ENABLE_SCAN_CLUSTER
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
#endif
  };
  mock_scan_setup = TRUE;
  g_setenv ("GVMD_ENABLE_OPENVASD", "0", TRUE);
  runtime_flags_init ();
  current_scanner_task = 7;
  global_current_report = 8;
  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    for (int active = 0; active <= 1; active++)
      {
        mocked_scanner_type = types[i];
        mocked_running_report = active ? 84 : 0;
        mocked_task_status = active ? TASK_STATUS_RUNNING : TASK_STATUS_NEW;
        assert_that (stop_openvasd_task (42),
                     is_equal_to (STOP_TASK_FEATURE_DISABLED));
        assert_that (mocked_task_status,
                     is_equal_to (active ? TASK_STATUS_RUNNING : TASK_STATUS_NEW));
        assert_that (last_report_status, is_equal_to (TASK_STATUS_NEW));
        assert_that (stop_calls, is_equal_to (0));
        assert_that (delete_calls, is_equal_to (0));
        assert_that (finalizer_calls, is_equal_to (0));
        assert_that (end_time_updates, is_equal_to (0));
        assert_that (current_scanner_task, is_equal_to (7));
        assert_that (global_current_report, is_equal_to (8));
      }
}

Ensure (manage, direct_stop_preserves_completion_policy_and_context)
{
  const scanner_type_t types[] = {SCANNER_TYPE_OPENVASD,
                                  SCANNER_TYPE_OPENVASD_SENSOR};
  mock_scan_setup = TRUE;
  g_setenv ("GVMD_ENABLE_OPENVASD", "1", TRUE);
  runtime_flags_init ();
  for (size_t type = 0; type < G_N_ELEMENTS (types); type++)
    for (int outcome = 0; outcome < 5; outcome++)
      {
        mocked_scanner_type = types[type];
        mocked_task_status = TASK_STATUS_RUNNING;
        connection_fails = outcome == 1;
        missing_stop_response = outcome == 2;
        mocked_stop_code = outcome == 3 ? -1 : 200;
        mocked_delete_result = outcome == 4 ? 4 : 0;
        stop_calls = delete_calls = end_time_updates = finalizer_calls = 0;
        current_scanner_task = 7;
        global_current_report = 8;
        assert_that (stop_openvasd_task (42),
                     is_equal_to (outcome == 0 ? 0 : outcome == 4 ? 4 : -1));
        assert_that (mocked_task_status, is_equal_to (TASK_STATUS_STOPPED));
        assert_that (last_report_status, is_equal_to (TASK_STATUS_STOPPED));
        assert_that (end_time_updates, is_equal_to (2));
        assert_that (stop_calls, is_equal_to (!connection_fails));
        assert_that (delete_calls, is_equal_to (outcome == 0 || outcome == 4));
        assert_that (current_scanner_task, is_equal_to (7));
        assert_that (global_current_report, is_equal_to (8));
        assert_that (finalizer_calls, is_equal_to (1));
      }
}

Ensure (manage, queue_report_setup_releases_parent_report)
{
  mock_scan_setup = TRUE;
  global_current_report = 0;
  for (int i = 0; i < 2; i++)
    {
      char *uuid = NULL;
      assert_that (queue_scan_task (42, 0, &uuid), is_equal_to (0));
      assert_that (uuid, is_not_null);
      assert_that (global_current_report, is_equal_to (0));
      g_free (uuid);
    }
  assert_that (queued_reports, is_equal_to (2));
  assert_that (mocked_task_status, is_equal_to (TASK_STATUS_REQUESTED));
  assert_that (last_report_status, is_equal_to (TASK_STATUS_REQUESTED));
}

/* Scanner type policies are independent of enabled features and permissions. */

Ensure (manage, configurable_scanner_type_policies)
{
  const struct
  {
    scanner_type_t type;
    int can_clone;
  } cases[] = {{SCANNER_TYPE_OPENVAS, 1},
               {SCANNER_TYPE_OSP_SENSOR, 1},
               {SCANNER_TYPE_OPENVASD, 1},
               {SCANNER_TYPE_AGENT_CONTROLLER, 0},
               {SCANNER_TYPE_OPENVASD_SENSOR, 1},
               {SCANNER_TYPE_AGENT_CONTROLLER_SENSOR, 0},
               {SCANNER_TYPE_CONTAINER_IMAGE, 1},
               {SCANNER_TYPE_WEB_APPLICATION, 1}};

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      assert_that (scanner_type_creatable (cases[i].type), is_equal_to (1));
      assert_that (scanner_type_modifiable (cases[i].type), is_equal_to (1));
      assert_that (scanner_type_cloneable (cases[i].type),
                   is_equal_to (cases[i].can_clone));
    }
}

Ensure (manage, cve_scanner_type_is_valid_but_cannot_be_managed)
{
  assert_that (scanner_type_valid (SCANNER_TYPE_CVE), is_equal_to (1));
  assert_that (scanner_type_creatable (SCANNER_TYPE_CVE), is_equal_to (0));
  assert_that (scanner_type_modifiable (SCANNER_TYPE_CVE), is_equal_to (0));
  assert_that (scanner_type_cloneable (SCANNER_TYPE_CVE), is_equal_to (0));
}

Ensure (manage, invalid_scanner_types_cannot_be_managed)
{
  const scanner_type_t types[] = {(scanner_type_t) -1,
                                  SCANNER_TYPE_NONE,
                                  1,
                                  4,
                                  SCANNER_TYPE_MAX,
                                  (scanner_type_t) (SCANNER_TYPE_MAX + 1)};

  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      assert_that (scanner_type_creatable (types[i]), is_equal_to (0));
      assert_that (scanner_type_modifiable (types[i]), is_equal_to (0));
      assert_that (scanner_type_cloneable (types[i]), is_equal_to (0));
    }
}

Ensure (manage, scan_cluster_scanner_type_is_predefined_only)
{
  assert_that (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD, is_equal_to (12));
  assert_that (SCANNER_TYPE_MAX, is_equal_to (13));
  assert_that (scanner_type_valid (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (1));
  assert_that (scanner_type_creatable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (scanner_type_modifiable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (scanner_type_cloneable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (
    scanner_type_supports_unix_sockets (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
    is_equal_to (0));
}

Ensure (manage, scan_cluster_scanner_requires_both_features)
{
  const struct
  {
    const char *cluster;
    const char *openvasd;
    scanner_feature_status_t expected;
  } cases[] = {{"0", "0", SCANNER_FEATURE_SCAN_CLUSTER_DISABLED},
               {"0", "1", SCANNER_FEATURE_SCAN_CLUSTER_DISABLED},
               {"1", "0", SCANNER_FEATURE_OPENVASD_DISABLED},
               {"1", "1", SCANNER_FEATURE_OK}};
  gchar *saved_cluster = g_strdup (g_getenv ("GVMD_ENABLE_SCAN_CLUSTER"));
  gchar *saved_openvasd = g_strdup (g_getenv ("GVMD_ENABLE_OPENVASD"));

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      scanner_feature_status_t expected = cases[i].expected;

#if !ENABLE_SCAN_CLUSTER
      expected = SCANNER_FEATURE_SCAN_CLUSTER_DISABLED;
#endif
      g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", cases[i].cluster, TRUE);
      g_setenv ("GVMD_ENABLE_OPENVASD", cases[i].openvasd, TRUE);
      runtime_flags_init ();

      assert_that (check_scanner_feature (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
                   is_equal_to (expected));
      assert_that (check_scanner_feature (SCANNER_TYPE_OPENVASD),
                   is_equal_to (cases[i].openvasd[0] == '1'
                                  ? SCANNER_FEATURE_OK
                                  : SCANNER_FEATURE_OPENVASD_DISABLED));
    }

  if (saved_cluster)
    g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", saved_cluster, TRUE);
  else
    g_unsetenv ("GVMD_ENABLE_SCAN_CLUSTER");
  if (saved_openvasd)
    g_setenv ("GVMD_ENABLE_OPENVASD", saved_openvasd, TRUE);
  else
    g_unsetenv ("GVMD_ENABLE_OPENVASD");
  runtime_flags_init ();
  g_free (saved_cluster);
  g_free (saved_openvasd);
}

/* truncate_certificate */

Ensure (manage, truncate_certificate_given_truncated)
{
  const gchar *given;
  gchar *truncated;

  given = "-----BEGIN CERTIFICATE-----\n"
          "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
          "BgNVBAsTIUNlcnRpZmljYXRlIEF1dGhvcml0eSBmb3IgYy5sb2NhbDESMBAGA1UE\n"
          "ChMJR1ZNIFVzZXJzMRMwEQYDVQQHEwpPc25hYnJ1ZWNrMQswCQYDVQQGEwJERTAe\n"
          "Fw0xODA0MTgxNzE2MzFaFw0yODA0MTcxNzE2MzFaMGIxKjAoBgNVBAsTIUNlcnRp\n"
          "ZmljYXRlIEF1dGhvcml0eSBmb3IgYy5sb2NhbDESMBAGA1UEChMJR1ZNIFVzZXJz\n"
          "MRMwEQYDVQQHEwpPc25hYnJ1ZWNrMQswCQYDVQQGEwJERTCCAaIwDQYJKoZIhvcN\n"
          "AQEBBQADggGPADCCAYoCggGBAN7Xjg8ZUAVg3URxV8DJ7DhArjEzR7m1BKYC3PPu\n"
          "yaAnRZqed4eZo9t6Gk+EvZxjkyN79Sooz9xpYV43naBLzTJlgbTIhkKDi9t9kB9O\n"
          "5kA8b5YxKDHaVmmJ1oxR3k115fLtBcwyjt6juL4FvyP+zJ7v1bLcXSjgUytuAce1\n"
          "C2BTLP8IaLde1bkhxINnD6moEarsZex0THQffPof6nI1gaPiDOXorzWCTegMnT1s\n"
          "26jRvQog8H7Tw+TvGwENW28MwrTy5ZnzwWIND64vmPy3oC5LQhTacd++84CstuZ9\n"
          "nI4mXh++gXRqP7lx9CSpVH+z7/Lo9S3JkWvl756m1ieJtX6bJtAadDdOsofbgasN\n"
          "xhJ42oxjjxdYdH5s0AX2frv+OvnBIWCGN9/6Tws1VCAF1SjIB7GRuyM7FcUoONtx\n"
          "svQiwNal/hOCN6DbCSM/ff76G4VwKOUlpY3GJdveTugum7V7VN9hYBSBcK45diAd\n"
          "b0ZZiRSq9T61/zFayeVQWPiWfwIDAQABo0MwQTAPBgNVHRMBAf8EBTADAQH/MA8G\n"
          "A1UdDwEB/wQFAwMHBgAwHQYDVR0OBBYEFBHD0+uQ+JXQmoUvLIJGldpGgaUdMA0G\n"
          "CSqGSIb3DQEBCwUAA4IBgQCqW2XCz2zMW14oKUu0jq33MKUE0MKG2VUy/JjVyUl9\n"
          "Vg2ZIuDFnX3qpGZJaHDOeFz3xYGcLny0QuKm4I+zYL6/rmDMhcHyuO3N+cOc+x4X\n"
          "4PRz8jydhrOMED16Tg0+o5L3JDplWpmsqUKu+sY378ZNdGPBIE1LIIzOjH296SWe\n"
          "0fztTTHLr56ftmakwC241Etmgf8ow95kxhFxbxB0hUFcIkCvi0S9eZ4ip0v/Yo2z\n"
          "lZ/DYl9GnkdnwlHB/f1/iZzrn7arEKwhqE8L/STJH+K0nJT4IGQZnyUfId7Jb+lO\n"
          "HWIyYyrUHkqIRqfybZrDXPTYGW/NvheOm8OTQmz65ySLWWNVpy2TRoLD3198GSF9\n"
          "fnkIVNvsMB5h5uCzboV+HqkYX72wg1Vfda0/8M/riYbEaxNcKKfuReoPNoCOBC8h\n"
          "NKOM6mBOCkc7MifVDVwCxaVlvGX5fKzHDhfSoNreotdL2mFJfk15Jjk4w3bmgiVT\n"
          "u1UuTizi5guqzOf+57s4o7Q=\n"
          "-----END CERTIFICATE-----\n";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_equal_to_string (given));
  g_free (truncated);
}

Ensure (manage, truncate_certificate_empty_string)
{
  const gchar *given;
  gchar *truncated;

  given = "";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_null);
  g_free (truncated);
}

Ensure (manage, truncate_certificate_invalid_certificate)
{
  const gchar *given;
  gchar *truncated;

  given = "foo bar baz";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_null);
  g_free (truncated);
}

Ensure (manage, truncate_certificate_extra_data)
{
  const gchar *given, *expected;
  gchar *truncated;
  given = "-----BEGIN CERTIFICATE-----\n"
          "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
          "-----END CERTIFICATE-----\n"
          "u1UuTizi5guqzOf+57s4o7Q=\n";
  expected =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
    "-----END CERTIFICATE-----\n";
  truncated = truncate_certificate (given);
  assert_that (truncated, is_equal_to_string (expected));
  g_free (truncated);
}

/* truncate_text */

Ensure (manage, truncate_text_truncates)
{
  gchar *given;

  given = g_strdup ("1234567890");

  truncate_text (given, 4, 0 /* Not XML. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string ("1234"));
  g_free (given);
}

Ensure (manage, truncate_text_preserves_utf8_characters)
{
  gchar at_boundary[] = "AéZ";
  gchar inside_character[] = "AéZ";

  truncate_text (at_boundary, 1, FALSE, NULL);
  assert_that (at_boundary, is_equal_to_string ("A"));

  truncate_text (inside_character, 2, FALSE, NULL);
  assert_that (inside_character, is_equal_to_string ("A"));
}

Ensure (manage, truncate_text_does_not_truncate)
{
  const gchar *original;
  gchar *given;

  original = "1234567890";
  given = g_strdup (original);
  truncate_text (given, 40, 0 /* Not XML. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string (original));
  g_free (given);
}

Ensure (manage, truncate_text_handles_null)
{
  truncate_text (NULL, 40, 0 /* Not XML. */, NULL /* No suffix. */);
}

Ensure (manage, truncate_text_appends_suffix)
{
  const gchar *suffix;
  gchar *given;

  suffix = "abc";
  given = g_strdup ("1234567890");

  truncate_text (given, strlen (suffix) + 1, 0 /* Not XML. */, suffix);
  assert_that (given, is_equal_to_string ("1abc"));
  g_free (given);
}

Ensure (manage, truncate_text_skips_suffix)
{
  const gchar *suffix;
  gchar *given;

  suffix = "abc";
  given = g_strdup ("1234567890");

  truncate_text (given,
                 /* Too little space for suffix. */
                 strlen (suffix) - 1,
                 /* Not XML. */
                 0, suffix);
  assert_that (given, is_equal_to_string ("12"));
  g_free (given);
}

Ensure (manage, truncate_text_preserves_xml)
{
  gchar *given;

  given = g_strdup ("12&nbsp;90");

  truncate_text (given, 5, 1 /* Preserve entities. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string ("12"));
  g_free (given);
}

/* xml_escape_text_truncated */

Ensure (manage, xml_escape_text_truncated_at_string_end)
{
  gchar *escaped;

  escaped = xml_escape_text_truncated ("Aé", 2, NULL);
  assert_that (escaped, is_equal_to_string ("A"));
  g_free (escaped);
}

/* get_certificate_info */

Ensure (manage, get_certificate_info_returns_serial)
{
  const gchar *certificate;
  gchar *serial;

  certificate = "-----BEGIN CERTIFICATE-----\n"
                "MIIDBzCCAe+gAwIBAgIQASNFZ4mrze8BI0VniavN7zANBgkqhkiG9w0BAQsFADAU\n"
                "MRIwEAYDVQQDDAlndm1kLXRlc3QwIBcNMjYxMTI4MjEyMjI0WhgPMjEyNjExMDQy\n"
                "MTIyMjRaMBQxEjAQBgNVBAMMCWd2bWQtdGVzdDCCASIwDQYJKoZIhvcNAQEBBQAD\n"
                "ggEPADCCAQoCggEBAJAM9g09jUg/gtk4zTzSi8+seUSrDoIlPAyDb3i3ZY3siwc7\n"
                "ku6EJhQ3Dd0uadc4kL2Pch4UUIqOxnEP03fkdNdQ9/j7ubtdtFi6YBvI+TqrwRxG\n"
                "T32EyYutup2CsoVACcTZ9vGuD9s7HKJ0E2TBGbJW/iUSOkTV485ORBzoqRdE8oXV\n"
                "bEFWpGr1njAc+H1GkhKiHERkYOwumBV3sY1jpllXfJ6ddg1YOIYX9E+9yM0lDbiF\n"
                "RXXa6O9FbXw4zbb6EVdr/+ShM09YB8IZI07OU+2uf4rbbvXKmj0YLbU66KmkrmPe\n"
                "JKBtB4fb0/qzCAbJ7wunJ4XD8aOx9jUqi/y2R6ECAwEAAaNTMFEwHQYDVR0OBBYE\n"
                "FENGry7WdEbZdLhLdYeKB4daJT2aMB8GA1UdIwQYMBaAFENGry7WdEbZdLhLdYeK\n"
                "B4daJT2aMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADtCPtYF\n"
                "hCk/J9UzZkQcoOTYLgLN+ZVXOONHKJnkFKecaZfe1c50FGuntSHabk4r+mCd9hgB\n"
                "H5IsTaLuso9qeIRIKxTpMOF6Ixk2T7kCxhRdnXYUSnKviZuQ1qH6iH31CDRZYJvC\n"
                "l7hNoxJGNFph5b/exxhBmxjw0KpMMmqDxh97DTFcGL4mnJ3lwotgB+iHhhKbhPrK\n"
                "9O2BHhfNXC+fdacRxfc5buFhkzQ//+QOe58jaoT+cPSI+JCumMoBGss/YNAwGG0N\n"
                "v0gC/i3QfOU2I7yFrid3Hh9XYqWdFOlnOHlDz5F8YUh8LVPNQCwM6sgkR8xx24E2\n"
                "zphf6bJ+1hyF3U8=\n"
                "-----END CERTIFICATE-----\n";

  serial = NULL;
  assert_that (get_certificate_info (certificate, -1, FALSE,
                                     NULL, NULL, NULL, NULL, NULL, NULL,
                                     &serial, NULL),
               is_equal_to (0));
  assert_that (serial,
               is_equal_to_string ("0123456789ABCDEF0123456789ABCDEF"));
  g_free (serial);
}

/* delete_reports */

// TODO
//
// To test this kind of function we need to isolate the code in the manage.c
// module.  So we need to create stubs/mocks in manage_tests.c that simulate
// init_report_iterator, next_report, delete_report_internal and
// cleanup_iterator.  Then we can use these stubs/mocks to create simple
// tests of delete_reports, like delete_reports_deletes_each_report_once or
// delete_reports_returns_negative_1_on_error.
//
// Should be easier to do after splitting Manager source code up.

#if ENABLE_AGENTS
static http_scanner_result_t
agent_test_record (const gchar *type, const gchar *ip, const gchar *name,
                   const gchar *value)
{
  return http_scanner_result_new (0, (gchar *) type, (gchar *) ip, "machine",
                                  "1.3.6.1.4.1.25623.1.0.103997", NULL, NULL,
                                  "message", (gchar *) name, (gchar *) value,
                                  "agent", "controller", "Agent ID");
}

Ensure (manage, agent_results_group_multiple_agents_and_preserve_aliases)
{
  GSList *records = NULL;
  GHashTable *addresses = g_hash_table_new (g_str_hash, g_str_equal);
  GHashTable *identities = NULL;

  records =
    g_slist_append (records, agent_test_record ("host_detail", "2001:db8::1",
                                                "agentID", "agent-a"));
  records = g_slist_append (
    records, agent_test_record ("alarm", "192.0.2.1", NULL, NULL));
  records = g_slist_append (
    records, agent_test_record ("alarm", "192.0.2.2", NULL, NULL));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "192.0.2.1",
                                                "agentID", "agent-a"));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "192.0.2.2",
                                                "agentID", "agent-b"));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "2001:db8::2",
                                                "agentID", "agent-b"));

  assert_that (consolidate_agent_scan_results (records, &identities), is_true);
  for (GSList *item = records; item; item = item->next)
    {
      http_scanner_result_t record = item->data;

      g_hash_table_add (addresses, record->ip_address);
      if (g_strcmp0 (record->detail_name, "agentID") == 0)
        assert_that (
          record->ip_address,
          is_equal_to_string (strcmp (record->detail_value, "agent-a") == 0
                                ? "192.0.2.1"
                                : "192.0.2.2"));
    }
  assert_that (g_hash_table_size (addresses), is_equal_to (2));
  assert_that (g_slist_length (records), is_equal_to (6));
  assert_that (g_hash_table_size (identities), is_equal_to (4));
  assert_that (
    ((http_scanner_result_t) g_hash_table_lookup (identities, "2001:db8::1"))
      ->ip_address,
    is_equal_to_string ("192.0.2.1"));
  assert_that (
    ((http_scanner_result_t) g_hash_table_lookup (identities, "2001:db8::2"))
      ->ip_address,
    is_equal_to_string ("192.0.2.2"));
  g_hash_table_destroy (identities);
  g_hash_table_destroy (addresses);
  g_slist_free_full (records, (GDestroyNotify) http_scanner_result_free);
}

Ensure (manage, agent_without_results_uses_first_reported_address)
{
  GSList *records = NULL;
  GHashTable *identities = NULL;

  records =
    g_slist_append (records, agent_test_record ("host_detail", "2001:db8::1",
                                                "hostname", "machine"));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "192.0.2.1",
                                                "agentID", "agent-a"));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "2001:db8::1",
                                                "agentID", "agent-a"));

  assert_that (consolidate_agent_scan_results (records, &identities), is_true);
  for (GSList *item = records; item; item = item->next)
    {
      http_scanner_result_t record = item->data;

      assert_that (record->ip_address, is_equal_to_string ("2001:db8::1"));
    }
  assert_that (g_slist_length (records), is_equal_to (3));
  assert_that (g_hash_table_size (identities), is_equal_to (2));
  assert_that (
    ((http_scanner_result_t) g_hash_table_lookup (identities, "192.0.2.1"))
      ->ip_address,
    is_equal_to_string ("2001:db8::1"));
  g_hash_table_destroy (identities);
  g_slist_free_full (records, (GDestroyNotify) http_scanner_result_free);
}

Ensure (manage,
        agent_scan_rejects_conflicting_address_identity_before_rewriting)
{
  GSList *records = NULL;
  GHashTable *identities = NULL;

  records =
    g_slist_append (records, agent_test_record ("host_detail", "192.0.2.1",
                                                "agentID", "agent-a"));
  records =
    g_slist_append (records, agent_test_record ("host_detail", "192.0.2.1",
                                                "agentID", "agent-b"));
  assert_that (consolidate_agent_scan_results (records, &identities), is_false);
  assert_that (identities, is_null);
  assert_that (g_slist_length (records), is_equal_to (2));
  g_slist_free_full (records, (GDestroyNotify) http_scanner_result_free);
}

Ensure (manage, agent_scan_keeps_unmapped_records_and_accepts_empty_results)
{
  GSList *records = NULL;
  GHashTable *identities = NULL;

  assert_that (consolidate_agent_scan_results (records, &identities), is_true);
  assert_that (records, is_null);
  g_hash_table_destroy (identities);
  records = g_slist_append (
    records, agent_test_record ("alarm", "192.0.2.1", NULL, NULL));
  assert_that (consolidate_agent_scan_results (records, &identities), is_true);
  assert_that (g_slist_length (records), is_equal_to (1));
  assert_that (((http_scanner_result_t) records->data)->ip_address,
               is_equal_to_string ("192.0.2.1"));
  g_hash_table_destroy (identities);
  g_slist_free_full (records, (GDestroyNotify) http_scanner_result_free);
}
#endif /* ENABLE_AGENTS */

Ensure (manage, run_task_checks_only_the_task_owner_window)
{
  const char *requester_uuid = "requester";
  gchar *saved_user_uuid = current_credentials.uuid;

  mock_scan_setup = mock_owner_window = TRUE;
  mocked_scanner_type = SCANNER_TYPE_OPENVAS;
  set_use_scan_queue (TRUE);
  current_credentials.uuid = g_strdup (requester_uuid);

  for (expected_start_from = 0; expected_start_from <= 1; expected_start_from++)
    {
      char *report_id = NULL;
      queued_reports = 0;

      active_window_user = "task-owner";
      assert_that (run_task ("shared-task", &report_id, expected_start_from),
                   is_equal_to (RUN_TASK_MAINTENANCE));
      assert_that (queued_reports, is_equal_to (0));

      active_window_user = requester_uuid;
      assert_that (run_task ("shared-task", &report_id, expected_start_from),
                   is_equal_to (RUN_TASK_OK_REQUESTED));
      assert_that (queued_reports, is_equal_to (1));
      g_free (report_id);
    }

  g_free (current_credentials.uuid);
  current_credentials.uuid = saved_user_uuid;
}

/* Test suite. */

int
main (int argc, char **argv, char **env)
{
  int ret;
  TestSuite *suite;

  setproctitle_init (argc, argv, env);
  suite = create_test_suite ();

#if ENABLE_AGENTS
  add_test_with_context (
    suite, manage, agent_results_group_multiple_agents_and_preserve_aliases);
  add_test_with_context (suite, manage,
                         agent_without_results_uses_first_reported_address);
  add_test_with_context (
    suite, manage,
    agent_scan_rejects_conflicting_address_identity_before_rewriting);
  add_test_with_context (
    suite, manage, agent_scan_keeps_unmapped_records_and_accepts_empty_results);
#endif

  add_test_with_context (suite, manage,
                         run_task_checks_only_the_task_owner_window);

  add_test_with_context (suite, manage,
                         disabled_openvasd_stop_preserves_task_and_context);

#if ENABLE_AGENTS || ENABLE_CONTAINER_SCANNING || ENABLE_WEB_APPLICATION_SCANNING
  add_test_with_context (suite, manage,
                         optional_scanner_requests_report_disabled_features);
#endif

  add_test_with_context (suite, manage,
                         pre_run_decisions_map_to_run_request_results);

  add_test_with_context (suite, manage,
                         openvasd_stop_results_map_to_request_results);

  add_test_with_context (suite, manage,
                         osp_stop_protocol_results_map_to_request_results);
  add_test_with_context (suite, manage,
                         report_preparation_failure_remains_generic_start_failure);

  add_test_with_context (suite, manage, task_status_categories);

  add_test_with_context (suite, manage,
                         direct_fork_returns_report_and_releases_parent_context);
  add_test_with_context (suite, manage, failed_report_setup_does_not_fork);
  add_test_with_context (suite, manage,
                         failed_fork_interrupts_report_and_records_error);
  add_test_with_context (suite, manage,
                         pre_run_checks_select_scanner_policy_before_dispatch);
  add_test_with_context (suite, manage,
                         forked_handler_selects_backend_and_finalization);
  add_test_with_context (suite, manage,
                         direct_stop_preserves_completion_policy_and_context);
  add_test_with_context (suite, manage,
                         queue_report_setup_releases_parent_report);
#if ENABLE_SCAN_CLUSTER
  add_test_with_context (suite, manage,
                         cluster_configuration_checked_before_report_setup);
  add_test_with_context (suite, manage,
                         cluster_pre_run_rejects_active_and_deleting_tasks);
  add_test_with_context (suite, manage,
                         cluster_inactive_stop_preserves_context);
  add_test_with_context (suite, manage,
                         cluster_stop_leaves_finalization_to_scan_handler);
#endif

  add_test_with_context (suite, manage, configurable_scanner_type_policies);
  add_test_with_context (suite, manage,
                         cve_scanner_type_is_valid_but_cannot_be_managed);
  add_test_with_context (suite, manage,
                         invalid_scanner_types_cannot_be_managed);
  add_test_with_context (suite, manage,
                         scan_cluster_scanner_type_is_predefined_only);
  add_test_with_context (suite, manage,
                         scan_cluster_scanner_requires_both_features);

  add_test_with_context (suite, manage, truncate_certificate_given_truncated);
  add_test_with_context (suite, manage, truncate_certificate_empty_string);
  add_test_with_context (suite, manage,
                         truncate_certificate_invalid_certificate);
  add_test_with_context (suite, manage, truncate_certificate_extra_data);

  add_test_with_context (suite, manage, truncate_text_truncates);
  add_test_with_context (suite, manage, truncate_text_preserves_utf8_characters);
  add_test_with_context (suite, manage, truncate_text_does_not_truncate);
  add_test_with_context (suite, manage, truncate_text_handles_null);
  add_test_with_context (suite, manage, truncate_text_appends_suffix);
  add_test_with_context (suite, manage, truncate_text_skips_suffix);
  add_test_with_context (suite, manage, truncate_text_preserves_xml);

  add_test_with_context (suite, manage,
                         xml_escape_text_truncated_at_string_end);

  add_test_with_context (suite, manage, get_certificate_info_returns_serial);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
