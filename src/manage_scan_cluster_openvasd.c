/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Openvasd scan lifecycle for scan cluster scanners.
 */

#if ENABLE_SCAN_CLUSTER
#include "manage_scan_cluster_openvasd.h"

#include "manage.h"
#include "manage_http_scanner.h"
#include "manage_openvasd.h"
#include "manage_scan_cluster.h"
#include "manage_scan_queue.h"
#include "manage_sql.h"
#include "manage_sql_report_common.h"
#include "manage_sql_scan_cluster.h"
#include "utils.h"

/**
 * @brief Delay before each dummy start/progress update, in seconds.
 */
#define DUMMY_SCAN_DELAY 5

/**
 * @brief Set a scan's terminal status and end times.
 *
 * @param[in]  task    Task to update.
 * @param[in]  report  Report to update.
 * @param[in]  status  Terminal status to set on the task and report.
 * @param[in]  error   Optional error result for Interrupted scans.
 */
static void
finish_scan_cluster_openvasd_scan (task_t task, report_t report,
                                   task_status_t status, const char *error)
{
  gboolean owned = scan_cluster_handler_owned (report);
  if (owned
      && !scan_cluster_handler_begin_update (status == TASK_STATUS_STOPPED))
    return;

  time_t now = time (NULL);
  set_task_run_status_no_notify (task, status);
  if (status == TASK_STATUS_INTERRUPTED)
    {
      result_t result = make_result (
        task, "", "", "", "", "Error Message",
        error ? error : "Scan cluster instance handling failed.", NULL);
      report_add_result (report, result);
    }
  set_report_scan_run_status (report, status);
  set_task_end_time_epoch (task, now);
  set_scan_end_time_epoch (report, now);
  if (owned)
    sql_commit ();
  notify_task_run_status_changed (task, status);
}

/**
 * @brief Check lifecycle state before advancing a scan.
 *
 * @param[in]  task    Task to check.
 * @param[in]  report  Report associated with the scan.
 *
 * @return \ref scan_lifecycle_result_t decision; SCAN_LIFECYCLE_CONTINUE
 *         allows the current operation to proceed.
 */
static scan_lifecycle_result_t
scan_cluster_openvasd_scan_lifecycle (task_t task, report_t report)
{
  /* TODO: Protect these existence/status reads and subsequent writes with the
   * shared lifecycle locks; deletion can still race separate accessor calls. */
  if (!resource_with_id_exists ("task", task))
    return SCAN_LIFECYCLE_INVALID_CONTEXT;

  task_status_t task_status = task_run_status (task), report_status;

  if (task_status_deleting (task_status))
    /* The quiesce callback owns scanner/instance cleanup ordering. */
    return handle_pending_openvasd_task_deletion (task, report);

  if (!resource_with_id_exists ("report", report))
    return SCAN_LIFECYCLE_INVALID_CONTEXT;

  if (report_scan_run_status (report, &report_status))
    return SCAN_LIFECYCLE_INVALID_CONTEXT;

  if (report_status == TASK_STATUS_STOPPED)
    return SCAN_LIFECYCLE_STOPPED;
  if (task_status_stopping (task_status) || task_status_stopping (report_status))
    {
      finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_STOPPED,
                                         NULL);
      return SCAN_LIFECYCLE_STOPPED;
    }
  if (task_status == TASK_STATUS_DONE && report_status == TASK_STATUS_DONE)
    return SCAN_LIFECYCLE_ALREADY_DONE;

  report_t latest_report;
  if ((task_status != TASK_STATUS_REQUESTED
       && task_status != TASK_STATUS_RUNNING
       && task_status != TASK_STATUS_QUEUED)
      || (report_status != TASK_STATUS_REQUESTED
          && report_status != TASK_STATUS_RUNNING
          && report_status != TASK_STATUS_QUEUED)
      || task_last_report_any_status (task, &latest_report)
      || latest_report != report)
    return SCAN_LIFECYCLE_INVALID_CONTEXT;

  return SCAN_LIFECYCLE_CONTINUE;
}

/**
 * @brief Check the dummy scan's assigned scanner by fetching scan preferences.
 *
 * @param[in]  task     Task whose instance is ready.
 * @param[in]  report   Requested report associated with the instance.
 * @param[in]  scan_id  UUID of the scan report.
 *
 * @return \ref scan_lifecycle_result_t decision; CONTINUE permits progress.
 *         Failures interrupt the scan unless stop/deletion takes priority.
 */
static scan_lifecycle_result_t
check_scan_cluster_openvasd_dummy_connection (task_t task, report_t report,
                                              const char *scan_id)
{
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;

  const char *error = NULL;
  GSList *preferences = NULL;
  http_scanner_connector_t connector =
    http_scanner_connect (task_scanner (task), scan_id);
  if (!connector)
    error = "Could not connect to the assigned scan cluster scanner.";
  else
    {
      if (http_scanner_parsed_scans_preferences (connector, &preferences) != 0)
        error = "Could not retrieve scan preferences from the assigned scan "
                "cluster scanner.";
      g_slist_free_full (preferences, (GDestroyNotify) http_scanner_param_free);
      http_scanner_connector_free (connector);
    }

  rc = scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;
  if (error)
    {
      g_warning ("%s: report %llu: %s", __func__, report, error);
      finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_INTERRUPTED,
                                         error);
      return SCAN_LIFECYCLE_START_FAILED;
    }

  g_info (
    "%s: report %llu retrieved scan preferences from its assigned scanner",
    __func__, report);
  return SCAN_LIFECYCLE_CONTINUE;
}

/**
 * @brief Wait for the next dummy scan update, honoring lifecycle changes.
 *
 * @param[in]  task    Task to check before and after the wait.
 * @param[in]  report  Report associated with the scan.
 *
 * @return \ref scan_lifecycle_result_t decision; SCAN_LIFECYCLE_CONTINUE
 *         allows the current operation to proceed.
 */
static scan_lifecycle_result_t
wait_scan_cluster_openvasd_dummy_step (task_t task, report_t report)
{
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;

  int sleep_rc = gvm_sleep (DUMMY_SCAN_DELAY);
  rc = scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;
  if (sleep_rc)
    {
      finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_INTERRUPTED,
                                         NULL);
      return SCAN_LIFECYCLE_INTERRUPTED;
    }
  return SCAN_LIFECYCLE_CONTINUE;
}

/**
 * @brief Fail a start that could not publish an operation without changing an owner.
 *
 * Acquire task/report locks and verify that no operation exists before recording
 * the local failure. A competing operation or a stop/deletion request wins.
 */
static gboolean
fail_unowned_scan_cluster_start (task_t task, report_t report,
                                 const char *error)
{
  sql_begin_immediate ();
  if (sql_table_shared_lock_wait ("reports", LOCK_TIMEOUT) != 1)
    goto fail;
  sql ("SELECT id FROM tasks WHERE id=%llu FOR UPDATE;", task);
  sql ("SELECT id FROM reports WHERE id=%llu FOR UPDATE;", report);
  scan_cluster_operation_t operation;
  task_t owner;
  report_t latest_report;
  task_status_t status;
  if (scan_cluster_operation_for_report (report, &operation)
        != SCAN_CLUSTER_SQL_NOT_FOUND
      || report_task (report, &owner) || owner != task
      || task_last_report_any_status (task, &latest_report)
      || latest_report != report
      || task_run_status (task) != TASK_STATUS_REQUESTED
      || report_scan_run_status (report, &status)
      || status != TASK_STATUS_REQUESTED)
    goto fail;
  set_task_run_status_no_notify (task, TASK_STATUS_INTERRUPTED);
  result_t result =
    make_result (task, "", "", "", "", "Error Message", error, NULL);
  report_add_result (report, result);
  set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
  time_t now = time (NULL);
  set_task_end_time_epoch (task, now);
  set_scan_end_time_epoch (report, now);
  sql_commit ();
  notify_task_run_status_changed (task, TASK_STATUS_INTERRUPTED);
  return TRUE;
fail:
  sql_rollback ();
  return FALSE;
}

/**
 * @brief Handle starting an openvasd scan using the scan cluster.
 *
 * Uses the prepared report in global_current_report.
 *
 * @param[in]   task               Task to start.
 * @param[in]   target             Target to scan.
 * @param[in]   scan_id            UUID of the scan report.
 * @param[in]   from               Start or resume mode.
 * @param[in]   wait_until_active  Whether to wait until the scan is active.
 * @param[out]  discovery_out      Discovery flag for the scan config.
 *
 * @return \ref scan_lifecycle_result_t start outcome. An already Done scan
 *         returns SCAN_LIFECYCLE_INVALID_CONTEXT.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_start (task_t task, target_t target,
                                         const char *scan_id, int from,
                                         gboolean wait_until_active,
                                         gboolean *discovery_out)
{
  /* Dummy scan execution only probes the assigned scanner connection. */
  (void) target;
  (void) from;
  *discovery_out = FALSE;
  report_t report = global_current_report;
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc == SCAN_LIFECYCLE_ALREADY_DONE ? SCAN_LIFECYCLE_INVALID_CONTEXT
                                             : rc;

  const char *setup_error;
  scan_cluster_readiness_result_t setup =
    scan_cluster_handler_prepare_instance (task, report, &setup_error);
  if (setup != SCAN_CLUSTER_READINESS_READY)
    {
      /* Failure to acquire ownership must not change another handler's run. */
      if (!scan_cluster_handler_owned (report))
        {
          scan_cluster_operation_t operation;
          if (scan_cluster_operation_for_report (report, &operation)
              == SCAN_CLUSTER_SQL_NOT_FOUND)
            {
              rc = scan_cluster_openvasd_scan_lifecycle (task, report);
              if (rc != SCAN_LIFECYCLE_CONTINUE)
                return rc == SCAN_LIFECYCLE_ALREADY_DONE
                         ? SCAN_LIFECYCLE_INVALID_CONTEXT
                         : rc;
              if (setup == SCAN_CLUSTER_READINESS_ERROR
                  && fail_unowned_scan_cluster_start (task, report,
                                                      setup_error))
                return SCAN_LIFECYCLE_START_FAILED;
            }
          return SCAN_LIFECYCLE_INVALID_CONTEXT;
        }
      rc = scan_cluster_openvasd_scan_lifecycle (task, report);
      if (rc == SCAN_LIFECYCLE_CONTINUE)
        {
          if (setup == SCAN_CLUSTER_READINESS_CANCELED)
            {
              finish_scan_cluster_openvasd_scan (task, report,
                                                 TASK_STATUS_STOPPED, NULL);
              rc = SCAN_LIFECYCLE_STOPPED;
            }
          else
            {
              finish_scan_cluster_openvasd_scan (
                task, report, TASK_STATUS_INTERRUPTED, setup_error);
              rc = SCAN_LIFECYCLE_START_FAILED;
            }
        }
      if (!wait_until_active)
        scan_cluster_handler_finish_owned (rc == SCAN_LIFECYCLE_STOPPED
                                           || rc == SCAN_LIFECYCLE_DELETED);
      return rc;
    }

  rc = check_scan_cluster_openvasd_dummy_connection (task, report, scan_id);
  if (rc == SCAN_LIFECYCLE_CONTINUE)
    rc = wait_scan_cluster_openvasd_dummy_step (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    {
      if (!wait_until_active)
        scan_cluster_handler_finish_owned (rc == SCAN_LIFECYCLE_STOPPED
                                           || rc == SCAN_LIFECYCLE_DELETED);
      return rc == SCAN_LIFECYCLE_ALREADY_DONE ? SCAN_LIFECYCLE_INVALID_CONTEXT
                                               : rc;
    }

  if (!scan_cluster_handler_started ())
    {
      rc = scan_cluster_openvasd_scan_lifecycle (task, report);
      if (rc == SCAN_LIFECYCLE_CONTINUE)
        {
          finish_scan_cluster_openvasd_scan (task, report,
                                             TASK_STATUS_INTERRUPTED, NULL);
          rc = SCAN_LIFECYCLE_START_FAILED;
        }
      if (!wait_until_active)
        scan_cluster_handler_finish_owned (rc == SCAN_LIFECYCLE_STOPPED);
      return rc;
    }

  /* The ownership helper holds the lifecycle rows through this handoff. */
  time_t now = time (NULL);
  set_report_slave_progress (report, 0);
  set_task_end_time (task, NULL);
  set_task_start_time_epoch (task, now);
  set_scan_start_time_epoch (report, now);
  set_task_run_status_no_notify (task, TASK_STATUS_RUNNING);
  set_report_scan_run_status (report, TASK_STATUS_RUNNING);
  sql_commit ();
  notify_task_run_status_changed (task, TASK_STATUS_RUNNING);
  g_message ("%s: report %llu running at 0%%", __func__, report);
  return SCAN_LIFECYCLE_STARTED;
}

/**
 * @brief Handle the progress and lifecycle of a scan cluster openvasd scan.
 *
 * @param[in]  task        Task associated with the scan.
 * @param[in]  report      Report associated with the scan.
 * @param[in]  scan_id     UUID of the scan report.
 * @param[in]  yield_time  Time after which to yield if the queue has more scans
 *                        than the maximum active count, or 0 to run to the end.
 *
 * @return \ref scan_lifecycle_result_t polling outcome. An already Done scan
 *         returns SCAN_LIFECYCLE_FINISHED for report processing.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan (task_t task, report_t report,
                                   const char *scan_id, time_t yield_time)
{
  if (!scan_cluster_handler_owned (report))
    {
      g_warning ("%s: report %llu has no owned instance assignment", __func__,
                 report);
      return SCAN_LIFECYCLE_INVALID_CONTEXT;
    }
  /* Dummy handling: advance progress by 25 percentage points after each
   * five-second wait until the scan finishes or is stopped. */
  (void) scan_id;
  for (;;)
    {
      scan_lifecycle_result_t rc =
        wait_scan_cluster_openvasd_dummy_step (task, report);
      if (rc != SCAN_LIFECYCLE_CONTINUE)
        return rc == SCAN_LIFECYCLE_ALREADY_DONE ? SCAN_LIFECYCLE_FINISHED : rc;

      if (!scan_cluster_handler_begin_update (FALSE))
        {
          rc = scan_cluster_openvasd_scan_lifecycle (task, report);
          return rc == SCAN_LIFECYCLE_CONTINUE ? SCAN_LIFECYCLE_INVALID_CONTEXT
                                               : rc;
        }
      int progress = report_progress (report);
      progress = MIN (MAX (progress, 0) + 25, 100);
      set_report_slave_progress (report, progress);
      update_report_modification_time (report);
      g_message ("%s: report %llu running at %d%%", __func__, report, progress);
      if (progress == 100)
        {
          /* Leave the run status for the caller's processing handoff. The
           * queued report processor does not set scan end timestamps. */
          time_t now = time (NULL);
          set_task_end_time_epoch (task, now);
          set_scan_end_time_epoch (report, now);
          sql_commit ();
          return SCAN_LIFECYCLE_FINISHED;
        }
      sql_commit ();
      if (yield_time && time (NULL) >= yield_time
          && scan_queue_length () > get_max_active_scan_handlers ())
        return SCAN_LIFECYCLE_ACTIVE;
    }
}

/**
 * @brief Finalize handling an openvasd scan using the scan cluster.
 *
 * @param[in]  task                Task associated with the scan.
 * @param[in]  handle_progress_rc  Return code from scan handling.
 * @param[in]  discovery           Discovery flag for the scan config.
 *
 * @return \ref scan_lifecycle_result_t finalization outcome.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_end (
  task_t task, scan_lifecycle_result_t handle_progress_rc, gboolean discovery)
{
  report_t report = global_current_report;
  if (scan_cluster_handler_owned (report))
    scan_cluster_handler_cleanup ();
  if (scan_cluster_handler_owned (report)
      && resource_with_id_exists ("task", task)
      && task_status_deleting (task_run_status (task)))
    handle_progress_rc = scan_cluster_openvasd_scan_lifecycle (task, report);
  if (handle_progress_rc == SCAN_LIFECYCLE_FINISHED)
    {
      scan_lifecycle_result_t lifecycle =
        scan_cluster_openvasd_scan_lifecycle (task, report);
      if (lifecycle != SCAN_LIFECYCLE_CONTINUE
          && lifecycle != SCAN_LIFECYCLE_ALREADY_DONE)
        handle_progress_rc = lifecycle;
      /* TODO: Shared processing claims in step 13 must close the remaining
       * race with stop/deletion writers after this lifecycle recheck. */
    }
  if (handle_progress_rc == SCAN_LIFECYCLE_FINISHED)
    {
      scan_lifecycle_result_t result =
        handle_openvasd_scan_end (task, handle_progress_rc, discovery);
      scan_cluster_handler_finish_owned (FALSE);
      return result;
    }
  if (scan_cluster_handler_owned (report))
    scan_cluster_handler_finish_owned (
      handle_progress_rc == SCAN_LIFECYCLE_STOPPED
      || handle_progress_rc == SCAN_LIFECYCLE_DELETED);

  /* Dummy lifecycle handling already records stop/error outcomes and preserves
   * deletion states. Do not reinterpret these codes through the direct
   * finalizer. */
  global_current_report = 0;
  current_scanner_task = 0;
  return handle_progress_rc;
}

/**
 * @brief Cancel setup or stop and delete the scanner scan before task deletion.
 *
 * Preserve pending deletion status. The owning handler cancels the unused
 * instance; cancellation failures do not prevent local task deletion.
 *
 * @param[in]  task    Task being deleted.
 * @param[in]  report  Report associated with the scan.
 *
 * @return 0 if scan activity is stopped, -1 on failure.
 */
int
quiesce_scan_cluster_openvasd_scan (task_t task, report_t report)
{
  /* Dummy handling has not submitted a scanner scan. When real submission is
   * enabled, use quiesce_openvasd_scan() after the submission guard and before
   * instance cancellation here, even if stop/delete requests fail.
   * Control-request processes leave cancellation to the owning handler. */
  (void) task;
  if (scan_cluster_handler_owned (report))
    scan_cluster_handler_cleanup ();
  return 0;
}

/**
 * @brief Request stopping an openvasd task handled by the scan cluster.
 *
 * @param[in]  task    Task to stop.
 * @param[in]  report  Active scan report.
 *
 * @return 1 if stop requested, 0 if the task was already inactive.
 */
int
stop_scan_cluster_openvasd_scan (task_t task, report_t report)
{
  /* Dummy scans need only a local stop request. The lifecycle handlers observe
   * it before and after each wait; there is no remote scanner to stop. */
  switch (task_run_status (task))
    {
      case TASK_STATUS_REQUESTED:
      case TASK_STATUS_RUNNING:
      case TASK_STATUS_QUEUED:
        set_task_run_status (task, TASK_STATUS_STOP_REQUESTED);
        set_report_scan_run_status (report, TASK_STATUS_STOP_REQUESTED);
        return 1;
      default:
        return 0;
    }
}
#endif /* ENABLE_SCAN_CLUSTER */
