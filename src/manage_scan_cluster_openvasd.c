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
#include "manage_openvasd.h"
#include "manage_scan_queue.h"
#include "manage_sql.h"
#include "manage_sql_report_common.h"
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
 */
static void
finish_scan_cluster_openvasd_scan (task_t task, report_t report,
                                   task_status_t status)
{
  time_t now = time (NULL);
  set_task_run_status (task, status);
  set_report_scan_run_status (report, status);
  set_task_end_time_epoch (task, now);
  set_scan_end_time_epoch (report, now);
}

/**
 * @brief Check whether a task status requests deletion.
 *
 * @param[in]  status  Task status.
 *
 * @return TRUE for normal or ultimate deletion requested/waiting.
 */
static gboolean
scan_cluster_openvasd_deleting (task_status_t status)
{
  return status == TASK_STATUS_DELETE_REQUESTED
         || status == TASK_STATUS_DELETE_WAITING
         || status == TASK_STATUS_DELETE_ULTIMATE_REQUESTED
         || status == TASK_STATUS_DELETE_ULTIMATE_WAITING;
}

/**
 * @brief Check lifecycle state before advancing a scan.
 *
 * @param[in]  task    Task to check.
 * @param[in]  report  Report associated with the scan.
 *
 * @return 0 if active, 1 if already done, -2 if stopped or deleted,
 *         -3 if inactive or on error.
 */
static int
scan_cluster_openvasd_scan_lifecycle (task_t task, report_t report)
{
  /* TODO: Protect these existence/status reads and subsequent writes with the
   * shared lifecycle locks; deletion can still race separate accessor calls. */
  if (!resource_with_id_exists ("task", task))
    return -3;

  task_status_t task_status = task_run_status (task), report_status;

  if (scan_cluster_openvasd_deleting (task_status))
    return handle_pending_openvasd_task_deletion (task, report);

  if (!resource_with_id_exists ("report", report))
    return -3;

  if (report_scan_run_status (report, &report_status))
    return -3;

  if (report_status == TASK_STATUS_STOPPED)
    return -2;
  if (task_status == TASK_STATUS_STOP_REQUESTED
      || task_status == TASK_STATUS_STOP_WAITING
      || report_status == TASK_STATUS_STOP_REQUESTED
      || report_status == TASK_STATUS_STOP_WAITING)
    {
      finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_STOPPED);
      return -2;
    }
  if (task_status == TASK_STATUS_DONE && report_status == TASK_STATUS_DONE)
    return 1;

  if ((task_status != TASK_STATUS_REQUESTED
       && task_status != TASK_STATUS_RUNNING
       && task_status != TASK_STATUS_QUEUED)
      || (report_status != TASK_STATUS_REQUESTED
          && report_status != TASK_STATUS_RUNNING
          && report_status != TASK_STATUS_QUEUED)
      || task_running_report (task) != report)
    return -3;

  return 0;
}

/**
 * @brief Wait for the next dummy scan update, honoring lifecycle changes.
 *
 * @param[in]  task    Task to check before and after the wait.
 * @param[in]  report  Report associated with the scan.
 *
 * @return 0 if active, 1 if already done, -2 if stopped or deleted,
 *         -3 if inactive or on error.
 */
static int
wait_scan_cluster_openvasd_dummy_step (task_t task, report_t report)
{
  int rc = scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc)
    return rc;

  int sleep_rc = gvm_sleep (DUMMY_SCAN_DELAY);
  rc = scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc)
    return rc;
  if (sleep_rc)
    {
      finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_INTERRUPTED);
      return -3;
    }
  return 0;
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
 * @return 0 if started, -2 if stopped or deleted,
 *         -3 if inactive or on error.
 */
int
handle_scan_cluster_openvasd_scan_start (task_t task, target_t target,
                                        const char *scan_id, int from,
                                        gboolean wait_until_active,
                                        gboolean *discovery_out)
{
  /* Dummy start: wait five seconds instead of creating an instance and
   * submitting the scan to openvasd. It always becomes active before returning
   * and produces no discovery results. */
  (void) target;
  (void) scan_id;
  (void) from;
  (void) wait_until_active;
  *discovery_out = FALSE;
  report_t report = global_current_report;
  int rc = wait_scan_cluster_openvasd_dummy_step (task, report);
  if (rc)
    return rc == 1 ? -3 : rc;

  /* TODO: Make lifecycle checks and updates atomic with the shared lifecycle
   * locking in the acceptance step; a stop can still race these writes. */
  time_t now = time (NULL);
  set_report_slave_progress (report, 0);
  set_task_end_time (task, NULL);
  set_task_start_time_epoch (task, now);
  set_scan_start_time_epoch (report, now);
  set_task_run_status (task, TASK_STATUS_RUNNING);
  set_report_scan_run_status (report, TASK_STATUS_RUNNING);
  return 0;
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
 * @return 0 if finished and ready for report processing,
 *         2 if yielded while running, -2 if stopped or deleted,
 *         -3 if inactive or on error.
 */
int
handle_scan_cluster_openvasd_scan (task_t task, report_t report,
                                   const char *scan_id, time_t yield_time)
{
  /* Dummy handling: advance progress by 25 percentage points after each
   * five-second wait until the scan finishes or is stopped. */
  (void) scan_id;
  for (;;)
    {
      int rc = wait_scan_cluster_openvasd_dummy_step (task, report);
      if (rc)
        return rc == 1 ? 0 : rc;

      /* TODO: Apply the same atomic lifecycle protection as scan start. */
      int progress = report_progress (report);
      progress = MIN (MAX (progress, 0) + 25, 100);
      set_report_slave_progress (report, progress);
      update_report_modification_time (report);
      if (progress == 100)
        {
          /* Leave the run status for the caller's processing handoff. The
           * queued report processor does not set scan end timestamps. */
          time_t now = time (NULL);
          set_task_end_time_epoch (task, now);
          set_scan_end_time_epoch (report, now);
          return 0;
        }
      if (yield_time && time (NULL) >= yield_time
          && scan_queue_length () > get_max_active_scan_handlers ())
        return 2;
    }
}

/**
 * @brief Finalize handling an openvasd scan using the scan cluster.
 *
 * @param[in]  task                Task associated with the scan.
 * @param[in]  handle_progress_rc  Return code from scan handling.
 * @param[in]  discovery           Discovery flag for the scan config.
 *
 * @return The scan handling return code.
 */
int
handle_scan_cluster_openvasd_scan_end (task_t task, int handle_progress_rc,
                                       gboolean discovery)
{
  if (handle_progress_rc == 0)
    return handle_openvasd_scan_end (task, handle_progress_rc, discovery);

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
 * Preserve the task's pending deletion status and leave instance release to
 * periodic cleanup.
 *
 * @param[in]  task    Task being deleted.
 * @param[in]  report  Report associated with the scan.
 *
 * @return 0 if scan activity is stopped, -1 on failure.
 */
int
quiesce_scan_cluster_openvasd_scan (task_t task, report_t report)
{
  /* Dummy scans have no remote work to cancel. Real handling will cancel setup
   * or stop the assigned scanner here, leaving instance release to cleanup. */
  (void) task;
  (void) report;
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
