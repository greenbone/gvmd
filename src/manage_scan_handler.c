/* Copyright (C) 2025 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Greenbone Vulnerability Manager scan handler.
 */

#include "utils.h"
#include "manage_osp.h"
#include "manage_sql.h"
#include "manage_sql_scan_queue.h"
#include "manage_sql_targets.h"
#include "manage_scan_handler.h"
#include "manage_openvasd.h"
#include "manage_scan_cluster_openvasd.h"
#include "manage_scan_cluster.h"
#include "manage_users.h"
#include <gvm/base/gvm_sentry.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md   scan"

/**
 * @brief Convert an OSP queue result without changing its backend contract.
 *
 * @param[in]  result  Legacy OSP queue outcome.
 *
 * @return \ref scan_lifecycle_result_t queue outcome; unknown results fail.
 */
static scan_lifecycle_result_t
map_osp_queue_result_to_lifecycle (int result)
{
  switch (result)
    {
    case 0:
      return SCAN_LIFECYCLE_FINISHED;
    case 1:
      return SCAN_LIFECYCLE_RETRY;
    case 2:
      return SCAN_LIFECYCLE_ACTIVE;
    case -2:
      return SCAN_LIFECYCLE_STOPPED;
    case -3:
      return SCAN_LIFECYCLE_INTERRUPTED;
    case -4:
      return SCAN_LIFECYCLE_LOCAL_STOP;
    case -1:
    default:
      return SCAN_LIFECYCLE_POLL_FAILED;
    }
}

/**
 * @brief Interrupt a queued launch during the task owner's maintenance window.
 *
 * @param[in]  task    Task to start or resume.
 * @param[in]  report  Report for the queued scan.
 * @param[in]  scan_id UUID of the report.
 *
 * @return Whether the queued launch was interrupted.
 */
static gboolean
interrupt_queued_scan_for_maintenance (task_t task, report_t report,
                                       const char *scan_id)
{
  gboolean blocked = task_blocked_by_maintenance_window (task);

  if (blocked)
    {
      time_t now = time (NULL);
      gchar *task_id;

      task_uuid (task, &task_id);
      g_message ("Interrupting queued scan for task %s (report %s)"
                 " during the task owner's maintenance window",
                 task_id ? task_id : "unknown", scan_id);
      g_free (task_id);

      set_task_interrupted (task, "Task cannot be started or resumed"
                                  " during the task owner's maintenance window");
      set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
      set_task_end_time_epoch (task, now);
      set_scan_end_time_epoch (report, now);
    }

  return blocked;
}

/**
 * @brief Handle a OSP scan in the gvmd scan queue.
 *
 * @param[in]  scan_id    UUID of the scan / report to handle.
 * @param[in]  report     Row id of the report.
 * @param[in]  task       Row id of the task.
 * @param[in]  start_from 0 start from beginning, 1 continue from stopped,
 *                        2 continue if stopped else start from beginning.
 * @param[in]  status     Task status read by the queue dispatcher.
 *
 * @return \ref scan_lifecycle_result_t queue outcome.
 */
static scan_lifecycle_result_t
handle_queued_osp_scan (const char *scan_id, report_t report, task_t task,
                        int start_from, task_status_t status)
{
  gboolean discovery_scan = FALSE;

  switch (status)
    {
      case TASK_STATUS_REQUESTED:
        {
          int rc;
          target_t target = task_target (task);

          if (target_alive_tests (target) & ALIVE_TEST_HOST_DISCOVERY_IPV6)
            {
              set_task_interrupted (
                task,
                "Host Discovery IPv6 is not supported by OSP scanners");
              set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
              set_task_end_time_epoch (task, time (NULL));
              set_scan_end_time_epoch (report, time (NULL));
              return SCAN_LIFECYCLE_INTERRUPTED;
            }

          rc = handle_osp_scan_start (task, target, scan_id, start_from,
                                      TRUE, &discovery_scan);
          /* Set discovery flag to the report */
          report_set_discovery (report, discovery_scan);
          return map_osp_queue_result_to_lifecycle (rc == 0 ? 2 : rc);
        }
      default:
        {
          time_t yield_time = time (NULL) + get_scan_handler_active_time ();
          int ret = handle_osp_scan (task, report, scan_id, yield_time);
          return map_osp_queue_result_to_lifecycle (ret);
        }
    }

}

/**
 * @brief Handle a direct or scan cluster openvasd scan in the gvmd scan queue.
 *
 * @param[in]  scan_id    UUID of the scan / report to handle.
 * @param[in]  report     Row id of the report.
 * @param[in]  task       Row id of the task.
 * @param[in]  start_from 0 start from beginning, 1 continue from stopped,
 *                        2 continue if stopped else start from beginning.
 * @param[in]  type       Scanner type selecting the scan backend.
 * @param[in]  status     Task status read by the queue dispatcher.
 *
 * @return \ref scan_lifecycle_result_t queue outcome.
 */
static scan_lifecycle_result_t
handle_queued_openvasd_scan (const char *scan_id, report_t report, task_t task,
                             int start_from, scanner_type_t type,
                             task_status_t status)
{
  scan_lifecycle_result_t (*start_scan) (task_t, target_t, const char *, int,
                                         gboolean, gboolean *) =
    handle_openvasd_scan_start;
  scan_lifecycle_result_t (*handle_scan) (task_t, report_t, const char *,
                                          time_t) = handle_openvasd_scan;
#if ENABLE_SCAN_CLUSTER
  if (type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      start_scan = handle_scan_cluster_openvasd_scan_start;
      handle_scan = handle_scan_cluster_openvasd_scan;
    }
#else
  (void) type;
#endif
  gboolean discovery_scan = FALSE;
#if ENABLE_SCAN_CLUSTER
  if (type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
      && status == TASK_STATUS_REQUESTED
      && scan_cluster_handler_scan_requested (report))
    return handle_scan (task, report, scan_id,
                         time (NULL) + get_scan_handler_active_time ());
#endif

  switch (status)
    {
      case TASK_STATUS_REQUESTED:
        {
          target_t target = task_target (task);
          scan_lifecycle_result_t rc = start_scan (
            task, target, scan_id, start_from, TRUE, &discovery_scan);
          /* Set discovery flag to the report */
          if (rc == SCAN_LIFECYCLE_STARTED || rc == SCAN_LIFECYCLE_FINISHED
              || rc == SCAN_LIFECYCLE_ACTIVE)
            report_set_discovery (report, discovery_scan);
#if ENABLE_SCAN_CLUSTER
          if (type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
              && rc == SCAN_LIFECYCLE_FINISHED)
            return rc;
#endif
          return (rc == SCAN_LIFECYCLE_STARTED || rc == SCAN_LIFECYCLE_FINISHED)
                   ? SCAN_LIFECYCLE_ACTIVE
                   : rc;
        }
      default:
        {
          time_t yield_time = time (NULL) + get_scan_handler_active_time ();
          return handle_scan (task, report, scan_id, yield_time);
        }
    }

}

/**
 * @brief Handle a scan in the gvmd scan queue.
 *
 * @param[in]  scan_id    UUID of the scan / report to handle.
 * @param[in]  report     Report.
 * @param[in]  task       Task.
 * @param[in]  scanner    Scanner.
 * @param[in]  start_from 0 start from beginning, 1 continue from stopped,
 *                        2 continue if stopped else start from beginning.
 *
 * @return \ref scan_lifecycle_result_t queue outcome.
 */
static scan_lifecycle_result_t
handle_queued_scan (const char *scan_id, report_t report, task_t task,
                    scanner_t scanner, int start_from)
{
  scanner_type_t current_scanner_type = scanner_type (scanner);
  task_status_t status = task_run_status (task);

  if (status == TASK_STATUS_REQUESTED
      && interrupt_queued_scan_for_maintenance (task, report, scan_id))
    return SCAN_LIFECYCLE_INTERRUPTED;

  switch (current_scanner_type)
    {
      case SCANNER_TYPE_OPENVAS:
      case SCANNER_TYPE_OSP_SENSOR:
        return handle_queued_osp_scan (scan_id, report, task, start_from,
                                       status);
      case SCANNER_TYPE_OPENVASD:
      case SCANNER_TYPE_OPENVASD_SENSOR:
#if ENABLE_SCAN_CLUSTER
      case SCANNER_TYPE_SCAN_CLUSTER_OPENVASD:
#endif
        return handle_queued_openvasd_scan (scan_id, report, task, start_from,
                                           current_scanner_type, status);
      default:
        {
          g_warning ("%s: Scanner type not supported by queue: %d",
                     __func__, current_scanner_type);
          set_task_interrupted (task,
                                "Internal error:"
                                " Scanner type not supported by queue");
          set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
          return SCAN_LIFECYCLE_POLL_FAILED;
        }
    }
}

/**
 * @brief Handle a scan defined a by a queue entry.
 *
 * @param[in]  report_id  UUID of the scan / report to handle.
 * @param[in]  report     Row id of the report.
 * @param[in]  task       Row id of the task.
 * @param[in]  owner      Owner of the report.
 * @param[in]  start_from 0 start from beginning, 1 continue from stopped,
 *                        2 continue if stopped else start from beginning.
 *
 * @return 0 success, -1 error.
 */
static int
handle_scan_queue_entry (const char *report_id, report_t report, task_t task,
                         user_t owner, int start_from)
{
  scan_lifecycle_result_t rc;
  gchar *owner_uuid = NULL, *owner_name = NULL;
  scanner_t scanner;

  g_debug ("Handling scan %s (%llu) for task %llu",
           report_id, report, task);

  owner_uuid = user_uuid (owner);
  owner_name = owner_uuid ? user_name (owner_uuid) : NULL;
  current_credentials.uuid = owner_uuid;
  current_credentials.username = owner_name;
  manage_session_init (current_credentials.uuid);
  current_scanner_task = task;
  global_current_report = report;

  scanner = task_scanner (task);
  if (scanner == 0)
    {
      g_warning ("%s: scanner not found", __func__);
      set_task_interrupted (task,
                            "Internal error getting scanner in queue handler");
      set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
    }

#if ENABLE_SCAN_CLUSTER
handle_again:
#endif
  rc = handle_queued_scan (report_id, report, task, scanner, start_from);

  if (rc == SCAN_LIFECYCLE_ACTIVE)
    {
      g_debug ("Requeued scan %s (%llu) for task %llu",
               report_id, report, task);
      global_current_report = 0;
      current_scanner_task = 0;
#if ENABLE_SCAN_CLUSTER
      if (scanner_type (scanner) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
        {
          if (scan_cluster_handler_yield_owned ())
            return 0;
          /* Stop/deletion can arrive after polling returns ACTIVE. Re-enter
           * the backend to honor it instead of yielding terminal work. */
          global_current_report = report;
          current_scanner_task = task;
          task_status_t status = task_run_status (task);
          if (task_status_stopping (status) || task_status_deleting (status))
            goto handle_again;
          g_warning ("%s: could not commit queue yield for report %llu",
                     __func__, report);
          scan_cluster_handler_release ();
          return -1;
        }
#endif
      scan_queue_move_to_end (report);
    }
  else
    {
      g_debug ("Scan %s (%llu) for task %llu ended with return code %d",
               report_id, report, task, rc);

#if ENABLE_SCAN_CLUSTER
      if (scanner_type (scanner) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
          && scan_cluster_handler_owned (report))
        {
          gchar *preference = rc == SCAN_LIFECYCLE_FINISHED
                                ? task_preference_value (task, "in_assets")
                                : NULL;
          int in_assets = preference ? atoi (preference) : 0;
          g_free (preference);
          if (!scan_cluster_handler_complete_queue (
                rc == SCAN_LIFECYCLE_FINISHED,
                rc == SCAN_LIFECYCLE_STOPPED || rc == SCAN_LIFECYCLE_DELETED,
                in_assets))
            {
              task_status_t status = task_run_status (task);
              if (task_status_stopping (status)
                  || task_status_deleting (status))
                goto handle_again;
              g_warning ("%s: could not finalize queued report %llu", __func__,
                         report);
              scan_cluster_handler_release ();
              return -1;
            }
          global_current_report = 0;
          current_scanner_task = 0;
          return 0;
        }
#endif
      scan_queue_remove (report);
      global_current_report = 0;
      current_scanner_task = 0;

      if (rc == SCAN_LIFECYCLE_FINISHED)
        {
          gchar *in_assets;
          int in_assets_int;

          in_assets = task_preference_value (task, "in_assets");
          in_assets_int = atoi (in_assets);
          g_free (in_assets);

          report_set_processing_required (report, 1, in_assets_int);
        }
    }

  return 0;
}

/**
 * @brief Fork a new handler process for a given scan queue entry.
 *
 * @param[in]  report_id  UUID of the scan to handle.
 * @param[in]  report     Row id of the report.
 * @param[in]  task       Row id of the task.
 * @param[in]  owner      Owner of the report.
 * @param[in]  start_from 0 start from beginning, 1 continue from stopped,
 *                        2 continue if stopped else start from beginning.
 *
 * @return Handler PID, -1 on error, or -2 if a cluster owner still holds its lock.
 */
pid_t
fork_scan_handler (const char *report_id, report_t report, task_t task,
                   user_t owner, int start_from)
{
  int pipe_fds[2];
  int nbytes;
  pid_t child_pid;
  pid_t grandchild_pid;
  struct sigaction action;
  int ret;

#if ENABLE_SCAN_CLUSTER
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      scan_cluster_handler_result_t acquired =
        scan_cluster_handler_claim_queued (task, report);
      switch (acquired)
        {
        case SCAN_CLUSTER_HANDLER_ACQUIRED:
        case SCAN_CLUSTER_HANDLER_NOT_FOUND:
          break;
        case SCAN_CLUSTER_HANDLER_BUSY:
          return -2;
        case SCAN_CLUSTER_HANDLER_ERROR:
        default:
          return -1;
        }
    }
#endif

  if (pipe (pipe_fds))
    {
#if ENABLE_SCAN_CLUSTER
      scan_cluster_handler_fork_failed ();
#endif
      g_warning ("%s: Failed to create pipe: %s",
                 __func__, strerror (errno));
      return -1;
    }

  child_pid = fork ();
  (void) handle_scan_queue_entry;

  switch (child_pid)
    {
      case 0:
        {
          // Child
          close (pipe_fds[0]); // Close input side of pipe
          grandchild_pid = fork ();
          switch (grandchild_pid)
            {
              case 0:
                // Grandchild
                close (pipe_fds[1]);
                reinit_manage_process ();

                // Reset SIGCHLD handler to default so the process can
                // use common functions to wait for its own child processes.
                memset (&action, '\0', sizeof (action));
                sigemptyset (&action.sa_mask);
                action.sa_handler = SIG_DFL;
                action.sa_flags = 0;
                if (sigaction (SIGCHLD, &action, NULL) == -1)
                  {
                    g_critical ("%s: failed to set SIGCHLD handler: %s",
                                __func__,
                                strerror (errno));
                    gvm_close_sentry ();
                    exit (EXIT_FAILURE);
                  }

                handle_scan_queue_entry (report_id, report, task, owner,
                                         start_from);
                exit (EXIT_SUCCESS);
              case -1:
                // Child on error
                grandchild_pid = -1;
                ret =
                  write (pipe_fds[1], &grandchild_pid, sizeof (grandchild_pid));
                close (pipe_fds[1]);
#if ENABLE_SCAN_CLUSTER
                scan_cluster_handler_release ();
#endif
                g_warning ("%s: fork failed: %s", __func__, strerror (errno));
                exit (EXIT_FAILURE);
              default:
                // Child on success
#if ENABLE_SCAN_CLUSTER
                scan_cluster_handler_release ();
#endif
                ret = write (pipe_fds[1],
                             &grandchild_pid,
                             sizeof (grandchild_pid));
                if (ret < sizeof (grandchild_pid))
                  {
                    if (ret <= -1)
                      g_warning ("%s: Failed to write PID to pipe: %s",
                                 __func__, strerror (errno));
                    else
                      g_warning ("%s: Failed to write PID to pipe: %s"
                                 " (%d of %zu bytes sent)",
                                 __func__, strerror (errno),
                                 ret, sizeof (grandchild_pid));
                  }
                close (pipe_fds[1]); // Close output side of pipe
                sql_close_fork ();
                if (ret < sizeof (grandchild_pid))
                  exit (EXIT_FAILURE);
                else
                  exit (EXIT_SUCCESS);
            }
        }
      case -1:
        {
          // Parent on error
#if ENABLE_SCAN_CLUSTER
          scan_cluster_handler_fork_failed ();
#endif
          close (pipe_fds[0]);
          close (pipe_fds[1]);
          g_warning ("%s: fork failed: %s", __func__, strerror (errno));
          return -1;
        }
      default:
        {
          // Parent on success
          int status;

          close (pipe_fds[1]); // Close output side of pipe

          // Get PID of grandchild from pipe
          grandchild_pid = 0;
          nbytes = read (pipe_fds[0], &grandchild_pid, sizeof (grandchild_pid));
          g_debug ("%s: Received pid: %d (%d bytes)",
                   __func__, grandchild_pid, nbytes);

          if (nbytes != sizeof (grandchild_pid))
            {
              if (nbytes == -1)
                g_warning ("%s: Could not read handler PID from pipe: %s",
                           __func__, strerror (errno));
              else
                g_warning ("%s: Could not read handler PID from pipe:"
                           " received %d bytes, expected %zu",
                           __func__, nbytes, sizeof (grandchild_pid));

              close (pipe_fds[0]); // Close input side of pipe
#if ENABLE_SCAN_CLUSTER
              /* A child may have forked successfully before losing the pipe;
               * retain HANDLING for crash recovery rather than reassign it. */
              scan_cluster_handler_release ();
#endif
              return -1;
            }

          close (pipe_fds[0]); // Close input side of pipe
#if ENABLE_SCAN_CLUSTER
          if (grandchild_pid < 0)
            scan_cluster_handler_fork_failed ();
          else
            scan_cluster_handler_release ();
#endif

          /*  Wait to prevent zombie, then return. */
          while (waitpid (child_pid, &status, 0) < 0)
            {
              if (errno == ECHILD)
                {
                  g_warning ("%s: Failed to get child exit status",
                             __func__);
                  return -1;
                }
              if (errno == EINTR)
                continue;
              g_warning ("%s: waitpid: %s",
                         __func__,
                         strerror (errno));
              return -1;
            }

          return grandchild_pid;
        }
    }
  return -1;
}
