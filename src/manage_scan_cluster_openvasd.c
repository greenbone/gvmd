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
#include "manage_scan_cluster.h"
#include "manage_sql.h"
#include "manage_sql_report_common.h"
#include "manage_sql_scan_cluster.h"
#include "utils.h"

#include <cjson/cJSON.h>
#include <limits.h>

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
  if (status == TASK_STATUS_INTERRUPTED && error)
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
  if (task_status_stopping (task_status)
      || task_status_stopping (report_status))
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
 * @brief Wait for the assigned scanner's VT feed before submitting a scan.
 *
 * Keep the instance owned and the scan Requested, without holding database
 * transactions over requests or waits. Stop/deletion takes priority over
 * request errors and timeouts. This does not update gvmd's VT cache.
 *
 * @param[in]  task     Task associated with the scan.
 * @param[in]  report   Report associated with the scan.
 * @param[in]  scan_id  UUID of the scan report.
 * @param[out] error    Allocated start-error description, or NULL on success
 *                     or lifecycle interruption. Free with g_free().
 *
 * @return \ref scan_lifecycle_result_t; CONTINUE when the feed is loaded,
 *         START_FAILED on error/timeout, or the lifecycle interruption result.
 */
static scan_lifecycle_result_t
wait_for_scan_cluster_vt_feed (task_t task, report_t report,
                               const char *scan_id, char **error)
{
  *error = NULL;
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;

  int timeout = get_vt_feed_timeout ();
  int interval = get_vt_feed_poll_interval ();
  if (timeout <= 0 || interval <= 0)
    {
      *error = g_strdup ("Invalid scan cluster VT feed wait configuration.");
      return SCAN_LIFECYCLE_START_FAILED;
    }

  gint64 deadline =
    g_get_monotonic_time () + (gint64) timeout * G_TIME_SPAN_SECOND;
  http_scanner_connector_t connector =
    http_scanner_connect (task_scanner (task), scan_id);
  if (!connector)
    {
      *error = g_strdup ("Could not connect to the scan cluster instance "
                         "to check its VT feed.");
      return SCAN_LIFECYCLE_START_FAILED;
    }

  for (;;)
    {
      rc = scan_cluster_openvasd_scan_lifecycle (task, report);
      if (rc != SCAN_LIFECYCLE_CONTINUE)
        break;

      gint64 remaining = deadline - g_get_monotonic_time ();
      if (remaining <= 0)
        goto timed_out;

      /* Bound the whole request, including connection setup, by the remaining
       * feed deadline. Clamp before conversion for platforms with 32-bit long.
       */
      long request_timeout_ms =
        (long) MIN (MAX (remaining / 1000, 1), LONG_MAX);
      if (http_scanner_connector_builder (
            connector, HTTP_SCANNER_REQUEST_TIMEOUT_MS, &request_timeout_ms)
          != HTTP_SCANNER_OK)
        {
          *error = g_strdup ("Could not configure the scan cluster VT feed "
                             "request timeout.");
          rc = SCAN_LIFECYCLE_START_FAILED;
          break;
        }

      /* Request OIDs only, rather than downloading complete VT metadata.
       * /vts returns 503 during feed loading. The feed-version header also
       * reports 'unavailable' during loading; do not infer readiness from an
       * HTTP success or an empty list alone.
       */
      http_scanner_resp_t response = http_scanner_send_request (
        connector, HTTP_SCANNER_GET, "/vts", NULL, "feed-version");
      http_scanner_reset_stream (connector);
      rc = scan_cluster_openvasd_scan_lifecycle (task, report);
      if (rc != SCAN_LIFECYCLE_CONTINUE)
        {
          http_scanner_response_cleanup (response);
          break;
        }
      if (g_get_monotonic_time () >= deadline)
        {
          http_scanner_response_cleanup (response);
          goto timed_out;
        }

      gboolean ready = FALSE;
      if (response && response->code == 200)
        {
          cJSON *oids = response->body
                          ? cJSON_ParseWithOpts (response->body, NULL, TRUE)
                          : NULL;
          gboolean valid = cJSON_IsArray (oids);
          cJSON *oid;
          cJSON_ArrayForEach (oid, oids)
            {
              if (!cJSON_IsString (oid) || !oid->valuestring[0])
                {
                  valid = FALSE;
                  break;
                }
            }
          if (!valid)
            *error = g_strdup ("Invalid VT list returned by the scan cluster "
                               "instance.");
          else
            ready = cJSON_GetArraySize (oids) > 0 && response->header
                    && response->header[0]
                    && strcmp (response->header, "unavailable") != 0;
          cJSON_Delete (oids);
        }
      /* Retry transport errors, throttling, and server failures within the
       * feed deadline. Other statuses indicate a permanent request failure.
       */
      else if (response && response->code > 0 && response->code != 408
               && response->code != 429
               && (response->code < 500 || response->code >= 600))
        *error = g_strdup_printf ("Scan cluster VT feed request failed "
                                  "with HTTP status %ld.",
                                  response->code);
      if (!ready && !*error)
        g_debug ("%s: report %llu VT feed not ready (HTTP status %ld)",
                 __func__, report, response ? response->code : -1L);
      http_scanner_response_cleanup (response);

      if (*error)
        {
          rc = SCAN_LIFECYCLE_START_FAILED;
          break;
        }
      if (ready)
        {
          if (g_get_monotonic_time () >= deadline)
            goto timed_out;
          g_message ("%s: VT feed ready for report %llu", __func__, report);
          break;
        }

      gint64 until = MIN (deadline, g_get_monotonic_time ()
                                      + (gint64) interval * G_TIME_SPAN_SECOND);
      for (;;)
        {
          rc = scan_cluster_openvasd_scan_lifecycle (task, report);
          if (rc != SCAN_LIFECYCLE_CONTINUE)
            goto out;
          gint64 now = g_get_monotonic_time ();
          if (now >= deadline)
            goto timed_out;
          if (now >= until)
            break;
          if (gvm_usleep ((unsigned int) MIN (until - now, G_TIME_SPAN_SECOND)))
            {
              *error =
                g_strdup ("Could not wait for the scan cluster VT feed.");
              rc = SCAN_LIFECYCLE_START_FAILED;
              goto out;
            }
        }
    }
  goto out;

timed_out:
  *error =
    g_strdup ("Timed out waiting for the scan cluster instance VT feed.");
  rc = SCAN_LIFECYCLE_START_FAILED;
out:
  http_scanner_connector_free (connector);
  if (*error)
    g_warning ("%s: report %llu: %s", __func__, report, *error);
  return rc;
}

/**
 * @brief Fail a start that could not publish an operation without changing an
 * owner.
 *
 * Acquire task/report locks and verify that no operation exists before
 * recording the local failure. A competing operation or a stop/deletion request
 * wins.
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
 * @brief Recheck lifecycle state before each scanner submission request.
 */
static scan_lifecycle_result_t
check_scan_cluster_submission (task_t task, report_t report)
{
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc != SCAN_LIFECYCLE_CONTINUE)
    return rc;
  if (!scan_cluster_handler_scan_requested (report)
      && !scan_cluster_handler_begin_submission ())
    return SCAN_LIFECYCLE_START_FAILED;
  return SCAN_LIFECYCLE_CONTINUE;
}

/**
 * @brief Apply cluster outcomes and finish scanner requests before
 * cancellation.
 *
 * Shared HTTP handling owns scanner progress, results, and scanner error
 * results. Stop/deletion observed after an in-flight request takes precedence.
 * Active scans retain their instance for the next polling step or queue
 * handler.
 */
static scan_lifecycle_result_t
settle_scan_cluster_openvasd_result (task_t task, report_t report,
                                     scan_lifecycle_result_t rc,
                                     const char *error)
{
  if (rc == SCAN_LIFECYCLE_DELETED || rc == SCAN_LIFECYCLE_DELETION_FAILED)
    return rc;
  scan_lifecycle_result_t lifecycle =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (lifecycle != SCAN_LIFECYCLE_CONTINUE
      && lifecycle != SCAN_LIFECYCLE_ALREADY_DONE)
    rc = lifecycle;
  if (rc == SCAN_LIFECYCLE_DELETED || rc == SCAN_LIFECYCLE_DELETION_FAILED)
    return rc;

  if (rc == SCAN_LIFECYCLE_RETRY)
    return SCAN_LIFECYCLE_ACTIVE;
  if (rc == SCAN_LIFECYCLE_STARTED || rc == SCAN_LIFECYCLE_ACTIVE)
    return rc;

  if (rc == SCAN_LIFECYCLE_FINISHED)
    /* The shared updater has fetched results and attempted scanner deletion. */
    scan_cluster_handler_scan_quiesced ();
  else if (rc == SCAN_LIFECYCLE_STOPPED || rc == SCAN_LIFECYCLE_LOCAL_STOP)
    {
      if (lifecycle == SCAN_LIFECYCLE_CONTINUE)
        finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_STOPPED,
                                           NULL);
      rc = SCAN_LIFECYCLE_STOPPED;
    }
  else if (lifecycle == SCAN_LIFECYCLE_CONTINUE)
    /* Scanner errors already have shared error results; submission errors carry
     * their own diagnostic. Do not create a second generic scanner error. */
    finish_scan_cluster_openvasd_scan (task, report, TASK_STATUS_INTERRUPTED,
                                       error);

  quiesce_scan_cluster_openvasd_scan (task, report);
  if (rc == SCAN_LIFECYCLE_FINISHED
      || (resource_with_id_exists ("task", task)
          && (task_status_stopping (task_run_status (task))
              || task_status_deleting (task_run_status (task)))))
    {
      lifecycle = scan_cluster_openvasd_scan_lifecycle (task, report);
      if (lifecycle != SCAN_LIFECYCLE_CONTINUE
          && lifecycle != SCAN_LIFECYCLE_ALREADY_DONE)
        rc = lifecycle;
    }
  return rc;
}

/**
 * @brief Start a scan on an instance supplied by the scan cluster.
 *
 * Uses the prepared report in global_current_report. Keep Requested through
 * setup/submission and commit handover only after scanner acceptance. Scanner
 * status polling supplies Queued/Running and progress.
 *
 * @param[in]   task               Task to start.
 * @param[in]   target             Target to scan.
 * @param[in]   scan_id            UUID of the scan report.
 * @param[in]   from               Must be zero; cluster resume is unsupported.
 * @param[in]   wait_until_active  Whether to wait until the scan is active.
 * @param[out]  discovery_out      Discovery flag from shared scan preparation.
 *
 * @return \ref scan_lifecycle_result_t start outcome.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_start (task_t task, target_t target,
                                         const char *scan_id, int from,
                                         gboolean wait_until_active,
                                         gboolean *discovery_out)
{
  *discovery_out = FALSE;
  report_t report = global_current_report;
  if (from)
    return SCAN_LIFECYCLE_INVALID_CONTEXT;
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
      if (setup == SCAN_CLUSTER_READINESS_CANCELED)
        rc = SCAN_LIFECYCLE_STOPPED;
      else
        rc = SCAN_LIFECYCLE_START_FAILED;
      rc = settle_scan_cluster_openvasd_result (task, report, rc, setup_error);
      if (!wait_until_active)
        scan_cluster_handler_finish_owned (rc == SCAN_LIFECYCLE_STOPPED
                                           || rc == SCAN_LIFECYCLE_DELETED);
      return rc;
    }

  char *error = NULL;
  rc = wait_for_scan_cluster_vt_feed (task, report, scan_id, &error);
  if (rc == SCAN_LIFECYCLE_CONTINUE)
    rc = submit_openvasd_scan (task, target, scan_id, 0, &error, discovery_out,
                               check_scan_cluster_submission);
  if (rc == SCAN_LIFECYCLE_START_FAILED && !error)
    error = g_strdup ("Could not prepare scan cluster scanner submission.");
  if (rc == SCAN_LIFECYCLE_STARTED)
    {
      scan_lifecycle_result_t lifecycle =
        scan_cluster_openvasd_scan_lifecycle (task, report);
      if (lifecycle != SCAN_LIFECYCLE_CONTINUE)
        rc = lifecycle;
      else if (scan_cluster_handler_started ())
        sql_commit ();
      else
        {
          error =
            g_strdup ("Could not commit scan cluster submission handover.");
          rc = SCAN_LIFECYCLE_START_FAILED;
        }
    }
  if (rc == SCAN_LIFECYCLE_STARTED && wait_until_active)
    rc = wait_for_openvasd_scan_activation (task, report, scan_id);
  rc = settle_scan_cluster_openvasd_result (task, report, rc, error);
  g_free (error);
  if (!wait_until_active && rc != SCAN_LIFECYCLE_STARTED
      && rc != SCAN_LIFECYCLE_ACTIVE)
    scan_cluster_handler_finish_owned (rc == SCAN_LIFECYCLE_STOPPED
                                       || rc == SCAN_LIFECYCLE_DELETED);
  return rc;
}

/**
 * @brief Poll the assigned instance using shared openvasd scan handling.
 *
 * @param[in]  task        Task associated with the scan.
 * @param[in]  report      Report associated with the scan.
 * @param[in]  scan_id     UUID of the scan report.
 * @param[in]  yield_time  Queue slice end, or zero to run until completion.
 *
 * @return \ref scan_lifecycle_result_t polling outcome.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan (task_t task, report_t report,
                                   const char *scan_id, time_t yield_time)
{
  if (!scan_cluster_handler_owned (report))
    return SCAN_LIFECYCLE_INVALID_CONTEXT;
  scan_lifecycle_result_t rc =
    scan_cluster_openvasd_scan_lifecycle (task, report);
  if (rc == SCAN_LIFECYCLE_CONTINUE)
    rc = handle_openvasd_scan (task, report, scan_id, yield_time);
  else if (rc == SCAN_LIFECYCLE_ALREADY_DONE)
    rc = SCAN_LIFECYCLE_FINISHED;
  return settle_scan_cluster_openvasd_result (task, report, rc, NULL);
}

/**
 * @brief Finalize cluster outcomes or hand successful reports to shared
 * processing.
 *
 * @param[in]  task                Task associated with the scan.
 * @param[in]  handle_progress_rc  Scan handling outcome.
 * @param[in]  discovery           Discovery flag from scan preparation.
 *
 * @return \ref scan_lifecycle_result_t finalization outcome.
 */
scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_end (
  task_t task, scan_lifecycle_result_t handle_progress_rc, gboolean discovery)
{
  report_t report = global_current_report;
  if (scan_cluster_handler_owned (report))
    {
      if (handle_progress_rc == SCAN_LIFECYCLE_FINISHED
          || (resource_with_id_exists ("task", task)
              && (task_status_stopping (task_run_status (task))
                  || task_status_deleting (task_run_status (task)))))
        handle_progress_rc = settle_scan_cluster_openvasd_result (
          task, report, handle_progress_rc, NULL);
      else
        quiesce_scan_cluster_openvasd_scan (task, report);
      if (handle_progress_rc == SCAN_LIFECYCLE_FINISHED)
        {
          /* TODO: Shared processing claims in step 13 must close the race with
           * stop/deletion writers after this lifecycle recheck. */
          scan_lifecycle_result_t rc =
            handle_openvasd_scan_end (task, handle_progress_rc, discovery);
          scan_cluster_handler_finish_owned (FALSE);
          return rc;
        }
      scan_cluster_handler_finish_owned (
        handle_progress_rc == SCAN_LIFECYCLE_STOPPED
        || handle_progress_rc == SCAN_LIFECYCLE_DELETED);
    }
  /* Control processes leave stop outcomes and instance finalization to owners.
   */
  global_current_report = 0;
  current_scanner_task = 0;
  return handle_progress_rc;
}

/**
 * @brief Stop/delete a possibly submitted scanner scan, then cancel its
 * instance.
 *
 * Preserve pending stop/deletion flags. Request failures are logged and never
 * prevent instance cleanup or local task deletion. Control processes leave this
 * work to the owning handler, including during incomplete scanner submission.
 *
 * @param[in]  task    Task associated with the scan.
 * @param[in]  report  Report associated with the scan.
 *
 * @return Existing scanner stop/delete result, or zero without owned scanner
 * work.
 */
int
quiesce_scan_cluster_openvasd_scan (task_t task, report_t report)
{
  if (!scan_cluster_handler_owned (report))
    return 0;
  int result = 0;
  if (scan_cluster_handler_scan_requested (report))
    {
      result = quiesce_openvasd_scan (task, report, FALSE);
      scan_cluster_handler_scan_quiesced ();
      if (result)
        g_warning ("%s: scanner stop/delete failed for report %llu; continuing "
                   "instance cleanup",
                   __func__, report);
    }
  scan_cluster_handler_cleanup ();
  return result;
}

/**
 * @brief Request that the owning handler stop its scanner scan and instance.
 *
 * @param[in]  task    Task to stop.
 * @param[in]  report  Active scan report.
 *
 * @return 1 if stop requested, zero if already inactive.
 */
int
stop_scan_cluster_openvasd_scan (task_t task, report_t report)
{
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
