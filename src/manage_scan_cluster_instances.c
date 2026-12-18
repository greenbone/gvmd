/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Ownership and persistence for scan cluster instance handling.
 */
#if ENABLE_SCAN_CLUSTER
#include "manage.h"
#include "manage_scan_cluster.h"
#include "manage_scan_locks.h"
#include "manage_scan_queue.h"
#include "manage_sql.h"
#include "manage_sql_report_common.h"
#include "manage_sql_scan_cluster.h"
#include "sql.h"

#include <gvm/util/uuidutils.h>
#include <string.h>

#undef G_LOG_DOMAIN
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Scan cluster operation and its generic scan lock context.
 */
typedef struct
{
  scan_lock_context_t scan;
  scan_cluster_operation_t operation;
  gboolean scan_requested;
} scan_cluster_handler_t;

/**
 * @brief Current process's scan cluster handler ownership.
 */
static scan_cluster_handler_t *scan_cluster_handler;

/**
 * @brief Whether this process owns handling for the report.
 */
gboolean
scan_cluster_handler_owned (report_t report)
{
  return scan_cluster_handler && scan_cluster_handler->scan.report == report;
}

/**
 * @brief Dispose of a local context and its descriptor without changing SQL state.
 */
static void
scan_cluster_handler_free (scan_cluster_handler_t *handler)
{
  scan_lock_release (&handler->scan);
  g_free (handler);
}

/**
 * @brief Close this process's descriptor without changing persisted ownership.
 */
void
scan_cluster_handler_release (void)
{
  g_clear_pointer (&scan_cluster_handler, scan_cluster_handler_free);
}

/**
 * @brief Begin a short transaction with task, report, operation, instance locks.
 *
 * Missing task/report rows are permitted during finalization, but a surviving
 * report must still belong to the same task and operation. Never call with a
 * transaction already open. The caller commits or rolls back on success.
 */
static gboolean
scan_cluster_handler_begin_transaction (void)
{
  if (!scan_cluster_handler)
    return FALSE;

  task_t task = scan_cluster_handler->scan.task;
  report_t report = scan_cluster_handler->scan.report;
  if (!scan_lock_begin_transaction (&scan_cluster_handler->scan))
    return FALSE;
  sql ("SELECT id FROM scan_cluster_start_operations WHERE id=%llu FOR UPDATE;",
       scan_cluster_handler->operation.id);
  scan_cluster_operation_t snapshot;
  if (scan_cluster_operation_get (scan_cluster_handler->operation.id, &snapshot)
        != SCAN_CLUSTER_SQL_OK
      || snapshot.handler_state != SCAN_CLUSTER_HANDLER_HANDLING
      || strcmp (snapshot.uuid, scan_cluster_handler->operation.uuid)
      || (snapshot.report && snapshot.report != report))
    goto fail;

  if (snapshot.report)
    {
      task_t owner;
      if (report_task (report, &owner) || owner != task)
        goto fail;
    }
  sql ("SELECT i.id FROM scan_cluster_instances i"
       " JOIN scan_cluster_start_operations o ON o.instance=i.id"
       " WHERE o.id=%llu FOR UPDATE OF i;",
       snapshot.id);
  scan_cluster_handler->operation = snapshot;
  return TRUE;

fail:
  sql_rollback ();
  g_warning ("%s: report %llu no longer belongs to the owned operation",
             __func__, report);
  return FALSE;
}

/**
 * @brief Build an unpublished context holding the operation's file lock.
 *
 * @param[in]  task       Expected task.
 * @param[in]  report     Expected report.
 * @param[in]  operation  Operation identifying the lock file.
 * @param[out] handler    New context; NULL on failure. Caller disposes of it or
 *                       publishes it after committing the database claim.
 *
 * @return \ref scan_cluster_handler_result_t lock outcome.
 */
static scan_cluster_handler_result_t
scan_cluster_handler_new (task_t task, report_t report,
                           const scan_cluster_operation_t *operation,
                           scan_cluster_handler_t **handler)
{
  *handler = NULL;
  scan_cluster_handler_t *candidate = g_new0 (scan_cluster_handler_t, 1);
  candidate->operation = *operation;
  candidate->scan_requested =
    operation->start_state == SCAN_CLUSTER_START_HANDED_OVER
    && operation->cleanup_state != SCAN_CLUSTER_CLEANUP_ACCEPTED
    && operation->cleanup_state != SCAN_CLUSTER_CLEANUP_FAILED;
  gchar *name =
    g_strdup_printf ("gvm-scan-cluster-start-%s.lock", operation->uuid);
  scan_lock_result_t locked =
    scan_lock_acquire (&candidate->scan, task, report, name);
  g_free (name);
  if (locked != SCAN_LOCK_ACQUIRED)
    {
      scan_cluster_handler_free (candidate);
      return locked == SCAN_LOCK_BUSY ? SCAN_CLUSTER_HANDLER_BUSY
                                      : SCAN_CLUSTER_HANDLER_ERROR;
    }

  *handler = candidate;
  return SCAN_CLUSTER_HANDLER_ACQUIRED;
}

/**
 * @brief Create and own a new operation after the handler's session setup.
 *
 * @param[in]  task    Expected task.
 * @param[in]  report  Requested report without an existing operation.
 *
 * @return \ref scan_cluster_handler_result_t; never NOT_FOUND. Publish the
 *         active context only after committing creation. Existing operations
 *         are preserved and never adopted by this function.
 */
scan_cluster_handler_result_t
scan_cluster_handler_create (task_t task, report_t report)
{
  if (scan_cluster_handler)
    return SCAN_CLUSTER_HANDLER_BUSY;

  scan_cluster_operation_t operation;
  if (scan_cluster_operation_for_report (report, &operation)
      != SCAN_CLUSTER_SQL_NOT_FOUND)
    return SCAN_CLUSTER_HANDLER_ERROR;

  memset (&operation, 0, sizeof (operation));
  operation.report = report;
  operation.handler_state = SCAN_CLUSTER_HANDLER_HANDLING;
  operation.start_state = SCAN_CLUSTER_START_INSTANCE_SETUP;
  operation.cleanup_state = -1;
  gchar *uuid = gvm_uuid_make ();
  gchar *key = gvm_uuid_make ();
  g_strlcpy (operation.uuid, uuid, sizeof (operation.uuid));
  g_strlcpy (operation.idempotency_key, key,
             sizeof (operation.idempotency_key));
  g_free (uuid);
  g_free (key);

  scan_cluster_handler_t *candidate;
  scan_cluster_handler_result_t result =
    scan_cluster_handler_new (task, report, &operation, &candidate);
  if (result != SCAN_CLUSTER_HANDLER_ACQUIRED)
    return result;
  if (!scan_lock_begin_transaction (&candidate->scan))
    goto fail;
  if (scan_cluster_start_create (task, report, operation.uuid,
                                 operation.idempotency_key,
                                 &candidate->operation.id)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      goto fail;
    }
  sql_commit ();
  scan_cluster_handler = candidate;
  return SCAN_CLUSTER_HANDLER_ACQUIRED;

fail:
  scan_cluster_handler_free (candidate);
  return SCAN_CLUSTER_HANDLER_ERROR;
}

/**
 * @brief Claim an existing queued operation before forking its next handler.
 *
 * @param[in]  task    Expected task.
 * @param[in]  report  Report whose waiting operation is claimed.
 *
 * @return \ref scan_cluster_handler_result_t. NOT_FOUND leaves no active
 *         context; first dispatch creates its operation after child setup.
 */
scan_cluster_handler_result_t
scan_cluster_handler_claim_queued (task_t task, report_t report)
{
  if (scan_cluster_handler)
    return SCAN_CLUSTER_HANDLER_BUSY;

  scan_cluster_operation_t operation;
  scan_cluster_sql_result_t found =
    scan_cluster_operation_for_report (report, &operation);
  if (found == SCAN_CLUSTER_SQL_NOT_FOUND)
    return SCAN_CLUSTER_HANDLER_NOT_FOUND;
  if (found != SCAN_CLUSTER_SQL_OK)
    return SCAN_CLUSTER_HANDLER_ERROR;

  scan_cluster_handler_t *candidate;
  scan_cluster_handler_result_t result =
    scan_cluster_handler_new (task, report, &operation, &candidate);
  if (result != SCAN_CLUSTER_HANDLER_ACQUIRED)
    return result;
  if (!scan_lock_begin_transaction (&candidate->scan))
    goto fail;
  if (scan_cluster_handler_claim (operation.id, task, report)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      goto fail;
    }
  sql_commit ();
  candidate->operation.handler_state = SCAN_CLUSTER_HANDLER_HANDLING;
  scan_cluster_handler = candidate;
  return SCAN_CLUSTER_HANDLER_ACQUIRED;

fail:
  scan_cluster_handler_free (candidate);
  return SCAN_CLUSTER_HANDLER_ERROR;
}

/**
 * @brief Check run identity independently of scan end time and task status.
 *
 * Completed scans and stopping tasks still own their latest report while
 * finalization and processing handoff are pending.
 */
static gboolean
scan_cluster_handler_is_current_run (void)
{
  report_t report;
  return task_last_report_any_status (scan_cluster_handler->scan.task, &report)
           == 0
         && report == scan_cluster_handler->scan.report;
}

/**
 * @brief Check whether an owned operation may continue a node-manager request.
 *
 * Setup requires the current Requested task/report run; cleanup only requires
 * operation ownership.
 */
static gboolean
scan_cluster_handler_request_allowed (gpointer cleanup)
{
  if (!scan_cluster_handler_begin_transaction ())
    return FALSE;

  task_status_t status;
  gboolean valid =
    cleanup != NULL
    || (scan_cluster_handler->operation.report
        && resource_with_id_exists ("task", scan_cluster_handler->scan.task)
        && scan_cluster_handler_is_current_run ()
        && !report_scan_run_status (scan_cluster_handler->scan.report, &status)
        && status == TASK_STATUS_REQUESTED
        && task_run_status (scan_cluster_handler->scan.task)
             == TASK_STATUS_REQUESTED);
  sql_commit ();
  return valid;
}

/**
 * @brief Describe setup failure without exposing server response bodies.
 */
static const char *
scan_cluster_instance_setup_error_message (
  scan_cluster_readiness_result_t result,
  const gvm_scan_node_manager_response_t *response)
{
  if (result == SCAN_CLUSTER_READINESS_TIMED_OUT)
    return "Scan cluster instance readiness timed out.";
  if (!response)
    return "Could not prepare scan cluster instance setup.";
  switch (response->error)
    {
    case GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS:
    case GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE:
      return "Scan cluster capacity is unavailable.";
    case GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED:
      return "Could not connect to the scan cluster node manager.";
    case GVM_SCAN_NODE_MANAGER_ACCESS_DENIED:
      return "Scan cluster node manager authentication or authorization "
             "failed.";
    case GVM_SCAN_NODE_MANAGER_NOT_FOUND:
      return "The assigned scan cluster instance is unavailable.";
    case GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE:
      return "Invalid response from the scan cluster node manager.";
    default:
      return "Scan cluster instance setup failed.";
    }
}

/**
 * @brief Create, persist, and wait for an instance without submitting a scan.
 *
 * @param[in]  task    Task being started.
 * @param[in]  report  Requested report.
 * @param[out] error   Optional borrowed error message, valid after return.
 *
 * @return Classified readiness outcome. Once acquired, ownership remains held
 *         until the caller yields or finalizes, including on setup failure.
 */
scan_cluster_readiness_result_t
scan_cluster_handler_prepare_instance (task_t task, report_t report,
                                       const char **error)
{
  if (error)
    *error = "Could not prepare scan cluster instance setup.";
  scan_cluster_handler_result_t acquired =
    scan_cluster_handler_create (task, report);
  if (acquired != SCAN_CLUSTER_HANDLER_ACQUIRED)
    {
      if (acquired == SCAN_CLUSTER_HANDLER_BUSY)
        return SCAN_CLUSTER_READINESS_ABORTED;
      g_warning (
        "%s: could not acquire instance setup ownership for report %llu",
        __func__, report);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (!scan_cluster_handler_begin_transaction ())
    return SCAN_CLUSTER_READINESS_ERROR;
  gboolean fresh = scan_cluster_handler->operation.start_state
                     == SCAN_CLUSTER_START_INSTANCE_SETUP
                   && !*scan_cluster_handler->operation.instance_id;
  sql_commit ();
  if (!fresh)
    {
      g_warning ("%s: report %llu already has an instance or completed setup",
                 __func__, report);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  gvm_scan_node_manager_response_t *response = NULL;
  scan_cluster_readiness_result_t result =
    scan_cluster_node_manager_create_instance (
      scan_cluster_handler->operation.idempotency_key,
      scan_cluster_handler_request_allowed, NULL, &response);
  gvm_scan_cluster_instance_t *instance =
    response && response->data_type == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE
      ? response->data.instance
      : NULL;
  if (instance
      && gvm_scan_node_manager_instance_id_valid (instance->instance_id))
    {
      g_message ("%s: report %llu received instance %s in state %s", __func__,
                 report, instance->instance_id,
                 gvm_scan_cluster_instance_state_to_str (instance->state));
      if (!scan_cluster_handler_begin_transaction ())
        result = SCAN_CLUSTER_READINESS_ERROR;
      else if (scan_cluster_start_store_instance (
                 scan_cluster_handler->operation.id, instance)
               != SCAN_CLUSTER_SQL_OK)
        {
          sql_rollback ();
          g_warning (
            "%s: could not persist instance %s for report %llu; canceling it",
            __func__, instance->instance_id, report);
          gvm_scan_node_manager_response_t *cancellation = NULL;
          scan_cluster_cancel_result_t canceled =
            scan_cluster_node_manager_cancel_instance (
              instance->instance_id, scan_cluster_handler_request_allowed,
              GINT_TO_POINTER (1), &cancellation);
          if (canceled != SCAN_CLUSTER_CANCEL_ACCEPTED)
            g_warning ("%s: cancellation of unpersisted instance %s failed; "
                       "relying on TTL",
                       __func__, instance->instance_id);
          gvm_scan_node_manager_response_free (cancellation);
          result = SCAN_CLUSTER_READINESS_ERROR;
        }
      else
        {
          sql_commit ();
          g_strlcpy (scan_cluster_handler->operation.instance_id,
                     instance->instance_id,
                     sizeof (scan_cluster_handler->operation.instance_id));
        }
    }

  if (result == SCAN_CLUSTER_READINESS_PENDING)
    {
      gchar *id = g_strdup (scan_cluster_handler->operation.instance_id);
      gvm_scan_node_manager_response_free (response);
      response = NULL;
      result = scan_cluster_node_manager_wait_for_readiness (
        id, scan_cluster_handler_request_allowed, NULL, &response);
      g_free (id);
      instance =
        response
            && response->data_type == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE
          ? response->data.instance
          : NULL;
    }
  if (result == SCAN_CLUSTER_READINESS_READY)
    {
      if (!scan_cluster_handler_request_allowed (NULL)
          || !scan_cluster_handler_begin_transaction ())
        result = SCAN_CLUSTER_READINESS_ABORTED;
      else if (scan_cluster_start_mark_ready (
                 scan_cluster_handler->operation.id, instance)
               != SCAN_CLUSTER_SQL_OK)
        {
          sql_rollback ();
          result = SCAN_CLUSTER_READINESS_ERROR;
        }
      else
        {
          sql_commit ();
          scan_cluster_handler->operation.start_state =
            SCAN_CLUSTER_START_SCAN_START;
          g_message ("%s: report %llu instance %s is ready", __func__, report,
                     scan_cluster_handler->operation.instance_id);
        }
    }
  if (error)
    *error = scan_cluster_instance_setup_error_message (result, response);
  gvm_scan_node_manager_response_free (response);
  return result;
}

/**
 * @brief Lock and recheck the current run before a scan-status update.
 *
 * @param[in] stopping  Allow a stop request while recording a stopped outcome.
 *
 * @return TRUE with a transaction open; caller commits or rolls back. FALSE
 *         leaves no transaction open and permits no status update.
 */
gboolean
scan_cluster_handler_begin_update (gboolean stopping)
{
  if (!scan_cluster_handler_begin_transaction ())
    return FALSE;

  task_status_t task_status = task_run_status (scan_cluster_handler->scan.task);
  task_status_t report_status;
  if (!scan_cluster_handler->operation.report
      || report_scan_run_status (scan_cluster_handler->scan.report,
                                 &report_status)
      || !scan_cluster_handler_is_current_run ()
      || task_status_deleting (task_status)
      || task_status_deleting (report_status)
      || !task_status_active (task_status)
      || !task_status_active (report_status)
      || (!stopping
          && (task_status_stopping (task_status)
              || task_status_stopping (report_status))))
    {
      sql_rollback ();
      return FALSE;
    }
  /* TODO: request_delete_task_uuid and shared stop/start acceptance do not yet
   * consistently take these row locks; coordinate those writers in steps 12/13.
   * stop_scan_cluster_openvasd_scan uses set_task_run_status(), whose current
   * report update precedes its task update. Align that writer's lock order to
   * avoid report/task lock inversions with this handler. */
  return TRUE;
}

/**
 * @brief Mark that scanner submission may create a remote scan.
 *
 * Recheck the requested run immediately before its first create request.
 * Process-local tracking covers partial submission; queued claimants restore
 * this flag from persisted HANDED_OVER state. No transaction spans HTTP.
 *
 * @return TRUE if submission may proceed, FALSE without an open transaction.
 */
gboolean
scan_cluster_handler_begin_submission (void)
{
  if (!scan_cluster_handler_begin_update (FALSE))
    return FALSE;
  task_status_t report_status;
  gboolean ready = scan_cluster_handler->operation.start_state
                     == SCAN_CLUSTER_START_SCAN_START
                   && task_run_status (scan_cluster_handler->scan.task)
                        == TASK_STATUS_REQUESTED
                   && !report_scan_run_status (scan_cluster_handler->scan.report,
                                                &report_status)
                   && report_status == TASK_STATUS_REQUESTED;
  sql_commit ();
  if (ready)
    scan_cluster_handler->scan_requested = TRUE;
  return ready;
}

/**
 * @brief Whether an owned report may still have a remote scanner scan.
 */
gboolean
scan_cluster_handler_scan_requested (report_t report)
{
  return scan_cluster_handler_owned (report)
         && scan_cluster_handler->scan_requested;
}

/**
 * @brief Record completed scanner requests before instance cancellation.
 *
 * Called after successful scan completion or a best-effort stop/delete attempt;
 * this is process-local bookkeeping, not confirmation of remote deletion.
 */
void
scan_cluster_handler_scan_quiesced (void)
{
  if (scan_cluster_handler)
    scan_cluster_handler->scan_requested = FALSE;
}

/**
 * @brief Prepare setup handoff under locked lifecycle checks.
 *
 * Called after accepted scanner submission. The caller commits the open
 * transaction without inventing a scanner queue/running status.
 */
gboolean
scan_cluster_handler_started (void)
{
  if (!scan_cluster_handler || !scan_cluster_handler->scan_requested)
    return FALSE;
  if (!scan_cluster_handler_begin_update (FALSE))
    return FALSE;
  if (scan_cluster_start_finish (scan_cluster_handler->operation.id,
                                 SCAN_CLUSTER_START_SCAN_START,
                                 SCAN_CLUSTER_START_HANDED_OVER)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      return FALSE;
    }
  scan_cluster_handler->operation.start_state = SCAN_CLUSTER_START_HANDED_OVER;
  return TRUE;
}

/**
 * @brief Cancel the owned instance once; failures never change scan status.
 */
void
scan_cluster_handler_cleanup (void)
{
  if (!scan_cluster_handler_begin_transaction ())
    return;
  scan_cluster_operation_t *operation = &scan_cluster_handler->operation;
  if (!*operation->instance_id
      || operation->cleanup_state == SCAN_CLUSTER_CLEANUP_ACCEPTED
      || operation->cleanup_state == SCAN_CLUSTER_CLEANUP_FAILED)
    {
      sql_commit ();
      return;
    }
  if (scan_cluster_cleanup_require (operation->id) != SCAN_CLUSTER_SQL_OK
      || scan_cluster_cleanup_begin (operation->id) != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      g_warning ("%s: could not claim instance cleanup for operation %llu",
                 __func__, operation->id);
      return;
    }
  sql_commit ();

  gvm_scan_node_manager_response_t *response = NULL;
  scan_cluster_cancel_result_t result =
    scan_cluster_node_manager_cancel_instance (
      operation->instance_id, scan_cluster_handler_request_allowed,
      GINT_TO_POINTER (1), &response);
  gvm_scan_node_manager_response_free (response);
  g_message ("%s: cancellation of instance %s %s", __func__,
             operation->instance_id,
             result == SCAN_CLUSTER_CANCEL_ACCEPTED ? "accepted" : "failed");
  if (!scan_cluster_handler_begin_transaction ())
    return;
  if (scan_cluster_cleanup_finish (operation->id,
                                   result == SCAN_CLUSTER_CANCEL_ACCEPTED
                                     ? SCAN_CLUSTER_CLEANUP_ACCEPTED
                                     : SCAN_CLUSTER_CLEANUP_FAILED)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      g_warning ("%s: could not persist cleanup outcome for operation %llu",
                 __func__, operation->id);
      return;
    }
  sql_commit ();
}

/**
 * @brief Finish operation state in the caller's locked transaction.
 */
static gboolean
scan_cluster_handler_finish_transaction (gboolean canceled)
{
  scan_cluster_operation_t *operation = &scan_cluster_handler->operation;
  scan_cluster_start_state_t state = operation->start_state;
  if (state == SCAN_CLUSTER_START_INSTANCE_SETUP
      || state == SCAN_CLUSTER_START_SCAN_START)
    {
      state =
        canceled ? SCAN_CLUSTER_START_CANCELED : SCAN_CLUSTER_START_FAILED;
      scan_cluster_sql_result_t result = scan_cluster_start_finish (
        operation->id, operation->start_state, state);
      if (result != SCAN_CLUSTER_SQL_OK)
        {
          g_warning (
            "%s: could not change operation %llu setup state from %s "
            "(%d) to %s (%d) (report %llu, SQL result %s (%d))",
            __func__, operation->id,
            scan_cluster_start_state_description (operation->start_state),
            operation->start_state,
            scan_cluster_start_state_description (state), state,
            scan_cluster_handler->scan.report,
            scan_cluster_sql_result_description (result), result);
          return FALSE;
        }
    }
  scan_cluster_sql_result_t result =
    scan_cluster_handler_finish (operation->id, state);
  if (result != SCAN_CLUSTER_SQL_OK)
    g_warning (
      "%s: could not mark operation %llu FINISHED (report %llu, "
      "SQL result %s (%d), start_state %s (%d), handler_state %s (%d), "
      "cleanup_state %s (%d), instance %s)",
      __func__, operation->id, scan_cluster_handler->scan.report,
      scan_cluster_sql_result_description (result), result,
      scan_cluster_start_state_description (state), state,
      scan_cluster_handler_state_description (operation->handler_state),
      operation->handler_state,
      scan_cluster_cleanup_state_description (operation->cleanup_state),
      operation->cleanup_state,
      *operation->instance_id ? operation->instance_id : "none");
  return result == SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Finish owned work after outcome/processing handoff and cleanup commit.
 *
 * The caller has persisted terminal scan status or processing handoff already.
 */
void
scan_cluster_handler_finish_owned (gboolean canceled)
{
  if (!scan_cluster_handler)
    {
      g_debug ("%s: skipping finalization without an active handler", __func__);
      return;
    }
  g_debug ("%s: finalizing operation %llu (task %llu, report %llu, "
           "start_state %s (%d), handler_state %s (%d), cleanup_state %s (%d), "
           "canceled %s)",
           __func__, scan_cluster_handler->operation.id,
           scan_cluster_handler->scan.task, scan_cluster_handler->scan.report,
           scan_cluster_start_state_description (
             scan_cluster_handler->operation.start_state),
           scan_cluster_handler->operation.start_state,
           scan_cluster_handler_state_description (
             scan_cluster_handler->operation.handler_state),
           scan_cluster_handler->operation.handler_state,
           scan_cluster_cleanup_state_description (
             scan_cluster_handler->operation.cleanup_state),
           scan_cluster_handler->operation.cleanup_state,
           canceled ? "true" : "false");
  scan_cluster_handler_cleanup ();
  if (scan_cluster_handler_begin_transaction ())
    {
      if (scan_cluster_handler_finish_transaction (canceled))
        {
          sql_commit ();
          g_debug ("%s: committed finalization of operation %llu", __func__,
                   scan_cluster_handler->operation.id);
        }
      else
        {
          sql_rollback ();
          g_warning ("%s: rolled back finalization of operation %llu "
                     "(task %llu, report %llu); releasing handler ownership",
                     __func__, scan_cluster_handler->operation.id,
                     scan_cluster_handler->scan.task,
                     scan_cluster_handler->scan.report);
        }
    }
  else
    g_warning ("%s: could not lock or validate operation %llu for finalization "
               "(task %llu, report %llu); releasing handler ownership",
               __func__, scan_cluster_handler->operation.id,
               scan_cluster_handler->scan.task,
               scan_cluster_handler->scan.report);
  scan_cluster_handler_release ();
}

/**
 * @brief Commit queue removal, processing handoff, and ownership completion.
 *
 * @param[in] processing  Request the existing periodic report processing.
 * @param[in] canceled    Setup ended because of stop/deletion/cancellation.
 * @param[in] in_assets   Existing task preference for processing.
 *
 * @return TRUE on committed completion; FALSE leaves ownership held so the
 *         caller can honor a stop/deletion that arrived during cleanup.
 */
gboolean
scan_cluster_handler_complete_queue (gboolean processing, gboolean canceled,
                                     int in_assets)
{
  scan_cluster_handler_cleanup ();
  if (!scan_cluster_handler_begin_transaction ())
    return FALSE;
  report_t report = scan_cluster_handler->scan.report;
  task_t task = scan_cluster_handler->scan.task;
  gboolean notify_running = FALSE;
  if (processing)
    {
      task_status_t status, task_status;
      if (!scan_cluster_handler->operation.report
          || report_scan_run_status (report, &status)
          || (status != TASK_STATUS_REQUESTED && status != TASK_STATUS_QUEUED
              && status != TASK_STATUS_RUNNING)
          || ((task_status = task_run_status (scan_cluster_handler->scan.task))
                != TASK_STATUS_REQUESTED
              && task_status != TASK_STATUS_QUEUED
              && task_status != TASK_STATUS_RUNNING)
          || !scan_cluster_handler_is_current_run ())
        {
          sql_rollback ();
          return FALSE;
        }
      /* TODO: Shared report-processing claims in step 13 must also serialize
       * the periodic processor and the direct backend's completion path. */
      /* The existing periodic processor selects Running reports. A scan can
       * finish before the first Queued/Running update was observed; adapt that
       * confirmed completion here rather than leaving Requested work stranded. */
      if (status != TASK_STATUS_RUNNING || task_status != TASK_STATUS_RUNNING)
        {
          set_task_run_status_no_notify (task, TASK_STATUS_RUNNING);
          set_report_scan_run_status (report, TASK_STATUS_RUNNING);
          notify_running = TRUE;
        }
      report_set_processing_required (report, 1, in_assets);
    }
  scan_queue_remove (report);
  if (!scan_cluster_handler_finish_transaction (canceled))
    {
      sql_rollback ();
      return FALSE;
    }
  sql_commit ();
  scan_cluster_handler_release ();
  if (notify_running)
    notify_task_run_status_changed (task, TASK_STATUS_RUNNING);
  return TRUE;
}

/**
 * @brief Atomically hand a running scan back to the queue, then close ownership.
 */
gboolean
scan_cluster_handler_yield_owned (void)
{
  if (!scan_cluster_handler_begin_transaction ())
    return FALSE;
  if (scan_cluster_handler_yield (scan_cluster_handler->operation.id,
                                  scan_cluster_handler->scan.task,
                                  scan_cluster_handler->scan.report)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      return FALSE;
    }
  sql_commit ();
  scan_cluster_handler_release ();
  return TRUE;
}

/**
 * @brief Undo a pre-fork claim after a failed queued fork.
 */
void
scan_cluster_handler_fork_failed (void)
{
  if (!scan_cluster_handler_begin_transaction ())
    {
      scan_cluster_handler_release ();
      return;
    }
  if (scan_cluster_handler_unclaim (scan_cluster_handler->operation.id)
      != SCAN_CLUSTER_SQL_OK)
    {
      sql_rollback ();
      g_warning ("%s: could not restore queue ownership for operation %llu",
                 __func__, scan_cluster_handler->operation.id);
    }
  else
    sql_commit ();
  scan_cluster_handler_release ();
}

#endif /* ENABLE_SCAN_CLUSTER */
