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
