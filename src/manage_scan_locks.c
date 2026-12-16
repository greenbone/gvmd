/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Shared scan file locks and task/report transaction locks.
 */
#include "manage_scan_locks.h"

#include "manage_sql.h"
#include "sql.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>

#undef G_LOG_DOMAIN
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Acquire a scan file lock without changing database ownership.
 *
 * @param[in,out] context   Zero-initialized or released context.
 * @param[in]     task      Task associated with the scan.
 * @param[in]     report    Report associated with the scan.
 * @param[in]     basename  Caller-selected lock basename under GVMD_STATE_DIR.
 *
 * @return \ref scan_lock_result_t. Failure leaves an unused context empty;
 *         acquiring an already-held context returns BUSY and preserves it.
 */
scan_lock_result_t
scan_lock_acquire (scan_lock_context_t *context, task_t task, report_t report,
                   const gchar *basename)
{
  if (!context)
    return SCAN_LOCK_ERROR;
  if (context->lock.name)
    return SCAN_LOCK_BUSY;

  scan_lock_release (context);
  if (!task || !report || !basename || !*basename)
    return SCAN_LOCK_ERROR;

  int locked = lockfile_lock_nb (&context->lock, basename);
  if (locked)
    return locked == 1 ? SCAN_LOCK_BUSY : SCAN_LOCK_ERROR;
  if (fcntl (context->lock.fd, F_SETFD, FD_CLOEXEC) == -1)
    {
      g_warning ("%s: could not set close-on-exec on scan lock: %s", __func__,
                 g_strerror (errno));
      scan_lock_release (context);
      return SCAN_LOCK_ERROR;
    }

  context->task = task;
  context->report = report;
  return SCAN_LOCK_ACQUIRED;
}

/**
 * @brief Close this process's descriptor and clear its local scan lock context.
 *
 * @param[in,out] context  Context to release, or NULL. Safe to release repeatedly.
 *
 * Does not change database ownership, explicitly unlock a shared open-file
 * description, or unlink the lock file. Other inherited descriptor copies keep
 * their lock until they close too.
 */
void
scan_lock_release (scan_lock_context_t *context)
{
  if (!context)
    return;
  if (context->lock.name)
    lockfile_unlock (&context->lock);
  memset (context, 0, sizeof (*context));
  context->lock.fd = -1;
}

/**
 * @brief Begin a transaction and lock the reports table, task row, and report row.
 *
 * @param[in]  context  Held file lock and associated task/report IDs.
 *
 * @return TRUE with a transaction open; FALSE without an open transaction.
 *         The caller must commit or roll back on success. Never call with a
 *         transaction already open. Missing rows permit backend finalization;
 *         backend-specific ownership, association, and lifecycle checks follow
 *         under these locks.
 */
gboolean
scan_lock_begin_transaction (const scan_lock_context_t *context)
{
  if (!context || !context->lock.name || !context->task || !context->report)
    return FALSE;

  sql_begin_immediate ();
  /* Take the existing shared table lock before task rows so task/report
   * deletion cannot hold the exclusive reports lock while waiting for us. */
  if (sql_table_shared_lock_wait ("reports", LOCK_TIMEOUT) != 1)
    {
      sql_rollback ();
      g_warning ("%s: could not acquire shared reports lock", __func__);
      return FALSE;
    }
  sql ("SELECT id FROM tasks WHERE id=%llu FOR UPDATE;", context->task);
  sql ("SELECT id FROM reports WHERE id=%llu FOR UPDATE;", context->report);
  return TRUE;
}
