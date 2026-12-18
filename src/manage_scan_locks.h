/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Shared scan file locks and task/report transaction locks.
 */
#ifndef _GVMD_MANAGE_SCAN_LOCKS_H
#define _GVMD_MANAGE_SCAN_LOCKS_H

#include "manage_resources_types.h"
#include "utils.h"

/**
 * @brief Caller-owned file lock and the scan resources it protects.
 *
 * Initialize to zero before first use. Callers retain database-specific
 * ownership/state separately and publish it only after committing their claim.
 * Parents close inherited copies with scan_lock_release(); files are never
 * unlinked by these helpers. Do not copy a live context within a process.
 */
typedef struct
{
  lockfile_t lock;
  task_t task;
  report_t report;
} scan_lock_context_t;

/**
 * @brief File-lock acquisition outcomes, independent of scanner/backend state.
 */
typedef enum
{
  SCAN_LOCK_ACQUIRED =
    0, /**< Context holds the file lock with close-on-exec. */
  SCAN_LOCK_BUSY =
    1, /**< File is locked or the context already holds a lock. */
  SCAN_LOCK_ERROR = -1, /**< Invalid input or file/descriptor setup failure. */
} scan_lock_result_t;

scan_lock_result_t
scan_lock_acquire (scan_lock_context_t *, task_t, report_t, const gchar *);

void
scan_lock_release (scan_lock_context_t *);

gboolean
scan_lock_begin_transaction (const scan_lock_context_t *);

#endif /* _GVMD_MANAGE_SCAN_LOCKS_H */
