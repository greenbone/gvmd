/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _GVMD_MANAGE_SQL_SCAN_CLUSTER_H
#define _GVMD_MANAGE_SQL_SCAN_CLUSTER_H

#include "iterator.h"
#include "manage_resources_types.h"


/**
 * @brief Persisted setup progress; values are part of the database contract.
 */
typedef enum
{
  SCAN_CLUSTER_START_INSTANCE_SETUP =
    0, /**< Creating or waiting for an instance. */
  SCAN_CLUSTER_START_SCAN_START =
    1, /**< Instance ready; submitting the scan. */
  SCAN_CLUSTER_START_HANDED_OVER = 2, /**< Normal scan handling has begun. */
  SCAN_CLUSTER_START_FAILED = 3,      /**< Setup failed. */
  SCAN_CLUSTER_START_CANCELED = 4,    /**< Setup was canceled. */
} scan_cluster_start_state_t;

/**
 * @brief Persisted handler ownership, independent of setup progress.
 */
typedef enum
{
  SCAN_CLUSTER_HANDLER_WAITING = 0, /**< Committed queue handover; no owner. */
  SCAN_CLUSTER_HANDLER_HANDLING =
    1, /**< File-lock owner handles this operation. */
  SCAN_CLUSTER_HANDLER_FINISHED =
    2, /**< Scan finalization and cleanup finished. */
} scan_cluster_handler_state_t;

/**
 * @brief Persisted instance cleanup outcome; SQL NULL means not required.
 */
typedef enum
{
  SCAN_CLUSTER_CLEANUP_PENDING = 0, /**< Cleanup must be attempted. */
  SCAN_CLUSTER_CLEANUP_IN_PROGRESS =
    1, /**< Owning process is attempting cleanup. */
  SCAN_CLUSTER_CLEANUP_ACCEPTED = 2, /**< Node manager accepted cancellation. */
  SCAN_CLUSTER_CLEANUP_FAILED = 3,   /**< Attempt failed; no later retry. */
} scan_cluster_cleanup_state_t;

/**
 * @brief SQL accessor results, distinct from scan lifecycle outcomes.
 */
typedef enum
{
  SCAN_CLUSTER_SQL_OK = 0,        /**< Requested operation succeeded. */
  SCAN_CLUSTER_SQL_NOT_FOUND = 1, /**< Report or operation does not exist. */
  SCAN_CLUSTER_SQL_CONFLICT =
    2, /**< Association, state, or uniqueness conflict. */
  SCAN_CLUSTER_SQL_ERROR = -1, /**< Invalid input or SQL failure; roll back. */
} scan_cluster_sql_result_t;

const char *
scan_cluster_start_state_description (scan_cluster_start_state_t);
const char *
scan_cluster_handler_state_description (scan_cluster_handler_state_t);
const char *
scan_cluster_cleanup_state_description (int);
const char *
scan_cluster_sql_result_description (scan_cluster_sql_result_t);

void
create_scan_cluster_tables (void);
void
create_scan_cluster_indexes (void);

#if ENABLE_SCAN_CLUSTER
#include <gvm/scan_cluster/node_manager.h>

/* Mutation accessors.
 *
 * Mutations join a caller-owned transaction and never commit or roll back.
 * Hold the operation file lock first, then lock task/report rows in the shared
 * order before calling these accessors. Accessors lock operation before
 * instance. A mutation can fail after earlier statements have changed data.
 * Callers must roll back every non-success result before committing or making
 * network requests.
 */
scan_cluster_sql_result_t
scan_cluster_start_create (task_t, report_t, const char *, const char *,
                           resource_t *);
scan_cluster_sql_result_t
scan_cluster_start_store_instance (resource_t,
                                   const gvm_scan_cluster_instance_t *);
scan_cluster_sql_result_t
scan_cluster_start_mark_ready (resource_t, const gvm_scan_cluster_instance_t *);
scan_cluster_sql_result_t
  scan_cluster_start_finish (resource_t, scan_cluster_start_state_t,
                             scan_cluster_start_state_t);
scan_cluster_sql_result_t scan_cluster_handler_claim (resource_t, task_t,
                                                      report_t);
scan_cluster_sql_result_t scan_cluster_handler_yield (resource_t, task_t,
                                                      report_t);
scan_cluster_sql_result_t scan_cluster_handler_unclaim (resource_t);
scan_cluster_sql_result_t
  scan_cluster_handler_finish (resource_t, scan_cluster_start_state_t);
scan_cluster_sql_result_t scan_cluster_cleanup_require (resource_t);
scan_cluster_sql_result_t scan_cluster_cleanup_begin (resource_t);
scan_cluster_sql_result_t
  scan_cluster_cleanup_finish (resource_t, scan_cluster_cleanup_state_t);
scan_cluster_sql_result_t scan_cluster_detach_report (report_t);

/**
 * @brief Owned operation snapshot for handler dispatch and finalization.
 */
typedef struct
{
  resource_t id;
  report_t report;
  gchar uuid[37];
  gchar idempotency_key[37];
  gchar instance_id[37];
  scan_cluster_start_state_t start_state;
  scan_cluster_handler_state_t handler_state;
  int cleanup_state; /**< -1 means cleanup is not required. */
} scan_cluster_operation_t;

/* Read-only accessors. No mutation locking requirements apply. */

scan_cluster_sql_result_t
scan_cluster_operation_for_report (report_t, scan_cluster_operation_t *);
scan_cluster_sql_result_t
scan_cluster_operation_get (resource_t, scan_cluster_operation_t *);

scan_cluster_sql_result_t
scan_cluster_instance_for_report (report_t, gvm_scan_cluster_instance_t **);

/* Read-only iterators. */

void
init_scan_cluster_abandoned_iterator (iterator_t *);
resource_t
scan_cluster_operation_iterator_id (iterator_t *);
const char *
scan_cluster_operation_iterator_uuid (iterator_t *);
report_t
scan_cluster_operation_iterator_report (iterator_t *);
task_t
scan_cluster_operation_iterator_task (iterator_t *);
scan_cluster_start_state_t
scan_cluster_operation_iterator_start_state (iterator_t *);
scan_cluster_handler_state_t
scan_cluster_operation_iterator_handler_state (iterator_t *);

#endif /* ENABLE_SCAN_CLUSTER */
#endif /* _GVMD_MANAGE_SQL_SCAN_CLUSTER_H */
