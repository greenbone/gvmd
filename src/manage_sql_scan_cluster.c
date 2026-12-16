/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Persistence for report-associated scan cluster operations.
 *
 * Instance/operation mutations require the file lock and a caller transaction
 * with task/report rows locked first. They lock the operation before the
 * instance, and never commit, roll back, wait, fork, or make network requests.
 * TODO: Shared start/stop/delete writers must take these same task/report locks
 * before lifecycle checks; the provisional guards can still race other writers.
 */
#include "manage_sql_scan_cluster.h"

#include "sql.h"

/**
 * @brief Describe persisted scan cluster setup progress.
 *
 * @param[in]  state  Setup state to describe.
 *
 * @return Borrowed description, including an explicit fallback for unknown values.
 */
const char *
scan_cluster_start_state_description (scan_cluster_start_state_t state)
{
  switch (state)
    {
    case SCAN_CLUSTER_START_INSTANCE_SETUP:
      return "instance setup";
    case SCAN_CLUSTER_START_SCAN_START:
      return "scan start";
    case SCAN_CLUSTER_START_HANDED_OVER:
      return "handed over";
    case SCAN_CLUSTER_START_FAILED:
      return "failed";
    case SCAN_CLUSTER_START_CANCELED:
      return "canceled";
    default:
      return "unknown start state";
    }
}

/**
 * @brief Describe persisted scan cluster handler ownership.
 *
 * @param[in]  state  Handler state to describe.
 *
 * @return Borrowed description, including an explicit fallback for unknown values.
 */
const char *
scan_cluster_handler_state_description (scan_cluster_handler_state_t state)
{
  switch (state)
    {
    case SCAN_CLUSTER_HANDLER_WAITING:
      return "waiting for handler";
    case SCAN_CLUSTER_HANDLER_HANDLING:
      return "handling";
    case SCAN_CLUSTER_HANDLER_FINISHED:
      return "finished";
    default:
      return "unknown handler state";
    }
}

/**
 * @brief Describe a persisted instance cleanup outcome or absence of cleanup.
 *
 * @param[in]  state  Cleanup state, or -1 for SQL NULL (not required).
 *
 * @return Borrowed description, including an explicit fallback for unknown values.
 */
const char *
scan_cluster_cleanup_state_description (int state)
{
  switch (state)
    {
    case -1:
      return "not required";
    case SCAN_CLUSTER_CLEANUP_PENDING:
      return "pending";
    case SCAN_CLUSTER_CLEANUP_IN_PROGRESS:
      return "in progress";
    case SCAN_CLUSTER_CLEANUP_ACCEPTED:
      return "accepted";
    case SCAN_CLUSTER_CLEANUP_FAILED:
      return "failed";
    default:
      return "unknown cleanup state";
    }
}

/**
 * @brief Describe a scan cluster SQL accessor result.
 *
 * @param[in]  result  Accessor result to describe.
 *
 * @return Borrowed description, including an explicit fallback for unknown values.
 */
const char *
scan_cluster_sql_result_description (scan_cluster_sql_result_t result)
{
  switch (result)
    {
    case SCAN_CLUSTER_SQL_OK:
      return "success";
    case SCAN_CLUSTER_SQL_NOT_FOUND:
      return "report or operation not found";
    case SCAN_CLUSTER_SQL_CONFLICT:
      return "association, state, or uniqueness conflict";
    case SCAN_CLUSTER_SQL_ERROR:
      return "invalid input or SQL failure";
    default:
      return "unknown SQL result";
    }
}

/**
 * @brief Create the scan cluster tables.
 *
 * Always creates the tables idempotently, independently of feature flags.
 */
void
create_scan_cluster_tables (void)
{
  sql ("CREATE TABLE IF NOT EXISTS scan_cluster_instances"
       " (id SERIAL PRIMARY KEY, instance_id text UNIQUE NOT NULL,"
       " base_url text, server_certificate text,"
       " instance_state integer NOT NULL,"
       " cleanup_state integer,"
       " creation_time bigint NOT NULL, modification_time bigint NOT NULL);");

  sql ("CREATE TABLE IF NOT EXISTS scan_cluster_start_operations"
       " (id SERIAL PRIMARY KEY, uuid text UNIQUE NOT NULL,"
       " report integer UNIQUE REFERENCES reports(id) ON DELETE SET NULL,"
       " instance integer UNIQUE REFERENCES scan_cluster_instances(id) ON "
       "DELETE RESTRICT,"
       " idempotency_key text UNIQUE NOT NULL,"
       " start_state integer NOT NULL,"
       " handler_state integer NOT NULL,"
       " creation_time bigint NOT NULL, modification_time bigint NOT NULL);");
}

/**
 * @brief Create additional indexes for scan cluster tables.
 *
 * Creates only the additional abandoned-owner lookup index.
 */
void
create_scan_cluster_indexes (void)
{
  sql ("CREATE INDEX IF NOT EXISTS scan_cluster_start_handling"
       " ON scan_cluster_start_operations(id) WHERE handler_state = %d;",
       SCAN_CLUSTER_HANDLER_HANDLING);
}

#if ENABLE_SCAN_CLUSTER
#include "manage.h"

#include <cjson/cJSON.h>
#include <gvm/http/httputils.h>
#include <string.h>
#include <time.h>

/**
 * @brief Check if a scan cluster instance state is valid and not undefined.
 */
static gboolean
valid_instance_state (gvm_scan_cluster_instance_state_t state)
{
  switch (state)
    {
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED:
      return TRUE;
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED:
    default:
      return FALSE;
    }
}

/**
 * @brief Validate instance identity and the returned state.
 */
static gboolean
valid_instance (const gvm_scan_cluster_instance_t *instance)
{
  return instance
         && gvm_scan_node_manager_instance_id_valid (instance->instance_id)
         && valid_instance_state (instance->state);
}

/**
 * @brief Lock an existing operation in the caller's transaction.
 *
 * @param[in]  operation  Operation ID.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
static scan_cluster_sql_result_t
lock_scan_cluster_operation (resource_t operation)
{
  long long locked;

  if (!operation)
    return SCAN_CLUSTER_SQL_ERROR;

  int rc = sql_int64_ps (&locked,
                         "SELECT id FROM scan_cluster_start_operations"
                         " WHERE id=$1 FOR UPDATE;",
                         SQL_RESOURCE_PARAM (operation),
                         NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_NOT_FOUND : SCAN_CLUSTER_SQL_ERROR;

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Persist a report-associated setup operation before any remote request.
 *
 * @param[in]  task       Task whose row the caller locked.
 * @param[in]  report     Requested report whose row the caller locked.
 * @param[in]  uuid       Operation UUID identifying the held file lock.
 * @param[in]  key        Random creation idempotency UUID generated before the
 *                        first send.
 * @param[out] operation  New operation ID, zero on failure.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_start_create (task_t task, report_t report, const char *uuid,
                           const char *key, resource_t *operation)
{
  long long result;

  if (!operation)
    return SCAN_CLUSTER_SQL_ERROR;

  *operation = 0;
  if (!task || !report || !gvm_scan_node_manager_instance_id_valid (uuid)
      || !gvm_scan_node_manager_instance_id_valid (key))
    return SCAN_CLUSTER_SQL_ERROR;

  int rc = sql_int64_ps (
    &result,
    "SELECT CASE WHEN r.task=$2 AND r.scan_run_status=$3 AND t.run_status=$3"
    " THEN 1 ELSE 0 END"
    " FROM reports r JOIN tasks t ON t.id=r.task WHERE r.id=$1;",
    SQL_RESOURCE_PARAM (report),
    SQL_RESOURCE_PARAM (task),
    SQL_INT_PARAM (TASK_STATUS_REQUESTED),
    NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_NOT_FOUND : SCAN_CLUSTER_SQL_ERROR;
  if (!result)
    return SCAN_CLUSTER_SQL_CONFLICT;

  gint64 now = (gint64) time (NULL);
  rc = sql_int64_ps (
    &result,
    "INSERT INTO scan_cluster_start_operations"
    " (uuid,report,idempotency_key,start_state,handler_state,creation_time,"
    "modification_time) VALUES ($1,$2,$3,$4,$5,$6,$6)"
    " ON CONFLICT DO NOTHING RETURNING id;",
    SQL_STR_PARAM (uuid),
    SQL_RESOURCE_PARAM (report),
    SQL_STR_PARAM (key),
    SQL_INT_PARAM (SCAN_CLUSTER_START_INSTANCE_SETUP),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_RESOURCE_PARAM (now),
    NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT : SCAN_CLUSTER_SQL_ERROR;

  *operation = result;
  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Atomically persist and link the first returned instance.
 *
 * Storage remains possible after a stop request so the known instance can be
 * cleaned up. The identity can never be replaced, even with the same UUID.
 *
 * @param[in]  operation  Setup operation owned by this handler.
 * @param[in]  instance   Borrowed node-manager response.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_start_store_instance (resource_t operation,
                                   const gvm_scan_cluster_instance_t *instance)
{
  if (!valid_instance (instance))
    return SCAN_CLUSTER_SQL_ERROR;

  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long instance_id;
  gint64 now = (gint64) time (NULL);
  int rc = sql_int64_ps (
    &instance_id,
    "INSERT INTO scan_cluster_instances"
    " (instance_id,base_url,server_certificate,instance_state,creation_time,"
    "modification_time)"
    " SELECT $2,$3,$4,$5,$6,$6 FROM scan_cluster_start_operations"
    " WHERE id=$1 AND start_state=$7 AND handler_state=$8 AND instance IS NULL"
    " ON CONFLICT DO NOTHING RETURNING id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_STR_PARAM (instance->instance_id),
    instance->base_url ? SQL_STR_PARAM (instance->base_url) : SQL_NULL_PARAM,
    instance->scanner_server_certificate
      ? SQL_STR_PARAM (instance->scanner_server_certificate)
      : SQL_NULL_PARAM,
    SQL_INT_PARAM (instance->state),
    SQL_RESOURCE_PARAM (now),
    SQL_INT_PARAM (SCAN_CLUSTER_START_INSTANCE_SETUP),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT : SCAN_CLUSTER_SQL_ERROR;

  if (sql_error_ps ("UPDATE scan_cluster_start_operations SET instance=$2,"
                    "modification_time=$3 WHERE id=$1;",
                    SQL_RESOURCE_PARAM (operation),
                    SQL_RESOURCE_PARAM (instance_id),
                    SQL_RESOURCE_PARAM (now),
                    NULL))
    return SCAN_CLUSTER_SQL_ERROR;

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Store ready endpoint metadata and advance the same instance to
 * SCAN_START.
 *
 * @param[in]  operation  Setup operation owned by this handler.
 * @param[in]  instance   Borrowed available/idling instance with an HTTPS
 *                        endpoint.
 *
 * @return \ref scan_cluster_sql_result_t result; stop/deletion causes conflict.
 */
scan_cluster_sql_result_t
scan_cluster_start_mark_ready (resource_t operation,
                               const gvm_scan_cluster_instance_t *instance)
{
  if (!valid_instance (instance) || !instance->base_url
      || (instance->state != GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE
          && instance->state != GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING))
    return SCAN_CLUSTER_SQL_ERROR;

  gchar *normalized = g_strdup (instance->base_url);
  if (!gvm_http_normalize_base_url (normalized, GVM_HTTP_SCHEME_HTTPS))
    {
      g_free (normalized);
      return SCAN_CLUSTER_SQL_ERROR;
    }

  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    {
      g_free (normalized);
      return result;
    }

  long long ignored;
  gint64 now = (gint64) time (NULL);
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_cluster_instances i SET base_url=$2,server_certificate=$3,"
    " instance_state=$4,modification_time=$5"
    " FROM scan_cluster_start_operations o"
    " WHERE o.id=$1 AND i.id=o.instance AND i.instance_id=$6"
    " AND o.start_state=$7 AND o.handler_state=$8 AND EXISTS"
    " (SELECT 1 FROM reports r JOIN tasks t ON t.id=r.task WHERE r.id=o.report"
    " AND r.scan_run_status=$9 AND t.run_status=$9) RETURNING i.id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_STR_PARAM (normalized),
    instance->scanner_server_certificate
      ? SQL_STR_PARAM (instance->scanner_server_certificate)
      : SQL_NULL_PARAM,
    SQL_INT_PARAM (instance->state),
    SQL_RESOURCE_PARAM (now),
    SQL_STR_PARAM (instance->instance_id),
    SQL_INT_PARAM (SCAN_CLUSTER_START_INSTANCE_SETUP),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_INT_PARAM (TASK_STATUS_REQUESTED),
    NULL);
  g_free (normalized);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT : SCAN_CLUSTER_SQL_ERROR;

  if (sql_error_ps ("UPDATE scan_cluster_start_operations SET start_state=$2,"
                    "modification_time=$3 WHERE id=$1;",
                    SQL_RESOURCE_PARAM (operation),
                    SQL_INT_PARAM (SCAN_CLUSTER_START_SCAN_START),
                    SQL_RESOURCE_PARAM (now),
                    NULL))
    return SCAN_CLUSTER_SQL_ERROR;

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Apply an expected setup transition without changing handler ownership.
 *
 * @param[in]  operation  Operation owned by this handler.
 * @param[in]  expected   Expected setup state.
 * @param[in]  state      HANDED_OVER, FAILED, or CANCELED.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_start_finish (resource_t operation,
                           scan_cluster_start_state_t expected,
                           scan_cluster_start_state_t state)
{
  if ((expected != SCAN_CLUSTER_START_INSTANCE_SETUP
       && expected != SCAN_CLUSTER_START_SCAN_START)
      || (state != SCAN_CLUSTER_START_HANDED_OVER
          && state != SCAN_CLUSTER_START_FAILED
          && state != SCAN_CLUSTER_START_CANCELED)
      || (state == SCAN_CLUSTER_START_HANDED_OVER
          && expected != SCAN_CLUSTER_START_SCAN_START))
    return SCAN_CLUSTER_SQL_ERROR;

  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long ignored;
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_cluster_start_operations o SET start_state=$2,"
    "modification_time=$3 WHERE o.id=$1 AND o.start_state=$4"
    " AND o.handler_state=$5 AND ($2::integer<>$6 OR EXISTS"
    " (SELECT 1 FROM scan_cluster_instances i WHERE i.id=o.instance"
    " AND i.base_url IS NOT NULL AND i.base_url<>''"
    " AND i.instance_state IN ($7,$8))) RETURNING o.id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_INT_PARAM (state),
    SQL_RESOURCE_PARAM ((gint64) time (NULL)),
    SQL_INT_PARAM (expected),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_INT_PARAM (SCAN_CLUSTER_START_HANDED_OVER),
    SQL_INT_PARAM (GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE),
    SQL_INT_PARAM (GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING),
    NULL);

  return rc == 0   ? SCAN_CLUSTER_SQL_OK
         : rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT
                   : SCAN_CLUSTER_SQL_ERROR;
}

/**
 * @brief Claim a queued operation, including scans requiring local
 * finalization.
 *
 * @param[in]  operation  Operation whose file lock is held.
 * @param[in]  task       Expected report owner, locked by caller.
 * @param[in]  report     Expected report, locked by caller.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_handler_claim (resource_t operation, task_t task, report_t report)
{
  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long ignored;
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_cluster_start_operations o SET handler_state=$2,"
    "modification_time=$3 WHERE o.id=$1 AND o.start_state=$4"
    " AND o.handler_state=$5 AND o.report=$6 AND EXISTS"
    " (SELECT 1 FROM scan_queue q JOIN reports r ON r.id=q.report"
    " JOIN tasks t ON t.id=r.task WHERE q.report=o.report AND t.id=$7)"
    " RETURNING o.id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_RESOURCE_PARAM ((gint64) time (NULL)),
    SQL_INT_PARAM (SCAN_CLUSTER_START_HANDED_OVER),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_WAITING),
    SQL_RESOURCE_PARAM (report),
    SQL_RESOURCE_PARAM (task),
    NULL);

  return rc == 0   ? SCAN_CLUSTER_SQL_OK
         : rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT
                   : SCAN_CLUSTER_SQL_ERROR;
}

/**
 * @brief Commit queue movement and relinquish ownership in the caller
 * transaction.
 *
 * @param[in]  operation  Operation whose file lock remains held until commit.
 * @param[in]  task       Expected runnable report owner, locked by caller.
 * @param[in]  report     Expected runnable report, locked by caller.
 *
 * @return \ref scan_cluster_sql_result_t result; stopping/deletion cannot
 *         yield.
 */
scan_cluster_sql_result_t
scan_cluster_handler_yield (resource_t operation, task_t task, report_t report)
{
  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  struct timespec now;
  clock_gettime (CLOCK_REALTIME, &now);
  long long ignored;
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_queue q SET "
    "handler_pid=0,queued_time_secs=$2,queued_time_nano=$3"
    " FROM scan_cluster_start_operations o,reports r,tasks t"
    " WHERE o.id=$1 AND q.report=o.report AND r.id=o.report AND r.task=t.id"
    " AND r.id=$4 AND t.id=$5 AND o.start_state=$6 AND o.handler_state=$7"
    " AND r.scan_run_status IN ($8,$9,$10) AND t.run_status IN ($8,$9,$10)"
    " RETURNING q.report;",
    SQL_RESOURCE_PARAM (operation),
    SQL_RESOURCE_PARAM (now.tv_sec),
    SQL_RESOURCE_PARAM (now.tv_nsec),
    SQL_RESOURCE_PARAM (report),
    SQL_RESOURCE_PARAM (task),
    SQL_INT_PARAM (SCAN_CLUSTER_START_HANDED_OVER),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_INT_PARAM (TASK_STATUS_REQUESTED),
    SQL_INT_PARAM (TASK_STATUS_QUEUED),
    SQL_INT_PARAM (TASK_STATUS_RUNNING),
    NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT : SCAN_CLUSTER_SQL_ERROR;

  if (sql_error_ps ("UPDATE scan_cluster_start_operations SET handler_state=$2,"
                    "modification_time=$3 WHERE id=$1;",
                    SQL_RESOURCE_PARAM (operation),
                    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_WAITING),
                    SQL_RESOURCE_PARAM (now.tv_sec),
                    NULL))
    return SCAN_CLUSTER_SQL_ERROR;

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Restore WAITING after a known fork failure, preserving stop/deletion.
 *
 * @param[in] operation  Claimed operation whose file lock is held.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_handler_unclaim (resource_t operation)
{
  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long ignored;
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_cluster_start_operations o SET handler_state=$2,"
    "modification_time=$3 WHERE id=$1 AND handler_state=$4"
    " AND start_state=$5 AND EXISTS"
    " (SELECT 1 FROM scan_queue q WHERE q.report=o.report) RETURNING o.id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_WAITING),
    SQL_RESOURCE_PARAM ((gint64) time (NULL)),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_INT_PARAM (SCAN_CLUSTER_START_HANDED_OVER), NULL);
  return rc == 0   ? SCAN_CLUSTER_SQL_OK
         : rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT
                   : SCAN_CLUSTER_SQL_ERROR;
}

/**
 * @brief Retire only detached finished records after final cleanup.
 */
static scan_cluster_sql_result_t
retire_operation (resource_t operation)
{
  long long instance;
  int rc = sql_int64 (
    &instance,
    "DELETE FROM scan_cluster_start_operations o WHERE id=%llu"
    " AND report IS NULL AND handler_state=%d AND (instance IS NULL OR EXISTS"
    " (SELECT 1 FROM scan_cluster_instances i WHERE i.id=o.instance"
    " AND i.cleanup_state IN (%d,%d))) RETURNING coalesce(instance,0);",
    operation, SCAN_CLUSTER_HANDLER_FINISHED, SCAN_CLUSTER_CLEANUP_ACCEPTED,
    SCAN_CLUSTER_CLEANUP_FAILED);
  if (rc == 1)
    return SCAN_CLUSTER_SQL_OK; /* Nothing eligible for retirement. */
  if (rc)
    return SCAN_CLUSTER_SQL_ERROR;

  if (instance
      && sql_error ("DELETE FROM scan_cluster_instances WHERE id=%lld;",
                    instance))
    return SCAN_CLUSTER_SQL_ERROR;

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Finish ownership after scan finalization and cleanup, retiring
 * detached data.
 *
 * @param[in]  operation  Owned operation.
 * @param[in]  expected   Expected terminal setup state or HANDED_OVER.
 *
 * @return \ref scan_cluster_sql_result_t result; incomplete cleanup conflicts.
 */
scan_cluster_sql_result_t
scan_cluster_handler_finish (resource_t operation,
                             scan_cluster_start_state_t expected)
{
  if (expected != SCAN_CLUSTER_START_HANDED_OVER
      && expected != SCAN_CLUSTER_START_FAILED
      && expected != SCAN_CLUSTER_START_CANCELED)
    return SCAN_CLUSTER_SQL_ERROR;

  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long ignored;
  int rc = sql_int64_ps (
    &ignored,
    "UPDATE scan_cluster_start_operations o SET handler_state=$2,"
    "modification_time=$3 WHERE o.id=$1 AND o.handler_state=$4"
    " AND o.start_state=$5 AND (o.instance IS NULL OR EXISTS"
    " (SELECT 1 FROM scan_cluster_instances i WHERE i.id=o.instance"
    " AND i.cleanup_state IN ($6,$7))) AND (o.report IS NULL OR EXISTS"
    " (SELECT 1 FROM reports r WHERE r.id=o.report"
    " AND (r.scan_run_status IN ($8,$9,$10,$11) OR r.processing_required<>0)))"
    " RETURNING o.id;",
    SQL_RESOURCE_PARAM (operation),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_FINISHED),
    SQL_RESOURCE_PARAM ((gint64) time (NULL)),
    SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
    SQL_INT_PARAM (expected),
    SQL_INT_PARAM (SCAN_CLUSTER_CLEANUP_ACCEPTED),
    SQL_INT_PARAM (SCAN_CLUSTER_CLEANUP_FAILED),
    SQL_INT_PARAM (TASK_STATUS_STOPPED),
    SQL_INT_PARAM (TASK_STATUS_INTERRUPTED),
    SQL_INT_PARAM (TASK_STATUS_DONE),
    SQL_INT_PARAM (TASK_STATUS_PROCESSING),
    NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT : SCAN_CLUSTER_SQL_ERROR;

  return retire_operation (operation);
}

/**
 * @brief Apply an instance cleanup transition while locking operation first.
 */
static scan_cluster_sql_result_t
cleanup_transition (resource_t operation, int expected, int state)
{
  scan_cluster_sql_result_t result = lock_scan_cluster_operation (operation);
  if (result != SCAN_CLUSTER_SQL_OK)
    return result;

  long long ignored;
  int rc;

  /* A negative expected value means require cleanup, preserving any outcome. */
  if (expected == -1)
    rc = sql_int64_ps (&ignored,
                       "UPDATE scan_cluster_instances i SET"
                       " cleanup_state=coalesce(i.cleanup_state,$2),"
                       " modification_time=CASE WHEN i.cleanup_state IS NULL"
                       " THEN $3 ELSE i.modification_time END"
                       " FROM scan_cluster_start_operations o"
                       " WHERE o.id=$1 AND i.id=o.instance AND "
                       "o.handler_state=$4 RETURNING i.id;",
                       SQL_RESOURCE_PARAM (operation),
                       SQL_INT_PARAM (SCAN_CLUSTER_CLEANUP_PENDING),
                       SQL_RESOURCE_PARAM ((gint64) time (NULL)),
                       SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
                       NULL);
  else
    rc = sql_int64_ps (
      &ignored,
      "UPDATE scan_cluster_instances i SET "
      "cleanup_state=$2,modification_time=$3"
      " FROM scan_cluster_start_operations o WHERE o.id=$1 AND i.id=o.instance"
      " AND o.handler_state=$4 AND i.cleanup_state=$5 RETURNING i.id;",
      SQL_RESOURCE_PARAM (operation),
      SQL_INT_PARAM (state),
      SQL_RESOURCE_PARAM ((gint64) time (NULL)),
      SQL_INT_PARAM (SCAN_CLUSTER_HANDLER_HANDLING),
      SQL_INT_PARAM (expected),
      NULL);

  return rc == 0   ? SCAN_CLUSTER_SQL_OK
         : rc == 1 ? SCAN_CLUSTER_SQL_CONFLICT
                   : SCAN_CLUSTER_SQL_ERROR;
}

/**
 * @brief Require cleanup without overwriting an existing outcome.
 *
 * @return SQL result.
 */
scan_cluster_sql_result_t
scan_cluster_cleanup_require (resource_t operation)
{
  return cleanup_transition (operation, -1, SCAN_CLUSTER_CLEANUP_PENDING);
}

/**
 * @brief Claim the sole cleanup attempt.
 *
 * @return SQL result.
 */
scan_cluster_sql_result_t
scan_cluster_cleanup_begin (resource_t operation)
{
  return cleanup_transition (operation, SCAN_CLUSTER_CLEANUP_PENDING,
                             SCAN_CLUSTER_CLEANUP_IN_PROGRESS);
}

/**
 * @brief Record the owning process's final cleanup outcome.
 *
 * @param[in]  operation  Owned operation.
 * @param[in]  state      ACCEPTED or FAILED; failures never change scan status.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_cleanup_finish (resource_t operation,
                             scan_cluster_cleanup_state_t state)
{
  if (state != SCAN_CLUSTER_CLEANUP_ACCEPTED
      && state != SCAN_CLUSTER_CLEANUP_FAILED)
    return SCAN_CLUSTER_SQL_ERROR;

  return cleanup_transition (operation, SCAN_CLUSTER_CLEANUP_IN_PROGRESS,
                             state);
}

/**
 * @brief Detach a deleted report, preserving unfinished cleanup and ownership.
 *
 * @param[in]  report  Locked report being deleted; its operation file lock is
 *                     held.
 *
 * @return \ref scan_cluster_sql_result_t result; eligible records are retired.
 */
scan_cluster_sql_result_t
scan_cluster_detach_report (report_t report)
{
  long long operation;
  int rc = sql_int64 (&operation,
                      "SELECT id FROM scan_cluster_start_operations WHERE "
                      "report=%llu FOR UPDATE;",
                      report);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_NOT_FOUND : SCAN_CLUSTER_SQL_ERROR;

  if (sql_error ("UPDATE scan_cluster_start_operations SET "
                 "report=NULL,modification_time=%lld WHERE id=%lld;",
                 (long long) time (NULL), operation))
    return SCAN_CLUSTER_SQL_ERROR;

  return retire_operation (operation);
}

/**
 * @brief Load an operation snapshot without retaining iterator storage.
 *
 * @param[in]  operation  Operation to load.
 * @param[out] snapshot   Owned snapshot, cleared when no row exists.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_operation_get (resource_t operation,
                            scan_cluster_operation_t *snapshot)
{
  if (!snapshot)
    return SCAN_CLUSTER_SQL_ERROR;

  memset (snapshot, 0, sizeof (*snapshot));
  iterator_t iterator;
  init_iterator (
    &iterator,
    "SELECT o.id,coalesce(o.report,0),o.uuid,o.idempotency_key,"
    "coalesce(i.instance_id,''),o.start_state,o.handler_state,"
    "coalesce(i.cleanup_state,-1)"
    " FROM scan_cluster_start_operations o LEFT JOIN"
    " scan_cluster_instances i ON i.id=o.instance WHERE o.id=%llu;",
    operation);
  if (!next (&iterator))
    {
      cleanup_iterator (&iterator);
      return SCAN_CLUSTER_SQL_NOT_FOUND;
    }

  snapshot->id = iterator_int64 (&iterator, 0);
  snapshot->report = iterator_int64 (&iterator, 1);
  g_strlcpy (snapshot->uuid, iterator_string (&iterator, 2),
             sizeof (snapshot->uuid));
  g_strlcpy (snapshot->idempotency_key, iterator_string (&iterator, 3),
             sizeof (snapshot->idempotency_key));
  g_strlcpy (snapshot->instance_id, iterator_string (&iterator, 4),
             sizeof (snapshot->instance_id));
  snapshot->start_state = iterator_int (&iterator, 5);
  snapshot->handler_state = iterator_int (&iterator, 6);
  snapshot->cleanup_state = iterator_int (&iterator, 7);
  cleanup_iterator (&iterator);

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Find the immutable operation associated with a report.
 *
 * @param[in]  report    Report to look up.
 * @param[out] snapshot  Owned operation snapshot.
 *
 * @return \ref scan_cluster_sql_result_t result.
 */
scan_cluster_sql_result_t
scan_cluster_operation_for_report (report_t report,
                                   scan_cluster_operation_t *snapshot)
{
  if (!snapshot)
    return SCAN_CLUSTER_SQL_ERROR;

  memset (snapshot, 0, sizeof (*snapshot));
  long long operation;
  int rc = sql_int64_ps (&operation,
                         "SELECT id FROM scan_cluster_start_operations"
                         " WHERE report=$1;",
                         SQL_RESOURCE_PARAM (report), NULL);
  if (rc)
    return rc == 1 ? SCAN_CLUSTER_SQL_NOT_FOUND : SCAN_CLUSTER_SQL_ERROR;

  return scan_cluster_operation_get (operation, snapshot);
}

/**
 * @brief Load an owned connection snapshot for the report's immutable
 * assignment.
 *
 * @param[in]  report    Report whose instance is requested.
 * @param[out] instance  Owned snapshot, NULL on failure; free with
 *                       gvm_scan_cluster_instance_free().
 *
 * @return \ref scan_cluster_sql_result_t result; no assignment is NOT_FOUND.
 */
scan_cluster_sql_result_t
scan_cluster_instance_for_report (report_t report,
                                  gvm_scan_cluster_instance_t **instance)
{
  if (!instance)
    return SCAN_CLUSTER_SQL_ERROR;

  *instance = NULL;
  gchar *text =
    sql_string_ps ("SELECT row_to_json(i)::text FROM scan_cluster_instances i"
                   " JOIN scan_cluster_start_operations o ON o.instance=i.id "
                   "WHERE o.report=$1;",
                   SQL_RESOURCE_PARAM (report),
                   NULL);
  if (!text)
    {
      long long count;
      if (sql_int64_ps (&count,
                        "SELECT count(*) FROM scan_cluster_start_operations "
                        "WHERE report=$1 AND instance IS NOT NULL;",
                        SQL_RESOURCE_PARAM (report),
                        NULL))
        return SCAN_CLUSTER_SQL_ERROR;

      return count ? SCAN_CLUSTER_SQL_ERROR : SCAN_CLUSTER_SQL_NOT_FOUND;
    }

  cJSON *json = cJSON_Parse (text);
  g_free (text);
  cJSON *id = cJSON_GetObjectItemCaseSensitive (json, "instance_id"),
        *url = cJSON_GetObjectItemCaseSensitive (json, "base_url"),
        *cert = cJSON_GetObjectItemCaseSensitive (json, "server_certificate"),
        *state = cJSON_GetObjectItemCaseSensitive (json, "instance_state");
  if (!cJSON_IsString (id)
      || !gvm_scan_node_manager_instance_id_valid (id->valuestring)
      || !cJSON_IsNumber (state)
      || !valid_instance_state (
        (gvm_scan_cluster_instance_state_t) state->valueint)
      || (!cJSON_IsString (url) && !cJSON_IsNull (url))
      || (!cJSON_IsString (cert) && !cJSON_IsNull (cert)))
    {
      cJSON_Delete (json);
      return SCAN_CLUSTER_SQL_ERROR;
    }

  *instance = gvm_scan_cluster_instance_new ();
  (*instance)->instance_id = g_strdup (id->valuestring);
  (*instance)->base_url = g_strdup (cJSON_GetStringValue (url));
  (*instance)->scanner_server_certificate =
    g_strdup (cJSON_GetStringValue (cert));
  (*instance)->state = state->valueint;
  (*instance)->instance_type = GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;
  cJSON_Delete (json);

  return SCAN_CLUSTER_SQL_OK;
}

/**
 * @brief Initialize discovery of HANDLING records, including detached
 * operations.
 */
void
init_scan_cluster_abandoned_iterator (iterator_t *iterator)
{
  init_iterator (
    iterator,
    "SELECT o.id,o.uuid,o.report,r.task,o.start_state,o.handler_state"
    " FROM scan_cluster_start_operations o LEFT JOIN reports r ON r.id=o.report"
    " WHERE o.handler_state=%d ORDER BY o.id;",
    SCAN_CLUSTER_HANDLER_HANDLING);
}

/**
 * @brief Get candidate operation ID, or zero at end.
 */
resource_t
scan_cluster_operation_iterator_id (iterator_t *it)
{
  return it->done ? 0 : iterator_int64 (it, 0);
}
/**
 * @brief Get borrowed operation UUID, valid until iterator advancement/cleanup.
 */
const char *
scan_cluster_operation_iterator_uuid (iterator_t *it)
{
  return it->done ? NULL : iterator_string (it, 1);
}
/**
 * @brief Get associated report, or zero when detached/end.
 */
report_t
scan_cluster_operation_iterator_report (iterator_t *it)
{
  return it->done ? 0 : iterator_int64 (it, 2);
}
/**
 * @brief Get associated task, or zero when detached/end.
 */
task_t
scan_cluster_operation_iterator_task (iterator_t *it)
{
  return it->done ? 0 : iterator_int64 (it, 3);
}
/**
 * @brief Get setup progress. Only valid on a current iterator row.
 */
scan_cluster_start_state_t
scan_cluster_operation_iterator_start_state (iterator_t *it)
{
  return iterator_int (it, 4);
}
/**
 * @brief Get handler ownership. Only valid on a current iterator row.
 */
scan_cluster_handler_state_t
scan_cluster_operation_iterator_handler_state (iterator_t *it)
{
  return iterator_int (it, 5);
}
#endif /* ENABLE_SCAN_CLUSTER */
