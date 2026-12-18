/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Shared scan cluster connection configuration.
 */

#ifndef _GVMD_MANAGE_SCAN_CLUSTER_H
#define _GVMD_MANAGE_SCAN_CLUSTER_H

#if ENABLE_SCAN_CLUSTER
#include "manage_resources_types.h"

#include <glib.h>
#include <gvm/scan_cluster/node_manager.h>

int
load_scan_cluster_config (void);

void
cleanup_scan_cluster_config (void);

gboolean
scan_cluster_config_ready (void);

const gchar *
get_node_manager_base_url (void);

const gchar *
get_node_manager_client_cert (void);

const gchar *
get_node_manager_client_key (void);

const gchar *
get_node_manager_ca_cert (void);

const gchar *
get_scan_cluster_scanner_client_cert (void);

const gchar *
get_scan_cluster_scanner_client_key (void);

const gchar *
get_scan_cluster_scanner_ca_cert (void);

int
get_instance_readiness_poll_interval (void);

int
get_instance_readiness_timeout (void);

int
get_vt_feed_poll_interval (void);

int
get_vt_feed_timeout (void);

int
get_node_manager_connect_timeout (void);

int
get_node_manager_request_timeout (void);

int
get_node_manager_retry_window (void);

int
get_node_manager_retry_delay (void);

/**
 * @brief Local request control, independent of the API response error domain.
 */
typedef enum
{
  SCAN_CLUSTER_REQUEST_COMPLETE =
    0, /**< Final API response, successful or failed. */
  SCAN_CLUSTER_REQUEST_ABORTED =
    1, /**< Lifecycle/ownership check stopped work. */
  SCAN_CLUSTER_REQUEST_DEADLINE = 2, /**< Hard readiness deadline exhausted. */
  SCAN_CLUSTER_REQUEST_ERROR =
    -1, /**< Local setup, builder, or wait failure. */
} scan_cluster_request_result_t;

/**
 * @brief Return TRUE while requests may continue under current
 * lifecycle/ownership.
 */
typedef gboolean (*scan_cluster_request_check_t) (gpointer);

/**
 * @brief Instance readiness outcomes, independent of scan/report status.
 */
typedef enum
{
  SCAN_CLUSTER_READINESS_READY =
    0, /**< Available/idling with a usable endpoint. */
  SCAN_CLUSTER_READINESS_CANCELED =
    1, /**< Remote cancellation; not a scan error. */
  SCAN_CLUSTER_READINESS_ABORTED =
    2, /**< Caller lifecycle check stopped work. */
  SCAN_CLUSTER_READINESS_TIMED_OUT =
    3,                               /**< Overall readiness deadline expired. */
  SCAN_CLUSTER_READINESS_FAILED = 4, /**< API failure or non-startable state. */
  SCAN_CLUSTER_READINESS_PENDING =
    5, /**< Creation succeeded; readiness wait needed. */
  SCAN_CLUSTER_READINESS_ERROR =
    -1, /**< Invalid input/response or local failure. */
} scan_cluster_readiness_result_t;

/**
 * @brief Remote cancellation outcomes, independent of scan/report status.
 */
typedef enum
{
  SCAN_CLUSTER_CANCEL_ACCEPTED =
    0, /**< A complete successful HTTP response was received. */
  SCAN_CLUSTER_CANCEL_ABORTED =
    1, /**< Lifecycle check stopped work without known acceptance. */
  SCAN_CLUSTER_CANCEL_FAILED =
    2, /**< Final request failure; no later retry by this helper. */
  SCAN_CLUSTER_CANCEL_ERROR =
    -1, /**< Invalid input or local setup/wait failure. */
} scan_cluster_cancel_result_t;

/* Node-manager requests use configured credentials and process-local retries.
 * The caller must inspect and free the returned response on every result;
 * COMPLETE can contain a failed API response. Only readiness waiting imposes
 * an overall deadline in addition to the configured per-request limits.
 */
scan_cluster_readiness_result_t
scan_cluster_node_manager_create_instance (const char *,
                                           scan_cluster_request_check_t,
                                           gpointer,
                                           gvm_scan_node_manager_response_t **);

scan_cluster_request_result_t
scan_cluster_node_manager_get_instance (const char *,
                                        scan_cluster_request_check_t, gpointer,
                                        gvm_scan_node_manager_response_t **);

scan_cluster_cancel_result_t
scan_cluster_node_manager_cancel_instance (const char *,
                                           scan_cluster_request_check_t,
                                           gpointer,
                                           gvm_scan_node_manager_response_t **);

scan_cluster_readiness_result_t
scan_cluster_node_manager_wait_for_readiness (
  const char *, scan_cluster_request_check_t, gpointer,
  gvm_scan_node_manager_response_t **);

/* Operation ownership and normal-path instance coordination. */

/**
 * @brief Operation creation/claim outcomes, independent of scan status.
 */
typedef enum
{
  SCAN_CLUSTER_HANDLER_ACQUIRED = 0, /**< Operation ownership acquired. */
  SCAN_CLUSTER_HANDLER_BUSY =
    1, /**< File lock or this process already has an owner. */
  SCAN_CLUSTER_HANDLER_NOT_FOUND =
    2, /**< No operation to claim; no ownership acquired. */
  SCAN_CLUSTER_HANDLER_ERROR =
    -1, /**< Lock, database, or association failure. */
} scan_cluster_handler_result_t;

scan_cluster_handler_result_t
scan_cluster_handler_create (task_t, report_t);
scan_cluster_handler_result_t
scan_cluster_handler_claim_queued (task_t, report_t);
gboolean
scan_cluster_handler_owned (report_t);
void
scan_cluster_handler_release (void);
scan_cluster_readiness_result_t
scan_cluster_handler_prepare_instance (task_t, report_t, const char **);
gboolean
scan_cluster_handler_begin_submission (void);
gboolean
scan_cluster_handler_scan_requested (report_t);
void
scan_cluster_handler_scan_quiesced (void);
gboolean
scan_cluster_handler_started (void);
gboolean
scan_cluster_handler_begin_update (gboolean);
void
scan_cluster_handler_cleanup (void);
void
scan_cluster_handler_finish_owned (gboolean);
gboolean
scan_cluster_handler_complete_queue (gboolean, gboolean, int);
gboolean
scan_cluster_handler_yield_owned (void);
void
scan_cluster_handler_fork_failed (void);

#endif /* ENABLE_SCAN_CLUSTER */

#endif /* _GVMD_MANAGE_SCAN_CLUSTER_H */
