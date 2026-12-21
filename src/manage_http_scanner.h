/* Copyright (C) 2025 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief HTTP scanner management interface for GVMD.
 *
 * This header defines the interface functions used by GVMD to interact
 * with the HTTP-based scanner component.
 */

#ifndef _GVMD_MANAGE_HTTP_SCANNER_H
#define _GVMD_MANAGE_HTTP_SCANNER_H

#include "manage_resources_types.h"

#include <gvm/http_scanner/http_scanner.h>

http_scanner_connector_t
http_scanner_connect(scanner_t scanner, const char* scan_id);

#if ENABLE_SCAN_CLUSTER
#include <gvm/scan_cluster/node_manager.h>

http_scanner_connector_t
http_scanner_connect_instance (const gvm_scan_cluster_instance_t *, const char *);
#endif

int
prepare_http_scanner_scan_for_resume (http_scanner_connector_t,
                                      char **);

int
update_http_scanner_scan (http_scanner_connector_t, task_t,
                          report_t,
                          void (*)
                            (task_t, report_t, GSList *, time_t, time_t),
                          int *, int *, int *);

int
delete_http_scanner_scan_with_retry (http_scanner_connector_t, const char *);

gchar *
get_preference_from_list (const char *, GSList *);

#endif // not _GVMD_MANAGE_HTTP_SCANNER_H
