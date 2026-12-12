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
#include <glib.h>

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
#endif /* ENABLE_SCAN_CLUSTER */

#endif /* _GVMD_MANAGE_SCAN_CLUSTER_H */
