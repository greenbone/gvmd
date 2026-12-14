/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Openvasd scan lifecycle for scan cluster scanners.
 */

#ifndef _GVMD_MANAGE_SCAN_CLUSTER_OPENVASD_H
#define _GVMD_MANAGE_SCAN_CLUSTER_OPENVASD_H

#if ENABLE_SCAN_CLUSTER
#include "manage.h"

#include <glib.h>
#include <time.h>

scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_start (task_t, target_t, const char *, int,
                                         gboolean, gboolean *);

scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan (task_t, report_t, const char *, time_t);

scan_lifecycle_result_t
handle_scan_cluster_openvasd_scan_end (task_t, scan_lifecycle_result_t,
                                         gboolean);

int quiesce_scan_cluster_openvasd_scan (task_t, report_t);

int stop_scan_cluster_openvasd_scan (task_t, report_t);
#endif /* ENABLE_SCAN_CLUSTER */

#endif /* _GVMD_MANAGE_SCAN_CLUSTER_OPENVASD_H */
