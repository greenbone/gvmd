/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Greenbone Vulnerability Manager OpenVASD scan handling.
 */


#ifndef _GVMD_MANAGE_OPENVASD_H
#define _GVMD_MANAGE_OPENVASD_H

#include "manage.h"

#include <glib.h>
#include <gvm/openvasd/openvasd.h>

typedef scan_lifecycle_result_t (*openvasd_scan_lifecycle_check_t) (task_t,
                                                                  report_t);

scan_lifecycle_result_t
submit_openvasd_scan (task_t, target_t, const char *, int, char **, gboolean *,
                      openvasd_scan_lifecycle_check_t);

scan_lifecycle_result_t
wait_for_openvasd_scan_activation (task_t, report_t, const char *);

scan_lifecycle_result_t
handle_openvasd_scan_start (task_t, target_t, const char *, int, gboolean,
                            gboolean *);

scan_lifecycle_result_t
handle_openvasd_scan (task_t, report_t, const char *, time_t);

int
quiesce_openvasd_scan (task_t, report_t, gboolean);

scan_lifecycle_result_t
handle_openvasd_scan_end (task_t, scan_lifecycle_result_t, gboolean);

int
verify_openvasd_scanner_connection (scanner_t);

#endif /* not _GVMD_MANAGE_OPENVASD_H */
