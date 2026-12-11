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

#if ENABLE_CONTAINER_SCANNING
#ifndef _GVMD_MANAGE_CONTAINER_IMAGE_SCANNER_H
#define _GVMD_MANAGE_CONTAINER_IMAGE_SCANNER_H

#include "manage.h"
#include <gvm/http_scanner/http_scanner.h>

#define CONTAINER_SCANNER_HOST_KEY_SEPARATOR "##"

http_scanner_connector_t
container_image_scanner_connect (scanner_t,
                                 const char *);

run_task_return_t
run_container_image_task (task_t, int, char **);

stop_task_return_t
stop_container_image_task (task_t);

gchar*
create_host_key (const gchar *, const gchar *, const gchar *);

int
parse_host_key (const char *, const char *, char **, char **);

int
verify_container_image_scanner_connection (scanner_t);

#endif // ENABLE_CONTAINER_SCANNING
#endif // not _GVMD_MANAGE_CONTAINER_IMAGE_SCANNER_H
