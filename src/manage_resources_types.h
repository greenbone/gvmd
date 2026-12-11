/* Copyright (C) 2025 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief GVM management layer: Generic resource type handling headers.
 *
 * Non-SQL generic resource type handling headers for the GVM management layer.
 */

#ifndef _GVMD_MANAGE_RESOURCES_TYPES_H
#define _GVMD_MANAGE_RESOURCES_TYPES_H

#include  "iterator.h"

#if ENABLE_AGENTS
typedef resource_t agent_t;
typedef resource_t agent_group_t;
#endif
typedef resource_t alert_t;
typedef resource_t asset_snapshot_t;
typedef resource_t config_t;
typedef resource_t credential_store_t;
typedef resource_t credential_t;
typedef resource_t filter_t;
typedef resource_t group_t;
typedef resource_t host_t;
typedef resource_t integration_config_t;
typedef resource_t note_t;
typedef resource_t nvt_t;
typedef resource_t oci_image_target_t;
typedef resource_t override_t;
typedef resource_t permission_t;
typedef resource_t port_list_t;
typedef resource_t port_range_t;
typedef resource_t refresh_token_t;
typedef resource_t report_config_param_t;
typedef resource_t report_config_t;
typedef resource_t report_export_t;
typedef resource_t report_format_param_t;
typedef resource_t report_format_t;
typedef resource_t report_host_t;
typedef resource_t report_t;
typedef resource_t result_t;
typedef resource_t role_t;
typedef resource_t scanner_t;
typedef resource_t schedule_t;
typedef resource_t setting_t;
typedef resource_t tag_t;
typedef resource_t target_t;
typedef resource_t task_t;
typedef resource_t ticket_t;
typedef resource_t tls_certificate_t;
typedef resource_t user_t;
typedef resource_t web_application_target_t;
typedef resource_t zap_vt_t;

#endif /* not _GVMD_MANAGE_RESOURCES_TYPES_H */
