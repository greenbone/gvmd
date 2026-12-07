/* Copyright (C) 2025 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief GVM management layer: Generic command handling.
 *
 * Non-SQL generic command handling code for the GVM management layer.
 */

/**
 * @brief Enable extra GNU functions.
 */
#define _GNU_SOURCE

#include <assert.h>
#include "manage_commands.h"
#include "manage_resources.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"


/**
 * @brief The GMP command list.
 */
command_t gmp_commands[]
 = {{"AUTHENTICATE", "Authenticate with the manager." },
    {"CANCEL_REPORT_EXPORT", "Request cancellation of a report export and update its status." },
#if ENABLE_AGENTS
    {"CREATE_AGENT_GROUP", "Create an agent group."},
#endif
    {"CREATE_ALERT", "Create an alert."},
    {"CREATE_ASSET", "Create an asset."},
    {"CREATE_CONFIG", "Create a config."},
    {"CREATE_CREDENTIAL", "Create a credential."},
    {"CREATE_FILTER", "Create a filter."},
    {"CREATE_GROUP", "Create a group."},
    {"CREATE_NOTE", "Create a note."},
#if ENABLE_CONTAINER_SCANNING
    {"CREATE_OCI_IMAGE_TARGET", "Create an OCI image target."},
#endif /* ENABLE_CONTAINER_SCANNING */
    {"CREATE_OVERRIDE", "Create an override."},
    {"CREATE_PERMISSION", "Create a permission."},
    {"CREATE_PORT_LIST", "Create a port list."},
    {"CREATE_PORT_RANGE", "Create a port range in a port list."},
    {"CREATE_REPORT", "Create a report."},
    {"CREATE_REPORT_CONFIG", "Create a report config."},
    {"CREATE_REPORT_FORMAT", "Create a report format."},
    {"CREATE_ROLE", "Create a role."},
    {"CREATE_SCANNER", "Create a scanner."},
    {"CREATE_SCHEDULE", "Create a schedule."},
    {"CREATE_TAG", "Create a tag."},
    {"CREATE_TARGET", "Create a target."},
    {"CREATE_TASK", "Create a task."},
    {"CREATE_TICKET", "Create a ticket."},
    {"CREATE_TLS_CERTIFICATE", "Create a TLS certificate."},
    {"CREATE_USER", "Create a new user."},
#if ENABLE_AGENTS
    {"DELETE_AGENT_GROUP", "Delete an agent group."},
    {"DELETE_AGENT", "Delete one or more agents."},
#endif /* ENABLE_AGENTS */
    {"DELETE_ALERT", "Delete an alert."},
    {"DELETE_ASSET", "Delete an asset."},
    {"DELETE_CONFIG", "Delete a config."},
    {"DELETE_CREDENTIAL", "Delete a credential."},
    {"DELETE_FILTER", "Delete a filter."},
    {"DELETE_GROUP", "Delete a group."},
    {"DELETE_NOTE", "Delete a note."},
#if ENABLE_CONTAINER_SCANNING
    {"DELETE_OCI_IMAGE_TARGET", "Delete an OCI image target."},
#endif /* ENABLE_CONTAINER_SCANNING */
    {"DELETE_OVERRIDE", "Delete an override."},
    {"DELETE_PERMISSION", "Delete a permission."},
    {"DELETE_PORT_LIST", "Delete a port list."},
    {"DELETE_PORT_RANGE", "Delete a port range."},
    {"DELETE_REPORT", "Delete a report."},
    {"DELETE_REPORT_CONFIG", "Delete a report config."},
    {"DELETE_REPORT_FORMAT", "Delete a report format."},
    {"DELETE_ROLE", "Delete a role."},
    {"DELETE_SCANNER", "Delete a scanner."},
    {"DELETE_SCHEDULE", "Delete a schedule."},
    {"DELETE_TAG", "Delete a tag."},
    {"DELETE_TARGET", "Delete a target."},
    {"DELETE_TASK", "Delete a task."},
    {"DELETE_TICKET", "Delete a ticket."},
    {"DELETE_TLS_CERTIFICATE", "Delete a TLS certificate."},
    {"DELETE_USER", "Delete an existing user."},
#if ENABLE_WEB_APPLICATION_SCANNING
    {"DELETE_WEB_APPLICATION_TARGET", "Delete a web application target."},
#endif /* ENABLE_WEB_APPLICATION_SCANNING */
    {"DESCRIBE_AUTH", "Get details about the used authentication methods."},
    {"DOWNLOAD_REPORT_EXPORT", "Download an exported report file with report export id."},
    {"EMPTY_TRASHCAN", "Empty the trashcan."},
    {"EXPORT_AUDIT_REPORT", "Create an asynchronous audit report export."},
    {"EXPORT_DELTA_AUDIT_REPORT", "Create an asynchronous delta audit report export."},
    {"EXPORT_DELTA_SCAN_REPORT", "Create an asynchronous delta scan report export."},
    {"EXPORT_SCAN_REPORT", "Create an asynchronous scan report export."},
#if ENABLE_AGENTS
    {"GET_AGENT_GROUPS", "Get all agent groups."},
    {"GET_AGENTS", "Get all agents."},
    {"GET_AGENT_INSTALLER_INSTRUCTION", "Get an agent installer instruction from an agent controller."},
    {"GET_AGENT_INVENTORY_TOKEN", "Get a valid token for agent inventory."},
    {"GET_AGENT_SUPPORT_BUNDLE", "Get an encrypted agent support bundle package from an agent controller."},
#endif /* ENABLE_AGENTS */
    {"GET_AGGREGATES", "Get aggregates of resources."},
    {"GET_ALERTS", "Get all alerts."},
    {"GET_ASSETS", "Get all assets."},
    {"GET_AUDIT_REPORT", "Get specific audit report summary."},
    {"GET_AUDIT_REPORT_HOSTS", "Get specific audit report host details."},
    {"GET_CONFIGS", "Get all configs."},
    {"GET_CREDENTIALS", "Get all credentials."},
#if ENABLE_CREDENTIAL_STORES
    {"GET_CREDENTIAL_STORES", "Get all credential stores."},
#endif
    {"GET_FEEDS", "Get details of one or all feeds this Manager uses."},
    {"GET_FILTERS", "Get all filters."},
    {"GET_GROUPS", "Get all groups."},
    {"GET_INFO", "Get raw information for a given item."},
    {"GET_INTEGRATION_CONFIGS", "Get integration configurations."},
    {"GET_LICENSE", "Get license information." },
    {"GET_NOTES", "Get all notes."},
    {"GET_NVTS", "Get one or all available NVTs."},
    {"GET_NVT_FAMILIES", "Get a list of all NVT families."},
#if ENABLE_CONTAINER_SCANNING
    {"GET_OCI_IMAGE_TARGETS", "Get all OCI image targets."},
#endif /* ENABLE_CONTAINER_SCANNING */
    {"GET_OVERRIDES", "Get all overrides."},
    {"GET_PERMISSIONS", "Get all permissions."},
    {"GET_PORT_LISTS", "Get all port lists."},
    {"GET_PREFERENCES", "Get preferences for all available NVTs."},
    {"GET_REPORTS", "Get all reports."},
    {"GET_REPORT_CONFIGS", "Get all report configs."},
    {"GET_SCAN_REPORT", "Get specific vulnerability scan report summary."},
    {"GET_REPORT_APPLICATIONS", "Get all applications for specific report."},
    {"GET_REPORT_CLOSED_CVES", "Get all closed CVEs for specific report."},
    {"GET_REPORT_CVES", "Get all CVEs for specific report."},
    {"GET_REPORT_ERRORS", "Get all report errors for specific report."},
    {"GET_REPORT_EXPORTS", "Get all report exports."},
    {"GET_REPORT_FORMATS", "Get all report formats."},
    {"GET_REPORT_HOSTS", "Get all report hosts for specific report."},
    {"GET_REPORT_OPERATING_SYSTEMS", "Get all report operating systems for specific report."},
    {"GET_REPORT_PORTS", "Get all report ports for specific report."},
    {"GET_REPORT_TLS_CERTIFICATES", "Get all report tls certificates for specific report."},
    {"GET_REPORT_VULNS", "Get all vulnerabilities for specific report."},
    {"GET_RESULTS", "Get results."},
    {"GET_ROLES", "Get all roles."},
    {"GET_SCANNERS", "Get all scanners."},
    {"GET_SCHEDULES", "Get all schedules."},
    {"GET_SETTINGS", "Get all settings."},
    {"GET_SYSTEM_REPORTS", "Get all system reports."},
    {"GET_TAGS", "Get all tags."},
    {"GET_TARGETS", "Get all targets."},
    {"GET_TASKS", "Get all tasks."},
    {"GET_TICKETS", "Get all tickets."},
    {"GET_TLS_CERTIFICATES", "Get all TLS certificates."},
    {"GET_USERS", "Get all users."},
    {"GET_VERSION", "Get the Greenbone Management Protocol version."},
    {"GET_VULNS", "Get all vulnerabilities."},
#if ENABLE_WEB_APPLICATION_SCANNING
    {"GET_WEB_APPLICATION_TARGETS", "Get all web application targets."},
#endif /* ENABLE_WEB_APPLICATION_SCANNING */
    {"HELP", "Get this help text."},
#if ENABLE_AGENTS
    {"MODIFY_AGENT_CONTROL_SCAN_CONFIG", "Modify an agent control scan agent configuration."},
    {"MODIFY_AGENT_GROUP", "Modify an agent group."},
    {"MODIFY_AGENT", "Modify one or more existing agents."},
#endif /* ENABLE_AGENTS */
    {"MODIFY_ALERT", "Modify an existing alert."},
    {"MODIFY_ASSET", "Modify an existing asset."},
    {"MODIFY_AUTH", "Modify the authentication methods."},
    {"MODIFY_CONFIG", "Update an existing config."},
    {"MODIFY_CREDENTIAL", "Modify an existing credential."},
#if ENABLE_CREDENTIAL_STORES
    {"MODIFY_CREDENTIAL_STORE", "Modify an existing credential."},
#endif /* ENABLE_CREDENTIAL_STORES */
    {"MODIFY_FILTER", "Modify an existing filter."},
    {"MODIFY_GROUP", "Modify an existing group."},
    {"MODIFY_INTEGRATION_CONFIG", "Modify integration configuration."},
    {"MODIFY_LICENSE", "Modify the existing license."},
    {"MODIFY_NOTE", "Modify an existing note."},
#if ENABLE_CONTAINER_SCANNING
    {"MODIFY_OCI_IMAGE_TARGET", "Modify an existing OCI image target."},
#endif /* ENABLE_CONTAINER_SCANNING */
    {"MODIFY_OVERRIDE", "Modify an existing override."},
    {"MODIFY_PERMISSION", "Modify an existing permission."},
    {"MODIFY_PORT_LIST", "Modify an existing port list."},
    {"MODIFY_REPORT_CONFIG", "Modify an existing report config."},
    {"MODIFY_REPORT_FORMAT", "Modify an existing report format."},
    {"MODIFY_ROLE", "Modify an existing role."},
    {"MODIFY_SCANNER", "Modify an existing scanner."},
    {"MODIFY_SCHEDULE", "Modify an existing schedule."},
    {"MODIFY_SETTING", "Modify an existing setting."},
    {"MODIFY_TAG", "Modify an existing tag."},
    {"MODIFY_TARGET", "Modify an existing target."},
    {"MODIFY_TASK", "Update an existing task."},
    {"MODIFY_TICKET", "Modify an existing ticket."},
    {"MODIFY_TLS_CERTIFICATE", "Modify an existing TLS certificate."},
    {"MODIFY_USER", "Modify a user."},
#if ENABLE_WEB_APPLICATION_SCANNING
    {"MODIFY_WEB_APPLICATION_TARGET",
     "Modify an existing Web application target."},
#endif /* ENABLE_CONTAINER_SCANNING */
    {"MOVE_TASK", "Assign task to another slave scanner, even while running."},
#if ENABLE_JWT_AUTH
    {"REFRESH_TOKEN", "Rotate access and refresh tokens."},
#endif /* ENABLE_JWT_AUTH */
    {"RESTORE", "Restore a resource."},
    {"RESUME_TASK", "Resume a stopped task."},
    {"RUN_WIZARD", "Run a wizard."},
    {"START_TASK", "Manually start an existing task."},
    {"STOP_TASK", "Stop a running task."},
#if ENABLE_AGENTS
    {"SYNC_AGENTS", "Synchronize agents from all agent-controllers."},
#endif /* ENABLE_AGENTS */
    {"SYNC_CONFIG", "Synchronize a config with a scanner."},
    {"TEST_ALERT", "Run an alert."},
#if ENABLE_AD_INTEGRATION
    {"GET_ACTIVE_DIRECTORY_OBJECTS", "Get Active Directory objects."},
    {"VERIFY_ACTIVE_DIRECTORY_CREDENTIAL", "Verify an Active Directory credential."},
#endif /* ENABLE_AD_INTEGRATION */
    {"VERIFY_REPORT_FORMAT", "Verify a report format."},
    {"VERIFY_SCANNER", "Verify a scanner."},
    {NULL, NULL}};

/**
 * @brief Check whether a command name is valid.
 *
 * @param[in]  name  Command name.
 *
 * @return 1 yes, 0 no.
 */
int
valid_gmp_command (const char* name)
{
  command_t *command;
  command = gmp_commands;
  while (command[0].name)
    if (strcasecmp (command[0].name, name) == 0)
      return 1;
    else
      command++;
  return 0;
}

/**
 * @brief Get the type associated with a GMP command.
 *
 * @param[in]  name  Command name.
 *
 * @return Freshly allocated type name if any, else NULL.
 */
gchar *
gmp_command_type (const char* name)
{
  const char *under;
  under = strchr (name, '_');
  if (under && (strlen (under) > 1))
    {
      gchar *command;
      under++;
      command = g_strdup (under);
      if (command[strlen (command) - 1] == 's')
        command[strlen (command) - 1] = '\0';
      if (valid_type (command))
        return command;
      g_free (command);
    }
  return NULL;
}

/**
 * @brief Check whether a GMP command takes a resource.
 *
 * MODIFY_TARGET, for example, takes a target.
 *
 * @param[in]  name  Command name.
 *
 * @return 1 if takes resource, else 0.
 */
int
gmp_command_takes_resource (const char* name)
{
  assert (name);
  return strcasecmp (name, "AUTHENTICATE")
         && strcasestr (name, "CREATE_") != name
         && strcasestr (name, "DESCRIBE_") != name
         && strcasecmp (name, "EMPTY_TRASHCAN")
         && strcasecmp (name, "GET_VERSION")
         && strcasecmp (name, "HELP")
         && strcasecmp (name, "RUN_WIZARD")
         && strcasestr (name, "SYNC_") != name;
}
