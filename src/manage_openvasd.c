/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Headers for Greenbone Vulnerability Manager OpenVASD scan handling.
 */


#include "manage_openvasd.h"

#include "ipc.h"
#include "manage_assets.h"
#include "manage_integration_report_exports.h"
#include "manage_runtime_flags.h"
#include "manage_scan_queue.h"
#include "manage_sql.h"
#include "manage_sql_nvts.h"
#include "manage_sql_targets.h"
#include "manage_openvas.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Prepare a report for resuming an OSP scan
 *
 * @param[in]  task     The task of the scan.
 * @param[in]  scan_id  The scan uuid.
 * @param[out] error    Error return.
 *
 * @return 0 scan finished or still running,
 *         1 scan must be started,
 *         -1 error
 */
static int
prepare_openvasd_scan_for_resume (task_t task, const char *scan_id,
                                  char **error)
{
  http_scanner_connector_t connector;
  int ret;

  assert (task);
  assert (scan_id);
  assert (global_current_report);
  assert (error);

  connector = http_scanner_connect (task_scanner (task), scan_id);
  if (!connector)
    {
      *error = g_strdup ("Could not connect to openvasd Scanner");
      return -1;
    }

  g_debug ("%s: Preparing scan %s for resume", __func__, scan_id);

  ret = prepare_http_scanner_scan_for_resume (connector, error);

  if (ret == 1)
    trim_partial_report (global_current_report);

  http_scanner_connector_free (connector);
  return ret;
}

#if ENABLE_CREDENTIAL_STORES
/**
 * @brief Add credentials to an OpenVASD target from database or
 *        credential store.
 *
 * @param[in]  openvasd_target  The OpenVASD target to add credentials to.
 * @param[in]  target      The target to get the credentials from.
 * @param[in]  task        The task for which the OpenVASD target is created.
 * @param[out] error       Pointer to store error message on failure.
 *                         Has to be freed by the caller.
 *
 * @return 0 on success, -1 on error.
 */
int
target_openvasd_add_credentials (openvasd_target_t *openvasd_target,
                                 target_t target,
                                 task_t task,
                                 char **error)
{
  if (!openvasd_target)
    {
      if (error)
        *error = g_strdup ("OpenVASD target is NULL.");
      return -1;
    }

  long long int allow_failed_retrieval_int = 0;
  gchar *allow_failed_retrieval = task_preference_value (task,
                                                  "cs_allow_failed_retrieval");
  if (allow_failed_retrieval)
    allow_failed_retrieval_int = strtol (allow_failed_retrieval, NULL, 10);
  g_free (allow_failed_retrieval);

  for (size_t i = 0;
       i < target_credential_getters_count;
       i++)
    {
      target_credential_return_t cred_ret;
      scan_credential_t *credential = NULL;

      cred_ret = target_credential_getters[i] (target, &credential);

      switch (cred_ret)
        {
          case TARGET_CREDENTIAL_OK:
            break;
          case TARGET_CREDENTIAL_NOT_FOUND:
            continue;
          case TARGET_CREDENTIAL_TYPE_MISMATCH:
            g_warning ("%s: Credential type mismatch.", __func__);
            continue;
          case TARGET_FAILED_CS_RETRIEVAL:
             if (allow_failed_retrieval_int == 0)
               {
                if (error)
                   *error = g_strdup ("Failed to retrieve credentials"
                                      " from credential store.");
                 return -1;
               }
              g_debug ("%s: Failed to retrieve credentials"
                       " from credential store, but allowed to continue.",
                       __func__);
              continue;
          case TARGET_INTERNAL_ERROR:
          case TARGET_MISSING_CREDENTIAL:
          default:
            if (error)
              *error = g_strdup ("Internal error retrieving credential.");
            return -1;
        }

      if (credential)
         openvasd_target_add_credential (openvasd_target, credential);

    }
  return 0;
}
#endif /* ENABLE_CREDENTIAL_STORES */

/**
 * @brief Send scan creation and start requests, checking both responses.
 *
 * @param[in]  connector    Borrowed report-selected scanner connector.
 * @param[in]  scan_config  Borrowed JSON scan configuration.
 * @param[out] error        Allocated diagnostic on failure; caller frees it.
 * @param[in]  task         Task passed to the lifecycle check.
 * @param[in]  report       Report passed to the lifecycle check.
 * @param[in]  lifecycle_check  Optional check before each scanner request.
 *
 * @return \ref scan_lifecycle_result_t submission outcome or lifecycle abort.
 */
static scan_lifecycle_result_t
create_and_start_openvasd_scan (http_scanner_connector_t connector,
                                char *scan_config, char **error, task_t task,
                                report_t report,
                                openvasd_scan_lifecycle_check_t lifecycle_check)
{
  if (!scan_config)
    {
      *error = g_strdup ("Could not build scanner scan configuration.");
      return SCAN_LIFECYCLE_START_FAILED;
    }

  if (lifecycle_check)
    {
      scan_lifecycle_result_t lifecycle = lifecycle_check (task, report);
      if (lifecycle != SCAN_LIFECYCLE_CONTINUE)
        return lifecycle;
    }

  const char *action = "create";
  http_scanner_resp_t response =
    http_scanner_create_scan (connector, scan_config);
  if (response && response->code >= 200 && response->code < 300)
    {
      http_scanner_response_cleanup (response);
      if (lifecycle_check)
        {
          scan_lifecycle_result_t lifecycle = lifecycle_check (task, report);
          if (lifecycle != SCAN_LIFECYCLE_CONTINUE)
            return lifecycle;
        }
      action = "start";
      response = http_scanner_start_scan (connector);
    }

  scan_lifecycle_result_t outcome = SCAN_LIFECYCLE_STARTED;
  if (!response)
    {
      *error =
        g_strdup_printf ("No response to scanner scan %s request.", action);
      outcome = SCAN_LIFECYCLE_START_FAILED;
    }
  else if (response->code < 200 || response->code >= 300)
    {
      *error = g_strdup_printf ("Scanner scan %s failed (response code %ld).",
                                action, response->code);
      outcome = SCAN_LIFECYCLE_START_FAILED;
    }
  http_scanner_response_cleanup (response);
  return outcome;
}

/**
 * @brief Prepare and submit an OpenVAS scan through its report-selected connector.
 *
 * Does not record a local start outcome or wait for scanner activation. The
 * caller coordinates ownership, lifecycle checks, and status changes. Existing
 * resume preparation may trim the partial report when a restart is required.
 *
 * @param[in]   task           The task.
 * @param[in]   target         The target.
 * @param[in]   scan_id        The scan uuid.
 * @param[in]   from           0 start from beginning, 1 continue from stopped,
 *                             2 continue if stopped else start from beginning.
 * @param[out]  error          Allocated diagnostic when available; caller frees it.
 * @param[out]  discovery_out  Returns TRUE if all OIDs are labeled
 *                             as discovery in the used scan config.
 * @param[in]   lifecycle_check  Optional lifecycle check before scanner requests.
 *
 * @return \ref scan_lifecycle_result_t submission outcome. An existing
 *         resumable scan also returns STARTED without submitting another scan.
 */
scan_lifecycle_result_t
submit_openvasd_scan (task_t task, target_t target, const char *scan_id,
                      int from, char **error, gboolean *discovery_out,
                      openvasd_scan_lifecycle_check_t lifecycle_check)
{
  http_scanner_connector_t connector;
  char *hosts_str, *ports_str, *exclude_hosts_str, *finished_hosts_str;
  gchar *clean_hosts, *clean_exclude_hosts, *clean_finished_hosts_str;
  int alive_test, reverse_lookup_only, reverse_lookup_unify;
  gchar *reverse_lookup_only_str, *reverse_lookup_unify_str;
  openvasd_target_t *openvasd_target;
  GSList *openvasd_targets, *vts;
  GHashTable *vts_hash_table;
  gchar *max_checks, *max_hosts;
  GHashTable *scanner_options;
  int ret, empty;
  config_t config;
  iterator_t scanner_prefs_iter, families, prefs;

  assert (error);
  *error = NULL;

  connector = NULL;
  config = task_config (task);

  alive_test = 0;
  reverse_lookup_unify = 0;
  reverse_lookup_only = 0;

  /* Prepare the report */
  if (from)
    {
      ret = prepare_openvasd_scan_for_resume (task, scan_id, error);
      if (ret == 0)
        return SCAN_LIFECYCLE_STARTED;
      else if (ret == -1)
        return SCAN_LIFECYCLE_START_FAILED;
      finished_hosts_str = report_finished_hosts_str (global_current_report);
      clean_finished_hosts_str = clean_hosts_string (finished_hosts_str);
    }
  else
    {
      finished_hosts_str = NULL;
      clean_finished_hosts_str = NULL;
    }

  /* Set up target(s) */
  hosts_str = target_hosts (target);
  ports_str = target_port_range (target);
  exclude_hosts_str = target_exclude_hosts (target);

  clean_hosts = clean_hosts_string (hosts_str);
  clean_exclude_hosts = clean_hosts_string (exclude_hosts_str);

  alive_test = 0;
  if (target_alive_tests (target) > 0)
    alive_test = target_alive_tests (target);

  reverse_lookup_only_str = target_reverse_lookup_only (target);
  if (reverse_lookup_only_str)
    {
      reverse_lookup_only = atoi (reverse_lookup_only_str);
      g_free (reverse_lookup_only_str);
    }

  reverse_lookup_unify_str = target_reverse_lookup_unify (target);
  if (reverse_lookup_unify_str)
    {
      reverse_lookup_unify = atoi (reverse_lookup_unify_str);
      g_free (reverse_lookup_unify_str);
    }

  if (finished_hosts_str)
    {
      gchar *new_exclude_hosts;

      new_exclude_hosts = combine_excluded_hosts (clean_exclude_hosts,
                                                  clean_finished_hosts_str);
      g_free (clean_exclude_hosts);
      clean_exclude_hosts = new_exclude_hosts;
    }

  openvasd_target = openvasd_target_new (scan_id, clean_hosts, ports_str,
                                         clean_exclude_hosts,
                                         reverse_lookup_unify,
                                         reverse_lookup_only);
  if (finished_hosts_str)
    openvasd_target_set_finished_hosts (openvasd_target, finished_hosts_str);

  openvasd_alive_test_methods_t alive_test_methods = { 0 };

  if (alive_test & ALIVE_TEST_HOST_DISCOVERY_IPV6)
    alive_test_methods.host_discovery_ipv6 = TRUE;
  if (alive_test & ALIVE_TEST_ARP)
    alive_test_methods.arp = TRUE;
  if (alive_test & ALIVE_TEST_ICMP)
    alive_test_methods.icmp = TRUE;
  if (alive_test & ALIVE_TEST_TCP_ACK_SERVICE)
    alive_test_methods.tcp_ack = TRUE;
  if (alive_test & ALIVE_TEST_TCP_SYN_SERVICE)
    alive_test_methods.tcp_syn = TRUE;
  if (alive_test & ALIVE_TEST_CONSIDER_ALIVE)
    alive_test_methods.consider_alive = TRUE;

  openvasd_target_set_alive_test_methods (openvasd_target,
                                          &alive_test_methods);

  free (hosts_str);
  free (ports_str);
  free (exclude_hosts_str);
  free (finished_hosts_str);
  g_free (clean_hosts);
  g_free (clean_exclude_hosts);
  g_free (clean_finished_hosts_str);
  openvasd_targets = g_slist_append (NULL, openvasd_target);

#if ENABLE_CREDENTIAL_STORES

  if (target_openvasd_add_credentials (openvasd_target, target, task, error))
    {
      if (error && *error)
        g_warning ("%s: Error adding credentials to OpenVASD target: %s",
                   __func__, *error);
      g_slist_free_full (openvasd_targets, (GDestroyNotify) openvasd_target_free);
      return SCAN_LIFECYCLE_START_FAILED;
    }

#else

  scan_credential_t *ssh_credential, *smb_credential, *esxi_credential;
  scan_credential_t *snmp_credential;

  ssh_credential = target_openvas_ssh_credential_db (target);
  if (ssh_credential)
    openvasd_target_add_credential (openvasd_target, ssh_credential);

  smb_credential = target_openvas_smb_credential_db (target);
  if (smb_credential)
    openvasd_target_add_credential (openvasd_target, smb_credential);

  esxi_credential = target_openvas_esxi_credential_db (target);
  if (esxi_credential)
    openvasd_target_add_credential (openvasd_target, esxi_credential);

  snmp_credential = target_openvas_snmp_credential_db (target);
  if (snmp_credential)
    openvasd_target_add_credential (openvasd_target, snmp_credential);

#endif

  /* Initialize vts table for vulnerability tests and their preferences */
  vts = NULL;
  vts_hash_table
    = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
                             /* Value is freed in vts list. */
                             NULL);

  /*  Setup of vulnerability tests (without preferences) */
  init_family_iterator (&families, 0, NULL, 1);
  GSList *oids = NULL;
  empty = 1;
  while (next (&families))
    {
      const char *family = family_iterator_name (&families);
      if (family)
        {
          iterator_t nvts;
          init_nvt_iterator (&nvts, 0, config, family, NULL, 1, NULL);
          while (next (&nvts))
            {
              const char *oid;
              openvasd_vt_single_t *new_vt;

              empty = 0;
              oid = nvt_iterator_oid (&nvts);
              new_vt = openvasd_vt_single_new (oid);
              oids = g_slist_prepend (oids, g_strdup (oid));

              vts = g_slist_prepend (vts, new_vt);
              g_hash_table_replace (vts_hash_table, g_strdup (oid), new_vt);
            }
          cleanup_iterator (&nvts);
        }
    }
  cleanup_iterator (&families);

  /* check oids are discovery or not */
  *discovery_out = nvts_oids_all_discovery_cached (oids);
  /* clean up oids list */
  g_slist_free_full (oids, g_free);

  if (empty) {
    if (error)
      *error = g_strdup ("Exiting because VT list is empty "
                         "(e.g. feed not synced yet)");
    g_slist_free_full (openvasd_targets, (GDestroyNotify) openvasd_target_free);
    // Credentials are freed with target
    g_slist_free_full (vts, (GDestroyNotify) openvasd_vt_single_free);
    g_hash_table_destroy (vts_hash_table);
    return SCAN_LIFECYCLE_START_FAILED;
  }

  /* Setup general scanner preferences */
  scanner_options
    = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  init_preference_iterator (&scanner_prefs_iter, config, "SERVER_PREFS");
  while (next (&scanner_prefs_iter))
    {
      const char *name, *value;
      name = preference_iterator_name (&scanner_prefs_iter);
      value = preference_iterator_value (&scanner_prefs_iter);
      if (name && value && !g_str_has_prefix (name, "timeout."))
        {
          const char *openvasd_value;

          // Workaround for boolean scanner preferences
          if (strcmp (value, "no") == 0)
            openvasd_value = "0";
          else if (strcmp (value, "yes") == 0)
            openvasd_value = "1";
          else
            openvasd_value = value;
          g_hash_table_replace (scanner_options, g_strdup (name),
                                g_strdup (openvasd_value));
        }
      /* Timeouts are stored as SERVER_PREFS, but are actually
         script preferences. This prefs is converted into a
         script preference to be sent to the scanner. */
      else if (name && value && g_str_has_prefix (name, "timeout."))
        {
          char **oid = NULL;
          openvasd_vt_single_t *openvasd_vt = NULL;

          oid = g_strsplit (name, ".", 2);
          openvasd_vt = g_hash_table_lookup (vts_hash_table, oid[1]);
          if (openvasd_vt)
            openvasd_vt_single_add_value (openvasd_vt, "0", value);
          g_strfreev (oid);
        }
    }
  cleanup_iterator (&scanner_prefs_iter);

  /* Setup user-specific scanner preference */
  add_user_scan_preferences (scanner_options);

  /* Setup general task preferences */
  max_checks = task_preference_value (task, "max_checks");
  g_hash_table_insert (scanner_options, g_strdup ("max_checks"),
                       max_checks ? max_checks : g_strdup (MAX_CHECKS_DEFAULT));

  max_hosts = task_preference_value (task, "max_hosts");
  g_hash_table_insert (scanner_options, g_strdup ("max_hosts"),
                       max_hosts ? max_hosts : g_strdup (MAX_HOSTS_DEFAULT));
  /*
   * vt-metadata.json does not include Notus advisory metadata. Disable
   * table-driven LSC to prevent the scanner from returning Notus results
   * that gvmd cannot resolve.
   */
  if (feature_enabled (FEATURE_ID_VT_METADATA))
    {
      g_hash_table_insert (scanner_options, g_strdup ("table_driven_lsc"),
                           g_strdup ("0"));
    }

  /* Setup VT preferences */
  init_preference_iterator (&prefs, config, "PLUGINS_PREFS");
  while (next (&prefs))
    {
      const char *full_name, *value;
      openvasd_vt_single_t *openvasd_vt;
      gchar **split_name;

      full_name = preference_iterator_name (&prefs);
      value = preference_iterator_value (&prefs);
      split_name = g_strsplit (full_name, ":", 4);

      openvasd_vt = NULL;
      if (split_name && split_name[0] && split_name[1] && split_name[2])
        {
          const char *oid = split_name[0];
          const char *pref_id = split_name[1];
          const char *type = split_name[2];
          gchar *openvasd_value = NULL;

          if (strcmp (type, "checkbox") == 0)
            {
              if (strcmp (value, "yes") == 0)
                openvasd_value = g_strdup ("1");
              else
                openvasd_value = g_strdup ("0");
            }
          else if (strcmp (type, "radio") == 0)
            {
              gchar** split_value;
              split_value = g_strsplit (value, ";", 2);
              openvasd_value = g_strdup (split_value[0]);
              g_strfreev (split_value);
            }
          else if (strcmp (type, "file") == 0)
            openvasd_value = g_base64_encode ((guchar*) value, strlen (value));

          openvasd_vt = g_hash_table_lookup (vts_hash_table, oid);
          if (openvasd_vt)
            openvasd_vt_single_add_value (openvasd_vt, pref_id,
                                     openvasd_value ? openvasd_value : value);
          g_free (openvasd_value);
        }

      g_strfreev (split_name);
    }
  cleanup_iterator (&prefs);
  g_hash_table_destroy (vts_hash_table);

  /* Start the scan */
  connector = http_scanner_connect (task_scanner (task), scan_id);
  if (!connector)
    {
      if (error)
        *error = g_strdup ("Could not connect to Scanner");
      g_slist_free_full (openvasd_targets,
                         (GDestroyNotify) openvasd_target_free);
      // Credentials are freed with target
      g_slist_free_full (vts, (GDestroyNotify) openvasd_vt_single_free);
      g_hash_table_destroy (scanner_options);
      return SCAN_LIFECYCLE_START_FAILED;
    }

  gchar *scan_config = NULL;
  scan_config =
    openvasd_build_scan_config_json(openvasd_target, scanner_options, vts);

  scan_lifecycle_result_t outcome =
    create_and_start_openvasd_scan (connector, scan_config, error, task,
                                    global_current_report, lifecycle_check);

  g_slist_free_full (openvasd_targets,
                     (GDestroyNotify) openvasd_target_free);
  // Credentials are freed with target
  g_slist_free_full (vts, (GDestroyNotify) openvasd_vt_single_free);
  g_hash_table_destroy (scanner_options);
  http_scanner_connector_free (connector);
  g_free (scan_config);

  return outcome;
}

/**
 * @brief Map a shared HTTP scanner progress result to an openvasd outcome.
 *
 * @param[in]  result  Raw update_http_scanner_scan() result.
 *
 * @return \ref scan_lifecycle_result_t polling outcome; unknown values map to
 *         SCAN_LIFECYCLE_POLL_FAILED.
 */
static scan_lifecycle_result_t
map_http_scanner_progress_to_lifecycle_result (int result)
{
  switch (result)
    {
    case 0:
      return SCAN_LIFECYCLE_FINISHED;
    case 1:
      return SCAN_LIFECYCLE_RETRY;
    case 2:
      return SCAN_LIFECYCLE_ACTIVE;
    case -2:
      return SCAN_LIFECYCLE_STOPPED;
    case -3:
      return SCAN_LIFECYCLE_INTERRUPTED;
    case -4:
      return SCAN_LIFECYCLE_LOCAL_STOP;
    case -1:
    default:
      return SCAN_LIFECYCLE_POLL_FAILED;
    }
}

/**
 * @brief Wait for a submitted scan to become queued, running, or finished.
 *
 * Uses shared HTTP status/result handling without submitting another scan or
 * recording submission-failure status. Callers perform their own handover
 * first.
 *
 * @param[in]  task     Task associated with the submitted scan.
 * @param[in]  report   Report used for status updates and result ingestion.
 * @param[in]  scan_id  UUID of the scan report.
 *
 * @return \ref scan_lifecycle_result_t activation outcome, including pending
 *         deletion outcomes; scanner polling failures become START_FAILED.
 */
scan_lifecycle_result_t
wait_for_openvasd_scan_activation (task_t task, report_t report,
                                   const char *scan_id)
{
  scan_lifecycle_result_t outcome = SCAN_LIFECYCLE_START_FAILED;
  scan_lifecycle_result_t deletion = SCAN_LIFECYCLE_CONTINUE;
  scanner_t scanner = task_scanner (task);
  http_scanner_connector_t connector = http_scanner_connect (scanner, scan_id);
  if (connector == NULL)
    {
      g_warning ("%s: Could not connect to openvasd scanner", __func__);
      return SCAN_LIFECYCLE_START_FAILED;
    }

  http_scanner_resp_t response = NULL;
  gboolean started = FALSE;
  gboolean queued_status_updated = FALSE;
  int connection_retry = get_scanner_connection_retry ();

  int retry = connection_retry;
  while (retry >= 0)
    {
      int run_status, sem_op_ret;

      deletion = handle_pending_openvasd_task_deletion (task, report);
      if (deletion != SCAN_LIFECYCLE_CONTINUE)
        {
          outcome = deletion;
          break;
        }
      run_status = task_run_status (task);
      if (run_status == TASK_STATUS_STOPPED
          || run_status == TASK_STATUS_STOP_REQUESTED)
        {
          outcome = SCAN_LIFECYCLE_START_FAILED;
          break;
        }

      sem_op_ret = scan_semaphore_update_start (TRUE, task, report);
      if (sem_op_ret == 1)
        continue;
      else if (sem_op_ret)
        {
          response = http_scanner_delete_scan (connector);
          outcome = SCAN_LIFECYCLE_START_FAILED;
          break;
        }

      outcome = map_http_scanner_progress_to_lifecycle_result (
        update_http_scanner_scan (connector, task, report,
                                  parse_http_scanner_report, &retry,
                                  &queued_status_updated, &started));

      // Update the report modification time on last scanner connection success
      if (outcome == SCAN_LIFECYCLE_FINISHED
          || outcome == SCAN_LIFECYCLE_ACTIVE)
        update_report_modification_time (report);

      if (scan_semaphore_update_end (TRUE, task, report))
        {
          response = http_scanner_delete_scan (connector);
          outcome = SCAN_LIFECYCLE_START_FAILED;
          break;
        }

      deletion = handle_pending_openvasd_task_deletion (task, report);
      if (deletion != SCAN_LIFECYCLE_CONTINUE)
        {
          outcome = deletion;
          break;
        }

      // Exit loop on error or if scan finished
      if (outcome != SCAN_LIFECYCLE_RETRY && outcome != SCAN_LIFECYCLE_ACTIVE)
        break;

      // Exit loop if scan is queued or started
      if (outcome == SCAN_LIFECYCLE_ACTIVE
          && (queued_status_updated || started))
        break;
    }

  http_scanner_connector_free (connector);
  http_scanner_response_cleanup (response);

  if (deletion != SCAN_LIFECYCLE_CONTINUE)
    return deletion;
  switch (outcome)
    {
    case SCAN_LIFECYCLE_STARTED:
    case SCAN_LIFECYCLE_FINISHED:
    case SCAN_LIFECYCLE_ACTIVE:
    case SCAN_LIFECYCLE_RETRY:
      return outcome;
    default:
      return SCAN_LIFECYCLE_START_FAILED;
    }
}

/**
 * @brief Handle the start of an OpenVASD scan.
 *
 * @param[in]  task        The task of the OpenVASD scan
 * @param[in]  target      The target of the scan task
 * @param[in]  scan_id     UUID of the scan / report
 * @param[in]  start_from  0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[in]  wait_until_active  Whether to wait until scan is queued or
 *                                running
 * @param[out] discovery_out  Discovery flag for scan config.
 *
 * @return \ref scan_lifecycle_result_t start outcome. Without waiting,
 *         success is SCAN_LIFECYCLE_STARTED; waiting may observe completion.
 *         Launch and activation errors collapse to SCAN_LIFECYCLE_START_FAILED.
 */
scan_lifecycle_result_t
handle_openvasd_scan_start (task_t task, target_t target, const char *scan_id,
                            int start_from, gboolean wait_until_active,
                            gboolean *discovery_out)
{
  char *error = NULL;
  scan_lifecycle_result_t outcome;

  scan_lifecycle_result_t deletion =
    handle_pending_openvasd_task_deletion (task, global_current_report);
  if (deletion != SCAN_LIFECYCLE_CONTINUE)
    return deletion;

  outcome = submit_openvasd_scan (task, target, scan_id, start_from, &error,
                                  discovery_out, NULL);
  if (outcome == SCAN_LIFECYCLE_START_FAILED)
    {
      g_warning ("openvasd start_scan %s: %s", scan_id, error);
      result_t result =
        make_osp_result (task, "", "", "", threat_message_type ("Error"), error,
                         "", "", QOD_DEFAULT, NULL, NULL);
      report_add_result (global_current_report, result);
    }
  g_free (error);

  deletion =
    handle_pending_openvasd_task_deletion (task, global_current_report);
  if (deletion != SCAN_LIFECYCLE_CONTINUE)
    return deletion;
  if (outcome == SCAN_LIFECYCLE_START_FAILED)
    {
      set_task_run_status (task, TASK_STATUS_DONE);
      set_report_scan_run_status (global_current_report, TASK_STATUS_DONE);
      set_task_end_time_epoch (task, time (NULL));
      set_scan_end_time_epoch (global_current_report, time (NULL));

      return SCAN_LIFECYCLE_START_FAILED;
    }

  return wait_until_active
           ? wait_for_openvasd_scan_activation (task, global_current_report, scan_id)
           : outcome;
}

/**
 * @brief Handle an ongoing openvasd scan, until success or failure.
 *
 * @param[in]   task        The task.
 * @param[in]   report      The report.
 * @param[in]   scan_id     The UUID of the scan on the scanner.
 * @param[in]   yield_time  Time after which to yield if there are more
 * .                        queued scans than the maximum active count or
 *                          0 for non-queued scans running until the end.
 *
 * @return \ref scan_lifecycle_result_t polling outcome.
 */
scan_lifecycle_result_t
handle_openvasd_scan (task_t task, report_t report, const char *scan_id,
                      time_t yield_time)
{
  scanner_t scanner;
  http_scanner_connector_t connector;
  http_scanner_resp_t response = NULL;
  scan_lifecycle_result_t rc;

  scan_lifecycle_result_t deletion =
    handle_pending_openvasd_task_deletion (task, report);
  if (deletion != SCAN_LIFECYCLE_CONTINUE)
    return deletion;

  scanner = task_scanner (task);
  connector = http_scanner_connect (scanner, scan_id);

  if (!connector)
    {
      g_warning ("%s: Could not connect to openvasd scanner", __func__);
      return SCAN_LIFECYCLE_POLL_FAILED;
    }

  gboolean started, queued_status_updated;
  int retry, connection_retry, max_active_scans;

  if (yield_time)
    {
      max_active_scans = get_max_active_scan_handlers ();
    }

  task_status_t task_status = task_run_status (task);
  started = (task_status == TASK_STATUS_RUNNING);
  queued_status_updated = started || (task_status == TASK_STATUS_QUEUED);
  connection_retry = get_scanner_connection_retry ();

  retry = connection_retry;
  rc = SCAN_LIFECYCLE_POLL_FAILED;
  while (retry >= 0)
    {
      int run_status, sem_op_ret;

      deletion = handle_pending_openvasd_task_deletion (task, report);
      if (deletion != SCAN_LIFECYCLE_CONTINUE)
        {
          rc = deletion;
          break;
        }
      run_status = task_run_status (task);
      if (run_status == TASK_STATUS_STOPPED
          || run_status == TASK_STATUS_STOP_REQUESTED)
        {
          rc = SCAN_LIFECYCLE_LOCAL_STOP;
          break;
        }

      sem_op_ret = scan_semaphore_update_start (TRUE, task, report);
      if (sem_op_ret == 1)
        continue;
      else if (sem_op_ret)
        {
          response = http_scanner_delete_scan (connector);
          rc = SCAN_LIFECYCLE_INTERRUPTED;
          break;
        }

      rc = map_http_scanner_progress_to_lifecycle_result (
        update_http_scanner_scan (connector, task, report,
                                  parse_http_scanner_report, &retry,
                                  &queued_status_updated, &started));

      // Update the report modification time on last scanner connection success
      if (rc == SCAN_LIFECYCLE_FINISHED || rc == SCAN_LIFECYCLE_ACTIVE)
        update_report_modification_time (report);

      if (scan_semaphore_update_end (TRUE, task, report))
        {
          response = http_scanner_delete_scan (connector);
          rc = SCAN_LIFECYCLE_INTERRUPTED;
          break;
        }

      deletion = handle_pending_openvasd_task_deletion (task, report);
      if (deletion != SCAN_LIFECYCLE_CONTINUE)
        {
          rc = deletion;
          break;
        }
      if (rc != SCAN_LIFECYCLE_RETRY && rc != SCAN_LIFECYCLE_ACTIVE)
        break;

      if (yield_time
          && time (NULL) >= yield_time
          && scan_queue_length () > max_active_scans)
            break;

      if (rc != SCAN_LIFECYCLE_RETRY)
        {
          retry = connection_retry;
          gvm_sleep (5);
        }
    }

  http_scanner_response_cleanup (response);
  http_scanner_connector_free (connector);

  return rc;
}

/**
 * @brief Send stop and deletion requests through the report-selected connector.
 *
 * Callers must continue local stop/deletion finalization and any owned instance
 * cleanup even when these requests fail. Complete all scanner requests before
 * cancelling an instance, and do not hold a database transaction over HTTP.
 * Cluster callers must skip this helper when no scan could have been submitted.
 *
 * @param[in]  task          Task associated with the scan.
 * @param[in]  report        Active scan report.
 * @param[in]  request_stop  Whether to mark the task Stop Requested.
 *
 * @return -1 on missing report UUID or connection/stop failure, otherwise the
 *         scanner deletion result. An absent scan during task deletion returns 0.
 *         The legacy deletion helper may also return 0 after retries exhaust;
 *         callers must not interpret it as confirmed scanner deletion.
 */
int
quiesce_openvasd_scan (task_t task, report_t report,
                                      gboolean request_stop)
{
  char *scan_id = report_uuid (report);
  http_scanner_connector_t connector = NULL;
  int ret = -1;

  if (!scan_id)
    return -1;

  connector = http_scanner_connect (task_scanner (task), scan_id);
  if (connector)
    {
      if (request_stop)
        set_task_run_status (task, TASK_STATUS_STOP_REQUESTED);
      http_scanner_resp_t response = http_scanner_stop_scan (connector);
      if (!request_stop && response && response->code == 404)
        /* Deletion may arrive before scan creation or after scanner cleanup. */
        ret = 0;
      else if (response && response->code >= 0)
        ret = delete_http_scanner_scan_with_retry (connector, scan_id);
      http_scanner_response_cleanup (response);
    }

  http_scanner_connector_free (connector);
  g_free (scan_id);
  return ret;
}

/**
 * @brief Handle the end of an OpenVASD scan.
 *
 * @param[in]  task                 The task of the scan
 * @param[in]  handle_progress_rc   Scan handling return code
 * @param[in]  discovery            Discovery flag for scan config.
 *
 * @return \ref scan_lifecycle_result_t outcome, overridden by pending deletion.
 *         Direct polling failures finalize as Stopped; local stops keep their
 *         status. Missing report context leaves the input outcome unchanged.
 */
scan_lifecycle_result_t
handle_openvasd_scan_end (task_t task,
                          scan_lifecycle_result_t handle_progress_rc,
                          gboolean discovery)
{
  if (global_current_report == 0)
    return handle_progress_rc;
  scan_lifecycle_result_t deletion =
    handle_pending_openvasd_task_deletion (task, global_current_report);
  if (deletion != SCAN_LIFECYCLE_CONTINUE)
    {
      current_scanner_task = 0;
      global_current_report = 0;
      return deletion;
    }
  if (handle_progress_rc == SCAN_LIFECYCLE_FINISHED)
    {
      set_task_run_status (task, TASK_STATUS_PROCESSING);
      set_report_scan_run_status (global_current_report,
                                  TASK_STATUS_PROCESSING);

      // add semaphores check
      hosts_set_identifiers (global_current_report);
      hosts_set_max_severity (global_current_report, NULL, NULL);
      hosts_set_details (global_current_report);

      asset_snapshots_target (global_current_report, task, discovery);
      set_task_run_status (task, TASK_STATUS_DONE);
      set_report_scan_run_status (global_current_report, TASK_STATUS_DONE);
      if (feature_enabled (FEATURE_ID_SECURITY_INTELLIGENCE_EXPORT))
        {
          queue_integration_report_for_export (global_current_report);
        }
    }
  else if (handle_progress_rc == SCAN_LIFECYCLE_POLL_FAILED
           || handle_progress_rc == SCAN_LIFECYCLE_START_FAILED
           || handle_progress_rc == SCAN_LIFECYCLE_STOPPED)
    {
      set_task_run_status (task, TASK_STATUS_STOPPED);
      set_report_scan_run_status (global_current_report, TASK_STATUS_STOPPED);
    }
  else if (handle_progress_rc == SCAN_LIFECYCLE_INTERRUPTED
           || handle_progress_rc == SCAN_LIFECYCLE_DELETION_FAILED
           || handle_progress_rc == SCAN_LIFECYCLE_INVALID_CONTEXT)
    {
      set_task_run_status (task, TASK_STATUS_INTERRUPTED);
      set_report_scan_run_status (global_current_report,
                                  TASK_STATUS_INTERRUPTED);
    }
  set_task_end_time_epoch (task, time (NULL));
  set_scan_end_time_epoch (global_current_report, time (NULL));
  global_current_report = 0;
  current_scanner_task = (task_t) 0;

  return handle_progress_rc;
}

/**
 * @brief Verify connectivity to openvasd scanners.
 *
 * @param[in]  scanner Scanner row id.
 *
 * @return 0 if the verification succeeds, 1 otherwise.
 */
int
verify_openvasd_scanner_connection (scanner_t scanner)
{
  http_scanner_connector_t connector;
  http_scanner_resp_t response = NULL;
  int ret;

  connector = http_scanner_connect (scanner, NULL);
  if (!connector)
    {
      g_warning ("%s: Failed to build openvasd connector", __func__);
      return 1;
    }
  response = http_scanner_get_health_ready (connector);
  http_scanner_connector_free (connector);

  if (!response)
    {
      g_warning ("%s: Failed to get openvasd health status", __func__);
      return 1;
    }

  if (response->code == 200)
    {
      ret = 0;
    }
  else if (response->code == -1)
    {
      gboolean has_relay = scanner_has_relay (scanner);
      char *host = scanner_host (scanner, has_relay);
      g_warning ("%s: failed to connect to %s:%d",
                 __func__,
                 host,
                 scanner_port (scanner, has_relay));
      g_free (host);
      ret = 1;
    }
  else
    {
      g_warning ("%s: openvasd scanner could not be verified,"
                  " HTTP status code: %ld",
                 __func__, response->code);
      ret = 1;
    }

  http_scanner_response_cleanup (response);
  return ret;
}
