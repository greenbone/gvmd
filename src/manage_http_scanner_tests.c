/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Assigned-instance HTTP scanner connector tests.
 */
#include "manage_http_scanner.c"

#include <cgreen/cgreen.h>

static GHashTable *built_options;
static gboolean config_ready, fail_allocation;
static int build_calls, fail_at, new_calls, free_calls;
static gchar *client_cert, *client_key, *ca_cert;
static http_scanner_connector_t connector;

#define SCANNER 12
#define REPORT 84
#define REPORT_UUID "11111111-1111-4111-8111-111111111111"
#define OTHER_REPORT_UUID "22222222-2222-4222-8222-222222222222"

static int selected_scanner_type, record_lookups, report_lookups;
static int assignment_lookups, snapshots_freed;
static gboolean report_lookup_error, report_missing, has_relay;
static scan_cluster_sql_result_t assignment_result;
static const char *assignment_urls[2];
static const char *direct_host, *direct_cert;
static const char *last_scan_id;

void
__real_gvm_scan_cluster_instance_free (gvm_scan_cluster_instance_t *);

http_scanner_connector_t
__real_http_scanner_connector_new (void);
http_scanner_error_t
__real_http_scanner_connector_builder (http_scanner_connector_t,
                                       http_scanner_conn_opt_t, const void *);
http_scanner_error_t
  __real_http_scanner_connector_free (http_scanner_connector_t);

Describe (manage_http_scanner);
BeforeEach (manage_http_scanner)
{
  built_options =
    g_hash_table_new_full (g_direct_hash, g_direct_equal, NULL, g_free);
  config_ready = TRUE;
  fail_allocation = FALSE;
  build_calls = fail_at = new_calls = free_calls = 0;
  connector = NULL;
  selected_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  record_lookups = report_lookups = assignment_lookups = snapshots_freed = 0;
  report_lookup_error = report_missing = has_relay = FALSE;
  assignment_result = SCAN_CLUSTER_SQL_OK;
  assignment_urls[0] = "https://first-instance.test/gateway/";
  assignment_urls[1] = "https://second-instance.test:9443/other/";
  direct_host = "direct-scanner.test";
  direct_cert = "direct-cert";
  last_scan_id = NULL;
  client_cert = g_strdup ("scanner-client-cert");
  client_key = g_strdup ("scanner-client-key");
  ca_cert = g_strdup ("scanner-ca-cert");
}
AfterEach (manage_http_scanner)
{
  if (connector)
    http_scanner_connector_free (connector);
  g_hash_table_destroy (built_options);
  g_free (client_cert);
  g_free (client_key);
  g_free (ca_cert);
}

gboolean
__wrap_scan_cluster_config_ready (void)
{
  return config_ready;
}

const gchar *
__wrap_get_scan_cluster_scanner_client_cert (void)
{
  return client_cert;
}

const gchar *
__wrap_get_scan_cluster_scanner_client_key (void)
{
  return client_key;
}

const gchar *
__wrap_get_scan_cluster_scanner_ca_cert (void)
{
  return ca_cert;
}

/* Keep record access distinct from cluster configuration and assignment reads.
 */
int
__wrap_scanner_type (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (SCANNER));
  return selected_scanner_type;
}

gboolean
__wrap_scanner_has_relay (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (SCANNER));
  record_lookups++;
  return has_relay;
}

char *
__wrap_scanner_host (scanner_t scanner, gboolean relay)
{
  assert_that (scanner, is_equal_to (SCANNER));
  assert_that (relay, is_equal_to (has_relay));
  record_lookups++;
  return g_strdup (direct_host);
}

int
__wrap_scanner_port (scanner_t scanner, gboolean relay)
{
  assert_that (scanner, is_equal_to (SCANNER));
  assert_that (relay, is_equal_to (has_relay));
  record_lookups++;
  return 9390;
}

char *
__wrap_scanner_ca_pub (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (SCANNER));
  record_lookups++;
  return g_strdup (direct_cert);
}

char *
__wrap_scanner_key_pub (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (SCANNER));
  record_lookups++;
  return g_strdup (direct_cert);
}

char *
__wrap_scanner_key_priv (scanner_t scanner)
{
  assert_that (scanner, is_equal_to (SCANNER));
  record_lookups++;
  return g_strdup (direct_cert);
}

gboolean
__wrap_find_resource_no_acl (const char *type, const char *uuid,
                             resource_t *report)
{
  assert_that (type, is_equal_to_string ("report"));
  assert_that (uuid, is_non_null);
  last_scan_id = uuid;
  report_lookups++;
  *report = report_missing                    ? 0
            : strcmp (uuid, REPORT_UUID) == 0 ? REPORT
                                              : REPORT + 1;
  return report_lookup_error;
}

scan_cluster_sql_result_t
__wrap_scan_cluster_instance_for_report (report_t report,
                                         gvm_scan_cluster_instance_t **instance)
{
  assert_that (report == REPORT || report == REPORT + 1, is_true);
  assert_that (
    last_scan_id,
    is_equal_to_string (report == REPORT ? REPORT_UUID : OTHER_REPORT_UUID));
  assignment_lookups++;
  *instance = NULL;
  if (assignment_result != SCAN_CLUSTER_SQL_OK)
    return assignment_result;

  *instance = gvm_scan_cluster_instance_new ();
  (*instance)->instance_id = g_strdup ("33333333-3333-4333-8333-333333333333");
  (*instance)->base_url = g_strdup (assignment_urls[report - REPORT]);
  (*instance)->scanner_server_certificate = g_strdup ("untrusted metadata");
  return SCAN_CLUSTER_SQL_OK;
}

void
__wrap_gvm_scan_cluster_instance_free (gvm_scan_cluster_instance_t *instance)
{
  if (instance)
    snapshots_freed++;
  __real_gvm_scan_cluster_instance_free (instance);
}

/* Use the real connector to exercise builder validation and string ownership;
 * wrappers record options and inject allocation/build failures only. */
http_scanner_connector_t
__wrap_http_scanner_connector_new (void)
{
  new_calls++;
  return fail_allocation ? NULL : __real_http_scanner_connector_new ();
}

http_scanner_error_t
__wrap_http_scanner_connector_builder (http_scanner_connector_t connection,
                                       http_scanner_conn_opt_t opt,
                                       const void *value)
{
  build_calls++;
  if (build_calls == fail_at)
    return HTTP_SCANNER_INVALID_VALUE;

  assert_that (opt == HTTP_SCANNER_BASE_URL || opt == HTTP_SCANNER_SCAN_ID
                 || opt == HTTP_SCANNER_CERT || opt == HTTP_SCANNER_KEY
                 || opt == HTTP_SCANNER_CA_CERT || opt == HTTP_SCANNER_HOST
                 || opt == HTTP_SCANNER_PROTOCOL || opt == HTTP_SCANNER_PORT
                 || opt == HTTP_SCANNER_UNIX_SOCKET_PATH,
               is_true);
  gchar *copy = opt == HTTP_SCANNER_PORT
                  ? g_strdup_printf ("%d", *(const int *) value)
                  : g_strdup (value);
  g_hash_table_replace (built_options, GINT_TO_POINTER (opt), copy);
  return __real_http_scanner_connector_builder (connection, opt, value);
}

http_scanner_error_t
__wrap_http_scanner_connector_free (http_scanner_connector_t connection)
{
  free_calls++;
  return __real_http_scanner_connector_free (connection);
}

static const gchar *
option (http_scanner_conn_opt_t opt)
{
  return g_hash_table_lookup (built_options, GINT_TO_POINTER (opt));
}

Ensure (manage_http_scanner,
        assigned_endpoint_uses_base_url_scanner_credentials_and_report_id)
{
  const struct
  {
    const char *url, *normalized;
  } cases[] = {
    {"https://scanner.test", "https://scanner.test"},
    {"https://scanner.test:9443/gateway/one///",
     "https://scanner.test:9443/gateway/one"},
    {"https://scanner.test/gateway/a%2Fb",
     "https://scanner.test/gateway/a%2Fb"},
    {"https://[2001:db8::1]:9443/gateway/",
     "https://[2001:db8::1]:9443/gateway"},
    {"https://[fe80::1%25eth0]/gateway", "https://[fe80::1%25eth0]/gateway"},
  };
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gvm_scan_cluster_instance_t instance = {
        .base_url = g_strdup (cases[i].url),
        .scanner_server_certificate = "untrusted metadata",
      };
      connector = http_scanner_connect_instance (&instance, "report-id");
      assert_that (connector, is_non_null);
      assert_that (option (HTTP_SCANNER_BASE_URL),
                   is_equal_to_string (cases[i].normalized));
      assert_that (option (HTTP_SCANNER_SCAN_ID),
                   is_equal_to_string ("report-id"));
      assert_that (option (HTTP_SCANNER_CERT),
                   is_equal_to_string ("scanner-client-cert"));
      assert_that (option (HTTP_SCANNER_KEY),
                   is_equal_to_string ("scanner-client-key"));
      assert_that (option (HTTP_SCANNER_CA_CERT),
                   is_equal_to_string ("scanner-ca-cert"));
      assert_that (instance.base_url, is_equal_to_string (cases[i].url));
      assert_that (instance.scanner_server_certificate,
                   is_equal_to_string ("untrusted metadata"));
      assert_that (build_calls, is_equal_to ((i + 1) * 5));
      assert_that (free_calls, is_equal_to (i));
      http_scanner_connector_free (connector);
      connector = NULL;
      g_free (instance.base_url);
    }
}

Ensure (manage_http_scanner, invalid_endpoints_never_allocate_a_connector)
{
  const char *urls[] = {NULL,
                        "",
                        "http://scanner.test",
                        "/run/scanner.sock",
                        "scanner.test",
                        "https:///",
                        "https://scanner.test:0",
                        "https://scanner.test:65536",
                        "https://user:password@scanner.test",
                        "https://scanner.test?",
                        "https://scanner.test#",
                        "https://scanner.test/a b",
                        "https://scanner.test:"};
  for (size_t i = 0; i < G_N_ELEMENTS (urls); i++)
    {
      gvm_scan_cluster_instance_t instance = {.base_url = (gchar *) urls[i]};
      assert_that (http_scanner_connect_instance (&instance, "report-id"),
                   is_null);
    }
  assert_that (new_calls, is_equal_to (0));
  assert_that (build_calls, is_equal_to (0));
  assert_that (free_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, missing_context_or_config_never_builds_a_connector)
{
  gvm_scan_cluster_instance_t instance = {.base_url = "https://scanner.test"};
  assert_that (http_scanner_connect_instance (NULL, "report-id"), is_null);
  assert_that (http_scanner_connect_instance (&instance, NULL), is_null);
  assert_that (http_scanner_connect_instance (&instance, ""), is_null);
  config_ready = FALSE;
  assert_that (http_scanner_connect_instance (&instance, "report-id"), is_null);
  assert_that (new_calls, is_equal_to (0));
  assert_that (build_calls, is_equal_to (0));
  assert_that (free_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, allocation_failure_does_not_build_or_free)
{
  gvm_scan_cluster_instance_t instance = {.base_url = "https://scanner.test"};
  fail_allocation = TRUE;
  assert_that (http_scanner_connect_instance (&instance, "report-id"), is_null);
  assert_that (new_calls, is_equal_to (1));
  assert_that (build_calls, is_equal_to (0));
  assert_that (free_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, builder_failure_frees_partial_connector)
{
  gvm_scan_cluster_instance_t instance = {.base_url = "https://scanner.test"};
  for (fail_at = 1; fail_at <= 5; fail_at++)
    {
      build_calls = new_calls = free_calls = 0;
      assert_that (http_scanner_connect_instance (&instance, "report-id"),
                   is_null);
      assert_that (new_calls, is_equal_to (1));
      assert_that (build_calls, is_equal_to (fail_at));
      assert_that (free_calls, is_equal_to (1));
    }
}

Ensure (manage_http_scanner, connector_does_not_own_borrowed_instance_or_config)
{
  gvm_scan_cluster_instance_t *instance = gvm_scan_cluster_instance_new ();
  instance->base_url = g_strdup ("https://scanner.test/gateway/");
  instance->scanner_server_certificate = g_strdup ("untrusted metadata");
  gchar *scan_id = g_strdup ("report-id");
  connector = http_scanner_connect_instance (instance, scan_id);
  assert_that (connector, is_non_null);
  assert_that (free_calls, is_equal_to (0));

  /* Release every borrowed string before disposing of the real connector.
   * AddressSanitizer detects double frees if any builder stored these pointers.
   */
  gvm_scan_cluster_instance_free (instance);
  g_free (scan_id);
  g_clear_pointer (&client_cert, g_free);
  g_clear_pointer (&client_key, g_free);
  g_clear_pointer (&ca_cert, g_free);
  http_scanner_connector_free (connector);
  connector = NULL;
  assert_that (free_calls, is_equal_to (1));
}

Ensure (manage_http_scanner, each_report_selects_its_own_persisted_instance)
{
  const char *reports[] = {REPORT_UUID, OTHER_REPORT_UUID, REPORT_UUID};
  const char *urls[] = {"https://first-instance.test/gateway",
                        "https://second-instance.test:9443/other",
                        "https://first-instance.test/gateway"};
  for (size_t i = 0; i < G_N_ELEMENTS (reports); i++)
    {
      connector = http_scanner_connect (SCANNER, reports[i]);
      assert_that (connector, is_non_null);
      assert_that (option (HTTP_SCANNER_BASE_URL),
                   is_equal_to_string (urls[i]));
      assert_that (option (HTTP_SCANNER_SCAN_ID),
                   is_equal_to_string (reports[i]));
      assert_that (option (HTTP_SCANNER_CERT),
                   is_equal_to_string ("scanner-client-cert"));
      assert_that (snapshots_freed, is_equal_to (i + 1));
      http_scanner_connector_free (connector);
      connector = NULL;
    }
  assert_that (report_lookups, is_equal_to (3));
  assert_that (assignment_lookups, is_equal_to (3));
  assert_that (record_lookups, is_equal_to (0));
}

Ensure (manage_http_scanner, cluster_without_report_never_uses_scanner_record)
{
  assert_that (http_scanner_connect (SCANNER, NULL), is_null);
  assert_that (http_scanner_connect (SCANNER, ""), is_null);
  assert_that (report_lookups, is_equal_to (0));
  assert_that (assignment_lookups, is_equal_to (0));
  assert_that (record_lookups, is_equal_to (0));
  assert_that (new_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, missing_or_failed_report_lookup_never_falls_back)
{
  report_missing = TRUE;
  assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
  report_missing = FALSE;
  report_lookup_error = TRUE;
  assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
  assert_that (report_lookups, is_equal_to (2));
  assert_that (assignment_lookups, is_equal_to (0));
  assert_that (record_lookups, is_equal_to (0));
  assert_that (new_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, missing_or_failed_assignment_never_falls_back)
{
  const scan_cluster_sql_result_t failures[] = {SCAN_CLUSTER_SQL_NOT_FOUND,
                                                SCAN_CLUSTER_SQL_CONFLICT,
                                                SCAN_CLUSTER_SQL_ERROR};
  for (size_t i = 0; i < G_N_ELEMENTS (failures); i++)
    {
      assignment_result = failures[i];
      assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
    }
  assert_that (assignment_lookups, is_equal_to (G_N_ELEMENTS (failures)));
  assert_that (record_lookups, is_equal_to (0));
  assert_that (new_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, unusable_assignment_is_freed_without_fallback)
{
  const char *urls[] = {NULL, "http://insecure.test", "invalid"};
  for (size_t i = 0; i < G_N_ELEMENTS (urls); i++)
    {
      assignment_urls[0] = urls[i];
      assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
      assert_that (snapshots_freed, is_equal_to (i + 1));
    }
  assert_that (record_lookups, is_equal_to (0));
  assert_that (new_calls, is_equal_to (0));
}

Ensure (manage_http_scanner, config_or_builder_failure_frees_assignment)
{
  config_ready = FALSE;
  assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
  assert_that (snapshots_freed, is_equal_to (1));
  assert_that (new_calls, is_equal_to (0));

  config_ready = TRUE;
  fail_at = 3;
  assert_that (http_scanner_connect (SCANNER, REPORT_UUID), is_null);
  assert_that (snapshots_freed, is_equal_to (2));
  assert_that (free_calls, is_equal_to (1));
  assert_that (record_lookups, is_equal_to (0));
}

Ensure (manage_http_scanner, existing_scanner_types_keep_record_connections)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_OPENVASD,         SCANNER_TYPE_OPENVASD_SENSOR,
    SCANNER_TYPE_AGENT_CONTROLLER, SCANNER_TYPE_AGENT_CONTROLLER_SENSOR,
    SCANNER_TYPE_CONTAINER_IMAGE,  SCANNER_TYPE_WEB_APPLICATION};
  config_ready = FALSE;
  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      selected_scanner_type = types[i];
      has_relay = i % 2;
      connector = http_scanner_connect (SCANNER, REPORT_UUID);
      assert_that (connector, is_non_null);
      assert_that (option (HTTP_SCANNER_HOST),
                   is_equal_to_string ("direct-scanner.test"));
      assert_that (option (HTTP_SCANNER_PORT), is_equal_to_string ("9390"));
      assert_that (option (HTTP_SCANNER_PROTOCOL),
                   is_equal_to_string ("https"));
      assert_that (option (HTTP_SCANNER_CERT),
                   is_equal_to_string ("direct-cert"));
      assert_that (option (HTTP_SCANNER_KEY),
                   is_equal_to_string ("direct-cert"));
      assert_that (option (HTTP_SCANNER_CA_CERT),
                   is_equal_to_string ("direct-cert"));
      assert_that (option (HTTP_SCANNER_SCAN_ID),
                   is_equal_to_string (REPORT_UUID));
      assert_that (option (HTTP_SCANNER_BASE_URL), is_null);
      http_scanner_connector_free (connector);
      connector = NULL;
    }
  assert_that (record_lookups, is_equal_to (G_N_ELEMENTS (types) * 6));
  assert_that (report_lookups, is_equal_to (0));
  assert_that (assignment_lookups, is_equal_to (0));
}

Ensure (manage_http_scanner,
        report_independent_http_and_unix_scanners_still_work)
{
  selected_scanner_type = SCANNER_TYPE_OPENVASD;
  config_ready = FALSE;
  direct_cert = NULL;
  connector = http_scanner_connect (SCANNER, NULL);
  assert_that (connector, is_non_null);
  assert_that (option (HTTP_SCANNER_PROTOCOL), is_equal_to_string ("http"));
  assert_that (option (HTTP_SCANNER_SCAN_ID), is_null);
  http_scanner_connector_free (connector);
  connector = NULL;

  g_hash_table_remove_all (built_options);
  direct_host = "/run/openvasd.sock";
  connector = http_scanner_connect (SCANNER, NULL);
  assert_that (connector, is_non_null);
  assert_that (option (HTTP_SCANNER_UNIX_SOCKET_PATH),
               is_equal_to_string (direct_host));
  assert_that (option (HTTP_SCANNER_PROTOCOL), is_null);
  assert_that (option (HTTP_SCANNER_SCAN_ID), is_null);
  assert_that (assignment_lookups, is_equal_to (0));
  assert_that (report_lookups, is_equal_to (0));
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
#define ADD(name) add_test_with_context (suite, manage_http_scanner, name)
  ADD (assigned_endpoint_uses_base_url_scanner_credentials_and_report_id);
  ADD (invalid_endpoints_never_allocate_a_connector);
  ADD (missing_context_or_config_never_builds_a_connector);
  ADD (allocation_failure_does_not_build_or_free);
  ADD (builder_failure_frees_partial_connector);
  ADD (connector_does_not_own_borrowed_instance_or_config);
  ADD (each_report_selects_its_own_persisted_instance);
  ADD (cluster_without_report_never_uses_scanner_record);
  ADD (missing_or_failed_report_lookup_never_falls_back);
  ADD (missing_or_failed_assignment_never_falls_back);
  ADD (unusable_assignment_is_freed_without_fallback);
  ADD (config_or_builder_failure_frees_assignment);
  ADD (existing_scanner_types_keep_record_connections);
  ADD (report_independent_http_and_unix_scanners_still_work);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
