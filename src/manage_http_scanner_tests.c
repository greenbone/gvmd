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
                 || opt == HTTP_SCANNER_CA_CERT,
               is_true);
  g_hash_table_replace (built_options, GINT_TO_POINTER (opt), g_strdup (value));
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
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
