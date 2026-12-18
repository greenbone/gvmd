/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Scan cluster configuration tests using local PEM fixtures.
 */

#include "manage_runtime_flags.h"
#include "manage_scan_cluster.c"

#include <cgreen/cgreen.h>
#include <glib/gstdio.h>
#include <time.h>

Describe (manage_scan_cluster);

/* Inline options precede their paths, with a six-element offset. */
static const gchar *options[] = {"node_manager_base_url",
                                 "node_manager_client_cert",
                                 "node_manager_client_key",
                                 "node_manager_ca_cert",
                                 "scanner_client_cert",
                                 "scanner_client_key",
                                 "scanner_ca_cert",
                                 "node_manager_client_cert_path",
                                 "node_manager_client_key_path",
                                 "node_manager_ca_cert_path",
                                 "scanner_client_cert_path",
                                 "scanner_client_key_path",
                                 "scanner_ca_cert_path"};
static const gchar *environment[] = {
  "GVMD_NODE_MANAGER_BASE_URL",
  "GVMD_NODE_MANAGER_CLIENT_CERT",
  "GVMD_NODE_MANAGER_CLIENT_KEY",
  "GVMD_NODE_MANAGER_CA_CERT",
  "GVMD_SCAN_CLUSTER_SCANNER_CLIENT_CERT",
  "GVMD_SCAN_CLUSTER_SCANNER_CLIENT_KEY",
  "GVMD_SCAN_CLUSTER_SCANNER_CA_CERT",
  "GVMD_NODE_MANAGER_CLIENT_CERT_PATH",
  "GVMD_NODE_MANAGER_CLIENT_KEY_PATH",
  "GVMD_NODE_MANAGER_CA_CERT_PATH",
  "GVMD_SCAN_CLUSTER_SCANNER_CLIENT_CERT_PATH",
  "GVMD_SCAN_CLUSTER_SCANNER_CLIENT_KEY_PATH",
  "GVMD_SCAN_CLUSTER_SCANNER_CA_CERT_PATH",
  "GVMD_ENABLE_SCAN_CLUSTER",
  "GVMD_INSTANCE_READINESS_POLL_INTERVAL",
  "GVMD_INSTANCE_READINESS_TIMEOUT",
  "GVMD_VT_FEED_POLL_INTERVAL",
  "GVMD_VT_FEED_TIMEOUT",
  "GVMD_NODE_MANAGER_CONNECT_TIMEOUT",
  "GVMD_NODE_MANAGER_REQUEST_TIMEOUT",
  "GVMD_NODE_MANAGER_RETRY_WINDOW",
  "GVMD_NODE_MANAGER_RETRY_DELAY"};
static const struct
{
  const char *key, *env;
  int (*get) (void);
  int default_value, minimum;
} timing_cases[] = {
  {"instance_readiness_poll_interval", "GVMD_INSTANCE_READINESS_POLL_INTERVAL",
   get_instance_readiness_poll_interval, 2, 1},
  {"instance_readiness_timeout", "GVMD_INSTANCE_READINESS_TIMEOUT",
   get_instance_readiness_timeout, 300, 1},
  {"vt_feed_poll_interval", "GVMD_VT_FEED_POLL_INTERVAL",
   get_vt_feed_poll_interval, 2, 1},
  {"vt_feed_timeout", "GVMD_VT_FEED_TIMEOUT", get_vt_feed_timeout, 300, 1},
  {"node_manager_connect_timeout", "GVMD_NODE_MANAGER_CONNECT_TIMEOUT",
   get_node_manager_connect_timeout, 10, 1},
  {"node_manager_request_timeout", "GVMD_NODE_MANAGER_REQUEST_TIMEOUT",
   get_node_manager_request_timeout, 60, 1},
  {"node_manager_retry_window", "GVMD_NODE_MANAGER_RETRY_WINDOW",
   get_node_manager_retry_window, 60, 0},
  {"node_manager_retry_delay", "GVMD_NODE_MANAGER_RETRY_DELAY",
   get_node_manager_retry_delay, 5, 0},
};
static gchar *previous_environment[G_N_ELEMENTS (environment)];
static gchar *directory, *config_path, *pem_path;
static gchar *certificate, *private_key;
static gnutls_x509_privkey_t fixture_key;
static guint log_handler, info_count, warning_count;
static GString *messages;

/**
 * @brief Capture configuration diagnostics for level and disclosure checks.
 * @param[in] domain Log domain (unused).
 * @param[in] level Message severity.
 * @param[in] message Message text.
 * @param[in] data Handler data (unused).
 */
static void
capture_log (const gchar *domain, GLogLevelFlags level, const gchar *message,
             gpointer data)
{
  (void) domain;
  (void) data;
  info_count += !!(level & G_LOG_LEVEL_INFO);
  warning_count += !!(level & G_LOG_LEVEL_WARNING);
  g_string_append_printf (messages, "%s\n", message);
}

/**
 * @brief Export a self-signed certificate with relative validity dates.
 * @param[in] activation Seconds from now until activation.
 * @param[in] expiration Seconds from now until expiration.
 * @return Newly allocated PEM; free with g_free().
 */
static gchar *
make_certificate (time_t activation, time_t expiration)
{
  gnutls_x509_crt_t crt;
  gnutls_datum_t pem = {0};
  const unsigned char serial[] = {1};
  time_t now = time (NULL);
  gchar *text;

  assert_that (gnutls_x509_crt_init (&crt), is_equal_to (0));
  assert_that (gnutls_x509_crt_set_version (crt, 3), is_equal_to (0));
  assert_that (gnutls_x509_crt_set_serial (crt, serial, sizeof (serial)),
               is_equal_to (0));
  assert_that (gnutls_x509_crt_set_dn_by_oid (crt, GNUTLS_OID_X520_COMMON_NAME,
                                              0, "node-manager.test", 17),
               is_equal_to (0));
  assert_that (gnutls_x509_crt_set_activation_time (crt, now + activation),
               is_equal_to (0));
  assert_that (gnutls_x509_crt_set_expiration_time (crt, now + expiration),
               is_equal_to (0));
  assert_that (gnutls_x509_crt_set_key (crt, fixture_key), is_equal_to (0));
  assert_that (
    gnutls_x509_crt_sign2 (crt, crt, fixture_key, GNUTLS_DIG_SHA256, 0),
    is_equal_to (0));
  assert_that (gnutls_x509_crt_export2 (crt, GNUTLS_X509_FMT_PEM, &pem),
               is_equal_to (0));
  text = g_strndup ((const gchar *) pem.data, pem.size);
  gnutls_free (pem.data);
  gnutls_x509_crt_deinit (crt);
  return text;
}

/**
 * @brief Set a decoded scan cluster config string.
 * @param[in] option Config key.
 * @param[in] value Decoded value, including literal PEM newlines.
 */
static void
set_option (const gchar *option, const gchar *value)
{
  g_key_file_set_string (get_gvmd_config (), "scan_cluster", option, value);
}

/**
 * @brief Remove a scan cluster config key.
 * @param[in] option Config key.
 */
static void
remove_option (const gchar *option)
{
  g_key_file_remove_key (get_gvmd_config (), "scan_cluster", option, NULL);
}

/** @brief Prepare a complete valid inline configuration. */
static void
set_valid_options (void)
{
  set_option (options[0], "https://node-manager.test");
  set_option (options[1], certificate);
  set_option (options[2], private_key);
  set_option (options[3], certificate);
  set_option (options[4], certificate);
  set_option (options[5], private_key);
  set_option (options[6], certificate);
}

/** @brief Assert that no partial or stale connection settings are exposed. */
static void
assert_unconfigured (void)
{
  assert_that (scan_cluster_config_ready (), is_false);
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    assert_that (timing_cases[i].get (), is_equal_to (0));
  assert_that (get_node_manager_base_url (), is_null);
  assert_that (get_node_manager_client_cert (), is_null);
  assert_that (get_node_manager_client_key (), is_null);
  assert_that (get_node_manager_ca_cert (), is_null);
  assert_that (get_scan_cluster_scanner_client_cert (), is_null);
  assert_that (get_scan_cluster_scanner_client_key (), is_null);
  assert_that (get_scan_cluster_scanner_ca_cert (), is_null);
}

BeforeEach (manage_scan_cluster)
{
  for (guint i = 0; i < G_N_ELEMENTS (environment); i++)
    {
      previous_environment[i] = g_strdup (g_getenv (environment[i]));
      g_unsetenv (environment[i]);
    }
  cleanup_scan_cluster_config ();
  messages = g_string_new (NULL);
  info_count = warning_count = 0;
  log_handler = g_log_set_handler (
    "md manage", G_LOG_LEVEL_WARNING | G_LOG_LEVEL_INFO, capture_log, NULL);
  directory = g_dir_make_tmp ("gvmd-scan-cluster-XXXXXX", NULL);
  assert_that (directory, is_not_null);
  config_path = g_build_filename (directory, "gvmd.conf", NULL);
  pem_path = g_build_filename (directory, "material.pem", NULL);
  assert_that (g_file_set_contents (config_path, "[scan_cluster]\n", -1, NULL),
               is_true);
  assert_that (load_gvmd_config (config_path), is_equal_to (0));
  assert_that (gnutls_global_init (), is_equal_to (0));
  assert_that (gnutls_x509_privkey_init (&fixture_key), is_equal_to (0));
  assert_that (
    gnutls_x509_privkey_generate (fixture_key, GNUTLS_PK_ECDSA, 256, 0),
    is_equal_to (0));
  gnutls_datum_t pem = {0};
  assert_that (
    gnutls_x509_privkey_export2 (fixture_key, GNUTLS_X509_FMT_PEM, &pem),
    is_equal_to (0));
  private_key = g_strndup ((const gchar *) pem.data, pem.size);
  gnutls_free (pem.data);
  certificate = make_certificate (-3600, 86400);
}

AfterEach (manage_scan_cluster)
{
  cleanup_scan_cluster_config ();
  gnutls_x509_privkey_deinit (fixture_key);
  gnutls_global_deinit ();
  g_free (certificate);
  g_free (private_key);
  g_remove (pem_path);
  g_remove (config_path);
  g_rmdir (directory);
  g_free (pem_path);
  g_free (config_path);
  g_free (directory);
  g_log_remove_handler ("md manage", log_handler);
  g_string_free (messages, TRUE);
  for (guint i = 0; i < G_N_ELEMENTS (environment); i++)
    {
      if (previous_environment[i])
        g_setenv (environment[i], previous_environment[i], TRUE);
      else
        g_unsetenv (environment[i]);
      g_clear_pointer (&previous_environment[i], g_free);
    }
}

Ensure (manage_scan_cluster, missing_or_empty_url_skips_remaining_options)
{
  for (guint i = 0; i < 3; i++)
    {
      set_valid_options ();
      remove_option ("node_manager_retry_window");
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (scan_cluster_config_ready (), is_true);
      /* Neither malformed inline PEM nor paths may be inspected. */
      g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[1],
                            "\\q");
      set_option (options[8], "/nonexistent/private-key.pem");
      set_option ("node_manager_retry_window", "invalid and ignored");
      if (i == 0)
        remove_option (options[0]);
      else if (i == 1)
        set_option (options[0], "");
      else
        g_setenv (environment[0], "", TRUE);
      guint warnings_before = warning_count;
      guint infos_before = info_count;
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_unconfigured ();
      assert_that (warning_count, is_equal_to (warnings_before));
      assert_that (info_count, is_equal_to (infos_before + 1));
    }
}

Ensure (manage_scan_cluster, inline_file_strings_and_environment_are_equivalent)
{
  set_valid_options ();
  gsize length;
  gchar *encoded = g_key_file_to_data (get_gvmd_config (), &length, NULL);
  assert_that (strstr (encoded, "\\n"), is_not_null);
  assert_that (g_file_set_contents (config_path, encoded, length, NULL),
               is_true);
  g_free (encoded);
  assert_that (load_gvmd_config (config_path), is_equal_to (0));
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_node_manager_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_node_manager_client_key (),
               is_equal_to_string (private_key));
  assert_that (get_node_manager_ca_cert (), is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_ca_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_key (),
               is_equal_to_string (private_key));

  /* No parsed file at all: use only literal multiline environment values. */
  assert_that (load_gvmd_config (pem_path), is_equal_to (-1));
  g_setenv (environment[0], "https://env.test/", TRUE);
  g_setenv (environment[1], certificate, TRUE);
  g_setenv (environment[2], private_key, TRUE);
  g_setenv (environment[3], certificate, TRUE);
  g_setenv (environment[4], certificate, TRUE);
  g_setenv (environment[5], private_key, TRUE);
  g_setenv (environment[6], certificate, TRUE);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_node_manager_base_url (),
               is_equal_to_string ("https://env.test"));
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    {
      assert_that (timing_cases[i].get (),
                   is_equal_to (timing_cases[i].default_value));
      g_setenv (timing_cases[i].env, "31", TRUE);
    }
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    assert_that (timing_cases[i].get (), is_equal_to (31));
  assert_that (get_node_manager_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_node_manager_client_key (),
               is_equal_to_string (private_key));
  assert_that (get_node_manager_ca_cert (), is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_ca_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_key (),
               is_equal_to_string (private_key));
}

Ensure (manage_scan_cluster, environment_overrides_each_matching_inline_key)
{
  set_valid_options ();
  for (guint i = 0; i < 7; i++)
    {
      g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[i],
                            "\\q");
      g_setenv (environment[i],
                i == 0               ? "https://env.test"
                : (i == 2 || i == 5) ? private_key
                                     : certificate,
                TRUE);
    }
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (warning_count, is_equal_to (0));
  assert_that (get_node_manager_base_url (),
               is_equal_to_string ("https://env.test"));
}

Ensure (manage_scan_cluster, files_load_pem_contents_and_environment_paths_win)
{
  for (guint i = 1; i <= 6; i++)
    {
      const gchar *material = (i == 2 || i == 5) ? private_key : certificate;
      set_valid_options ();
      remove_option (options[i]);
      assert_that (g_file_set_contents (pem_path, material, -1, NULL), is_true);
      set_option (options[i + 6], pem_path);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      set_option (options[i + 6], "/nonexistent/material.pem");
      g_setenv (environment[i + 6], pem_path, TRUE);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (get_node_manager_client_cert (),
                   is_equal_to_string (certificate));
      assert_that (get_node_manager_client_key (),
                   is_equal_to_string (private_key));
      assert_that (get_node_manager_ca_cert (),
                   is_equal_to_string (certificate));
      assert_that (get_scan_cluster_scanner_ca_cert (),
                   is_equal_to_string (certificate));
      assert_that (get_scan_cluster_scanner_client_cert (),
                   is_equal_to_string (certificate));
      assert_that (get_scan_cluster_scanner_client_key (),
                   is_equal_to_string (private_key));
      set_option (options[i + 6], pem_path);
      g_setenv (environment[i + 6], "/nonexistent/override.pem", TRUE);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
      g_unsetenv (environment[i + 6]);
    }
}

Ensure (manage_scan_cluster,
        complete_file_configuration_supports_env_only_paths)
{
  gchar *key_path = g_build_filename (directory, "key.pem", NULL);
  assert_that (g_file_set_contents (pem_path, certificate, -1, NULL), is_true);
  assert_that (g_file_set_contents (key_path, private_key, -1, NULL), is_true);
  set_option (options[0], "https://node-manager.test");
  for (guint i = 1; i <= 6; i++)
    set_option (options[i + 6], (i == 2 || i == 5) ? key_path : pem_path);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_node_manager_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_node_manager_client_key (),
               is_equal_to_string (private_key));
  assert_that (get_node_manager_ca_cert (), is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_ca_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_key (),
               is_equal_to_string (private_key));
  g_setenv (environment[0], "https://env.test", TRUE);
  for (guint i = 7; i < 13; i++)
    g_setenv (environment[i], (i == 8 || i == 11) ? key_path : pem_path, TRUE);
  assert_that (load_gvmd_config ("/nonexistent/gvmd.conf"), is_equal_to (-1));
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_node_manager_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_node_manager_client_key (),
               is_equal_to_string (private_key));
  assert_that (get_node_manager_ca_cert (), is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_ca_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_cert (),
               is_equal_to_string (certificate));
  assert_that (get_scan_cluster_scanner_client_key (),
               is_equal_to_string (private_key));
  g_remove (key_path);
  g_free (key_path);
}

Ensure (manage_scan_cluster, inline_values_ignore_even_malformed_paths)
{
  set_valid_options ();
  for (guint i = 7; i < 13; i++)
    g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[i],
                          "\\q");
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  for (guint i = 7; i < 13; i++)
    g_setenv (environment[i], "/nonexistent/material.pem", TRUE);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (warning_count, is_equal_to (0));
}

Ensure (manage_scan_cluster, empty_inline_values_fall_back_to_paths)
{
  const gchar *empty[] = {"", " \t\r\n"};
  for (guint i = 1; i <= 6; i++)
    {
      const gchar *material = (i == 2 || i == 5) ? private_key : certificate;
      assert_that (g_file_set_contents (pem_path, material, -1, NULL), is_true);
      for (guint j = 0; j < G_N_ELEMENTS (empty); j++)
        {
          set_valid_options ();
          set_option (options[i + 6], pem_path);
          set_option (options[i], empty[j]);
          assert_that (load_scan_cluster_config (), is_equal_to (0));
          set_option (options[i], "invalid-inline-PEM");
          g_setenv (environment[i], empty[j], TRUE);
          assert_that (load_scan_cluster_config (), is_equal_to (0));
          g_unsetenv (environment[i]);
        }
    }
  assert_that (warning_count, is_equal_to (0));
}

Ensure (manage_scan_cluster, selected_inline_errors_never_fall_back_to_paths)
{
  const gchar *bad[] = {"private-material-must-not-appear"};
  for (guint i = 1; i <= 6; i++)
    {
      const gchar *material = (i == 2 || i == 5) ? private_key : certificate;
      assert_that (g_file_set_contents (pem_path, material, -1, NULL), is_true);
      for (guint j = 0; j < G_N_ELEMENTS (bad); j++)
        {
          set_valid_options ();
          set_option (options[i + 6], pem_path);
          g_setenv (environment[i], bad[j], TRUE);
          assert_that (load_scan_cluster_config (), is_equal_to (-1));
          assert_unconfigured ();
        }
      g_unsetenv (environment[i]);
      set_valid_options ();
      set_option (options[i + 6], pem_path);
      g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[i],
                            "\\q");
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
    }
  assert_that (strstr (messages->str, "private-material-must-not-appear"),
               is_null);
  assert_that (strstr (messages->str, "-----BEGIN"), is_null);
}

Ensure (manage_scan_cluster, rejects_missing_empty_unreadable_and_nul_files)
{
  const gchar nul_data[] = "PEM\0trailing data";
  for (guint i = 1; i <= 6; i++)
    {
      set_valid_options ();
      remove_option (options[i]);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
      set_option (options[i + 6], pem_path);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_that (g_file_set_contents (pem_path, "", 0, NULL), is_true);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_that (
        g_file_set_contents (pem_path, nul_data, sizeof (nul_data), NULL),
        is_true);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      g_setenv (environment[i + 6], "", TRUE);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      g_unsetenv (environment[i + 6]);
      g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[i + 6],
                            "\\q");
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
      g_remove (pem_path);
    }
}

Ensure (manage_scan_cluster, normalizes_https_urls_using_shared_helper)
{
  const gchar *inputs[] = {
    "https://example.test///",
    " \t\r\nhttps://example.test/proxy/../p%20ath/// \t\n",
    "https://[::1]:8443/prefix/"};
  const gchar *expected[] = {"https://example.test",
                             "https://example.test/proxy/../p%20ath",
                             "https://[::1]:8443/prefix"};
  set_valid_options ();
  for (guint i = 0; i < G_N_ELEMENTS (inputs); i++)
    {
      set_option (options[0], inputs[i]);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (get_node_manager_base_url (),
                   is_equal_to_string (expected[i]));
    }
}

Ensure (manage_scan_cluster, invalid_urls_fail_and_clear_previous_settings)
{
  const gchar *bad[] = {"http://example.test",
                        "example.test",
                        "https://",
                        " \t\n",
                        "https://user:password@example.test",
                        "https://@example.test",
                        "https://example.test?",
                        "https://example.test#",
                        "https://example.test:0",
                        "https://example.test:65536",
                        "https://example.test:",
                        "https://example.test/a b"};
  for (guint i = 0; i < G_N_ELEMENTS (bad); i++)
    {
      set_valid_options ();
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      set_option (options[0], bad[i]);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
    }
  g_key_file_set_value (get_gvmd_config (), "scan_cluster", options[0], "\\q");
  assert_that (load_scan_cluster_config (), is_equal_to (-1));
  assert_unconfigured ();
  assert_that (strstr (messages->str, "password"), is_null);
}

Ensure (manage_scan_cluster, validates_dates_of_each_certificate_in_bundles)
{
  gchar *expired = make_certificate (-7200, -3600);
  gchar *future = make_certificate (3600, 86400);
  gchar *bundle = g_strconcat (certificate, certificate, NULL);
  set_valid_options ();
  set_option (options[1], bundle);
  set_option (options[3], bundle);
  set_option (options[4], bundle);
  set_option (options[6], bundle);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  const gchar *invalid[] = {expired, future, "not a certificate"};
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    for (guint j = 1; j <= 6; j++)
      {
        if (j == 2 || j == 5)
          continue;
        gchar *mixed = g_strconcat (certificate, invalid[i], NULL);
        set_valid_options ();
        set_option (options[j], invalid[i]);
        assert_that (load_scan_cluster_config (), is_equal_to (-1));
        assert_unconfigured ();
        if (i < 2)
          {
            set_option (options[j], mixed);
            assert_that (load_scan_cluster_config (), is_equal_to (-1));
            assert_unconfigured ();
          }
        g_free (mixed);
      }
  g_free (bundle);
  g_free (expired);
  g_free (future);
}

Ensure (manage_scan_cluster, accepts_plain_pkcs8_and_rejects_encrypted_keys)
{
  const gchar *passwords[] = {NULL, "test-password", ""};
  for (guint i = 0; i < G_N_ELEMENTS (passwords); i++)
    {
      gnutls_datum_t pem = {0};
      assert_that (gnutls_x509_privkey_export2_pkcs8 (
                     fixture_key, GNUTLS_X509_FMT_PEM, passwords[i],
                     i == 0 ? GNUTLS_PKCS_PLAIN : GNUTLS_PKCS_PBES2_AES_256,
                     &pem),
                   is_equal_to (0));
      gchar *text = g_strndup ((const gchar *) pem.data, pem.size);
      for (guint j = 2; j <= 5; j += 3)
        {
          set_valid_options ();
          set_option (options[j], text);
          assert_that (load_scan_cluster_config (),
                       is_equal_to (i == 0 ? 0 : -1));
          if (i)
            assert_unconfigured ();
        }
      g_free (text);
      gnutls_free (pem.data);
    }
  set_option (options[2],
              "-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid\n-----END OPENSSH "
              "PRIVATE KEY-----");
  assert_that (load_scan_cluster_config (), is_equal_to (-1));
  assert_unconfigured ();
  assert_that (strstr (messages->str, "test-password"), is_null);
  assert_that (strstr (messages->str, "-----BEGIN"), is_null);
}

Ensure (manage_scan_cluster, rejects_legacy_encrypted_pem)
{
  /* Test-only EC key encrypted with "test-password" using legacy PEM headers.
   */
  const gchar *encrypted =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "Proc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-256-CBC,F7EB35D8F13E5A2E7FF04D7BF4FF4E5B\n\n"
    "0cAdTdUDjrGFmiek3iK/chX+0bESDPmb4NhkRqWyuKfVq+mxyvZn5zKW7M/0EbtY\n"
    "Cmd12R53JEHJl8AnrbmU42Cr4+lomqdJ2szF+/JTa7FKI0HHZbZuhunnMBfNeY4/\n"
    "R/DruPq1OsbnvMQXs7TcZBn1NaTbvcqhvTQ6Hc25WpM=\n"
    "-----END EC PRIVATE KEY-----\n";
  gnutls_x509_privkey_t key;
  gnutls_datum_t data = {(unsigned char *) encrypted, strlen (encrypted)};
  assert_that (gnutls_x509_privkey_init (&key), is_equal_to (0));
  assert_that (gnutls_x509_privkey_import_openssl (key, &data, "test-password"),
               is_equal_to (0));
  gnutls_x509_privkey_deinit (key);
  for (guint i = 2; i <= 5; i += 3)
    {
      set_valid_options ();
      set_option (options[i], encrypted);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
    }
}

Ensure (manage_scan_cluster, key_pairing_is_left_to_connection_setup)
{
  gnutls_x509_privkey_t other_key;
  gnutls_datum_t pem = {0};
  assert_that (gnutls_x509_privkey_init (&other_key), is_equal_to (0));
  assert_that (
    gnutls_x509_privkey_generate (other_key, GNUTLS_PK_ECDSA, 256, 0),
    is_equal_to (0));
  assert_that (
    gnutls_x509_privkey_export2 (other_key, GNUTLS_X509_FMT_PEM, &pem),
    is_equal_to (0));
  gchar *text = g_strndup ((const gchar *) pem.data, pem.size);
  set_valid_options ();
  set_option (options[2], text);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (scan_cluster_config_ready (), is_true);
  set_valid_options ();
  set_option (options[5], text);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_scan_cluster_scanner_client_key (),
               is_equal_to_string (text));
  assert_that (get_node_manager_client_key (),
               is_equal_to_string (private_key));
  g_free (text);
  gnutls_free (pem.data);
  gnutls_x509_privkey_deinit (other_key);
}

Ensure (manage_scan_cluster, failed_configuration_preserves_enabled_feature)
{
  g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", "true", TRUE);
  assert_that (runtime_flags_init (), is_equal_to (0));
  assert_that (feature_enabled (FEATURE_ID_SCAN_CLUSTER), is_true);
  set_valid_options ();
  set_option (options[1], "invalid certificate");
  assert_that (load_scan_cluster_config (), is_equal_to (-1));
  assert_unconfigured ();
  assert_that (feature_enabled (FEATURE_ID_SCAN_CLUSTER), is_true);
  remove_option (options[0]);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_unconfigured ();
  assert_that (feature_enabled (FEATURE_ID_SCAN_CLUSTER), is_true);
}

Ensure (manage_scan_cluster, snapshots_are_owned_and_cleanup_is_idempotent)
{
  cleanup_scan_cluster_config ();
  cleanup_scan_cluster_config ();
  assert_unconfigured ();
  set_valid_options ();
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  set_option (options[0], "https://replacement.test/");
  g_setenv (environment[1], "pending invalid certificate", TRUE);
  assert_that (get_node_manager_base_url (),
               is_equal_to_string ("https://node-manager.test"));
  assert_that (get_node_manager_client_cert (),
               is_equal_to_string (certificate));
  g_unsetenv (environment[1]);
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  assert_that (get_node_manager_base_url (),
               is_equal_to_string ("https://replacement.test"));
  cleanup_scan_cluster_config ();
  cleanup_scan_cluster_config ();
  assert_unconfigured ();
}

Ensure (manage_scan_cluster, timing_defaults_and_selected_overrides_are_atomic)
{
  set_valid_options ();
  assert_that (load_scan_cluster_config (), is_equal_to (0));
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    assert_that (timing_cases[i].get (),
                 is_equal_to (timing_cases[i].default_value));
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    {
      set_option (timing_cases[i].key, " 17 ");
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (timing_cases[i].get (), is_equal_to (17));
      g_setenv (timing_cases[i].env, "19", TRUE);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (timing_cases[i].get (), is_equal_to (19));
      /* Settings remain a startup snapshot until the next successful load. */
      g_setenv (timing_cases[i].env, "23", TRUE);
      assert_that (timing_cases[i].get (), is_equal_to (19));
      g_unsetenv (timing_cases[i].env);
      gchar *minimum = g_strdup_printf ("%d", timing_cases[i].minimum);
      set_option (timing_cases[i].key, minimum);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (timing_cases[i].get (),
                   is_equal_to (timing_cases[i].minimum));
      g_free (minimum);
      remove_option (timing_cases[i].key);
    }
  cleanup_scan_cluster_config ();
  assert_unconfigured ();
}

Ensure (manage_scan_cluster, invalid_selected_timings_do_not_fall_back)
{
  const char *bad[] = {
    "", " ", "-1", "+5", "1.5", "2x", "999999999999999999999"};
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    for (guint j = 0; j < G_N_ELEMENTS (bad); j++)
      for (int env = 0; env <= 1; env++)
        {
          set_valid_options ();
          set_option (timing_cases[i].key, "15");
          assert_that (load_scan_cluster_config (), is_equal_to (0));
          if (env)
            g_setenv (timing_cases[i].env, bad[j], TRUE);
          else
            set_option (timing_cases[i].key, bad[j]);
          assert_that (load_scan_cluster_config (), is_equal_to (-1));
          assert_unconfigured ();
          assert_that (messages->str, contains_string (timing_cases[i].key));
          g_unsetenv (timing_cases[i].env);
          remove_option (timing_cases[i].key);
        }
  set_valid_options ();
  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    {
      set_option (timing_cases[i].key, "0");
      assert_that (load_scan_cluster_config (),
                   is_equal_to (timing_cases[i].minimum ? -1 : 0));
      remove_option (timing_cases[i].key);
    }
}

Ensure (manage_scan_cluster, timing_limits_and_decoding_errors_are_rejected)
{
  set_valid_options ();

  for (guint i = 0; i < G_N_ELEMENTS (timing_cases); i++)
    {
      gint64 maximum =
        g_str_has_suffix (timing_cases[i].key, "_timeout")
            && g_str_has_prefix (timing_cases[i].key, "node_manager_")
          ? MIN (G_MAXINT, LONG_MAX / 1000)
          : G_MAXINT;
      gchar *limit = g_strdup_printf ("%" G_GINT64_FORMAT, maximum);
      set_option (timing_cases[i].key, limit);
      assert_that (load_scan_cluster_config (), is_equal_to (0));
      assert_that (timing_cases[i].get (), is_equal_to (maximum));
      g_free (limit);

      gchar *overflow = g_strdup_printf ("%" G_GINT64_FORMAT, maximum + 1);
      g_setenv (timing_cases[i].env, overflow, TRUE);
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
      g_free (overflow);
      g_unsetenv (timing_cases[i].env);

      g_key_file_set_value (get_gvmd_config (), "scan_cluster",
                            timing_cases[i].key, "\\q");
      assert_that (load_scan_cluster_config (), is_equal_to (-1));
      assert_unconfigured ();
      remove_option (timing_cases[i].key);
    }
}

/**
 * @brief Run the scan cluster configuration suite.
 * @return Cgreen test-suite status, zero on success.
 */
int
main (void)
{
  TestSuite *suite = create_test_suite ();
  TestReporter *reporter = create_text_reporter ();
  int ret;

  add_test_with_context (suite, manage_scan_cluster,
                         missing_or_empty_url_skips_remaining_options);
  add_test_with_context (suite, manage_scan_cluster,
                         inline_file_strings_and_environment_are_equivalent);
  add_test_with_context (suite, manage_scan_cluster,
                         environment_overrides_each_matching_inline_key);
  add_test_with_context (suite, manage_scan_cluster,
                         files_load_pem_contents_and_environment_paths_win);
  add_test_with_context (suite, manage_scan_cluster,
                         complete_file_configuration_supports_env_only_paths);
  add_test_with_context (suite, manage_scan_cluster,
                         inline_values_ignore_even_malformed_paths);
  add_test_with_context (suite, manage_scan_cluster,
                         empty_inline_values_fall_back_to_paths);
  add_test_with_context (suite, manage_scan_cluster,
                         selected_inline_errors_never_fall_back_to_paths);
  add_test_with_context (suite, manage_scan_cluster,
                         rejects_missing_empty_unreadable_and_nul_files);
  add_test_with_context (suite, manage_scan_cluster,
                         normalizes_https_urls_using_shared_helper);
  add_test_with_context (suite, manage_scan_cluster,
                         invalid_urls_fail_and_clear_previous_settings);
  add_test_with_context (suite, manage_scan_cluster,
                         validates_dates_of_each_certificate_in_bundles);
  add_test_with_context (suite, manage_scan_cluster,
                         accepts_plain_pkcs8_and_rejects_encrypted_keys);
  add_test_with_context (suite, manage_scan_cluster,
                         rejects_legacy_encrypted_pem);
  add_test_with_context (suite, manage_scan_cluster,
                         key_pairing_is_left_to_connection_setup);
  add_test_with_context (suite, manage_scan_cluster,
                         failed_configuration_preserves_enabled_feature);
  add_test_with_context (suite, manage_scan_cluster,
                         snapshots_are_owned_and_cleanup_is_idempotent);
  add_test_with_context (suite, manage_scan_cluster,
                         timing_defaults_and_selected_overrides_are_atomic);
  add_test_with_context (suite, manage_scan_cluster,
                         invalid_selected_timings_do_not_fall_back);
  add_test_with_context (suite, manage_scan_cluster,
                         timing_limits_and_decoding_errors_are_rejected);
  ret = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return ret;
}
