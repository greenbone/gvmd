/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Non-SQL Scan Cluster handling code for the GVM management layer.
 */

#if ENABLE_SCAN_CLUSTER
#include "manage_scan_cluster.h"

#include "gvmd_config.h"
#include "manage_credentials.h"

#include <gnutls/x509.h>
#include <gvm/http/httputils.h>
#include <string.h>

#undef G_LOG_DOMAIN
#define G_LOG_DOMAIN "md manage"

/** @brief Configuration group for scan cluster settings. */
#define SCAN_CLUSTER_CONFIG_GROUP "scan_cluster"

/** @brief Owned connection settings; published only as a complete set. */
static gchar *node_manager_base_url, *node_manager_client_cert,
  *node_manager_client_key, *node_manager_ca_cert,
  *scan_cluster_scanner_client_cert, *scan_cluster_scanner_client_key,
  *scan_cluster_scanner_ca_cert;

/** @brief Release the configuration, invalidating all borrowed strings. */
void
cleanup_scan_cluster_config (void)
{
  g_clear_pointer (&node_manager_base_url, g_free);
  g_clear_pointer (&node_manager_client_cert, g_free);
  g_clear_pointer (&node_manager_client_key, g_free);
  g_clear_pointer (&node_manager_ca_cert, g_free);
  g_clear_pointer (&scan_cluster_scanner_client_cert, g_free);
  g_clear_pointer (&scan_cluster_scanner_client_key, g_free);
  g_clear_pointer (&scan_cluster_scanner_ca_cert, g_free);
}

/**
 * @brief Check for a nonempty value without modifying PEM data.
 *
 * @param[in] value String to inspect, or NULL.
 * @return TRUE if value contains a non-whitespace character, FALSE otherwise.
 */
static gboolean
has_content (const gchar *value)
{
  if (value)
    for (; *value; value++)
      if (!g_ascii_isspace (*value))
        return TRUE;
  return FALSE;
}

/**
 * @brief Select a string using the shared environment/config precedence.
 *
 * @param[in] kf Borrowed configuration, or NULL for environment-only lookup.
 * @param[in] key Non-NULL key in the scan_cluster group.
 * @param[out] read_error Optional flag, TRUE on a selected file string's
 *                       decoding/read failure, FALSE otherwise.
 * @return Newly allocated string to free with g_free(), or NULL on absence
 *         or read failure.
 */
static gchar *
scan_cluster_config_string (GKeyFile *kf, const gchar *key,
                            gboolean *read_error)
{
  gchar *upper = g_ascii_strup (key, -1);
  const gchar *prefix =
    g_str_has_prefix (key, "scanner_") ? "GVMD_SCAN_CLUSTER_" : "GVMD_";
  gchar *env = g_strconcat (prefix, upper, NULL);
  gchar *value = gvmd_get_env_or_config_string_full (
    env, kf, SCAN_CLUSTER_CONFIG_GROUP, key, read_error);
  g_free (env);
  g_free (upper);
  return value;
}

/**
 * @brief Load inline PEM or, when absent or empty, its file contents.
 *
 * @param[in] kf Borrowed configuration, or NULL for environment-only lookup.
 * @param[in] key Non-NULL inline PEM key; its file key has a _path suffix.
 * @return Owned nonempty contents to free with g_free(), or NULL on failure.
 */
static gchar *
load_scan_cluster_pem (GKeyFile *kf, const gchar *key)
{
  gboolean read_error;
  gchar *value = scan_cluster_config_string (kf, key, &read_error);

  if (read_error)
    {
      g_warning ("scan_cluster.%s: failed to read PEM configuration value",
                 key);
      return NULL;
    }
  if (!has_content (value))
    {
      gchar *path_key = g_strconcat (key, "_path", NULL);
      gchar *path = scan_cluster_config_string (kf, path_key, &read_error);
      gsize length = 0;
      GError *error = NULL;

      g_clear_pointer (&value, g_free);
      if (read_error)
        g_warning (
          "scan_cluster.%s: failed to read PEM path configuration value",
          path_key);
      else if (!path)
        g_warning ("scan_cluster.%s: missing PEM value and file path", key);
      else if (!has_content (path))
        g_warning ("scan_cluster.%s: empty PEM file path", path_key);
      else if (!g_file_get_contents (path, &value, &length, &error))
        {
          g_warning ("scan_cluster.%s: failed to read PEM file: %s", path_key,
                     error->message);
          g_clear_error (&error);
        }
      else if (memchr (value, '\0', length))
        {
          g_warning ("scan_cluster.%s: PEM file contains NUL bytes", path_key);
          g_clear_pointer (&value, g_free);
        }
      g_free (path);
      g_free (path_key);
      if (!value)
        return NULL;
    }
  if (!has_content (value))
    {
      g_warning ("scan_cluster.%s: empty PEM value", key);
      g_clear_pointer (&value, g_free);
    }
  return value;
}

/**
 * @brief Validate every PEM certificate using existing credential validation.
 *
 * @param[in] pem Non-NULL, NUL-terminated certificate or certificate bundle.
 * @return TRUE for a parseable, currently valid certificate list, FALSE on
 *         invalid data or an initialization/export failure.
 */
static gboolean
valid_scan_cluster_certificates (const gchar *pem)
{
  gnutls_x509_crt_t *certs = NULL;
  unsigned int count = 0;
  gnutls_datum_t data = {(unsigned char *) pem, strlen (pem)};
  gboolean valid = FALSE;

  if (strlen (pem) > G_MAXUINT
      || gnutls_x509_crt_list_import2 (&certs, &count, &data,
                                       GNUTLS_X509_FMT_PEM, 0)
           < 0)
    return FALSE;
  valid = count > 0;
  for (unsigned int i = 0; i < count; i++)
    {
      gnutls_datum_t exported = {0};
      if (valid)
        {
          if (gnutls_x509_crt_export2 (certs[i], GNUTLS_X509_FMT_PEM, &exported)
              < 0)
            valid = FALSE;
          else
            {
              gchar *text =
                g_strndup ((const gchar *) exported.data, exported.size);
              valid = check_certificate_x509 (text) == 0;
              g_free (text);
            }
        }
      gnutls_free (exported.data);
      gnutls_x509_crt_deinit (certs[i]);
    }
  gnutls_free (certs);
  return valid;
}

/**
 * @brief Parse an unencrypted PEM private key without SSH/decryption fallback.
 *
 * @param[in] pem Non-NULL, NUL-terminated private key contents.
 * @return TRUE for a parseable unencrypted PEM key, FALSE on encrypted or
 *         invalid data or an initialization failure.
 */
static gboolean
valid_scan_cluster_key (const gchar *pem)
{
  gnutls_x509_privkey_t key;
  gnutls_datum_t data = {(unsigned char *) pem, strlen (pem)};
  int ret;

  /* Also exclude legacy PEM encryption and empty-password encrypted PKCS#8. */
  if (strlen (pem) > G_MAXUINT || strstr (pem, "ENCRYPTED")
      || strstr (pem, "DEK-Info:") || gnutls_x509_privkey_init (&key) < 0)
    return FALSE;
  ret = gnutls_x509_privkey_import (key, &data, GNUTLS_X509_FMT_PEM);
  gnutls_x509_privkey_deinit (key);
  return ret >= 0;
}

/**
 * @brief Loads the complete Scan Cluster configuration from file or
 * environment.
 *
 * If no base URL is set, other options are ignored and Scan Cluster is
 * disabled.
 *
 * @return 0 for valid configuration or a missing/empty base URL, -1 for an
 *         unreadable/invalid base URL or missing/invalid connection settings.
 */
int
load_scan_cluster_config (void)
{
  GKeyFile *kf = get_gvmd_config ();
  gchar *url, *cert, *key, *ca, *scan_cluster_scanner_cert,
    *scan_cluster_scanner_key, *scan_cluster_scanner_ca;
  gboolean valid, read_error;

  cleanup_scan_cluster_config ();
  url = scan_cluster_config_string (kf, "node_manager_base_url", &read_error);
  if (!read_error && (!url || !*url))
    {
      g_info ("No node manager base URL set, Scan Cluster disabled");
      g_free (url);
      return 0;
    }
  valid = gvm_http_normalize_base_url (url, GVM_HTTP_SCHEME_HTTPS);
  if (!valid)
    g_warning (
      "scan_cluster.node_manager_base_url: unreadable or invalid HTTPS URL");
  cert = load_scan_cluster_pem (kf, "node_manager_client_cert");
  key = load_scan_cluster_pem (kf, "node_manager_client_key");
  ca = load_scan_cluster_pem (kf, "node_manager_ca_cert");
  if (cert && !valid_scan_cluster_certificates (cert))
    {
      g_warning ("scan_cluster.node_manager_client_cert: invalid certificate");
      valid = FALSE;
    }
  if (key && !valid_scan_cluster_key (key))
    {
      g_warning (
        "scan_cluster.node_manager_client_key: invalid or encrypted PEM key");
      valid = FALSE;
    }
  if (ca && !valid_scan_cluster_certificates (ca))
    {
      g_warning ("scan_cluster.node_manager_ca_cert: invalid certificate");
      valid = FALSE;
    }
  scan_cluster_scanner_cert = load_scan_cluster_pem (kf, "scanner_client_cert");
  scan_cluster_scanner_key = load_scan_cluster_pem (kf, "scanner_client_key");
  if (scan_cluster_scanner_cert
      && !valid_scan_cluster_certificates (scan_cluster_scanner_cert))
    {
      g_warning ("scan_cluster.scanner_client_cert: invalid certificate");
      valid = FALSE;
    }
  if (scan_cluster_scanner_key
      && !valid_scan_cluster_key (scan_cluster_scanner_key))
    {
      g_warning (
        "scan_cluster.scanner_client_key: invalid or encrypted PEM key");
      valid = FALSE;
    }
  scan_cluster_scanner_ca = load_scan_cluster_pem (kf, "scanner_ca_cert");
  if (scan_cluster_scanner_ca
      && !valid_scan_cluster_certificates (scan_cluster_scanner_ca))
    {
      g_warning ("scan_cluster.scanner_ca_cert: invalid certificate");
      valid = FALSE;
    }
  if (!valid || !cert || !key || !ca || !scan_cluster_scanner_cert
      || !scan_cluster_scanner_key || !scan_cluster_scanner_ca)
    {
      g_free (url);
      g_free (cert);
      g_free (key);
      g_free (ca);
      g_free (scan_cluster_scanner_cert);
      g_free (scan_cluster_scanner_key);
      g_free (scan_cluster_scanner_ca);
      return -1;
    }
  node_manager_base_url = url;
  node_manager_client_cert = cert;
  node_manager_client_key = key;
  node_manager_ca_cert = ca;
  scan_cluster_scanner_client_cert = scan_cluster_scanner_cert;
  scan_cluster_scanner_client_key = scan_cluster_scanner_key;
  scan_cluster_scanner_ca_cert = scan_cluster_scanner_ca;
  return 0;
}

/**
 * @brief Whether a complete connection configuration is loaded.
 * @return TRUE if all connection settings are available, FALSE otherwise.
 */
gboolean
scan_cluster_config_ready (void)
{
  return node_manager_base_url && node_manager_client_cert
         && node_manager_client_key && node_manager_ca_cert
         && scan_cluster_scanner_client_cert && scan_cluster_scanner_client_key
         && scan_cluster_scanner_ca_cert;
}

/**
 * @brief Get the normalized node manager base URL.
 * @return Borrowed URL, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_base_url (void)
{
  return node_manager_base_url;
}

/**
 * @brief Get the node manager client certificate contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_client_cert (void)
{
  return node_manager_client_cert;
}

/**
 * @brief Get the unencrypted node manager client private key contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_client_key (void)
{
  return node_manager_client_key;
}

/**
 * @brief Get the node manager CA certificate contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_ca_cert (void)
{
  return node_manager_ca_cert;
}

/**
 * @brief Get the scan cluster scanner client certificate contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_client_cert (void)
{
  return scan_cluster_scanner_client_cert;
}

/**
 * @brief Get the unencrypted scan cluster scanner client private key contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_client_key (void)
{
  return scan_cluster_scanner_client_key;
}

/**
 * @brief Get the scan cluster scanner CA certificate contents.
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_ca_cert (void)
{
  return scan_cluster_scanner_ca_cert;
}
#endif /* ENABLE_SCAN_CLUSTER */
