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
#include "utils.h"

#include <errno.h>
#include <gnutls/x509.h>
#include <gvm/http/httputils.h>
#include <limits.h>
#include <string.h>

#undef G_LOG_DOMAIN
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Configuration group for scan cluster settings.
 */
#define SCAN_CLUSTER_CONFIG_GROUP "scan_cluster"

/**
 * @brief Owned connection settings; published only as a complete set.
 */
static gchar *node_manager_base_url, *node_manager_client_cert,
  *node_manager_client_key, *node_manager_ca_cert,
  *scan_cluster_scanner_client_cert, *scan_cluster_scanner_client_key,
  *scan_cluster_scanner_ca_cert;

enum
{
  SCAN_CLUSTER_TIMING_INSTANCE_READINESS_POLL_INTERVAL,
  SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT,
  SCAN_CLUSTER_TIMING_VT_FEED_POLL_INTERVAL,
  SCAN_CLUSTER_TIMING_VT_FEED_TIMEOUT,
  SCAN_CLUSTER_TIMING_NODE_MANAGER_CONNECT_TIMEOUT,
  SCAN_CLUSTER_TIMING_NODE_MANAGER_REQUEST_TIMEOUT,
  SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW,
  SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_DELAY,
};

/**
 * @brief Validated timing settings in seconds, published with credentials.
 *
 * All values must fit an int (G_MAXINT). Connection and request timeout seconds
 * are additionally capped at LONG_MAX / 1000 so conversion to libcurl's long
 * millisecond values cannot overflow. Retry/readiness arithmetic uses gint64
 * microseconds, which can represent every accepted duration.
 */
static struct
{
  const char *key;
  int default_value, minimum;
  gint64 maximum;
  int value;
} scan_cluster_timings[] = {
  [SCAN_CLUSTER_TIMING_INSTANCE_READINESS_POLL_INTERVAL] =
    {"instance_readiness_poll_interval", 2, 1, G_MAXINT, 0},
  [SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT] =
    {"instance_readiness_timeout", 300, 1, G_MAXINT, 0},
  [SCAN_CLUSTER_TIMING_VT_FEED_POLL_INTERVAL] = {"vt_feed_poll_interval", 2, 1,
                                                 G_MAXINT, 0},
  [SCAN_CLUSTER_TIMING_VT_FEED_TIMEOUT] = {"vt_feed_timeout", 300, 1, G_MAXINT,
                                           0},
  [SCAN_CLUSTER_TIMING_NODE_MANAGER_CONNECT_TIMEOUT] =
    {"node_manager_connect_timeout", 10, 1, MIN (G_MAXINT, LONG_MAX / 1000), 0},
  [SCAN_CLUSTER_TIMING_NODE_MANAGER_REQUEST_TIMEOUT] =
    {"node_manager_request_timeout", 60, 1, MIN (G_MAXINT, LONG_MAX / 1000), 0},
  [SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW] =
    {"node_manager_retry_window", 60, 0, G_MAXINT, 0},
  [SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_DELAY] = {"node_manager_retry_delay",
                                                    5, 0, G_MAXINT, 0},
};

/**
 * @brief Release the configuration, invalidating all borrowed strings.
 */
void
cleanup_scan_cluster_config (void)
{
  for (guint i = 0; i < G_N_ELEMENTS (scan_cluster_timings); i++)
    scan_cluster_timings[i].value = 0;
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
 * @param[in]  value  String to inspect, or NULL.
 *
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
 * @param[in]  kf          Borrowed configuration, or NULL for environment-only
 *                         lookup.
 * @param[in]  key         Non-NULL key in the scan_cluster group.
 * @param[out] read_error  Optional flag, TRUE on a selected file string's
 *                         decoding/read failure, FALSE otherwise.
 *
 * @return Newly allocated string to free with g_free(), or NULL on absence or
 *         read failure.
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
 * @brief Read one decimal timing option, defaulting only when absent.
 *
 * @param[in]  kf     Loaded configuration, or NULL for environment-only input.
 * @param[in]  index  Timing descriptor index.
 * @param[out] value  Validated seconds, unchanged on failure.
 *
 * @return TRUE on success, FALSE for an invalid selected value.
 */
static gboolean
load_scan_cluster_timing (GKeyFile *kf, guint index, int *value)
{
  gboolean read_error;
  gchar *text = scan_cluster_config_string (kf, scan_cluster_timings[index].key,
                                            &read_error);
  if (!text && !read_error)
    {
      *value = scan_cluster_timings[index].default_value;
      return TRUE;
    }
  gboolean valid = !read_error && text && *g_strstrip (text);
  if (valid)
    for (const gchar *c = text; *c; c++)
      if (!g_ascii_isdigit (*c))
        {
          valid = FALSE;
          break;
        }
  if (valid)
    {
      errno = 0;
      gint64 parsed = g_ascii_strtoll (text, NULL, 10);
      valid = errno != ERANGE && parsed >= scan_cluster_timings[index].minimum
              && parsed <= scan_cluster_timings[index].maximum;
      if (valid)
        *value = (int) parsed;
    }
  if (!valid)
    g_warning ("scan_cluster.%s: invalid timing option",
               scan_cluster_timings[index].key);
  g_free (text);
  return valid;
}

/**
 * @brief Load inline PEM or, when absent or empty, its file contents.
 *
 * @param[in]  kf   Borrowed configuration, or NULL for environment-only lookup.
 * @param[in]  key  Non-NULL inline PEM key; its file key has a _path suffix.
 *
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
 * @param[in]  pem  Non-NULL, NUL-terminated certificate or certificate bundle.
 *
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
 * @param[in]  pem  Non-NULL, NUL-terminated private key contents.
 *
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
  int timings[G_N_ELEMENTS (scan_cluster_timings)];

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
  for (guint i = 0; i < G_N_ELEMENTS (scan_cluster_timings); i++)
    if (!load_scan_cluster_timing (kf, i, &timings[i]))
      valid = FALSE;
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
  for (guint i = 0; i < G_N_ELEMENTS (scan_cluster_timings); i++)
    scan_cluster_timings[i].value = timings[i];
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
 *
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
 *
 * @return Borrowed URL, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_base_url (void)
{
  return node_manager_base_url;
}

/**
 * @brief Get the node manager client certificate contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_client_cert (void)
{
  return node_manager_client_cert;
}

/**
 * @brief Get the unencrypted node manager client private key contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_client_key (void)
{
  return node_manager_client_key;
}

/**
 * @brief Get the node manager CA certificate contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_node_manager_ca_cert (void)
{
  return node_manager_ca_cert;
}

/**
 * @brief Get the scan cluster scanner client certificate contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_client_cert (void)
{
  return scan_cluster_scanner_client_cert;
}

/**
 * @brief Get the unencrypted scan cluster scanner client private key contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_client_key (void)
{
  return scan_cluster_scanner_client_key;
}

/**
 * @brief Get the scan cluster scanner CA certificate contents.
 *
 * @return Borrowed PEM, or NULL if unconfigured. Valid until load or cleanup.
 */
const gchar *
get_scan_cluster_scanner_ca_cert (void)
{
  return scan_cluster_scanner_ca_cert;
}
/**
 * @brief Get instance readiness poll interval in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_instance_readiness_poll_interval (void)
{
  return scan_cluster_timings
    [SCAN_CLUSTER_TIMING_INSTANCE_READINESS_POLL_INTERVAL]
      .value;
}

/**
 * @brief Get instance readiness timeout in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_instance_readiness_timeout (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT]
    .value;
}

/**
 * @brief Get VT feed poll interval in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_vt_feed_poll_interval (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_VT_FEED_POLL_INTERVAL].value;
}

/**
 * @brief Get VT feed readiness timeout in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_vt_feed_timeout (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_VT_FEED_TIMEOUT].value;
}

/**
 * @brief Get node manager connect timeout in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_node_manager_connect_timeout (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_CONNECT_TIMEOUT]
    .value;
}

/**
 * @brief Get node manager request timeout in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_node_manager_request_timeout (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_REQUEST_TIMEOUT]
    .value;
}

/**
 * @brief Get node manager retry window in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_node_manager_retry_window (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW]
    .value;
}

/**
 * @brief Get node manager retry delay in seconds.
 *
 * @return Validated seconds, or 0 when configuration is unavailable.
 */
int
get_node_manager_retry_delay (void)
{
  return scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_DELAY]
    .value;
}

/**
 * @brief Node-manager operation; creation alone retries request-in-progress.
 */
typedef enum
{
  SCAN_CLUSTER_REQUEST_CREATE =
    0,                          /**< Create with the saved idempotency key. */
  SCAN_CLUSTER_REQUEST_GET = 1, /**< Poll the assigned instance. */
  SCAN_CLUSTER_REQUEST_CANCEL = 2, /**< Request instance cancellation. */
} scan_cluster_request_type_t;

/**
 * @brief Recognize cancellation acceptance independently of response-body
 * parsing.
 */
static gboolean
scan_cluster_cancellation_accepted (
  const gvm_scan_node_manager_response_t *response)
{
  return response && response->http_status >= 200 && response->http_status < 300
         && response->error != GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED;
}

/**
 * @brief Whether an API error is eligible for a process-local retry.
 *
 * Retry transport failures (including timeouts and TLS errors), HTTP
 * 429/500/503 through their library error codes, and HTTP 502/504 even when
 * classified as INTERNAL_ERROR. HTTP 409 / REQUEST_IN_PROGRESS is retryable
 * only for creation, using the same idempotency key and equivalent body. Other
 * API errors are final; do not retry arbitrary INTERNAL_ERROR results.
 *
 * @param[in]  response  Node-manager response.
 * @param[in]  request   Request kind; only creation retries
 *                       request-in-progress.
 *
 * @return TRUE for the agreed transient errors, FALSE otherwise.
 */
static gboolean
scan_cluster_request_retryable (
  const gvm_scan_node_manager_response_t *response,
  scan_cluster_request_type_t request)
{
  if (response->http_status == 502 || response->http_status == 504)
    return TRUE;
  switch (response->error)
    {
    case GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED:
    case GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS:
    case GVM_SCAN_NODE_MANAGER_SERVER_ERROR:
    case GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE:
      return TRUE;
    case GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS:
      return request == SCAN_CLUSTER_REQUEST_CREATE;
    default:
      return FALSE;
    }
}

/**
 * @brief Wait interruptibly, checking lifecycle and a hard readiness deadline.
 *
 * @param[in]  until              Monotonic end of the requested delay, in
 *                                microseconds.
 * @param[in]  deadline           Hard monotonic deadline, or zero when absent.
 * @param[in]  lifecycle_check    Caller lifecycle/ownership check.
 * @param[in]  lifecycle_context  Borrowed lifecycle check context.
 *
 * @return Request-control result; COMPLETE means the delay elapsed.
 */
static scan_cluster_request_result_t
scan_cluster_request_wait (gint64 until, gint64 deadline,
                           scan_cluster_request_check_t lifecycle_check,
                           gpointer lifecycle_context)
{
  for (;;)
    {
      if (!lifecycle_check (lifecycle_context))
        return SCAN_CLUSTER_REQUEST_ABORTED;
      gint64 now = g_get_monotonic_time ();
      if (deadline && now >= deadline)
        return SCAN_CLUSTER_REQUEST_DEADLINE;
      if (now >= until)
        return SCAN_CLUSTER_REQUEST_COMPLETE;
      gint64 duration = MIN (until - now, G_TIME_SPAN_SECOND);
      if (deadline)
        duration = MIN (duration, deadline - now);
      if (gvm_usleep ((unsigned int) duration))
        {
          g_warning (
            "%s: failed to sleep during node-manager retry or readiness wait",
            __func__);
          return SCAN_CLUSTER_REQUEST_ERROR;
        }
    }
}

/**
 * @brief Send a bounded node-manager request with process-local retries.
 *
 * Use the startup connection/scanner credentials and the same creation key/body
 * on every attempt. Lifecycle checks run before/after requests and at least
 * once per second while waiting. The retry window is a minimum scheduling
 * window; an already scheduled retry honors its entire delay and request
 * budget. A hard readiness deadline takes precedence. No persistence or
 * scan-status writes occur.
 *
 * @param[in]  request            CREATE, GET, or CANCEL.
 * @param[in]  id                 Creation idempotency key, or the assigned
 *                                instance ID for GET/CANCEL.
 * @param[in]  deadline           Absolute monotonic readiness deadline in
 *                                microseconds, or 0.
 * @param[in]  lifecycle_check    Lifecycle/ownership check; FALSE cancels
 *                                further work.
 * @param[in]  lifecycle_context  Borrowed check context.
 * @param[out] response           Owned last response, possibly NULL on any
 *                                result. Inspect/free it on every outcome:
 *                                creation may have returned a known ID before
 *                                cancellation or a deadline.
 *
 * @return Request-control result; COMPLETE includes final API failures in
 *         response.
 */
static scan_cluster_request_result_t
scan_cluster_node_manager_request (scan_cluster_request_type_t request,
                                   const char *id, gint64 deadline,
                                   scan_cluster_request_check_t lifecycle_check,
                                   gpointer lifecycle_context,
                                   gvm_scan_node_manager_response_t **response)
{
  if (!response)
    {
      g_warning ("%s: response output pointer is NULL", __func__);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }

  *response = NULL;
  if (!id || !*id)
    {
      g_warning (
        "%s: request %d requires a nonempty instance ID or creation key",
        __func__, request);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }
  if (!lifecycle_check)
    {
      g_warning ("%s: lifecycle callback is NULL", __func__);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }
  if (!scan_cluster_config_ready ())
    {
      g_warning ("%s: scan cluster configuration is not loaded", __func__);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }
  if (deadline < 0 || request < SCAN_CLUSTER_REQUEST_CREATE
      || request > SCAN_CLUSTER_REQUEST_CANCEL)
    {
      g_warning ("%s: invalid request type %d or deadline %" G_GINT64_FORMAT,
                 __func__, request, deadline);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }

  if (!lifecycle_check (lifecycle_context))
    return SCAN_CLUSTER_REQUEST_ABORTED;

  gvm_scan_node_manager_connector_t connector =
    gvm_scan_node_manager_connector_new ();
  if (!connector)
    {
      g_warning ("%s: failed to allocate node-manager connector", __func__);
      return SCAN_CLUSTER_REQUEST_ERROR;
    }

  scan_cluster_request_result_t result = SCAN_CLUSTER_REQUEST_ERROR;
  if (gvm_scan_node_manager_connector_builder (
        connector, GVM_SCAN_NODE_MANAGER_BASE_URL, get_node_manager_base_url ())
        != GVM_SCAN_NODE_MANAGER_OK
      || gvm_scan_node_manager_connector_builder (
           connector, GVM_SCAN_NODE_MANAGER_CERT,
           get_node_manager_client_cert ())
           != GVM_SCAN_NODE_MANAGER_OK
      || gvm_scan_node_manager_connector_builder (
           connector, GVM_SCAN_NODE_MANAGER_KEY, get_node_manager_client_key ())
           != GVM_SCAN_NODE_MANAGER_OK
      || gvm_scan_node_manager_connector_builder (connector,
                                                  GVM_SCAN_NODE_MANAGER_CA_CERT,
                                                  get_node_manager_ca_cert ())
           != GVM_SCAN_NODE_MANAGER_OK)
    {
      g_warning ("%s: failed to configure node-manager URL or TLS credentials",
                 __func__);
      goto out;
    }

  gint64 start = g_get_monotonic_time ();
  gint64 retry_window =
    (gint64) get_node_manager_retry_window () * G_TIME_SPAN_SECOND;

  for (;;)
    {
      result = SCAN_CLUSTER_REQUEST_ERROR;
      if (!lifecycle_check (lifecycle_context))
        {
          result = SCAN_CLUSTER_REQUEST_ABORTED;
          break;
        }
      long request_ms = (long) get_node_manager_request_timeout () * 1000;
      long connect_ms = (long) get_node_manager_connect_timeout () * 1000;
      if (deadline)
        {
          gint64 remaining_ms = (deadline - g_get_monotonic_time ()) / 1000;
          if (remaining_ms <= 0)
            {
              result = SCAN_CLUSTER_REQUEST_DEADLINE;
              break;
            }
          request_ms = (long) MIN ((gint64) request_ms, remaining_ms);
        }
      connect_ms = MIN (connect_ms, request_ms);
      if (request_ms <= 0 || connect_ms <= 0
          || gvm_scan_node_manager_connector_builder (
               connector, GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS, &request_ms)
               != GVM_SCAN_NODE_MANAGER_OK
          || gvm_scan_node_manager_connector_builder (
               connector, GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS, &connect_ms)
               != GVM_SCAN_NODE_MANAGER_OK)
        {
          g_warning (
            "%s: failed to configure request/connect timeouts (%ld/%ld ms)",
            __func__, request_ms, connect_ms);
          break;
        }

      gvm_scan_node_manager_response_free (*response);
      *response = NULL;
      switch (request)
        {
        case SCAN_CLUSTER_REQUEST_CREATE:
          *response = gvm_scan_node_manager_create_instance (
            connector, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE,
            get_scan_cluster_scanner_client_cert (), id);
          break;
        case SCAN_CLUSTER_REQUEST_GET:
          *response = gvm_scan_node_manager_get_instance (connector, id);
          break;
        case SCAN_CLUSTER_REQUEST_CANCEL:
          *response = gvm_scan_node_manager_cancel_instance (connector, id);
          break;
        }
      if (!*response)
        {
          g_warning ("%s: node-manager request %d returned no response",
                     __func__, request);
          break;
        }

      /* A failed transfer must not expose a partially parsed instance body. */
      if ((*response)->error == GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED
          || (*response)->http_status == -1)
        {
          if ((*response)->data_type
              == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE)
            {
              gvm_scan_cluster_instance_free ((*response)->data.instance);
              (*response)->data.instance = NULL;
              (*response)->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE;
            }
        }
      if (!lifecycle_check (lifecycle_context))
        {
          result = SCAN_CLUSTER_REQUEST_ABORTED;
          break;
        }
      gint64 now = g_get_monotonic_time ();
      if (deadline && now >= deadline)
        {
          result = SCAN_CLUSTER_REQUEST_DEADLINE;
          break;
        }
      /* Cancellation needs HTTP acceptance, not a decoded instance body. */
      if ((*response)->error == GVM_SCAN_NODE_MANAGER_OK
          || (request == SCAN_CLUSTER_REQUEST_CANCEL
              && scan_cluster_cancellation_accepted (*response)))
        {
          result = SCAN_CLUSTER_REQUEST_COMPLETE;
          break;
        }

      /* Retry-After is zero when absent, invalid, or elapsed. Treat negative
       * values as zero too; explicit zero and an absent header are equivalent.
       */
      int delay = MAX (MAX ((*response)->retry_after, 0),
                       get_node_manager_retry_delay ());
      gboolean retry = scan_cluster_request_retryable (*response, request)
                       && retry_window > 0 && now - start < retry_window
                       && delay > 0;
      g_warning ("%s: node manager request %d failed (error %d, HTTP %d); %s",
                 __func__, request, (*response)->error,
                 (*response)->http_status,
                 retry ? "retry scheduled" : "no further retry");
      if (!retry)
        {
          result = SCAN_CLUSTER_REQUEST_COMPLETE;
          break;
        }
      gint64 until = now + (gint64) delay * G_TIME_SPAN_SECOND;
      result = scan_cluster_request_wait (until, deadline, lifecycle_check,
                                          lifecycle_context);
      if (result != SCAN_CLUSTER_REQUEST_COMPLETE)
        break;
    }
out:
  gvm_scan_node_manager_connector_free (connector);
  return result;
}

/**
 * @brief Validate and classify an instance returned by creation or readiness.
 *
 * @param[in,out] response     Borrowed response; normalize its ready endpoint.
 * @param[in]     expected_id  Expected assigned UUID for polling, or NULL for
 *                            creation.
 *
 * @return Readiness outcome; PENDING means queued/starting. No response is
 *         freed.
 */
static scan_cluster_readiness_result_t
scan_cluster_instance_response_result (
  gvm_scan_node_manager_response_t *response, const char *expected_id)
{
  if (!response)
    {
      g_warning ("%s: node manager returned no instance response", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (response->error != GVM_SCAN_NODE_MANAGER_OK)
    return SCAN_CLUSTER_READINESS_FAILED;

  gvm_scan_cluster_instance_t *instance =
    response->data_type == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE
      ? response->data.instance
      : NULL;
  if (!instance)
    {
      g_warning (
        "%s: node-manager response has no instance payload (data type %d)",
        __func__, response->data_type);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (!gvm_scan_node_manager_instance_id_valid (instance->instance_id))
    {
      g_warning ("%s: instance response ID is not a lowercase UUID", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (expected_id && g_strcmp0 (instance->instance_id, expected_id))
    {
      g_warning ("%s: returned instance ID %s does not match assigned ID %s",
                 __func__, instance->instance_id, expected_id);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (instance->instance_type != GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE)
    {
      g_warning ("%s: instance %s has type %s (%d); expected INFRASTRUCTURE",
                 __func__, instance->instance_id,
                 gvm_scan_cluster_instance_type_to_str (instance->instance_type),
                 instance->instance_type);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  switch (instance->state)
    {
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING:
      if (!gvm_http_normalize_base_url (instance->base_url,
                                        GVM_HTTP_SCHEME_HTTPS))
        {
          g_warning (
            "%s: ready instance %s has a missing or invalid HTTPS base URL",
            __func__, instance->instance_id);
          return SCAN_CLUSTER_READINESS_ERROR;
        }
      return SCAN_CLUSTER_READINESS_READY;
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING:
      return SCAN_CLUSTER_READINESS_PENDING;
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED:
      return SCAN_CLUSTER_READINESS_CANCELED;
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR:
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED:
      g_warning ("%s: instance %s cannot start in state %s (%d)", __func__,
                 instance->instance_id,
                 gvm_scan_cluster_instance_state_to_str (instance->state),
                 instance->state);
      return SCAN_CLUSTER_READINESS_FAILED;
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED:
    default:
      g_warning ("%s: instance %s has undefined or unknown state %d", __func__,
                 instance->instance_id, instance->state);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
}

/**
 * @brief Create an infrastructure instance with process-local retries.
 *
 * Classify the initial state without polling; persist a returned identity
 * before waiting for readiness. No scan/report status or persistence is
 * changed.
 *
 * @param[in]  idempotency_key    Lowercase creation UUID, unchanged across
 *                                retries.
 * @param[in]  lifecycle_check    Caller lifecycle/ownership check.
 * @param[in]  lifecycle_context  Borrowed lifecycle check context.
 * @param[out] response           Owned last response, possibly NULL on any
 *                                result; inspect/free it on every outcome.
 *
 * @return \ref scan_cluster_readiness_result_t; never TIMED_OUT.
 */
scan_cluster_readiness_result_t
scan_cluster_node_manager_create_instance (
  const char *idempotency_key, scan_cluster_request_check_t lifecycle_check,
  gpointer lifecycle_context, gvm_scan_node_manager_response_t **response)
{
  if (!response)
    {
      g_warning ("%s: response output pointer is NULL", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  *response = NULL;
  if (!gvm_scan_node_manager_instance_id_valid (idempotency_key))
    {
      g_warning ("%s: creation idempotency key is not a lowercase UUID",
                 __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  scan_cluster_request_result_t result = scan_cluster_node_manager_request (
    SCAN_CLUSTER_REQUEST_CREATE, idempotency_key, 0, lifecycle_check,
    lifecycle_context, response);
  if (result == SCAN_CLUSTER_REQUEST_ABORTED)
    return SCAN_CLUSTER_READINESS_ABORTED;
  if (result != SCAN_CLUSTER_REQUEST_COMPLETE)
    return SCAN_CLUSTER_READINESS_ERROR;

  scan_cluster_readiness_result_t readiness =
    scan_cluster_instance_response_result (*response, NULL);
  if (readiness == SCAN_CLUSTER_READINESS_READY
      || readiness == SCAN_CLUSTER_READINESS_PENDING)
    g_info ("%s: instance creation succeeded for %s", __func__,
            (*response)->data.instance->instance_id);
  return readiness;
}

/**
 * @brief Get an assigned instance with process-local retries.
 *
 * @param[in]  instance_id        Assigned node-manager instance ID.
 * @param[in]  lifecycle_check    Caller lifecycle/ownership check.
 * @param[in]  lifecycle_context  Borrowed lifecycle check context.
 * @param[out] response           Owned last response, possibly NULL on any
 *                                result; inspect/free it on every outcome.
 *
 * @return \ref scan_cluster_request_result_t; COMPLETE includes API failures.
 */
scan_cluster_request_result_t
scan_cluster_node_manager_get_instance (
  const char *instance_id, scan_cluster_request_check_t lifecycle_check,
  gpointer lifecycle_context, gvm_scan_node_manager_response_t **response)
{
  return scan_cluster_node_manager_request (SCAN_CLUSTER_REQUEST_GET,
                                            instance_id, 0, lifecycle_check,
                                            lifecycle_context, response);
}

/**
 * @brief Request instance cancellation with process-local retries.
 *
 * A completed 2xx response counts as accepted even without a decoded body or
 * after a lifecycle abort. Callers must still revalidate ownership before
 * updating persistence. No teardown polling or scan-status changes occur.
 *
 * @param[in]  instance_id        Assigned lowercase node-manager instance UUID.
 * @param[in]  lifecycle_check    Caller lifecycle/ownership check.
 * @param[in]  lifecycle_context  Borrowed lifecycle check context.
 * @param[out] response           Owned last response, possibly NULL on any
 *                                result; inspect/free it on every outcome.
 *
 * @return \ref scan_cluster_cancel_result_t.
 */
scan_cluster_cancel_result_t
scan_cluster_node_manager_cancel_instance (
  const char *instance_id, scan_cluster_request_check_t lifecycle_check,
  gpointer lifecycle_context, gvm_scan_node_manager_response_t **response)
{
  if (!response)
    {
      g_warning ("%s: response output pointer is NULL", __func__);
      return SCAN_CLUSTER_CANCEL_ERROR;
    }

  *response = NULL;
  if (!gvm_scan_node_manager_instance_id_valid (instance_id))
    {
      g_warning ("%s: instance ID is not a lowercase UUID", __func__);
      return SCAN_CLUSTER_CANCEL_ERROR;
    }

  scan_cluster_request_result_t result = scan_cluster_node_manager_request (
    SCAN_CLUSTER_REQUEST_CANCEL, instance_id, 0, lifecycle_check,
    lifecycle_context, response);
  if (scan_cluster_cancellation_accepted (*response))
    {
      g_info ("%s: instance cancellation accepted for %s", __func__, instance_id);
      return SCAN_CLUSTER_CANCEL_ACCEPTED;
    }
  if (result == SCAN_CLUSTER_REQUEST_ABORTED)
    return SCAN_CLUSTER_CANCEL_ABORTED;
  if (result != SCAN_CLUSTER_REQUEST_COMPLETE)
    return SCAN_CLUSTER_CANCEL_ERROR;

  if (*response && (*response)->error == GVM_SCAN_NODE_MANAGER_OK)
    g_warning ("%s: instance cancellation was not accepted (HTTP %d)", __func__,
               (*response)->http_status);

  return SCAN_CLUSTER_CANCEL_FAILED;
}

/**
 * @brief Poll an assigned instance until ready or a terminal outcome.
 *
 * Own one monotonic deadline for the entire wait, using the configured
 * readiness timeout. Poll immediately, then at the configured interval while
 * queued/starting. The private request helper caps attempts and retries by the
 * remaining budget; lifecycle checks also interrupt polling waits. Creation and
 * persistence of the instance identity remain the caller's responsibility.
 *
 * @param[in]  instance_id        Assigned instance UUID, borrowed for the call.
 * @param[in]  lifecycle_check    Caller lifecycle/ownership check.
 * @param[in]  lifecycle_context  Borrowed lifecycle check context.
 * @param[out] response           Owned last response, possibly NULL on any
 *                                outcome; inspect/free it even after failure or
 *                                interruption.
 *
 * @return \ref scan_cluster_readiness_result_t. CANCELED requires no scan
 *         error; this helper never changes scan/report status or persistence.
 */
scan_cluster_readiness_result_t
scan_cluster_node_manager_wait_for_readiness (
  const char *instance_id, scan_cluster_request_check_t lifecycle_check,
  gpointer lifecycle_context, gvm_scan_node_manager_response_t **response)
{
  if (!response)
    {
      g_warning ("%s: response output pointer is NULL", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  *response = NULL;
  int timeout = get_instance_readiness_timeout ();
  int interval = get_instance_readiness_poll_interval ();
  if (!gvm_scan_node_manager_instance_id_valid (instance_id))
    {
      g_warning ("%s: assigned instance ID is not a lowercase UUID", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (!lifecycle_check)
    {
      g_warning ("%s: lifecycle callback is NULL", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (!scan_cluster_config_ready ())
    {
      g_warning ("%s: scan cluster configuration is not loaded", __func__);
      return SCAN_CLUSTER_READINESS_ERROR;
    }
  if (timeout <= 0 || interval <= 0)
    {
      g_warning ("%s: readiness timeout (%d s) and polling interval (%d s) "
                 "must be positive",
                 __func__, timeout, interval);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  gint64 start = g_get_monotonic_time ();
  gint64 duration = (gint64) timeout * G_TIME_SPAN_SECOND;
  if (start > G_MAXINT64 - duration)
    {
      g_warning (
        "%s: adding readiness timeout %d s to monotonic time would overflow",
        __func__, timeout);
      return SCAN_CLUSTER_READINESS_ERROR;
    }

  gint64 deadline = start + duration;
  scan_cluster_request_result_t control;
  int previous_state = GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED;
  for (;;)
    {
      gvm_scan_node_manager_response_free (*response);
      *response = NULL;
      control = scan_cluster_node_manager_request (
        SCAN_CLUSTER_REQUEST_GET, instance_id, deadline, lifecycle_check,
        lifecycle_context, response);
      if (control != SCAN_CLUSTER_REQUEST_COMPLETE)
        break;
      if ((*response)->error == GVM_SCAN_NODE_MANAGER_OK
          && (*response)->data_type == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE
          && (*response)->data.instance
          && (int) (*response)->data.instance->state != previous_state)
        {
          previous_state = (*response)->data.instance->state;
          g_message ("%s: instance %s readiness state %s", __func__,
                     instance_id,
                     gvm_scan_cluster_instance_state_to_str (previous_state));
        }
      scan_cluster_readiness_result_t readiness =
        scan_cluster_instance_response_result (*response, instance_id);
      if (readiness == SCAN_CLUSTER_READINESS_READY)
        g_info ("%s: instance %s is ready at %s", __func__, instance_id,
                (*response)->data.instance->base_url);
      if (readiness != SCAN_CLUSTER_READINESS_PENDING)
        return readiness;

      gint64 now = g_get_monotonic_time ();
      if (now >= deadline)
        {
          g_warning ("%s: instance %s readiness timed out", __func__,
                     instance_id);
          return SCAN_CLUSTER_READINESS_TIMED_OUT;
        }
      gint64 until =
        now + MIN ((gint64) interval * G_TIME_SPAN_SECOND, deadline - now);
      control = scan_cluster_request_wait (until, deadline, lifecycle_check,
                                           lifecycle_context);
      if (control != SCAN_CLUSTER_REQUEST_COMPLETE)
        break;
    }

  switch (control)
    {
    case SCAN_CLUSTER_REQUEST_ABORTED:
      return SCAN_CLUSTER_READINESS_ABORTED;
    case SCAN_CLUSTER_REQUEST_DEADLINE:
      g_warning ("%s: instance %s readiness timed out", __func__, instance_id);
      return SCAN_CLUSTER_READINESS_TIMED_OUT;
    case SCAN_CLUSTER_REQUEST_ERROR:
    default:
      return SCAN_CLUSTER_READINESS_ERROR;
    }
}

#endif /* ENABLE_SCAN_CLUSTER */
