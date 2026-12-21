/* Copyright (C) 2009-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief The Greenbone Vulnerability Manager management layer.
 *
 * This file defines a management layer, for implementing
 * Managers such as the Greenbone Vulnerability Manager daemon.
 *
 * This layer provides facilities for storing and manipulating user
 * data (credentials, targets, tasks, reports, schedules, roles, etc)
 * and general security data (NVTs, CVEs, etc).
 * Task manipulation includes controlling external facilities such as
 * OSP scanners.
 *
 * Simply put, the daemon's GMP implementation uses this layer to do the work.
 */

/**
 * @brief Enable extra functions.
 *
 * time.h in glibc2 needs this for strptime.
 */
#define _XOPEN_SOURCE

/**
 * @brief Enable extra GNU functions.
 *
 * pthread_sigmask () needs this with glibc < 2.19
 */
#define _GNU_SOURCE

#include "debug_utils.h"
#include "gmp_base.h"
#include "ipc.h"
#include "manage_acl.h"
#include "manage_agent_installer_instructions.h"
#include "manage_assets.h"
#include "manage_configs.h"
#include "manage_cve_scan.h"
#include "manage_nvts.h"
#include "manage_osp.h"
#include "manage_port_lists.h"
#include "manage_report_configs.h"
#include "manage_integration_report_exports.h"
#include "manage_report_formats.h"
#include "manage_scan_queue.h"
#include "manage_scan_cluster.h"
#include "manage_scan_cluster_openvasd.h"
#include "manage_schedules.h"
#include "manage_settings.h"
#include "manage_oci_image_targets.h"
#include "manage_http_scanner.h"
#include "manage_openvasd.h"
#include "manage_report_hosts.h"
#include "manage_runtime_flags.h"
#include "manage_scanner_relays.h"
#include "manage_sql.h"
#include "manage_sql_assets.h"
#include "manage_sql_resources.h"
#include "manage_sql_secinfo.h"
#include "manage_sql_targets.h"
#include "manage_sql_tickets.h"
#include "manage_sql_settings.h"
#include "manage_sql_tls_certificates.h"
#include "manage_tags.h"
#include "manage_web_application_targets.h"
#include "manage_web_application_scanner.h"
#include "manage_vt_tech_info.h"
#include "sql.h"
#include "utils.h"

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <glib.h>
#include <gnutls/x509.h> /* for gnutls_x509_crt_... */
#include <math.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <gvm/base/gvm_sentry.h>
#include <gvm/base/hosts.h>
#include <bsd/unistd.h>
#include <gvm/osp/osp.h>
#include <gvm/util/cpeutils.h>
#include <gvm/util/fileutils.h>
#include <gvm/util/serverutils.h>
#include <gvm/util/uuidutils.h>
#include <gvm/util/versionutils.h>
#include <gvm/gmp/gmp.h>

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

/**
 * @brief CPE selection stylesheet location.
 */
#define CPE_GETBYNAME_XSL GVM_SCAP_RES_DIR "/cpe_getbyname.xsl"

/**
 * @brief CVE selection stylesheet location.
 */
#define CVE_GETBYNAME_XSL GVM_SCAP_RES_DIR "/cve_getbyname.xsl"

/**
 * @brief CERT_BUND_ADV selection stylesheet location.
 */
#define CERT_BUND_ADV_GETBYNAME_XSL GVM_CERT_RES_DIR "/cert_bund_getbyname.xsl"

/**
 * @brief DFN_CERT_ADV selection stylesheet location.
 */
#define DFN_CERT_ADV_GETBYNAME_XSL GVM_CERT_RES_DIR "/dfn_cert_getbyname.xsl"

/**
 * @brief CPE dictionary location.
 */
#define CPE_DICT_FILENAME GVM_SCAP_DATA_DIR "/official-cpe-dictionary_v2.2.xml"

/**
 * @brief CVE data files location format string.
 *
 * %d should be the year expressed as YYYY.
 */
#define CVE_FILENAME_FMT GVM_SCAP_DATA_DIR "/nvdcve-2.0-%d.xml"

/**
 * @brief CERT-Bund data files location format string.
 *
 * %d should be the year without the century (expressed as YY),
 */
#define CERT_BUND_ADV_FILENAME_FMT GVM_CERT_DATA_DIR "/CB-K%02d.xml"

/**
 * @brief DFN-CERT data files location format string.
 *
 * First %d should be the year expressed as YYYY,
 * second %d should be should be Month expressed as MM.
 */
#define DFN_CERT_ADV_FILENAME_FMT GVM_CERT_DATA_DIR "/dfn-cert-%04d.xml"

/**
 * @brief SCAP timestamp location.
 */
#define SCAP_TIMESTAMP_FILENAME GVM_SCAP_DATA_DIR "/timestamp"

/**
 * @brief CERT timestamp location.
 */
#define CERT_TIMESTAMP_FILENAME GVM_CERT_DATA_DIR "/timestamp"

/**
 * @brief Maximum number of reports to process every SCHEDULE_PERIOD.
 */
#define MAX_REPORTS_PER_TICK 10

/**
 * @brief Scheduled task actions.
 */
typedef enum
{
  SCHEDULED_TASK_ACTION_START = 0,
  SCHEDULED_TASK_ACTION_STOP = 1,
} scheduled_task_action_t;

/**
 * @brief Scheduled task startup status.
 */
typedef enum
{
  SCHEDULED_TASK_STATUS_PENDING = 0,
  SCHEDULED_TASK_STATUS_DB_OK = 1,
  SCHEDULED_TASK_STATUS_DB_FAILED = 2,
  SCHEDULED_TASK_STATUS_UNKNOWN = 3,
} scheduled_task_startup_status_t;

/**
 * @brief Number of minutes until the authentication cache is deleted
 *        if the session is idle.
 */
static int auth_timeout = 0;

/**
 * @brief Address of the broker used for publish-subscribe messaging (MQTT).
 */
static gchar *broker_address = NULL;

/**
 * @brief Path to the feed lock file
 */
static gchar *feed_lock_path = NULL;

/**
 * @brief Number of seconds to wait for the feed lock to be released.
 */
static int feed_lock_timeout = 0;

/**
 * @brief Maximum number of concurrent scan updates.
 */
static int max_concurrent_scan_updates = 0;

/**
 * @brief Maximum number of database connections.
 */
static int max_database_connections = MAX_DATABASE_CONNECTIONS_DEFAULT;

/**
 * @brief Maximum number of table lock retries.
 */
static int max_table_lock_retries = MAX_TABLE_LOCK_RETRIES_DEFAULT;

/**
 * @brief Maximum number of imported reports processed concurrently.
 */
static int max_concurrent_report_processing = MAX_REPORT_PROCESSING_DEFAULT;

/**
 * @brief Retries for waiting for memory to be available.
 */
static int mem_wait_retries = 0;

/**
 * @brief Minimum available memory in MiB for running a feed update.
 */
static int min_mem_feed_update = 0;

/**
 * @brief Path to the relay mapper executable, NULL to disable relays.
 */
static gchar *relay_mapper_path = NULL;

/**
 * @brief Number of minutes before overdue tasks timeout.
 */
static int schedule_timeout = SCHEDULE_TIMEOUT_DEFAULT;

/**
 * @brief Default number of auto retries if scanner connection is
 *        lost in a running task.
 */
static int scanner_connection_retry = SCANNER_CONNECTION_RETRY_DEFAULT;

/**
 * @brief Keep track of scheduled tasks that are currently being processed.
 *        key format: "<action>:<task_uuid>"
 */
static GHashTable *scheduled_task_set = NULL;

/**
 * @brief Queue of scheduled tasks to be processed.
 *        Values are of type scheduled_task_item_t*.
 */
static GQueue *scheduled_task_queue = NULL;

/**
 * @brief List of scheduled task runners.
 */
static GSList *scheduled_task_runners = NULL;


/* Certificate and key management. */

/**
 * @brief Truncate a certificate, removing extra data.
 *
 * @param[in]  certificate    The certificate.
 *
 * @return  The truncated certificate as a newly allocated string or NULL.
 */
gchar *
truncate_certificate (const gchar* certificate)
{
  GString *cert_buffer;
  gchar *current_pos, *cert_start, *cert_end;
  gboolean done = FALSE;
  cert_buffer = g_string_new ("");

  current_pos = (gchar *) certificate;
  while (done == FALSE && *current_pos != '\0')
    {
      cert_start = NULL;
      cert_end = NULL;
      if (g_str_has_prefix (current_pos,
                            "-----BEGIN CERTIFICATE-----"))
        {
          cert_start = current_pos;
          cert_end = strstr (cert_start,
                             "-----END CERTIFICATE-----");
          if (cert_end)
            cert_end += strlen ("-----END CERTIFICATE-----");
          else
            done = TRUE;
        }
      else if (g_str_has_prefix (current_pos,
                                 "-----BEGIN TRUSTED CERTIFICATE-----"))
        {
          cert_start = current_pos;
          cert_end = strstr (cert_start,
                             "-----END TRUSTED CERTIFICATE-----");
          if (cert_end)
            cert_end += strlen ("-----END TRUSTED CERTIFICATE-----");
          else
            done = TRUE;
        }
      else if (g_str_has_prefix (current_pos,
                                 "-----BEGIN PKCS7-----"))
        {
          cert_start = current_pos;
          cert_end = strstr (cert_start,
                             "-----END PKCS7-----");
          if (cert_end)
            cert_end += strlen ("-----END PKCS7-----");
          else
            done = TRUE;
        }

      if (cert_start && cert_end)
        {
          g_string_append_len (cert_buffer, cert_start, cert_end - cert_start);
          g_string_append_c (cert_buffer, '\n');
        }
      current_pos++;
    }

  return g_string_free (cert_buffer, cert_buffer->len == 0);
}

/**
 * @brief Truncate a private key, removing extra data.
 *
 * @param[in]  private_key    The private key.
 *
 * @return  The truncated private key as a newly allocated string or NULL.
 */
gchar *
truncate_private_key (const gchar* private_key)
{
  const gchar *key_start, *key_end;
  key_end = NULL;
  key_start = strstr (private_key, "-----BEGIN RSA PRIVATE KEY-----");
  if (key_start)
    {
      key_end = strstr (key_start, "-----END RSA PRIVATE KEY-----");

      if (key_end)
        key_end += strlen ("-----END RSA PRIVATE KEY-----");
      else
        return NULL;
    }

  if (key_start == NULL)
    {
      key_start = strstr (private_key, "-----BEGIN DSA PRIVATE KEY-----");
      if (key_start)
        {
          key_end = strstr (key_start, "-----END DSA PRIVATE KEY-----");

          if (key_end)
            key_end += strlen ("-----END DSA PRIVATE KEY-----");
          else
            return NULL;
        }
    }

  if (key_start == NULL)
    {
      key_start = strstr (private_key, "-----BEGIN EC PRIVATE KEY-----");
      if (key_start)
        {
          key_end = strstr (key_start, "-----END EC PRIVATE KEY-----");

          if (key_end)
            key_end += strlen ("-----END EC PRIVATE KEY-----");
          else
            return NULL;
        }
    }

  if (key_start == NULL)
    {
      key_start = strstr (private_key, "-----BEGIN OPENSSH PRIVATE KEY-----");
      if (key_start)
        {
          key_end = strstr (key_start, "-----END OPENSSH PRIVATE KEY-----");

          if (key_end)
            key_end += strlen ("-----END OPENSSH PRIVATE KEY-----");
          else
            return NULL;
        }
    }

  if (key_end && key_end[0] == '\n')
    key_end++;

  if (key_start == NULL || key_end == NULL)
    return NULL;
  else
    return g_strndup (key_start, key_end - key_start);
}

/**
 * @brief Gathers info from a certificate.
 *
 * @param[in]  certificate        The certificate to get data from.
 * @param[in]  certificate_len    Length of certificate, -1: null-terminated
 * @param[in]  escape_dns         Whether to escape control characters in DNs.
 * @param[out] activation_time    Pointer to write activation time to.
 * @param[out] expiration_time    Pointer to write expiration time to.
 * @param[out] md5_fingerprint    Pointer for newly allocated MD5 fingerprint.
 * @param[out] sha256_fingerprint Pointer for newly allocated SHA-256
 *                                fingerprint.
 * @param[out] subject            Pointer for newly allocated subject DN.
 * @param[out] issuer             Pointer for newly allocated issuer DN.
 * @param[out] serial             Pointer for newly allocated serial.
 * @param[out] certificate_format Pointer to certificate format.
 *
 * @return 0 success, -1 error.
 */
int
get_certificate_info (const gchar* certificate, gssize certificate_len,
                      gboolean escape_dns,
                      time_t* activation_time, time_t* expiration_time,
                      gchar** md5_fingerprint, gchar **sha256_fingerprint,
                      gchar **subject, gchar** issuer, gchar **serial,
                      gnutls_x509_crt_fmt_t *certificate_format)
{
  gchar *cert_truncated;
  gnutls_x509_crt_fmt_t certificate_format_internal;

  cert_truncated = NULL;
  if (activation_time)
    *activation_time = -1;
  if (expiration_time)
    *expiration_time = -1;
  if (md5_fingerprint)
    *md5_fingerprint = NULL;
  if (sha256_fingerprint)
    *sha256_fingerprint = NULL;
  if (subject)
    *subject = NULL;
  if (issuer)
    *issuer = NULL;
  if (serial)
    *serial = NULL;
  if (certificate_format)
    *certificate_format = GNUTLS_X509_FMT_DER;

  if (certificate)
    {
      int err;
      gnutls_datum_t cert_datum;
      gnutls_x509_crt_t gnutls_cert;
      static const gchar* begin_str = "-----BEGIN ";

      if (g_strstr_len (certificate, certificate_len, begin_str))
        {
          cert_truncated = truncate_certificate (certificate);
          if (cert_truncated == NULL)
            {
              return -1;
            }
          certificate_format_internal = GNUTLS_X509_FMT_PEM;
        }
      else
        {
          if (certificate_len < 0)
            {
              g_warning ("%s: PEM encoded certificate expected if"
                         " certificate_length is negative",
                         __func__);
              return -1;
            }

#if GLIB_CHECK_VERSION(2, 68, 0)
          cert_truncated = g_memdup2 (certificate, certificate_len);
#else
          cert_truncated = g_memdup (certificate, certificate_len);
#endif
          certificate_format_internal = GNUTLS_X509_FMT_DER;
        }

      cert_datum.data = (unsigned char*) cert_truncated;
      if (certificate_len < 0)
        cert_datum.size = strlen (cert_truncated);
      else
        cert_datum.size = certificate_len;

      gnutls_x509_crt_init (&gnutls_cert);
      err = gnutls_x509_crt_import (gnutls_cert, &cert_datum,
                                    certificate_format_internal);
      if (err)
        {
          gnutls_x509_crt_deinit (gnutls_cert);
          g_free (cert_truncated);
          return -1;
        }

      if (certificate_format)
        *certificate_format = certificate_format_internal;

      if (activation_time)
        {
          *activation_time
            = gnutls_x509_crt_get_activation_time (gnutls_cert);
        }

      if (expiration_time)
        {
          *expiration_time
            = gnutls_x509_crt_get_expiration_time (gnutls_cert);
        }

      if (md5_fingerprint)
        {
          int i;
          size_t buffer_size = 16;
          unsigned char buffer[buffer_size];
          GString *string;

          string = g_string_new ("");

          gnutls_x509_crt_get_fingerprint (gnutls_cert, GNUTLS_DIG_MD5,
                                           buffer, &buffer_size);

          for (i = 0; i < buffer_size; i++)
            {
              if (i != 0)
                {
                  g_string_append_c (string, ':');
                }
              g_string_append_printf (string, "%02x", buffer[i]);
            }

          *md5_fingerprint = g_string_free (string, FALSE);
        }

      if (sha256_fingerprint)
        {
          int i;
          size_t buffer_size = 32;
          unsigned char buffer[buffer_size];
          GString *string;

          string = g_string_new ("");

          gnutls_x509_crt_get_fingerprint (gnutls_cert, GNUTLS_DIG_SHA256,
                                           buffer, &buffer_size);

          for (i = 0; i < buffer_size; i++)
            {
              g_string_append_printf (string, "%02X", buffer[i]);
            }

          *sha256_fingerprint = g_string_free (string, FALSE);
        }

      if (subject)
        {
          size_t buffer_size = 0;
          gchar *buffer;
          gnutls_x509_crt_get_dn (gnutls_cert, NULL, &buffer_size);
          buffer = g_malloc (buffer_size);
          if (gnutls_x509_crt_get_dn (gnutls_cert, buffer, &buffer_size))
            {
              *subject = g_strdup ("");
              g_free (buffer);
            }
          else if (escape_dns)
            {
              *subject = strescape_check_utf8 (buffer, NULL);
              g_free (buffer);
            }
          else
            *subject = buffer;
        }

      if (issuer)
        {
          size_t buffer_size = 0;
          gchar *buffer;
          gnutls_x509_crt_get_issuer_dn (gnutls_cert, NULL, &buffer_size);
          buffer = g_malloc (buffer_size);
          if (gnutls_x509_crt_get_issuer_dn (gnutls_cert, buffer, &buffer_size))
            {
              *issuer = g_strdup ("");
              g_free (buffer);
            }
          else if (escape_dns)
            {
              *issuer = strescape_check_utf8 (buffer, NULL);
              g_free (buffer);
            }
          else
            *issuer = buffer;
        }

      if (serial)
        {
          int i;
          size_t buffer_size = 0;
          unsigned char *buffer;
          GString *string;

          string = g_string_new ("");

          gnutls_x509_crt_get_serial (gnutls_cert, NULL, &buffer_size);
          buffer = g_malloc (buffer_size);
          gnutls_x509_crt_get_serial (gnutls_cert, buffer, &buffer_size);

          for (i = 0; i < buffer_size; i++)
            {
              g_string_append_printf (string, "%02X", buffer[i]);
            }

          g_free (buffer);

          *serial = g_string_free (string, FALSE);
        }

      gnutls_x509_crt_deinit (gnutls_cert);
      g_free (cert_truncated);
    }
  return 0;
}

/**
 * @brief Converts a certificate time to an ISO time string.
 *
 * @param[in] time  The time as a time_t.
 *
 * @return Newly allocated string.
 */
gchar *
certificate_iso_time (time_t time)
{
  if (time == 0)
    return g_strdup ("unlimited");
  else if (time == -1)
    return g_strdup ("unknown");
  else
    return g_strdup (iso_time (&time));
}

/**
 * @brief Tests the activation and expiration time of a certificate.
 *
 * @param[in] activates  Activation time.
 * @param[in] expires    Expiration time.
 *
 * @return Static status string.
 */
const gchar *
certificate_time_status (time_t activates, time_t expires)
{
  time_t now;
  time (&now);

  if (activates == -1 || expires == -1)
    return "unknown";
  else if (activates > now)
    return "inactive";
  else if (expires != 0 && expires < now)
    return "expired";
  else
    return "valid";
}


/* Helpers. */

/**
 * @brief Truncates text to a maximum length, optionally appends a suffix.
 *
 * Note: The string is modified in place instead of allocating a new one.
 * With the xml option the function will avoid cutting the string in the middle
 *  of XML entities, but element tags will be ignored.
 *
 * @param[in,out] string   The string to truncate.
 * @param[in]     max_len  The maximum length in bytes.
 * @param[in]     xml      Whether to preserve XML entities.
 * @param[in]     suffix   The suffix to append when the string is shortened.
 */
static void
truncate_text (gchar *string, size_t max_len, gboolean xml, const char *suffix)
{
  if (string == NULL)
    return;

  if (strlen (string) <= max_len)
    return;
  else
    {
      size_t offset;
      offset = max_len;

      // Move offset according to suffix length
      if (suffix && strlen (suffix) < max_len)
        offset = offset - strlen (suffix);

      // Go back to start of UTF-8 character
      if (offset > 0 && (string[offset] & 0xC0) == 0x80)
        {
          gchar *prev = g_utf8_find_prev_char (string, string + offset);
          offset = prev ? prev - string : 0;
        }

      if (xml)
        {
          // If the offset is in the middle of an XML entity,
          //  move the offset to the start of that entity.
          ssize_t entity_start_offset = offset;

          while (entity_start_offset >= 0
                 && string[entity_start_offset] != '&')
            {
              entity_start_offset --;
            }

          if (entity_start_offset >= 0)
            {
              char *entity_end = strchr(string + entity_start_offset, ';');
              if (entity_end && (entity_end - string) >= offset)
                offset = entity_start_offset;
            }
        }

      // Truncate the string, inserting the suffix if applicable
      if (suffix && strlen (suffix) < max_len)
        sprintf (string + offset, "%s", suffix);
      else
        string[offset] = '\0';
    }
}

/**
 * @brief XML escapes text truncating to a maximum length with a suffix.
 *
 * Note: The function will avoid cutting the string in the middle of XML
 *  entities.
 *
 * @param[in]  string   The string to truncate.
 * @param[in]  max_len  The maximum length in bytes.
 * @param[in]  suffix   The suffix to append when the string is shortened.
 *
 * @return Newly allocated string with XML escaped, truncated text.
 */
gchar *
xml_escape_text_truncated (const char *string, size_t max_len,
                           const char *suffix)
{
  gchar *escaped;
  gssize orig_len;

  orig_len = strlen (string);
  if (orig_len <= max_len)
    escaped = g_markup_escape_text (string, -1);
  else
    {
      gchar *offset_next;
      ssize_t offset;

      offset_next = g_utf8_find_next_char (string + max_len,
                                           string + orig_len);
      offset = offset_next ? offset_next - string : orig_len;
      escaped = g_markup_escape_text (string, offset);
    }

  truncate_text (escaped, max_len, TRUE, suffix);
  return escaped;
}

/**
 * @brief Check whether a resource is available.
 *
 * @param[in]   type        Type.
 * @param[out]  resource    Resource.
 * @param[out]  permission  Permission required for this operation.
 *
 * @return 0 success, -1 error, 99 permission denied.
 */
static int
check_available (const gchar *type, resource_t resource,
                 const gchar *permission)
{
  if (resource)
    {
      gchar *uuid;
      resource_t found;

      uuid = resource_uuid (type, resource);
      if (find_resource_with_permission (type, uuid, &found, permission, 0))
        {
          g_free (uuid);
          return -1;
        }
      g_free (uuid);
      if (found == 0)
        return 99;

      return 0;
    }

  return -1;
}

/**
 * @brief Check if a scanner type is valid.
 *
 * @param[in]  scanner_type  Scanner type.
 *
 * @return 1 if valid, else 0.
 */
int
scanner_type_valid (scanner_type_t scanner_type)
{
  if (scanner_type > SCANNER_TYPE_NONE
      && scanner_type < SCANNER_TYPE_MAX
      && scanner_type != 4
      && scanner_type != 1)
    return 1;
  return 0;
}

/**
 * @brief Check whether a scanner type can be created through GMP or the CLI.
 *
 * Predefined scanners are managed internally.  Feature availability and
 * permissions are checked separately.
 *
 * @param[in]  scanner_type  Scanner type.
 *
 * @return 1 if creation is allowed for this type, else 0.
 */
int
scanner_type_creatable (scanner_type_t scanner_type)
{
  return scanner_type_valid (scanner_type)
         && scanner_type != SCANNER_TYPE_CVE
         && scanner_type != SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
}

/**
 * @brief Check whether a scanner type can be modified through GMP or the CLI.
 *
 * @param[in]  scanner_type  Current or requested scanner type.
 *
 * @return 1 if modification is allowed for this type, else 0.
 */
int
scanner_type_modifiable (scanner_type_t scanner_type)
{
  return scanner_type_creatable (scanner_type);
}

/**
 * @brief Check whether a scanner type can be cloned through GMP.
 *
 * @param[in]  scanner_type  Scanner type.
 *
 * @return 1 if cloning is allowed for this type, else 0.
 */
int
scanner_type_cloneable (scanner_type_t scanner_type)
{
  return scanner_type_creatable (scanner_type)
         && scanner_type != SCANNER_TYPE_AGENT_CONTROLLER
         && scanner_type != SCANNER_TYPE_AGENT_CONTROLLER_SENSOR;
}

/**
 * @brief Check if required feature for a scanner type is enabled.
 *
 * @param scanner_type  Scanner type.
 *
 * @return SCANNER_FEATURE_OK
 *         if no feature is required, or the required feature is enabled.
 *
 *         Otherwise, the value indicating that the feature required
 *         for the given scanner type is disabled.
 */
scanner_feature_status_t
check_scanner_feature (scanner_type_t scanner_type)
{
  if (scanner_type == SCANNER_TYPE_OPENVASD
      || scanner_type == SCANNER_TYPE_OPENVASD_SENSOR)
    {
      if (!feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
        return SCANNER_FEATURE_OPENVASD_DISABLED;
      return SCANNER_FEATURE_OK;
    }
  else if (scanner_type == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      if (!feature_enabled (FEATURE_ID_SCAN_CLUSTER))
        return SCANNER_FEATURE_SCAN_CLUSTER_DISABLED;
      if (!feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
        return SCANNER_FEATURE_OPENVASD_DISABLED;
      return SCANNER_FEATURE_OK;
    }

  if (scanner_type == SCANNER_TYPE_AGENT_CONTROLLER
      || scanner_type == SCANNER_TYPE_AGENT_CONTROLLER_SENSOR)
    {
      if (!feature_enabled (FEATURE_ID_AGENTS))
        return SCANNER_FEATURE_AGENTS_DISABLED;
      return SCANNER_FEATURE_OK;
    }

  if (scanner_type == SCANNER_TYPE_CONTAINER_IMAGE)
    {
      if (!feature_enabled (FEATURE_ID_CONTAINER_SCANNING))
        return SCANNER_FEATURE_CONTAINER_DISABLED;
      return SCANNER_FEATURE_OK;
    }

  if (scanner_type == SCANNER_TYPE_WEB_APPLICATION)
    {
      if (!feature_enabled (FEATURE_ID_WEB_APPLICATION_SCANNING))
        return SCANNER_FEATURE_WEB_APPLICATION_DISABLED;
      return SCANNER_FEATURE_OK;
    }

  return SCANNER_FEATURE_OK;
}

/**
 * @brief Check if a scanner type supports UNIX sockets.
 *
 * @param[in]  scanner_type  Scanner type.
 *
 * @return 1 if unix sockets are supported, else 0.
 */
int
scanner_type_supports_unix_sockets (scanner_type_t scanner_type)
{
  if (scanner_type == SCANNER_TYPE_OPENVAS
      || scanner_type == SCANNER_TYPE_OSP_SENSOR
      || scanner_type == SCANNER_TYPE_AGENT_CONTROLLER
      || scanner_type == SCANNER_TYPE_AGENT_CONTROLLER_SENSOR
      || scanner_type == SCANNER_TYPE_OPENVASD
      || scanner_type == SCANNER_TYPE_OPENVASD_SENSOR)
    return 1;
  return 0;
}

/**
 * @brief Gets the type of a scanner given its uuid.
 *
 * @param[in]  scanner_id  UUID of the scanner
 *
 * @return The scanner type or SCANNER_TYPE_NONE if scanner could not be found.
 */
scanner_type_t
get_scanner_type_by_uuid (const char *scanner_id)
{
  scanner_t scanner;
  if (scanner_id == NULL)
    return SCANNER_TYPE_NONE;
  if (find_resource_no_acl ("scanner", scanner_id, &scanner))
    {
      g_warning ("%s: Error finding scanner %s", __func__, scanner_id);
      return SCANNER_TYPE_NONE;
    }
  return get_scanner_type (scanner);
}


/* Severity related functions. */

/**
 * @brief Get the message type of a threat.
 *
 * @param  threat  Threat.
 *
 * @return Static message type name if threat names a threat, else NULL.
 */
const char *
threat_message_type (const char *threat)
{
  if (strcasecmp (threat, "Critical") == 0)
    return "Alarm";
  if (strcasecmp (threat, "High") == 0)
    return "Alarm";
  if (strcasecmp (threat, "Medium") == 0)
    return "Alarm";
  if (strcasecmp (threat, "Low") == 0)
    return "Alarm";
  if (strcasecmp (threat, "Log") == 0)
    return "Log Message";
  if (strcasecmp (threat, "Error") == 0)
    return "Error Message";
  if (strcasecmp (threat, "False Positive") == 0)
    return "False Positive";
  return NULL;
}

/**
 * @brief Check whether a severity falls within a threat level.
 *
 * @param[in]  severity  Severity.
 * @param[in]  level     Threat level.
 *
 * @return 1 if in level, else 0.
 */
int
severity_in_level (double severity, const char *level)
{
  if (strcmp (level, "critical") == 0)
    return severity >= 9 && severity <= 10;
  else if (strcmp (level, "high") == 0)
    return severity >= 7 && severity < 9;
  else if (strcmp (level, "medium") == 0)
    return severity >= 4 && severity < 7;
  else if (strcmp (level, "low") == 0)
    return severity > 0 && severity < 4;
  else if (strcmp (level, "none") == 0  || strcmp (level, "log") == 0)
    return severity == 0;

  return 0;
}

/**
 * @brief Get the threat level matching a severity score.
 *
 * @param[in] severity  severity score
 * @param[in] mode      0 for normal levels, 1 to use "Alarm" for severity > 0.0
 *
 * @return the level as a static string
 */
const char*
severity_to_level (double severity, int mode)
{
  if (severity == SEVERITY_LOG)
    return "Log";
  else if (severity == SEVERITY_FP)
    return "False Positive";
  else if (severity == SEVERITY_ERROR)
    return "Error";
  else if (severity > 0.0 && severity <= 10.0)
    {
      if (mode == 1)
        return "Alarm";
      else if (severity_in_level (severity, "critical"))
        return "Critical";
      else if (severity_in_level (severity, "high"))
        return "High";
      else if (severity_in_level (severity, "medium"))
        return "Medium";
      else if (severity_in_level (severity, "low"))
        return "Low";
      else
        return "Log";
    }
  else
    {
      g_warning ("%s: Invalid severity score given: %f",
                 __func__, severity);
      return NULL;
    }
}

/**
 * @brief Get the message type matching a severity score.
 *
 * @param[in] severity  severity score
 *
 * @return the message type as a static string
 */
const char*
severity_to_type (double severity)
{
  if (severity == SEVERITY_LOG)
    return "Log Message";
  else if (severity == SEVERITY_FP)
    return "False Positive";
  else if (severity == SEVERITY_ERROR)
    return "Error Message";
  else if (severity > 0.0 && severity <= 10.0)
    return "Alarm";
  else
    {
      g_warning ("%s: Invalid severity score given: %f",
                 __func__, severity);
      return NULL;
    }
}


/* Encryption key management. */

/**
 * @brief Creates a new encryption key and sets it as the new default.
 *
 * @param[in]  log_config  Logging configuration list.
 * @param[in]  database    Connection info for manage database.
 *
 * @return 0 on success, -1 on failure.
 */
int
manage_create_encryption_key (GSList *log_config,
                              const db_conn_info_t *database)
{
  int ret = manage_option_setup (log_config, database,
                                 0 /* avoid_db_check_inserts */);
  if (ret)
    {
      printf ("Error setting up log config or database connection.");
      g_warning ("Error setting up log config or database connection.");
      return -1;
    }

  time_t now = time(NULL);
  gchar *generated_uid
    = g_strdup_printf (ENCRYPTION_KEY_UID_TEMPLATE, iso_time (&now));

  lsc_crypt_ctx_t ctx = lsc_crypt_new (generated_uid);
  switch (lsc_crypt_create_enckey (ctx))
    {
      case 0:
        break;
      case 1:
        printf ("Credential encryption key '%s' already exists\n",
                generated_uid);
        g_warning ("%s: Credential encryption key '%s' already exists",
                 __func__, generated_uid);

        lsc_crypt_flush(ctx);
        g_free (generated_uid);
        manage_option_cleanup ();
        return -1;
      default:
        printf ("Could not create credential encryption key '%s'\n",
                generated_uid);
        g_warning ("%s: Could not create credential encryption key '%s'",
                 __func__, generated_uid);

        lsc_crypt_flush(ctx);
        g_free (generated_uid);
        manage_option_cleanup ();
        return -1;
    }
  set_current_encryption_key_uid (generated_uid);
  printf ("Credential encryption key created: '%s'\n",
          generated_uid);
  g_message ("%s: Credential encryption key created: '%s'",
             __func__, generated_uid);

  lsc_crypt_flush(ctx);
  g_free (generated_uid);
  manage_option_cleanup ();
  return 0;
}

/**
 * @brief Sets the new default encryption key. The key must already exist.
 *
 * @param[in]  log_config  Logging configuration list.
 * @param[in]  database    Connection info for manage database.
 * @param[in]  uid         UID for key.
 *
 * @return 0 on success, -1 on failure.
 */
int
manage_set_encryption_key (GSList *log_config,
                           const db_conn_info_t *database,
                           const char *uid)
{
  int ret = manage_option_setup (log_config, database,
                                 0 /* avoid_db_check_inserts */);
  if (ret)
    {
      printf ("Error setting up log config or database connection.\n");
      g_warning ("Error setting up log config or database connection.");
      return -1;
    }

  lsc_crypt_ctx_t ctx = lsc_crypt_new (uid);
  if (! lsc_crypt_enckey_exists (ctx))
    {
      printf ("Credential encryption key '%s' not found\n", uid);
      g_warning ("%s: Credential encryption key '%s' not found", __func__, uid);
      lsc_crypt_flush(ctx);
      manage_option_cleanup ();
      return -1;
    }

  set_current_encryption_key_uid (uid);
  printf ("Credential encryption key set to '%s'\n", uid);
  g_message ("%s: Credential encryption key set to '%s'", __func__, uid);
  lsc_crypt_flush(ctx);
  manage_option_cleanup ();
  return 0;
}


/* Credentials. */

/**
 * @brief Current credentials during any GMP command.
 */
credentials_t current_credentials;


/* Reports. */

/**
 * @brief Delete all the reports for a task.
 *
 * It's up to the caller to ensure that this runs in a contention safe
 * context (for example within an SQL transaction).
 *
 * @param[in]  task  A task descriptor.
 *
 * @return 0 on success, -1 on error.
 */
int
delete_reports (task_t task)
{
  report_t report;
  iterator_t iterator;
  init_report_iterator_task (&iterator, task);
  while (next_report (&iterator, &report))
    if (delete_report_internal (report))
      {
        cleanup_iterator (&iterator);
        return -1;
      }
  cleanup_iterator (&iterator);
  return 0;
}

/**
 * @brief Create a basic filter term to get report results.
 *
 * @param[in]  first            First row.
 * @param[in]  rows             Number of rows.
 * @param[in]  apply_overrides  Whether to apply overrides.
 * @param[in]  min_qod          Minimum QOD.
 *
 * @return Filter term.
 */
static gchar *
report_results_filter_term (int first, int rows,
                            int apply_overrides, int min_qod)
{
  return g_strdup_printf ("first=%d rows=%d"
                          " apply_overrides=%d min_qod=%d",
                          first, rows, apply_overrides, min_qod);
}


/**
 * @brief Create a new basic get_data_t struct to get report results.
 *
 * @param[in]  first            First row.
 * @param[in]  rows             Number of rows.
 * @param[in]  apply_overrides  Whether to apply overrides.
 * @param[in]  min_qod          Minimum QOD.
 *
 * @return GET data struct.
 */
get_data_t*
report_results_get_data (int first, int rows,
                         int apply_overrides, int min_qod)
{
  get_data_t* get = g_malloc (sizeof (get_data_t));
  memset (get, 0, sizeof (get_data_t));
  get->type = g_strdup ("result");
  get->filter = report_results_filter_term (first, rows,
                                            apply_overrides, min_qod);

  return get;
}

/**
 * @brief Array index of severity 0.0 in the severity_data_t.counts array.
 */
#define ZERO_SEVERITY_INDEX 4

/**
 * @brief Convert a severity value into an index in the counts array.
 *
 * @param[in]   severity        Severity value.
 *
 * @return      The index, 0 for invalid severity scores.
 */
static int
severity_data_index (double severity)
{
  int ret;
  if (severity >= 0.0)
    {
      if (severity > SEVERITY_MAX)
        severity = SEVERITY_MAX;
      ret = (int)(round (severity * SEVERITY_SUBDIVISIONS)) + ZERO_SEVERITY_INDEX;
    }
  else if (severity == SEVERITY_FP || severity == SEVERITY_ERROR)
    ret = (int)(round (severity)) + ZERO_SEVERITY_INDEX;
  else
    ret = 0;

  return ret;
}

/**
 * @brief Convert an index in the counts array to a severity value.
 *
 * @param[in]   index   Index in the counts array.
 *
 * @return      The corresponding severity value.
 */
double
severity_data_value (int index)
{
  double ret;
  if (index <= ZERO_SEVERITY_INDEX && index > 0)
    ret = ((double) index) - ZERO_SEVERITY_INDEX;
  else if (index <= (ZERO_SEVERITY_INDEX
                     + (SEVERITY_SUBDIVISIONS * SEVERITY_MAX)))
    ret = (((double) (index - ZERO_SEVERITY_INDEX)) / SEVERITY_SUBDIVISIONS);
  else
    ret = SEVERITY_MISSING;

  return ret;
}

/**
 * @brief Initialize a severity data structure.
 *
 * @param[in] data  The data structure to initialize.
 */
void
init_severity_data (severity_data_t* data)
{
  int max_i;
  max_i = ZERO_SEVERITY_INDEX + (SEVERITY_SUBDIVISIONS * SEVERITY_MAX);

  data->counts = g_malloc0 (sizeof (int) * (max_i + 1));

  data->total = 0;
  data->max = SEVERITY_MISSING;
}

/**
 * @brief Clean up a severity data structure.
 *
 * @param[in] data  The data structure to initialize.
 */
void
cleanup_severity_data (severity_data_t* data)
{
  g_free (data->counts);
}

/**
 * @brief Add a severity occurrence to the counts of a severity_data_t.
 *
 * @param[in]   severity_data   The severity count struct to add to.
 * @param[in]   severity        The severity to add.
 */
void
severity_data_add (severity_data_t* severity_data, double severity)
{
  (severity_data->counts)[severity_data_index (severity)]++;

  if (severity_data->total == 0 || severity_data->max <= severity)
    severity_data->max = severity;

  (severity_data->total)++;
}

/**
 * @brief Add a multiple severity occurrences to the counts of a severity_data_t.
 *
 * @param[in]   severity_data   The severity count struct to add to.
 * @param[in]   severity        The severity to add.
 * @param[in]   count           The number of occurrences to add.
 */
void
severity_data_add_count (severity_data_t* severity_data, double severity,
                         int count)
{
  (severity_data->counts)[severity_data_index (severity)] += count;

  if (severity_data->total == 0 || severity_data->max <= severity)
    severity_data->max = severity;

  (severity_data->total) += count;
}

/**
 * @brief Calculate the total of severity counts in a range.
 *
 * @param[in]  severity_data   The severity data struct to get counts from.
 * @param[in]  min_severity    The minimum severity included in the range.
 * @param[in]  max_severity    The maximum severity included in the range.
 *
 * @return     The total of severity counts in the specified range.
 */
static int
severity_data_range_count (const severity_data_t* severity_data,
                           double min_severity, double max_severity)
{
  int i, i_max, count;

  i_max = severity_data_index (max_severity);
  count = 0;

  for (i = severity_data_index (min_severity);
       i <= i_max;
       i++)
    {
      count += (severity_data->counts)[i];
    }
  return count;
}

/**
 * @brief Count the occurrences of severities in the levels.
 *
 * @param[in] severity_data    The severity counts data to evaluate.
 * @param[out] errors          The number of error messages.
 * @param[out] false_positives The number of False Positives.
 * @param[out] logs            The number of Log messages.
 * @param[out] lows            The number of Low severity results.
 * @param[out] mediums         The number of Medium severity results.
 * @param[out] highs           The number of High severity results.
 * @param[out] criticals       The number of Critical severity results.
 */
void
severity_data_level_counts (const severity_data_t *severity_data,
                            int *errors,
                            int *false_positives,
                            int *logs,
                            int *lows,
                            int *mediums,
                            int *highs,
                            int* criticals
                           )
{
  if (errors)
    *errors
      = severity_data_range_count (severity_data,
                                   level_min_severity ("Error"),
                                   level_max_severity ("Error"));

  if (false_positives)
    *false_positives
      = severity_data_range_count (severity_data,
                                   level_min_severity ("False Positive"),
                                   level_max_severity ("False Positive"));

  if (logs)
    *logs
      = severity_data_range_count (severity_data,
                                   level_min_severity ("Log"),
                                   level_max_severity ("Log"));

  if (lows)
    *lows
      = severity_data_range_count (severity_data,
                                   level_min_severity ("low"),
                                   level_max_severity ("low"));

  if (mediums)
    *mediums
      = severity_data_range_count (severity_data,
                                   level_min_severity ("medium"),
                                   level_max_severity ("medium"));

  if (highs)
    *highs
      = severity_data_range_count (severity_data,
                                   level_min_severity ("high"),
                                   level_max_severity ("high"));

  if (criticals)
    *criticals
      = severity_data_range_count (severity_data,
                                   level_min_severity ("critical"),
                                   level_max_severity ("critical"));
}


/* Task globals. */

/**
 * @brief The task currently running on the scanner.
 */
task_t current_scanner_task = (task_t) 0;

/**
 * @brief The report of the current task.
 */
report_t global_current_report = (report_t) 0;


/* General task facilities. */

/**
 * @brief Check whether a task or report has an active scan lifecycle.
 *
 * @param[in]  status  Task or report status.
 *
 * @return TRUE for Requested, Queued, Running, Processing, or a stopping status.
 *         Deletion statuses are excluded.
 */
gboolean
task_status_active (task_status_t status)
{
  return status == TASK_STATUS_REQUESTED
         || status == TASK_STATUS_QUEUED
         || status == TASK_STATUS_RUNNING
         || status == TASK_STATUS_PROCESSING
         || task_status_stopping (status);
}

/**
 * @brief Check whether a task status requests deletion.
 *
 * @param[in]  status  Task or report status.
 *
 * @return TRUE for normal or ultimate deletion requested/waiting.
 */
gboolean
task_status_deleting (task_status_t status)
{
  return status == TASK_STATUS_DELETE_REQUESTED
         || status == TASK_STATUS_DELETE_WAITING
         || status == TASK_STATUS_DELETE_ULTIMATE_REQUESTED
         || status == TASK_STATUS_DELETE_ULTIMATE_WAITING;
}

/**
 * @brief Check whether a task or report is waiting to stop.
 *
 * @param[in]  status  Task or report status.
 *
 * @return TRUE for Stop Requested or Stop Waiting.
 */
gboolean
task_status_stopping (task_status_t status)
{
  return status == TASK_STATUS_STOP_REQUESTED
         || status == TASK_STATUS_STOP_WAITING;
}

/**
 * @brief Check whether a task or report has reached a terminal status.
 *
 * @param[in]  status  Task or report status.
 *
 * @return TRUE for Done, Stopped, or Interrupted.
 */
gboolean
task_status_terminal (task_status_t status)
{
  return status == TASK_STATUS_DONE
         || status == TASK_STATUS_STOPPED
         || status == TASK_STATUS_INTERRUPTED;
}

/**
 * @brief Get the name of a run status.
 *
 * @param[in]  status  Run status.
 *
 * @return The name of the status (for example, "Done" or "Running").
 */
const char*
run_status_name (task_status_t status)
{
  switch (status)
    {
      case TASK_STATUS_DELETE_REQUESTED:
      case TASK_STATUS_DELETE_WAITING:
        return "Delete Requested";
      case TASK_STATUS_DELETE_ULTIMATE_REQUESTED:
      case TASK_STATUS_DELETE_ULTIMATE_WAITING:
        return "Ultimate Delete Requested";
      case TASK_STATUS_DONE:             return "Done";
      case TASK_STATUS_NEW:              return "New";

      case TASK_STATUS_REQUESTED:        return "Requested";

      case TASK_STATUS_RUNNING:          return "Running";

      case TASK_STATUS_QUEUED:           return "Queued";

      case TASK_STATUS_STOP_REQUESTED:
      case TASK_STATUS_STOP_WAITING:
        return "Stop Requested";

      case TASK_STATUS_STOPPED:          return "Stopped";
      case TASK_STATUS_PROCESSING:       return "Processing";
      default:                           return "Interrupted";
    }
}

/**
 * @brief Get the unique name of a run status.
 *
 * @param[in]  status  Run status.
 *
 * @return The name of the status (for example, "Done" or "Running").
 */
const char*
run_status_name_internal (task_status_t status)
{
  switch (status)
    {
      case TASK_STATUS_DELETE_REQUESTED: return "Delete Requested";
      case TASK_STATUS_DELETE_ULTIMATE_REQUESTED:
        return "Ultimate Delete Requested";
      case TASK_STATUS_DELETE_ULTIMATE_WAITING:
        return "Ultimate Delete Waiting";
      case TASK_STATUS_DELETE_WAITING:   return "Delete Waiting";
      case TASK_STATUS_DONE:             return "Done";
      case TASK_STATUS_NEW:              return "New";

      case TASK_STATUS_REQUESTED:        return "Requested";

      case TASK_STATUS_RUNNING:          return "Running";

      case TASK_STATUS_QUEUED:           return "Queued";

      case TASK_STATUS_STOP_REQUESTED:
        return "Stop Requested";

      case TASK_STATUS_STOP_WAITING:
        return "Stop Waiting";

      case TASK_STATUS_STOPPED:          return "Stopped";
      case TASK_STATUS_PROCESSING:       return "Processing";
      default:                           return "Interrupted";
    }
}

/**
 * @brief Set a task to interrupted.
 *
 * Expects global_current_report to match the task.
 *
 * @param[in]   task     Task
 * @param[in]   message  Message for error result.
 */
void
set_task_interrupted (task_t task, const gchar *message)
{
  set_task_run_status (task, TASK_STATUS_INTERRUPTED);
  if (global_current_report)
    {
      result_t result;
      result = make_result (task, "", "", "", "", "Error Message", message,
                            NULL);
      report_add_result (global_current_report, result);
    }
}


/* OSP tasks. */

/**
 * @brief Fork a child to handle an OSP scan's fetching and inserting.
 *
 * @param[in]   task       The task.
 * @param[in]   target     The target.
 * @param[in]   start_from 0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[out]  report_id_return   UUID of the report.
 *
 * @return Parent returns with 0 if success, -1 if failure. Child process
 *         doesn't return and simply exits.
 */
static int
fork_osp_scan_handler (task_t task, target_t target, int start_from,
                       char **report_id_return)
{
  char *report_id = NULL;
  gboolean discovery_scan = FALSE;
  int rc;

  assert (task);
  assert (target);

  if (report_id_return)
    *report_id_return = NULL;

  if (run_osp_scan_get_report (task, start_from, &report_id))
    return -1;

  current_scanner_task = task;
  set_task_run_status (task, TASK_STATUS_REQUESTED);

  switch (fork ())
    {
      case 0:
        init_sentry ();
        break;
      case -1:
        /* Parent, failed to fork. */
        global_current_report = 0;
        g_warning ("%s: Failed to fork: %s",
                   __func__,
                   strerror (errno));
        set_task_interrupted (task,
                              "Error forking scan handler."
                              "  Interrupting scan.");
        set_report_scan_run_status (global_current_report,
                                    TASK_STATUS_INTERRUPTED);
        global_current_report = (report_t) 0;
        current_scanner_task = 0;
        g_free (report_id);
        return -9;
      default:
        /* Parent, successfully forked. */
        global_current_report = 0;
        current_scanner_task = 0;
        if (report_id_return)
          *report_id_return = report_id;
        else
          g_free (report_id);
        return 0;
    }

  /* Child: Re-open DB after fork and periodically check scan progress.
   * If progress == 100%: Parse the report results and other info then exit(0).
   * Else, exit(1) in error cases like connection to scanner failure.
   */
  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  if (handle_osp_scan_start (task, target, report_id, start_from, FALSE,
                             &discovery_scan))
    {
      g_free (report_id);
      gvm_close_sentry ();
      exit (-1);
    }

  setproctitle ("OSP: Handling scan %s", report_id);

  rc = handle_osp_scan (task, global_current_report, report_id, 0);
  g_free (report_id);
  rc = handle_osp_scan_end (task, rc, discovery_scan);
  gvm_close_sentry ();
  exit (rc);
}

/**
 * @brief Prepare a scan and add it to the gvmd scan queue.
 *
 * @param[in]   task       The task.
 * @param[in]   start_from 0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[out]  report_id_return   UUID of the report.
 *
 * @return 0 on success, -1 on failure.
 */
static int
queue_scan_task (task_t task, int start_from, char **report_id_return)
{
  char *report_id = NULL;
  report_t report = 0;

  if (report_id_return)
    *report_id_return = NULL;

  if (run_osp_scan_get_report (task, start_from, &report_id))
    return -1;

  if (find_resource_no_acl ("report", report_id, &report))
    {
      g_warning ("%s: error getting report '%s'",
                 __func__, report_id);
      g_free (report_id);
      return -1;
    }
  else if (report == 0)
    {
      g_warning ("%s: could not find report '%s'",
                 __func__, report_id);
      g_free (report_id);
      return -1;
    }

  scan_queue_add (report);
  set_task_run_status (task, TASK_STATUS_REQUESTED);
  set_report_scan_run_status (report, TASK_STATUS_REQUESTED);
  g_debug ("%s: report %s (%llu) added to scan queue",
           __func__, report_id, report);
  if (report_id_return)
    *report_id_return = report_id;
  else
    g_free (report_id);
  /* The queue handler owns the report now; the requesting process may start
   * another task and must not retain this report as its current scan. */
  global_current_report = 0;
  return 0;
}

/**
 * @brief Start a task on an OSP or OpenVAS via OSP scanner.
 *
 * @param[in]   task       The task.
 * @param[in]   from       0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[out]  report_id  The report ID.
 *
 * @return \ref run_task_return_t result.
 */
static run_task_return_t
run_osp_task (task_t task, int from, char **report_id)
{
  target_t target;

  target = task_target (task);
  if (target)
    {
      char *uuid;
      target_t found;

      uuid = target_uuid (target);
      if (find_target_with_permission (uuid, &found, "get_targets"))
        {
          g_free (uuid);
          return RUN_TASK_INTERNAL_ERROR;
        }
      g_free (uuid);
      if (found == 0)
        return RUN_TASK_PERMISSION_DENIED;

      if (target_alive_tests (target) & ALIVE_TEST_HOST_DISCOVERY_IPV6)
        {
          g_warning ("%s: Host Discovery IPv6 is not supported by OSP scanners",
                     __func__);
          return RUN_TASK_DISCOVERY_IPV6_UNSUPPORTED;
        }
    }

  if (get_use_scan_queue ())
    {
      if (queue_scan_task (task, from, report_id))
        {
          g_warning ("Couldn't queue OSP scan");
          return RUN_TASK_INTERNAL_ERROR;
        }
    }
  else
    {
      if (fork_osp_scan_handler (task, target, from, report_id))
        {
          g_warning ("Couldn't fork OSP scan handler");
          return RUN_TASK_INTERNAL_ERROR;
        }
    }

  return RUN_TASK_OK_REQUESTED;
}

/**
 * @brief Get the number of retries on a scanner connection lost.
 *
 * @return The number of retries on a scanner connection lost.
 */
int
get_scanner_connection_retry ()
{
  return scanner_connection_retry;
}

/**
 * @brief Set the number of retries on a scanner connection lost.
 *
 * @param new_retry The number of retries on a scanner connection lost.
 */
void
set_scanner_connection_retry (int new_retry)
{
  if (new_retry >= 0)
    scanner_connection_retry = new_retry;
}



/**
 * @brief Fork a child to handle a CVE scan's calculating and inserting.
 *
 * A process is forked to run the task, but the forked process never returns.
 *
 * @param[in]   task        The task.
 * @param[in]   target      The target.
 *
 * @return 0 success, -1 error, -9 failed to fork.
 */
static int
fork_cve_scan_handler (task_t task, target_t target)
{
  int pid;
  char *report_id, *hosts, *exclude_hosts;
  gvm_hosts_t *gvm_hosts;
  gvm_host_t *gvm_host;

  assert (task);
  assert (target);

  if (create_current_report (task, &report_id, TASK_STATUS_REQUESTED))
    {
      g_debug ("   %s: failed to create report", __func__);
      return -1;
    }

  set_task_run_status (task, TASK_STATUS_REQUESTED);

  pid = fork ();
  switch (pid)
    {
      case 0:
        init_sentry ();
        break;
      case -1:
        /* Parent, failed to fork. */
        g_free (report_id);
        g_warning ("%s: Failed to fork: %s",
                   __func__,
                   strerror (errno));
        set_task_interrupted (task,
                              "Error forking scan handler."
                              "  Interrupting scan.");
        set_report_scan_run_status (global_current_report,
                                    TASK_STATUS_INTERRUPTED);
        global_current_report = (report_t) 0;
        current_scanner_task = 0;
        return -9;
      default:
        /* Parent, successfully forked. */
        g_free (report_id);
        global_current_report = 0;
        current_scanner_task = 0;
        g_debug ("%s: %i forked %i", __func__, getpid (), pid);
        return 0;
    }

  /* Child.
   *
   * Re-open DB and do prognostic calculation.  On success exit(0), else
   * exit(1). */
  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  /* Setup the task. */

  set_task_run_status (task, TASK_STATUS_RUNNING);

  setproctitle ("CVE: Handling scan %s", report_id);
  g_free (report_id);

  hosts = target_hosts (target);
  if (hosts == NULL)
    {
      set_task_interrupted (task,
                            "Error in target host list."
                            "  Interrupting scan.");
      set_report_scan_run_status (global_current_report, TASK_STATUS_INTERRUPTED);
      gvm_close_sentry ();
      exit (1);
    }

  exclude_hosts = target_exclude_hosts (target);

  reset_task (task);
  set_task_start_time_epoch (task, time (NULL));
  set_scan_start_time_epoch (global_current_report, time (NULL));

  /* Add the results. */

  gvm_hosts = gvm_hosts_new (hosts);
  free (hosts);

  if (gvm_hosts_exclude (gvm_hosts, exclude_hosts ?: "") < 0)
    {
      set_task_interrupted (task,
                              "Failed to exclude hosts."
                              "  Interrupting scan.");
      set_report_scan_run_status (global_current_report, TASK_STATUS_INTERRUPTED);
      gvm_hosts_free (gvm_hosts);
      free (exclude_hosts);
      gvm_close_sentry ();
      exit(1);
    }
  free (exclude_hosts);

  while ((gvm_host = gvm_hosts_next (gvm_hosts)))
    if (cve_scan_host (task, global_current_report, gvm_host))
      {
        set_task_interrupted (task,
                              "Failed to get nthlast report."
                              "  Interrupting scan.");
        set_report_scan_run_status (global_current_report, TASK_STATUS_INTERRUPTED);
        gvm_hosts_free (gvm_hosts);
        gvm_close_sentry ();
        exit (1);
      }
  gvm_hosts_free (gvm_hosts);

  /* Set the end states. */

  set_scan_end_time_epoch (global_current_report, time (NULL));
  set_task_end_time_epoch (task, time (NULL));
  set_task_run_status (task, TASK_STATUS_DONE);
  set_report_scan_run_status (global_current_report, TASK_STATUS_DONE);
  if (feature_enabled (FEATURE_ID_SECURITY_INTELLIGENCE_EXPORT))
    {
      queue_integration_report_for_export (global_current_report);
    }
  global_current_report = 0;
  current_scanner_task = (task_t) 0;
  gvm_close_sentry ();
  exit (0);
}

/**
 * @brief Start a CVE task.
 *
 * @param[in]   task    The task.
 *
 * @return \ref run_task_return_t result. Fork failures return
 *         RUN_TASK_INTERNAL_ERROR.
 */
static run_task_return_t
run_cve_task (task_t task)
{
  target_t target;

  target = task_target (task);
  if (target)
    {
      char *uuid;
      target_t found;

      uuid = target_uuid (target);
      if (find_target_with_permission (uuid, &found, "get_targets"))
        {
          g_free (uuid);
          return RUN_TASK_INTERNAL_ERROR;
        }
      g_free (uuid);
      if (found == 0)
        return RUN_TASK_PERMISSION_DENIED;
    }

  if (fork_cve_scan_handler (task, target))
    {
      g_warning ("Couldn't fork CVE scan handler");
      return RUN_TASK_INTERNAL_ERROR;
    }
  return RUN_TASK_OK_REQUESTED;
}


/* Tasks. */

/**
 * @brief Gets the current path of the relay mapper executable.
 *
 * @return The current relay mapper path.
 */
const char *
get_relay_mapper_path ()
{
  return relay_mapper_path;
}

/**
 * @brief Gets the current path of the relay mapper executable.
 *
 * @param[in]  new_path  The new relay mapper path.
 */
void
set_relay_mapper_path (const char *new_path)
{
  g_free (relay_mapper_path);
  relay_mapper_path = new_path ? g_strdup (new_path) : NULL;
}

/**
 * @brief Gets the info about a scanner relay as an XML entity_t.
 *
 * @param[in]  original_host    The original hostname or IP address.
 * @param[in]  original_port    The original port number.
 * @param[in]  protocol         The protocol to look for, e.g. "GMP" or "OSP".
 * @param[out] ret_entity       Return location for the parsed XML.
 *
 * @return 0: success, -1 error.
 */
static int
get_relay_info_entity (const char *original_host, int original_port,
                       const char *protocol, entity_t *ret_entity)
{
  gchar **cmd, *stdout_str, *stderr_str;
  int ret, exit_code;
  GError *err;
  entity_t relay_entity;

  if (ret_entity == NULL)
    return -1;

  *ret_entity = NULL;
  stdout_str = NULL;
  stderr_str = NULL;
  ret = -1;
  exit_code = -1;
  err = NULL;

  cmd = (gchar **) g_malloc (8 * sizeof (gchar *));
  cmd[0] = g_strdup (relay_mapper_path);
  cmd[1] = g_strdup ("--host");
  cmd[2] = g_strdup (original_host);
  cmd[3] = g_strdup ("--port");
  cmd[4] = g_strdup_printf ("%d", original_port);
  cmd[5] = g_strdup ("--protocol");
  cmd[6] = g_strdup (protocol);
  cmd[7] = NULL;

  if (g_spawn_sync (NULL,
                    cmd,
                    NULL,
                    G_SPAWN_SEARCH_PATH,
                    NULL,
                    NULL,
                    &stdout_str,
                    &stderr_str,
                    &exit_code,
                    &err) == FALSE)
    {
      g_warning ("%s: g_spawn_sync failed: %s",
                 __func__, err ? err->message : "");
      g_strfreev (cmd);
      g_free (stdout_str);
      g_free (stderr_str);
      return -1;
    }
  else if (exit_code)
    {
      g_warning ("%s: mapper exited with code %d",
                 __func__, exit_code);
      g_message ("%s: mapper stderr:\n%s", __func__, stderr_str);
      g_debug ("%s: mapper stdout:\n%s", __func__, stdout_str);
      g_strfreev (cmd);
      g_free (stdout_str);
      g_free (stderr_str);
      return -1;
    }

  relay_entity = NULL;
  if (parse_entity (stdout_str, &relay_entity))
    {
      g_warning ("%s: failed to parse mapper output",
                 __func__);
      g_message ("%s: mapper stdout:\n%s", __func__, stdout_str);
      g_message ("%s: mapper stderr:\n%s", __func__, stderr_str);
    }
  else
    {
      ret = 0;
      *ret_entity = relay_entity;
    }

  g_strfreev (cmd);
  g_free (stdout_str);
  g_free (stderr_str);

  return ret;
}

/**
 * @brief Gets a relay hostname and port for a sensor scanner.
 *
 * If no mapper is available, a copy of the original host, port and
 *  CA certificate are returned.
 *
 * @param[in]  original_host    The original hostname or IP address.
 * @param[in]  original_port    The original port number.
 * @param[in]  original_ca_cert The original CA certificate.
 * @param[in]  protocol         The protocol to look for, e.g. "GMP" or "OSP".
 * @param[out] new_host         The hostname or IP address of the relay.
 * @param[out] new_port         The port number of the relay.
 * @param[out] new_ca_cert      The CA certificate of the relay.
 *
 * @return 0 success, 1 relay not found, -1 error.
 */
int
slave_get_relay (const char *original_host,
                 int original_port,
                 const char *original_ca_cert,
                 const char *protocol,
                 gchar **new_host,
                 int *new_port,
                 gchar **new_ca_cert)
{
  int ret = -1;

  assert (new_host);
  assert (new_port);
  assert (new_ca_cert);

  if (relay_mapper_path == NULL)
    {
      *new_host = original_host ? g_strdup (original_host) : NULL;
      *new_port = original_port;
      *new_ca_cert = original_ca_cert ? g_strdup (original_ca_cert) : NULL;

      return 0;
    }
  else
    {
      entity_t relay_entity = NULL;

      if (get_relay_info_entity (original_host, original_port,
                                 protocol, &relay_entity) == 0)
        {
          entity_t host_entity, port_entity, ca_cert_entity;

          host_entity = entity_child (relay_entity, "host");
          port_entity = entity_child (relay_entity, "port");
          ca_cert_entity = entity_child (relay_entity, "ca_cert");

          if (host_entity && port_entity && ca_cert_entity)
            {
              if (entity_text (host_entity)
                  && entity_text (port_entity)
                  && strcmp (entity_text (host_entity), "")
                  && strcmp (entity_text (port_entity), ""))
                {
                  *new_host = g_strdup (entity_text (host_entity));
                  *new_port = atoi (entity_text (port_entity));

                  if (entity_text (ca_cert_entity)
                      && strcmp (entity_text (ca_cert_entity), ""))
                    {
                      *new_ca_cert = g_strdup (entity_text (ca_cert_entity));
                    }
                  else
                    {
                      *new_ca_cert = NULL;
                    }
                  ret = 0;
                }
              else
                {
                  // Consider relay not found if host or port is empty
                  ret = 1;
                }
            }
          else
            {
              g_warning ("%s: mapper output did not contain"
                         " HOST, PORT and CA_CERT",
                         __func__);
            }
          free_entity (relay_entity);
        }
    }

  return ret;
}

/* Prototype */
static run_task_return_t
run_openvasd_task (task_t task, int from, char **report_id);

#if ENABLE_AGENTS
/* Prototype */
static run_task_return_t
run_agent_control_task (task_t task, char **report_id);
#endif

/**
 * @brief Check if scans are currently blocked by the user's maintenance window.
 *
 * @param[in] user_uuid The UUID of the user.
 *
 * @return 1 if scans are blocked, 0 if not.
 */
static int
scans_blocked_by_maintenance_window (const char *user_uuid)
{
  gchar *timezone, *maintenance_ical;
  time_t now;

  if (user_uuid == NULL)
    {
      g_warning ("%s: user_uuid is NULL, skipping maintenance window check",
                 __func__);
      return 0;
    }

  timezone = setting_timezone_for_user (user_uuid);
  maintenance_ical = setting_maintenance_window_for_user (user_uuid);
  now = time (NULL);

  int window_active = 0;
  if (timezone && maintenance_ical && maintenance_ical[0] != '\0')
    window_active = icalendar_is_window_active (maintenance_ical, now, timezone);
  else
    g_debug ("%s: timezone or maintenance window setting not set,"
             " skipping maintenance window check", __func__);

  g_free (timezone);
  g_free (maintenance_ical);

  return window_active;
}

/**
 * @brief Check whether the task owner's maintenance window blocks a launch.
 *
 * @param[in]  task  Task to start or resume.
 *
 * @return Whether the task owner's maintenance window is active.
 */
gboolean
task_blocked_by_maintenance_window (task_t task)
{
  gchar *owner_uuid = task_owner_uuid (task);
  gboolean blocked =
    owner_uuid && scans_blocked_by_maintenance_window (owner_uuid);
  g_free (owner_uuid);
  return blocked;
}

/**
 * @brief Start or resume a task.
 *
 * A process will be forked to handle the task, but the forked process will
 * never return.
 *
 * @param[in]   task_id     The task ID.
 * @param[out]  report_id   The report ID.
 * @param[in]   from        0 start from beginning, 1 continue from stopped, 2
 *                          continue if stopped else start from beginning.
 *
 * @return \ref run_task_return_t result.
 */
static run_task_return_t
run_task (const char *task_id, char **report_id, int from)
{
  task_t task;
  scanner_t scanner;
  int ret;
  const char *permission;

  if (current_scanner_task)
    return RUN_TASK_PROCESS_BUSY;

  if (from == 0)
    permission = "start_task";
  else if (from == 1)
    permission = "resume_task";
  else
    {
      assert (0);
      permission = "internal_error";
    }

  task = 0;
  if (find_task_with_permission (task_id, &task, permission))
    return RUN_TASK_INTERNAL_ERROR;
  if (task == 0)
    return RUN_TASK_NOT_FOUND;

  if (task_blocked_by_maintenance_window (task))
    {
      g_message ("%s: task %s cannot be started or resumed"
                 " during the task owner's maintenance window",
                 __func__, task_id);
      return RUN_TASK_MAINTENANCE;
    }

  scanner = task_scanner (task);
  assert (scanner);
  ret = check_available ("scanner", scanner, "get_scanners");
  if (ret)
    return ret == 99 ? RUN_TASK_PERMISSION_DENIED : RUN_TASK_INTERNAL_ERROR;

  if (scanner_type (scanner) == SCANNER_TYPE_CVE)
    return run_cve_task (task);

  if (scanner_type (scanner) == SCANNER_TYPE_OPENVAS
      || scanner_type (scanner) == SCANNER_TYPE_OSP_SENSOR)
    return run_osp_task (task, from, report_id);

  if (scanner_type (scanner) == SCANNER_TYPE_OPENVASD
      || scanner_type (scanner) == SCANNER_TYPE_OPENVASD_SENSOR
#if ENABLE_SCAN_CLUSTER
      || scanner_type (scanner) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
#endif
     )
    return run_openvasd_task (task, from, report_id);

#if ENABLE_AGENTS
  if (scanner_type (scanner) == SCANNER_TYPE_AGENT_CONTROLLER
    || scanner_type (scanner) == SCANNER_TYPE_AGENT_CONTROLLER_SENSOR)
    {
      if (from == 1)
        // Resume task is not supported by agent controller
        return RUN_TASK_RESUME_UNSUPPORTED;
      return run_agent_control_task (task, report_id);
    }
#endif

#if ENABLE_CONTAINER_SCANNING
  if (scanner_type (scanner) == SCANNER_TYPE_CONTAINER_IMAGE)
    return run_container_image_task (task, from, report_id);
#endif

#if ENABLE_WEB_APPLICATION_SCANNING
  if (scanner_type (scanner) == SCANNER_TYPE_WEB_APPLICATION)
    {
      if (from == 1)
        // Resume task is not supported in initial version.
        return RUN_TASK_RESUME_UNSUPPORTED;
      return run_web_application_task (task, 0, report_id);
    }
#endif

  /* Known scanner types can remain in the database when compiled out. */
  if (check_scanner_feature (scanner_type (scanner)) != SCANNER_FEATURE_OK)
    return RUN_TASK_FEATURE_DISABLED;
  return RUN_TASK_INTERNAL_ERROR; // Unknown scanner type
}

/**
 * @brief Start a task.
 *
 * A process will be forked to handle the task, but the forked process will
 * never return.
 *
 * @param[in]   task_id    The task ID.
 * @param[out]  report_id  The report ID.
 *
 * @return \ref run_task_return_t result.
 */
run_task_return_t
start_task (const char *task_id, char **report_id)
{
  if (acl_user_may ("start_task") == 0)
    return RUN_TASK_PERMISSION_DENIED;

  return run_task (task_id, report_id, 0);
}

/**
 * @brief Stop an OSP task.
 *
 * @param[in]   task  The task.
 *
 * @return 0 on success, else an other error code.
 */
static int
stop_osp_task (task_t task)
{
  osp_connection_t *connection;
  int ret = -1;
  report_t scan_report;
  char *scan_id;
  task_t previous_task;
  report_t previous_report;

  scan_report = task_running_report (task);
  if (!scan_report)
    return 0;

  previous_task = current_scanner_task;
  previous_report = global_current_report;

  scan_id = report_uuid (scan_report);
  if (!scan_id)
    goto end_stop_osp;
  connection = osp_scanner_connect (task_scanner (task));
  if (!connection)
    goto end_stop_osp;

  current_scanner_task = task;
  global_current_report = task_running_report (task);
  set_task_run_status (task, TASK_STATUS_STOP_REQUESTED);
  ret = osp_stop_scan (connection, scan_id, NULL);
  osp_connection_close (connection);
  if (ret)
    goto end_stop_osp;

  connection = osp_scanner_connect (task_scanner (task));
  if (!connection)
    goto end_stop_osp;
  ret = osp_delete_scan (connection, scan_id);
  if (ret)
    ret = 4;
  osp_connection_close (connection);

end_stop_osp:
  g_free (scan_id);
  set_task_end_time_epoch (task, time (NULL));
  set_task_run_status (task, TASK_STATUS_STOPPED);
  if (scan_report)
    {
      set_scan_end_time_epoch (scan_report, time (NULL));
      set_report_scan_run_status (scan_report, TASK_STATUS_STOPPED);
    }
  current_scanner_task = previous_task;
  global_current_report = previous_report;
  return ret;
}

/**
 * @brief Map an OSP stop protocol result to a stop request result.
 *
 * @param[in]   rc  The stop_osp_task (..) return code.
 *
 * @return \ref stop_task_return_t result; unknown backend values map to
 *         STOP_TASK_INTERNAL_ERROR.
 */
static stop_task_return_t
map_stop_osp_task_rc_to_stop_task_rc (int rc)
{
  switch (rc)
    {
      case -1: return STOP_TASK_INTERNAL_ERROR;
      case  0: return STOP_TASK_OK_STOPPED;
      case  1: return STOP_TASK_SEND_INTERNAL_ERROR;
      case  2: return STOP_TASK_SEND_TIMEOUT;
      case  3: return STOP_TASK_RECEIVE_TIMEOUT;
      case  4: return STOP_TASK_DELETE_FAILED;
      default: return STOP_TASK_INTERNAL_ERROR;
    }
}

/**
 * @brief Map an openvasd stop result to a stop request result.
 *
 * @param[in]  rc  Backend stop result (direct 0/-1, cluster 0/1), or the
 *                wrapper's STOP_TASK_FEATURE_DISABLED prerequisite rejection.
 *
 * @return \ref stop_task_return_t result; unknown backend values map to
 *         STOP_TASK_INTERNAL_ERROR.
 */
static stop_task_return_t
map_stop_openvasd_task_rc_to_stop_task_rc (int rc)
{
  switch (rc)
    {
      case 0: return STOP_TASK_OK_STOPPED;
      case 1: return STOP_TASK_OK_STOP_REQUESTED;
      case STOP_TASK_FEATURE_DISABLED: return STOP_TASK_FEATURE_DISABLED;
      default: return STOP_TASK_INTERNAL_ERROR;
    }
}

/**
 * @brief Initiate stopping a task.
 *
 * @param[in]  task  Task.
 *
 * @return \ref stop_task_return_t success result; STOP_TASK_OK_STOPPED also
 *         covers an already pending stop or deletion without changing its status.
 */
stop_task_return_t
stop_task_internal (task_t task)
{
  task_status_t run_status;
  task_t previous_task;
  report_t previous_report;

  previous_task = current_scanner_task;
  previous_report = global_current_report;

  run_status = task_run_status (task);
  if (run_status == TASK_STATUS_REQUESTED
      || run_status == TASK_STATUS_RUNNING
      || run_status == TASK_STATUS_QUEUED)
    {
      current_scanner_task = task;
      global_current_report = task_running_report (task);
      set_task_run_status (task, TASK_STATUS_STOP_REQUESTED);
      current_scanner_task = previous_task;
      global_current_report = previous_report;
      return STOP_TASK_OK_STOP_REQUESTED;
    }

  return STOP_TASK_OK_STOPPED;
}

static int
stop_openvasd_task (task_t task);

/**
 * @brief Initiate stopping a task.
 *
 * @param[in]  task_id  Task UUID.
 *
 * @return \ref stop_task_return_t result.
 */
stop_task_return_t
stop_task (const char *task_id)
{
  task_t task;

  if (acl_user_may ("stop_task") == 0)
    return STOP_TASK_PERMISSION_DENIED;

  task = 0;
  if (find_task_with_permission (task_id, &task, "stop_task"))
    return STOP_TASK_INTERNAL_ERROR;
  if (task == 0)
    return STOP_TASK_NOT_FOUND;

  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_OPENVAS
      || scanner_type (task_scanner (task)) == SCANNER_TYPE_OSP_SENSOR)
    return map_stop_osp_task_rc_to_stop_task_rc (stop_osp_task (task));

  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_OPENVASD
      || scanner_type (task_scanner (task)) == SCANNER_TYPE_OPENVASD_SENSOR
#if ENABLE_SCAN_CLUSTER
      || scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD
#endif
     )
    return map_stop_openvasd_task_rc_to_stop_task_rc (stop_openvasd_task (task));

#if ENABLE_CONTAINER_SCANNING
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_CONTAINER_IMAGE)
    return stop_container_image_task (task);
#endif

#if ENABLE_WEB_APPLICATION_SCANNING
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_WEB_APPLICATION)
    return stop_web_application_task (task);
#endif

  return stop_task_internal (task);
}

/**
 * @brief Resume a task.
 *
 * A process will be forked to handle the task, but the forked process will
 * never return.
 *
 * @param[in]   task_id    Task UUID.
 * @param[out]  report_id  If successful, ID of the resultant report.
 *
 * @return \ref run_task_return_t result.
 */
run_task_return_t
resume_task (const char *task_id, char **report_id)
{
  task_t task;
  task_status_t run_status;

  if (acl_user_may ("resume_task") == 0)
    return RUN_TASK_PERMISSION_DENIED;

  task = 0;
  if (find_task_with_permission (task_id, &task, "resume_task"))
    return RUN_TASK_INTERNAL_ERROR;
  if (task == 0)
    return RUN_TASK_NOT_FOUND;

  run_status = task_run_status (task);
  if ((run_status == TASK_STATUS_STOPPED)
      || (run_status == TASK_STATUS_INTERRUPTED))
    return run_task (task_id, report_id, 1);
  return RUN_TASK_INVALID_RESUME_STATE;
}

/**
 * @brief Reassign a task to another slave.
 *
 * @param[in]  task_id    UUID of task.
 * @param[in]  slave_id   UUID of slave.
 *
 * @return 0 success, 2 task not found,
 *         3 slave not found, 4 slaves not supported by scanner, 5 task cannot
 *         be stopped currently, 6 scanner does not allow stopping, 7 new
 *         scanner does not support slaves, 98 stop and resume permission
 *         denied, 99 permission denied, -1 error.
 */
int
move_task (const char *task_id, const char *slave_id)
{
  task_t task;
  int task_scanner_type, slave_scanner_type;
  scanner_t slave, scanner;
  task_status_t status;
  int should_resume_task = 0;

  if (task_id == NULL)
    return -1;
  if (slave_id == NULL)
    return -1;

  if (acl_user_may ("modify_task") == 0)
    return 99;

  /* Find the task. */

  if (find_task_with_permission (task_id, &task, "get_tasks"))
    return -1;
  if (task == 0)
    return 2;

  /* Make sure destination scanner supports slavery. */

  if (strcmp (slave_id, "") == 0)
    slave_id = SCANNER_UUID_DEFAULT;

  if (find_scanner_with_permission (slave_id, &slave, "get_scanners"))
    return -1;
  if (slave == 0)
    return 3;

  slave_scanner_type = scanner_type (slave);
  if (slave_scanner_type != SCANNER_TYPE_OPENVAS)
    return 7;

  /* Make sure current scanner supports slavery. */

  scanner = task_scanner (task);
  if (scanner == 0)
    return -1;

  task_scanner_type = scanner_type (scanner);
  if (task_scanner_type != SCANNER_TYPE_OPENVAS)
    return 4;

  /* Stop task if required. */

  status = task_run_status (task);

  switch (status)
    {
      case TASK_STATUS_DELETE_REQUESTED:
      case TASK_STATUS_DELETE_ULTIMATE_REQUESTED:
      case TASK_STATUS_DELETE_WAITING:
      case TASK_STATUS_DELETE_ULTIMATE_WAITING:
      case TASK_STATUS_REQUESTED:
      case TASK_STATUS_PROCESSING:
        // Task cannot be stopped now
        return 5;
        break;
      case TASK_STATUS_RUNNING:
      case TASK_STATUS_QUEUED:
        if (task_scanner_type == SCANNER_TYPE_CVE)
          return 6;
        // Check permissions to stop and resume task
        if (acl_user_has_access_uuid ("task", task_id, "stop_task", 0)
            && acl_user_has_access_uuid ("task", task_id, "resume_task", 0))
          {
            // Stop the task, wait and resume after changes
            stop_task_internal (task);
            should_resume_task = 1;

            status = task_run_status (task);
            while (task_status_stopping (status))
              {
                sleep (5);
                status = task_run_status (task);
              }
          }
        else
          return 98;
        break;
      case TASK_STATUS_STOP_REQUESTED:
      case TASK_STATUS_STOP_WAITING:
        while (task_status_stopping (status))
          {
            sleep (5);
            status = task_run_status (task);
          }
        break;
      default:
        break;
    }

  /* Update scanner. */

  set_task_scanner (task, slave);

  /* Resume task if required. */

  if (should_resume_task)
    resume_task (task_id, NULL);

  return 0;
}


/* Credentials. */

/**
 * @brief Get the written-out name of an LSC Credential type.
 *
 * @param[in]  abbreviation  The type abbreviation.
 *
 * @return The written-out type name.
 */
const char*
credential_full_type (const char* abbreviation)
{
  if (abbreviation == NULL)
    return NULL;
  else if (strcasecmp (abbreviation, "cc") == 0)
    return "client certificate";
#if ENABLE_CREDENTIAL_STORES
  else if (strcasecmp (abbreviation, "cs_krb5") ==0)
    return "Credential store Kerberos 5";
  else if (strcasecmp (abbreviation, "cs_pw") == 0)
    return "Credential store password only";
  else if (strcasecmp (abbreviation, "cs_snmp") == 0)
    return "Credential store SNMP";
  else if (strcasecmp (abbreviation, "cs_up") == 0)
    return "Credential store username + password";
  else if (strcasecmp (abbreviation, "cs_usk") == 0)
    return "Credential store username + SSH key";
#endif
#if ENABLE_AD_INTEGRATION
  else if (strcasecmp (abbreviation, "ad") == 0)
    return "LDAP/AD";
#endif
  else if (strcasecmp (abbreviation, "krb5") == 0)
    return "Kerberos 5";
  else if (strcasecmp (abbreviation, "pw") == 0)
    return "password only";
  else if (strcasecmp (abbreviation, "snmp") == 0)
    return "SNMP";
  else if (strcasecmp (abbreviation, "up") == 0)
    return "username + password";
  else if (strcasecmp (abbreviation, "usk") == 0)
    return "username + SSH key";
  else
    return abbreviation;
}


/* System reports. */

/**
 * @brief Get a performance report from an OSP scanner.
 *
 * @param[in]  scanner          The scanner to get the performance report from.
 * @param[in]  start            The start time of the performance report.
 * @param[in]  end              The end time of the performance report.
 * @param[in]  titles           The end titles for the performance report.
 * @param[out] performance_str  The performance string.
 * @param[out] error            Error return.
 *
 * @return 0 if successful, 6 could not connect to scanner or failed to get
 *         performance report
 */
static int
get_osp_performance_string (scanner_t scanner, int start, int end,
                            const char *titles, gchar **performance_str,
                            gchar **error)
{
  osp_connect_data_t *conn_data;
  int return_value;
  osp_connection_t *connection = NULL;
  int connection_retry;
  osp_get_performance_opts_t opts;

  conn_data = osp_connect_data_from_scanner (scanner);

  connection_retry = get_scanner_connection_retry ();
  connection = osp_connect_with_data (conn_data);
  while (connection == NULL && connection_retry > 0)
    {
      sleep(1);
      connection = osp_connect_with_data (conn_data);
      connection_retry--;
    }

  osp_connect_data_free (conn_data);

  if (connection == NULL)
    {
      *error = g_strdup("Could not connect to scanner");
      return 6;
    }

  opts.start = start;
  opts.end = end;
  opts.titles = g_strdup (titles);

  return_value = osp_get_performance_ext (connection, opts,
                                          performance_str, error);

  if (return_value)
    {
      osp_connection_close (connection);
      g_warning ("Error getting OSP performance report: %s", *error);
      g_free (opts.titles);
      return 6;
    }

  osp_connection_close (connection);
  g_free (opts.titles);

  return 0;
}

/**
 * @brief Get a performance report from an openvasd scanner.
 *
 * @copydetails get_osp_performance_string
 */
static int
get_openvasd_performance_string (scanner_t scanner, int start, int end,
                                 const char *titles, gchar **performance_str,
                                 gchar **error)
{
  http_scanner_connector_t connector;
  int err;
  openvasd_get_performance_opts_t opts;

  connector = http_scanner_connect (scanner, NULL);
  if (!connector)
    {
      *error = g_strdup ("Could not connect to scanner");
      return 6;
    }

  opts.start = start;
  opts.end = end;
  opts.titles = titles;

  err = openvasd_parsed_performance (connector, opts, performance_str, error);
  if (err)
    {
      g_warning ("Error getting openvasd performance report: %s", *error);
      http_scanner_connector_free (connector);
      return 6;
    }

  http_scanner_connector_free (connector);
  return 0;
}

/**
 * @brief Get a performance report using the scanner's protocol.
 *
 * @param[in]  scanner          Scanner to query.
 * @param[in]  start            Start time.
 * @param[in]  end              End time.
 * @param[in]  titles           Requested report titles.
 * @param[out] performance_str  Performance report.
 * @param[out] error            Error message on connection/request failure.
 *
 * @return 0 success, 6 connection/request failure,
 *         SYSTEM_REPORT_UNSUPPORTED_SCANNER if the scanner type is unsupported.
 */
static int
get_performance_string (scanner_t scanner, int start, int end,
                        const char *titles, gchar **performance_str,
                        gchar **error)
{
  switch (scanner_type (scanner))
    {
      case SCANNER_TYPE_OPENVAS:
      case SCANNER_TYPE_OSP_SENSOR:
        return get_osp_performance_string (scanner, start, end, titles,
                                           performance_str, error);
      case SCANNER_TYPE_OPENVASD:
      case SCANNER_TYPE_OPENVASD_SENSOR:
        return get_openvasd_performance_string (scanner, start, end, titles,
                                                performance_str, error);
      case SCANNER_TYPE_CVE:
      case SCANNER_TYPE_AGENT_CONTROLLER:
      case SCANNER_TYPE_AGENT_CONTROLLER_SENSOR:
      case SCANNER_TYPE_CONTAINER_IMAGE:
      case SCANNER_TYPE_WEB_APPLICATION:
      case SCANNER_TYPE_SCAN_CLUSTER_OPENVASD:
      default:
        return SYSTEM_REPORT_UNSUPPORTED_SCANNER;
    }
}

/**
 * @brief Header for fallback system report.
 */
#define FALLBACK_SYSTEM_REPORT_HEADER \
"This is the most basic, fallback report.  The system can be configured to\n" \
"produce more powerful reports.  Please contact your system administrator\n" \
"for more information.\n\n"

/**
 * @brief Get the fallback report as a string.
 *
 * @param[in]  fallback_report  The string for the fallback report.
 */
static void
get_fallback_report_string(GString *fallback_report)
{
  int ret;
  double load[3];
  GError *get_error;
  gchar *output;
  gsize output_len;

  g_string_append_printf (fallback_report, FALLBACK_SYSTEM_REPORT_HEADER);

  ret = getloadavg (load, 3);
  if (ret == 3)
    {
      g_string_append_printf (fallback_report,
                              "Load average for past minute:     %.1f\n",
                              load[0]);
      g_string_append_printf (fallback_report,
                              "Load average for past 5 minutes:  %.1f\n",
                              load[1]);
      g_string_append_printf (fallback_report,
                              "Load average for past 15 minutes: %.1f\n",
                              load[2]);
    }
  else
    g_string_append (fallback_report, "Error getting load averages.\n");

  get_error = NULL;
  g_file_get_contents ("/proc/meminfo",
                       &output,
                       &output_len,
                       &get_error);

  if (get_error)
    g_error_free (get_error);
  else
    {
      gchar *safe;
      g_string_append (fallback_report, "\n/proc/meminfo:\n\n");
      safe = g_markup_escape_text (output, strlen (output));
      g_free (output);
      g_string_append (fallback_report, safe);
      g_free (safe);
    }
}

/**
 * @brief Command called by get_system_report_types.
 *        gvmcg stands for gvm-create-graphs.
 */
#define COMMAND "gvmcg 0 titles"

/**
 * @brief Get system report types.
 *
 * @param[in]   required_type  Single type to limit types to.
 * @param[out]  types          Types on success.
 * @param[out]  start          Actual start of types, which caller must free.
 * @param[out]  slave_id       ID of slave.
 *
 * @return 0 if successful, 1 failed to find report type, 2 failed to find
 *         slave, 3 serving the fallback, 4 could not connect to slave,
 *         5 authentication failed, 6 failed to get system report,
 *         SYSTEM_REPORT_UNSUPPORTED_SCANNER for an unsupported scanner type,
 *         -1 otherwise.
 */
static int
get_system_report_types (const char *required_type, gchar ***start,
                         gchar ***types, const char *slave_id)
{
  gchar *astdout = NULL;
  gchar *astderr = NULL;
  gchar *slave_error = NULL;
  GError *err = NULL;
  gint exit_status;

  if (slave_id && strcmp (slave_id, "0"))
    {
      int ret;
      scanner_t slave;

      slave = 0;

      if (find_scanner_with_permission (slave_id, &slave, "get_scanners"))
        return -1;
      if (slave == 0)
        return 2;

      ret = get_performance_string (slave, 0, 0, "titles",
                                    &astdout, &slave_error);

      if (ret)
        {
          g_free (slave_error);
          return ret;
        }
    }
  else
    {
      g_debug ("   command: " COMMAND);

      if ((g_spawn_command_line_sync (COMMAND,
                                      &astdout,
                                      &astderr,
                                      &exit_status,
                                      &err)
          == FALSE)
          || (WIFEXITED (exit_status) == 0)
          || WEXITSTATUS (exit_status))
        {
          g_debug ("%s: gvmcg failed with %d", __func__, exit_status);
          g_debug ("%s: stdout: %s", __func__, astdout);
          g_debug ("%s: stderr: %s", __func__, astderr);
          g_free (astdout);
          g_free (astderr);
          *start = *types = g_malloc0 (sizeof (gchar*) * 2);
          (*start)[0] = g_strdup ("fallback Fallback Report");
          (*start)[0][strlen ("fallback")] = '\0';
          return 3;
        }
    }

  if (astdout)
    {
      char **type;
      *start = *types = type = g_strsplit (g_strchomp (astdout), "\n", 0);
      while (*type)
        {
          char *space;
          space = strchr (*type, ' ');
          if (space == NULL)
            {
              g_strfreev (*types);
              *types = NULL;
              g_free (astdout);
              g_free (astderr);
              g_free (slave_error);
              return -1;
            }
          *space = '\0';
          if (required_type && (strcmp (*type, required_type) == 0))
            {
              char **next;
              /* Found the single given type. */
              next = type + 1;
              while (*next)
                {
                  free (*next);
                  next++;
                }
              next = type + 1;
              *next = NULL;
              *types = type;
              g_free (astdout);
              g_free (astderr);
              g_free (slave_error);
              return 0;
            }
          type++;
        }
      if (required_type)
        {
          /* Failed to find the single given type. */
          g_free (astdout);
          g_free (astderr);
          g_free (slave_error);
          g_strfreev (*types);
          return 1;
        }
    }
  else
    *start = *types = g_malloc0 (sizeof (gchar*));

  g_free (astdout);
  g_free (astderr);
  g_free (slave_error);
  return 0;
}

#undef COMMAND

/**
 * @brief Initialise a system report type iterator.
 *
 * @param[in]  iterator    Iterator.
 * @param[in]  type        Single report type to iterate over, NULL for all.
 * @param[in]  slave_id    ID of slave to get reports from.  0 for local.
 *
 * @return 0 on success, 1 failed to find report type, 2 failed to find slave,
 *         3 used the fallback report,  4 could not connect to slave,
 *         5 authentication failed, 6 failed to get system report,
 *         SYSTEM_REPORT_UNSUPPORTED_SCANNER for an unsupported scanner type,
 *         99 permission denied, -1 on error.
 */
int
init_system_report_type_iterator (report_type_iterator_t* iterator,
                                  const char* type,
                                  const char* slave_id)
{
  int ret;

  if (acl_user_may ("get_system_reports") == 0)
    return 99;

  ret = get_system_report_types (type, &iterator->start, &iterator->current,
                                 slave_id);
  if (ret == 0 || ret == 3)
    {
      iterator->current--;
      return ret;
    }
  return ret;
}

/**
 * @brief Cleanup a report type iterator.
 *
 * @param[in]  iterator  Iterator.
 */
void
cleanup_report_type_iterator (report_type_iterator_t* iterator)
{
  g_strfreev (iterator->start);
}

/**
 * @brief Increment a report type iterator.
 *
 * The caller must stop using this after it returns FALSE.
 *
 * @param[in]  iterator  Task iterator.
 *
 * @return TRUE if there was a next item, else FALSE.
 */
gboolean
next_report_type (report_type_iterator_t* iterator)
{
  iterator->current++;
  if (*iterator->current == NULL) return FALSE;
  return TRUE;
}

/**
 * @brief Return the name from a report type iterator.
 *
 * @param[in]  iterator  Iterator.
 *
 * @return Name.
 */
const char*
report_type_iterator_name (report_type_iterator_t* iterator)
{
  return (const char*) *iterator->current;
}

/**
 * @brief Return the title from a report type iterator.
 *
 * @param[in]  iterator  Iterator.
 *
 * @return Title.
 */
const char*
report_type_iterator_title (report_type_iterator_t* iterator)
{
  const char *name = *iterator->current;
  return name + strlen (name) + 1;
}

/**
 * @brief Default duration for system reports.
 */
#define DEFAULT_DURATION 86400L

/**
 * @brief Generate params for gvmcg or OSP get_performance.
 *
 * @param[in]  duration     The duration as a string
 * @param[in]  start_time   The start time as a string
 * @param[in]  end_time     The end time as a string
 * @param[out] param_1      Output of the first parameter (start or duration)
 * @param[out] param_2      Output of the second parameter (end time)
 * @param[out] params_count The number of valid parameters
 */
void
parse_performance_params (const char *duration,
                          const char *start_time,
                          const char *end_time,
                          time_t *param_1,
                          time_t *param_2,
                          int *params_count)
{
  time_t start_time_num, end_time_num, duration_num;
  start_time_num = 0;
  end_time_num = 0;
  duration_num = 0;

  *param_1 = 0;
  *param_2 = 0;
  *params_count = 0;

  if (duration && strcmp (duration, ""))
    {
      duration_num = atol (duration);
      if (duration_num == 0)
        return;
    }
  if (start_time && strcmp (start_time, ""))
    {
      start_time_num = parse_iso_time (start_time);
      if (start_time_num == 0)
        return;
    }
  if (end_time && strcmp (end_time, ""))
    {
      end_time_num = parse_iso_time (end_time);
      if (end_time_num == 0)
        return;
    }

  if (start_time && strcmp (start_time, ""))
    {
      if (end_time && strcmp (end_time, ""))
        {
          *param_1 = start_time_num;
          *param_2 = end_time_num;
          *params_count = 2;
        }
      else if (duration && strcmp (duration, ""))
        {
          *param_1 = start_time_num;
          *param_2 = start_time_num + duration_num;
          *params_count = 2;
        }
      else
        {
          *param_1 = start_time_num;
          *param_2 = start_time_num + DEFAULT_DURATION;
          *params_count = 2;
        }
    }
  else if (end_time && strcmp (end_time, ""))
    {
      if (duration && strcmp (duration, ""))
        {
          *param_1 = end_time_num - duration_num;
          *param_2 = end_time_num;
          *params_count = 2;
        }
      else
        {
          *param_1 = end_time_num - DEFAULT_DURATION,
          *param_1 = end_time_num,
          *params_count = 2;
        }
    }
  else
    {
      if (duration && strcmp (duration, ""))
        {
          *param_1 = duration_num;
          *params_count = 1;
        }
      else
        {
          *param_1 = DEFAULT_DURATION;
          *params_count = 1;
        }
    }
}

/**
 * @brief Get a system report.
 *
 * @param[in]  name       Name of report.
 * @param[in]  duration   Time range of report, in seconds.
 * @param[in]  start_time Time of first data point in report.
 * @param[in]  end_time   Time of last data point in report.
 * @param[in]  slave_id   ID of slave to get report from.  0 for local.
 * @param[out] report     On success, report in base64 if such a report exists
 *                        else NULL.  Arbitrary on error.
 *
 * @return 0 if successful (including failure to find report), -1 on error,
 *         2 could not find slave scanner,
 *         3 if used the fallback report or got an error message to print,
 *         SYSTEM_REPORT_UNSUPPORTED_SCANNER for an unsupported scanner type.
 */
int
manage_system_report (const char *name, const char *duration,
                      const char *start_time, const char *end_time,
                      const char *slave_id, char **report)
{
  gchar *astdout = NULL;
  gchar *astderr = NULL;
  gchar *slave_error = NULL;
  GError *err = NULL;
  GString *buffer = NULL;
  gint exit_status;
  gint return_code = 0;
  gchar *command = NULL;
  time_t cmd_param_1, cmd_param_2;
  int params_count;

  assert (name);

  parse_performance_params (duration, start_time, end_time,
                            &cmd_param_1, &cmd_param_2, &params_count);

  *report = NULL;

  if (params_count == 0)
    return manage_system_report ("blank", NULL, NULL, NULL, NULL, report);

  if (slave_id && strcmp (slave_id, "0"))
    {
      scanner_t slave;

      slave = 0;

      if (find_scanner_with_permission (slave_id, &slave, "get_scanners"))
        return -1;
      if (slave == 0)
        return 2;

      if (params_count == 1)
        {
          // only duration
          time_t now;
          now = time (NULL);
          return_code = get_performance_string (slave, now - cmd_param_1, now,
                                                name, report, &slave_error);
        }
      else
        {
          // start and end time
          return_code = get_performance_string (slave, cmd_param_1, cmd_param_2,
                                                name, report, &slave_error);
        }
    }
  else
    {
      if (!g_find_program_in_path ("gvmcg"))
        {
          buffer = g_string_new ("");
          get_fallback_report_string(buffer);
          *report = g_string_free (buffer, FALSE);
          return_code = 7;
        }
      else
        {
          /* For simplicity, it's up to the command to do the base64
           * encoding.
           */
          if (params_count == 1)
            command = g_strdup_printf ("gvmcg %ld %s",
                                       cmd_param_1,
                                       name);
          else
            command = g_strdup_printf ("gvmcg %ld %ld %s",
                                       cmd_param_1,
                                       cmd_param_2,
                                       name);

          g_debug ("   command: %s", command);

          if ((g_spawn_command_line_sync (command,
                                          &astdout,
                                          &astderr,
                                          &exit_status,
                                          &err)
               == FALSE)
              || (WIFEXITED (exit_status) == 0)
              || WEXITSTATUS (exit_status))
            {
              return_code = 3;

              g_warning ("%s: Failed to create performance graph -- %s",
                         __func__, astderr);
              g_debug ("%s: gvmcg failed with %d", __func__, exit_status);
              g_debug ("%s: stdout: %s", __func__, astdout);
              g_debug ("%s: stderr: %s", __func__, astderr);
            }
          g_free (command);
        }
    }

  if (return_code == 3 || return_code == 6)
    {
      buffer = g_string_new ("");
      g_string_append_printf (buffer,
                              "Failed to create performance graph: %s",
                              (return_code == 3 ? astderr : slave_error));
      *report = g_string_free (buffer, FALSE);
    }

  g_free (astderr);
  g_free (slave_error);

  if (return_code == SYSTEM_REPORT_UNSUPPORTED_SCANNER)
    {
      g_free (astdout);
      return return_code;
    }

  if (return_code == 6 || return_code == 7)
    return_code = 3;

  if ((astdout == NULL || strlen (astdout) == 0) &&
      *report == NULL)
    {
      g_free (astdout);
      if (strcmp (name, "blank") == 0)
        return -1;
      return manage_system_report ("blank", NULL, NULL, NULL,
                                   NULL, report);
    }
  else if (*report == NULL)
    *report = astdout;
  else
    g_free (astdout);

  return return_code;
}


/* Scheduling. */

/**
 * @brief Flag for manage_auth_allow_all.
 *
 * 1 if set via scheduler, 2 if set via event, else 0.
 */
int authenticate_allow_all = 0;

/**
 * @brief UUID of user whose scheduled task is to be started (in connection
 *        with authenticate_allow_all).
 */
static gchar* schedule_user_uuid = NULL;

/**
 * @brief Ensure that any subsequent authentications succeed.
 *
 * @param[in]  scheduled  Whether this is happening from the scheduler.
 */
void
manage_auth_allow_all (int scheduled)
{
  authenticate_allow_all = scheduled ? 1 : 2;
}

/**
 * @brief Access UUID of user that scheduled the current task.
 *
 * @return UUID of user that scheduled the current task.
 */
const gchar*
get_scheduled_user_uuid ()
{
  return schedule_user_uuid;
}

/**
 * @brief Set UUID of user that scheduled the current task.
 * The previous value is freed and a copy of the UUID is created.
 *
 * @param user_uuid UUID of user that scheduled the current task.
 */
void
set_scheduled_user_uuid (const gchar* user_uuid)
{
  gchar *user_uuid_copy = user_uuid ? g_strdup (user_uuid) : NULL;
  g_free (schedule_user_uuid);
  schedule_user_uuid = user_uuid_copy;
}

/**
 * @brief Task info, for scheduler.
 */
typedef struct
{
  gchar *owner_uuid;   ///< UUID of owner.
  gchar *owner_name;   ///< Name of owner.
  gchar *task_uuid;    ///< UUID of task.
} scheduled_task_t;

/**
 * @brief Create a schedule task structure.
 *
 * @param[in] task_uuid   UUID of task.
 * @param[in] owner_uuid  UUID of owner.
 * @param[in] owner_name  Name of owner.
 *
 * @return Scheduled task structure.
 */
static scheduled_task_t *
scheduled_task_new (const gchar* task_uuid, const gchar* owner_uuid,
                    const gchar* owner_name)
{
  scheduled_task_t *scheduled_task;

  scheduled_task = g_malloc (sizeof (*scheduled_task));
  scheduled_task->task_uuid = g_strdup (task_uuid);
  scheduled_task->owner_uuid = g_strdup (owner_uuid);
  scheduled_task->owner_name = g_strdup (owner_name);

  return scheduled_task;
}

/**
 * @brief Set UUID of user that scheduled the current task.
 *
 * @param[in] scheduled_task  Scheduled task.
 */
static void
scheduled_task_free (scheduled_task_t *scheduled_task)
{
  g_free (scheduled_task->task_uuid);
  g_free (scheduled_task->owner_uuid);
  g_free (scheduled_task->owner_name);
  g_free (scheduled_task);
}

/**
 * @brief Scheduled task queue item.
 *        Used for deduplicating scheduled tasks in the queue.
 */
typedef struct
{
  scheduled_task_t *task;                 ///< Pointer to the scheduled task.
  scheduled_task_action_t action;          ///< Action to be performed.
} scheduled_task_item_t;

/**
 * @brief Scheduled task runner.
 */
typedef struct
{
  pid_t pid;  ///< Process ID of the scheduled task runner.
  int fd;      //< File descriptor for communication with the scheduled runner.
  scheduled_task_t *scheduled_task;         ///< Pointer to the scheduled task.
  scheduled_task_startup_status_t status;   ///< Startup status of the runner.
  scheduled_task_action_t action;           ///< Action to be performed.
} scheduled_task_runner_t;

/**
 * @brief Create a scheduled task runner structure.
 *
 * @param[in] pid             Process ID of the runner.
 * @param[in] pipe_fd         Pipe file descriptor for communication.
 * @param[in] scheduled_task  Scheduled task.
 * @param[in] action          Action to be performed by the runner.
 *
 * @return Scheduled task runner structure.
 */
static scheduled_task_runner_t *
scheduled_task_runner_new (pid_t pid,
                           int pipe_fd,
                           scheduled_task_t *scheduled_task,
                           scheduled_task_action_t action)
{
  if (!scheduled_task)
    return NULL;

  scheduled_task_runner_t *runner;

  runner = g_malloc (sizeof (*runner));
  runner->pid = pid;
  runner->fd = pipe_fd;
  runner->scheduled_task = scheduled_task;
  runner->action = action;
  runner->status = SCHEDULED_TASK_STATUS_PENDING;

  return runner;
}

/**
 * @brief Free a scheduled task runner structure.
 *
 * @param[in] scheduled_task  Scheduled task.
 */
static void
scheduled_task_runner_free (scheduled_task_runner_t *runner)
{
  if (!runner)
    return;

  if (runner->fd >= 0)
    {
      close (runner->fd);
      runner->fd = -1;
    }
  if (runner->scheduled_task)
    scheduled_task_free (runner->scheduled_task);

  g_free (runner);
}

/**
 * @brief Create a key for a scheduled task.
 */
static gchar *
scheduled_task_key_new (scheduled_task_action_t action, const gchar *task_uuid)
{
  if (!task_uuid)
    return NULL;
  return g_strdup_printf ("%d:%s", action, task_uuid);
}

/**
 * @brief Initialise the scheduled task queue and set.
 */
static void
scheduled_task_queue_init_once (void)
{
  if (scheduled_task_set == NULL)
    scheduled_task_set = g_hash_table_new_full (g_str_hash,
                                                g_str_equal,
                                                g_free,
                                                NULL);
 if (scheduled_task_queue == NULL)
    scheduled_task_queue = g_queue_new ();
}

/**
 * @brief Add a scheduled task to the queue.
 *
 * @param[in] task    Scheduled task.
 * @param[in] action  Action to be performed.
 *
 * @return 0 on success, -1 on failure (task already in queue or invalid task).
 */
static int
scheduled_task_queue_add (scheduled_task_t *task, scheduled_task_action_t action)
{
  gchar *key;
  scheduled_task_item_t *item;

  if (!task || !task->task_uuid)
    return -1;

  scheduled_task_queue_init_once ();
  key = scheduled_task_key_new (action, task->task_uuid);
  if (!key)
    return -1;

  if (g_hash_table_contains (scheduled_task_set, key))
    {
      g_free (key);
      return -1;
    }

  g_hash_table_insert (scheduled_task_set, key,
                       GINT_TO_POINTER (1));

  item = g_malloc (sizeof (*item));
  item->task = task;
  item->action = action;
  g_queue_push_tail (scheduled_task_queue, item);

  return 0;
}

/**
 * @brief Requeue an existing scheduled task in the queue.
 *
 * @param[in] task    Scheduled task.
 * @param[in] action  Action to be performed.
 */
static void
scheduled_task_requeue_existing (scheduled_task_t *task,
                                 scheduled_task_action_t action)
{
  gchar *key;
  scheduled_task_item_t *item;

  if (!task || !task->task_uuid)
    return;

  key = scheduled_task_key_new (action, task->task_uuid);
  if (!key)
    return;

  if (!g_hash_table_contains (scheduled_task_set, key))
    {
      g_free (key);
      return;
    }

  item = g_malloc (sizeof (*item));
  item->task = task;
  item->action = action;
  g_queue_push_tail (scheduled_task_queue, item);

  g_free (key);
}

/**
 * @brief Finalize a scheduled task and remove it from the set.
 *
 * @param[in] task    Scheduled task.
 * @param[in] action  Action to be performed.
 */
static void
scheduled_task_finalize (scheduled_task_t *task, scheduled_task_action_t action)
{
  gchar *key;

  if (!task || !task->task_uuid)
    return;

  key = scheduled_task_key_new (action, task->task_uuid);
  if (!key)
    return;

  g_hash_table_remove (scheduled_task_set, key);
  g_free (key);
  scheduled_task_free (task);
}

/**
 * @brief Setup owner session for a scheduled task.
 *
 * @param[in] scheduled_task  Scheduled task.
 */
static void
scheduled_task_setup_owner_session (scheduled_task_t *scheduled_task)
{
  current_credentials.uuid = scheduled_task->owner_uuid;
  current_credentials.username = scheduled_task->owner_name;
  manage_session_init (scheduled_task->owner_uuid);
}

/**
 * @brief Handle a successful start of a scheduled task.
 *
 * @param[in] scheduled_task  Scheduled task.
 */
static void
scheduled_task_handle_start_success (scheduled_task_t *scheduled_task)
{
  schedule_t schedule;
  int periods;
  const gchar *task_uuid;

  task_uuid = scheduled_task->task_uuid;

  set_task_report_scheduled (task_uuid, 1);

  schedule = task_schedule_uuid (task_uuid);
  if (schedule
      && schedule_period (schedule) == 0
      && schedule_duration (schedule) == 0
      /* Check next time too, in case the user changed
        * the schedule after this task was added to the
        * "starts" list. */
      && task_schedule_next_time_uuid (task_uuid) == 0)
    /* A once-off schedule without a duration, remove
      * it from the task.  If it has a duration it
      * will be removed by manage_schedule via
      * clear_duration_schedules, after the duration. */
    set_task_schedule_uuid (task_uuid, 0, -1);
  else if ((periods = task_schedule_periods_uuid
                        (task_uuid)))
    {
      /* A task restricted to a certain number of
        * scheduled runs. */
      if (periods > 1)
        {
          set_task_schedule_periods (task_uuid,
                                      periods - 1);
        }
      else if (periods == 1
                && schedule_duration (schedule) == 0)
        {
          /* Last run of a task restricted to a certain
            * number of scheduled runs. */
          set_task_schedule_uuid (task_uuid, 0, 1);
        }
      else if (periods == 1)
        /* Flag that the task has started, for
          * update_duration_schedule_periods. */
        set_task_schedule_next_time_uuid (task_uuid, 0);
    }
}

/**
 * @brief Fork a runner process for a scheduled task.
 *
 * @param[in] scheduled_task  Scheduled task.
 * @param[in] action          Action to be performed by the runner.
 * @param[in] sigmask_current Current signal mask.
 *
 * @return 0 on success, or -1 on failure.
 */
static int
scheduled_task_fork_runner (scheduled_task_t *scheduled_task,
                            scheduled_task_action_t action,
                            sigset_t *sigmask_current)
{
  int pipe_fds[2];
  int flags;
  pid_t pid;
  scheduled_task_runner_t *runner;

  if (!scheduled_task)
    {
      g_warning ("%s: scheduled_task is NULL", __func__);
      return -1;
    }
  if (!sigmask_current)
    {
      g_warning ("%s: sigmask_current is NULL", __func__);
      return -1;
    }

  if (pipe (pipe_fds))
    {
      g_warning ("%s: Failed to create pipe: %s",
                 __func__, strerror (errno));
      return -1;
    }

  pid = fork ();
  switch (pid)
    {
      case 0:
       {
         /* Child */
         scheduled_task_startup_status_t status;
         close (pipe_fds[0]);

         pthread_sigmask (SIG_SETMASK, sigmask_current, NULL);
         init_sentry ();

         if (reinit_manage_process_no_abort ())
           {
             status = SCHEDULED_TASK_STATUS_DB_FAILED;
             if (write (pipe_fds[1], &status, sizeof (status)) != sizeof (status))
               g_warning ("%s: Failed to write to pipe: %s",
                          __func__, strerror (errno));
              close (pipe_fds[1]);
              gvm_close_sentry ();
              exit (EXIT_FAILURE);
           }

          scheduled_task_setup_owner_session (scheduled_task);

          status = SCHEDULED_TASK_STATUS_DB_OK;
          if (write (pipe_fds[1], &status, sizeof (status)) != sizeof (status))
            g_warning ("%s: Failed to write to pipe: %s",
                       __func__, strerror (errno));
          close (pipe_fds[1]);

          switch (action)
            {
              case SCHEDULED_TASK_ACTION_START:
                {
                  setproctitle ("scheduler: starting %s", scheduled_task->task_uuid);

                  run_task_return_t task_ret =
                    resume_task (scheduled_task->task_uuid, NULL);
                  if (task_ret != RUN_TASK_OK_REQUESTED)
                    task_ret = start_task (scheduled_task->task_uuid, NULL);

                  if (task_ret == RUN_TASK_OK_REQUESTED
                      || task_ret == RUN_TASK_PERMISSION_DENIED)
                    {
                      gvm_close_sentry ();
                      if (task_ret == RUN_TASK_OK_REQUESTED)
                        exit (EXIT_SUCCESS);
                      g_warning ("%s: user denied permission to start task", __func__);
                      /* Permission denied. No need to reschedule. */
                      exit (EXIT_SUCCESS);
                    }

                  g_warning ("%s: start/resume failed for task %s (ret=%d)",
                            __func__, scheduled_task->task_uuid, task_ret);
                  gvm_close_sentry ();
                  exit (EXIT_FAILURE);
                }
              case SCHEDULED_TASK_ACTION_STOP:
                {
                  stop_task_return_t task_ret =
                    stop_task (scheduled_task->task_uuid);

                  if (task_ret == STOP_TASK_OK_STOPPED
                      || task_ret == STOP_TASK_PERMISSION_DENIED)
                    {
                      gvm_close_sentry ();
                      if (task_ret == STOP_TASK_OK_STOPPED)
                        exit (EXIT_SUCCESS);
                      g_warning ("%s: user denied permission to stop task", __func__);
                      /* Permission denied. No need to reschedule. */
                      exit (EXIT_SUCCESS);
                    }

                  g_warning ("%s: stop failed for task %s (ret=%d)",
                            __func__, scheduled_task->task_uuid, task_ret);
                  gvm_close_sentry ();
                  exit (EXIT_FAILURE);
                }
              default:
                g_warning ("%s: Unknown action %d", __func__, action);
                gvm_close_sentry ();
                exit (EXIT_FAILURE);
            }
       }
      case -1:
        close (pipe_fds[0]);
        close (pipe_fds[1]);
        g_warning ("%s: fork failed", __func__);
        return -1;

      default:
        /* Parent */
        close (pipe_fds[1]);
        flags = fcntl (pipe_fds[0], F_GETFL, 0);
        if (flags == -1)
          {
            g_warning ("%s: fcntl failed: %s", __func__, strerror (errno));
            close (pipe_fds[0]);
            return -1;
          }
        if (fcntl (pipe_fds[0], F_SETFL, flags | O_NONBLOCK) == -1)
          {
            g_warning ("%s: fcntl failed: %s", __func__, strerror (errno));
            close (pipe_fds[0]);
            return -1;
          }

        runner = scheduled_task_runner_new (pid, pipe_fds[0],
                                            scheduled_task,
                                            action);
        if (!runner)
          {
            g_warning ("%s: Failed to create scheduled task runner", __func__);
            close (pipe_fds[0]);
            return -1;
          }

        scheduled_task_runners = g_slist_prepend (scheduled_task_runners, runner);

        g_debug ("%s: forked runner %i for task %s",
                 __func__, pid, scheduled_task->task_uuid);

        return 0;
    }
}

/**
 * @brief Process forked task runners.
 *        Append tasks failed to start due to database errors
 *        to the queue for retrying.
 */
static void
scheduled_task_check_runners_startup_status (void)
{
  GSList *iter, *next;
  for (iter = scheduled_task_runners; iter != NULL; iter = next)
    {
      scheduled_task_runner_t *runner;
      scheduled_task_startup_status_t status;
      ssize_t bytes_read;
      pid_t wait_ret;
      int wait_status;

      next = iter->next;
      runner = (scheduled_task_runner_t *) iter->data;

      if (runner->fd >= 0 && runner->status == SCHEDULED_TASK_STATUS_PENDING)
        {
          bytes_read = read (runner->fd, &status, sizeof (status));

          if (bytes_read == (ssize_t) sizeof (status))
            {
              runner->status = status;
              close (runner->fd);
              runner->fd = -1;
            }
          else if (bytes_read == 0)
            {
              g_warning ("%s: runner %i for task %s closed pipe without sending status",
                         __func__, runner->pid, runner->scheduled_task->task_uuid);
              runner->status = SCHEDULED_TASK_STATUS_UNKNOWN;
              close (runner->fd);
              runner->fd = -1;
            }
          else if (bytes_read < 0 && errno != EAGAIN && errno != EINTR)
            {
              g_warning ("%s: failed to read startup status from runner %i"
                         " for task %s: %s", __func__, runner->pid,
                         runner->scheduled_task->task_uuid, strerror(errno));
              runner->status = SCHEDULED_TASK_STATUS_UNKNOWN;
              close (runner->fd);
              runner->fd = -1;
            }
        }

      wait_ret = waitpid (runner->pid, &wait_status, WNOHANG);
      if (wait_ret == 0)
        continue;

      if (wait_ret < 0)
        {
          if (errno == EINTR)
            continue;

          g_warning ("%s: waitpid failed for runner %i for task %s: %s",
                     __func__, runner->pid, runner->scheduled_task->task_uuid,
                     strerror(errno));
          // reschedule the task, the status is unknown
          if (runner->action == SCHEDULED_TASK_ACTION_START)
            reschedule_task (runner->scheduled_task->task_uuid);

          scheduled_task_finalize (runner->scheduled_task, runner->action);
          runner->scheduled_task = NULL;
        }
      else if (runner->status == SCHEDULED_TASK_STATUS_DB_FAILED)
        {
          g_warning ("%s: runner %i for task %s failed to start due to DB error",
                   __func__, runner->pid, runner->scheduled_task->task_uuid);

          scheduled_task_requeue_existing (runner->scheduled_task, runner->action);
          // This avoids freeing the scheduled_task, it will be retried later
          runner->scheduled_task = NULL;
        }
      else
        {
          if (runner->status == SCHEDULED_TASK_STATUS_UNKNOWN)
            {
              g_warning ("%s: runner %i for task %s exited with unknown status",
                         __func__, runner->pid, runner->scheduled_task->task_uuid);
              if (runner->action == SCHEDULED_TASK_ACTION_START)
                reschedule_task (runner->scheduled_task->task_uuid);
            }
          else if (WIFEXITED (wait_status) && WEXITSTATUS (wait_status) == EXIT_SUCCESS)
            {
              if (runner->action == SCHEDULED_TASK_ACTION_START)
                scheduled_task_handle_start_success (runner->scheduled_task);
            }
          else
            {
              if (runner->action == SCHEDULED_TASK_ACTION_START)
                {
                  g_warning ("%s: runner %i for task %s failed to start",
                             __func__, runner->pid,
                             runner->scheduled_task->task_uuid);
                  reschedule_task (runner->scheduled_task->task_uuid);
                }
            }
          scheduled_task_finalize (runner->scheduled_task, runner->action);
          runner->scheduled_task = NULL;
        }

      scheduled_task_runner_free (runner);
      scheduled_task_runners = g_slist_delete_link (scheduled_task_runners, iter);
    }
}

/**
 * @brief Check if a feed sync is needed without acquiring the feed lock.
 *
 * @return TRUE if a feed sync is needed, FALSE otherwise.
 */
gboolean
feed_sync_required ()
{
  int feed_status_ret;

  feed_status_ret = secinfo_feed_version_status ("cert");
  switch (feed_status_ret)
    {
      case 1:
      case 2:
      case 3:
      case 4:
        g_debug ("%s: CERT database needs to be updated (status %d)",
                 __func__, feed_status_ret);
        return TRUE;
      default:
        break;
    }

  feed_status_ret = secinfo_feed_version_status ("scap");
  switch (feed_status_ret)
    {
      case 1:
      case 2:
      case 3:
      case 4:
        g_debug ("%s: SCAP database needs to be updated (status %d)",
                 __func__, feed_status_ret);
        return TRUE;
      default:
        break;
    }

  if (!feature_enabled (FEATURE_ID_VT_METADATA))
    {
      if (nvts_feed_version_status_from_scanner () == 1)
        {
          g_debug ("%s: NVTs need to be updated", __func__);
          return TRUE;
        }
    }
  else
    {
      feed_status_ret = nvts_feed_version_status_from_timestamp ();
      switch (feed_status_ret)
        {
        case 1:
        case 2:
        case 3:
          g_debug ("%s: NVTs need to be updated (status %d)",
                   __func__, feed_status_ret);
          return TRUE;
        default:
          break;
        }
    }

  if (feature_enabled (FEATURE_ID_WEB_APPLICATION_SCANNING))
    {
      feed_status_ret = secinfo_feed_version_status ("web_application_vts");
      switch (feed_status_ret)
        {
        case 1:
        case 2:
        case 3:
          g_debug ("%s: Web Application VTs need to be updated (status %d)",
                   __func__, feed_status_ret);
          return TRUE;
        default:
          break;
        }
    }

  feed_status_ret = secinfo_feed_version_status ("vt_tech_info");
  switch (feed_status_ret)
    {
    case 1:
    case 2:
    case 3:
      g_debug ("%s: VT Technical Info need to be updated (status %d)",
                __func__, feed_status_ret);
      return TRUE;
    default:
      break;
    }

  return FALSE;
}

/**
 * @brief Wait for memory
 *
 * @param[in]  check_func  Function to check memory, should return 1 if enough.
 * @param[in]  retries     Number of retries.
 * @param[in]  min_mem     Minimum memory in MiB, for logging only
 * @param[in]  action      Short descriptor of action waiting for memory.
 *
 * @return 0 if enough memory is available, 1 gave up
 */
static int
wait_for_mem (int check_func(),
              int retries,
              int min_mem,
              const char *action)
{
  int retry_number = 0;
  while (check_func () == 0)
    {
      if (retry_number == 0)
        {
          g_info ("%s: not enough memory for %s"
                  " (%lld / %d) MiB",
                  __func__,
                  action,
                  phys_mem_available () / 1048576llu,
                  min_mem);
        }
      else
        {
          g_debug ("%s: waiting for memory for %s"
                   " (%lld / %d) MiB",
                   __func__,
                   action,
                   phys_mem_available () / 1048576llu,
                   min_mem);
        }

      retry_number ++;
      if (retry_number > retries)
        return 1;

      sleep (SCHEDULE_PERIOD);
    }
  return 0;
}

/**
 * @brief Perform any syncing that is due.
 *
 * In gvmd, periodically called from the main daemon loop.
 *
 * @param[in]  sigmask_current  Sigmask to restore in child.
 * @param[in]  fork_update_nvt_cache  Function that forks a child that syncs
 *                                    the NVTS.  Child does not return.
 * @param[in]  try_gvmd_data_sync  Whether to try to sync gvmd data objects.
 */
void
manage_sync (sigset_t *sigmask_current,
             int (*fork_update_nvt_cache) (pid_t*),
             gboolean try_gvmd_data_sync)
{
  lockfile_t lockfile;

  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  sync_scanner_relays ();

  if (feed_sync_required ())
    {
      if (wait_for_mem (check_min_mem_feed_update,
                        mem_wait_retries,
                        min_mem_feed_update,
                        "SecInfo feed sync") == 0
          && feed_lockfile_lock (&lockfile) == 0)
        {
          pid_t nvts_pid, scap_pid, cert_pid, web_application_vts_pid;
          nvts_pid = manage_sync_nvts (fork_update_nvt_cache);
          scap_pid = manage_sync_scap (sigmask_current);
          cert_pid = manage_sync_cert (sigmask_current);
          if (feature_enabled (FEATURE_ID_WEB_APPLICATION_SCANNING))
            {
              web_application_vts_pid
                = manage_sync_web_application_vts (sigmask_current);
            }
          else
              web_application_vts_pid = 0;

          wait_for_pid (nvts_pid, "NVTs sync");
          wait_for_pid (scap_pid, "SCAP sync");
          wait_for_pid (cert_pid, "CERT sync");
          if (feature_enabled (FEATURE_ID_WEB_APPLICATION_SCANNING))
            {
              wait_for_pid (web_application_vts_pid,
                            "Web Application VTs sync");
            }

          update_scap_extra ();
          if (manage_vt_tech_info_loaded ())
            update_vt_tech_info (FALSE);

          g_info ("SecInfo feed sync finished");

          lockfile_unlock (&lockfile);
        }
    }

  if (try_gvmd_data_sync
      && (should_sync_configs ()
          || should_sync_port_lists ()
          || should_sync_report_formats ()
          ))
    {
      if (wait_for_mem (check_min_mem_feed_update,
                        mem_wait_retries,
                        min_mem_feed_update,
                        "data objects feed sync") == 0
          && feed_lockfile_lock (&lockfile) == 0)
        {
          manage_sync_configs ();
          /* After config sync, update discovery nvts */
          manage_discovery_nvts ();
          manage_sync_port_lists ();
          manage_sync_report_formats ();

          lockfile_unlock (&lockfile);

          g_info ("Data objects feed sync finished");
        }
    }
}

/**
 * @brief Handle queued task actions like the scan queue or report processing.
 */
void
manage_queued_task_actions ()
{
  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  setproctitle ("Manage process report imports");
  manage_process_report_imports ();
  setproctitle ("Manage scan queue");
  manage_handle_scan_queue ();
}

/**
 * @brief Perform any processing of imported reports that is due.
 *
 * In gvmd, periodically called from the main daemon loop.
 */
void
manage_process_report_imports ()
{
  lockfile_t lockfile;
  iterator_t reports;
  report_t report;
  int pid, ret;
  struct sigaction action;

  init_report_awaiting_processing_iterator (&reports, MAX_REPORTS_PER_TICK);

  while (next (&reports))
    {
      gchar *lockfile_name, *lockfile_path;

      report = iterator_int64 (&reports, 0);

      lockfile_name = g_strdup_printf ("gvm-process-report-%llu", report);
      lockfile_path = g_build_filename (GVMD_STATE_DIR, lockfile_name, NULL);
      g_free (lockfile_name);
      ret = lockfile_lock_path_nb (&lockfile, lockfile_path);
      if (ret > 0)
        {
          g_debug ("%s: Report %llu is already being processed",
                   __func__,
                   report);
          g_free (lockfile_path);
          continue;
        }
      if (ret < 0)
        {
          g_critical ("%s: Error getting lock for report %llu",
                      __func__,
                      report);
          cleanup_iterator (&reports);
          g_free (lockfile_path);
          return;
        }

      pid = fork ();
      switch (pid)
        {
          case 0:
            /* Child.   */

            init_sentry ();
            setproctitle ("process report import");

            if (semaphore_op (SEMAPHORE_REPORTS_PROCESSING, -1, 1))
              {
                g_debug ("%s: Failed to signal reports processing semaphore",
                         __func__);
                exit (EXIT_SUCCESS);
              }

            // Reset SIGCHLD handler to default so the process can
            // use common functions to wait for its own child processes.
            memset (&action, '\0', sizeof (action));
            sigemptyset (&action.sa_mask);
            action.sa_handler = SIG_DFL;
            action.sa_flags = 0;
            if (sigaction (SIGCHLD, &action, NULL) == -1)
              {
                g_critical ("%s: failed to set SIGCHLD handler: %s",
                            __func__,
                            strerror (errno));
                gvm_close_sentry ();
                exit (EXIT_FAILURE);
              }

            /* Clean up the process. */
            cleanup_manage_process (FALSE);

            init_sentry ();
            reinit_manage_process ();

            if (process_report_import (report))
              {
                lockfile_unlock (&lockfile);
                if (unlink (lockfile_path))
                  g_warning ("%s: Failed to delete lock file %s: %s",
                            __func__,
                            lockfile_path,
                            strerror (errno));
                g_free (lockfile_path);
                set_report_scan_run_status (report, TASK_STATUS_INTERRUPTED);
                g_warning ("%s: failed to process imported report %llu",
                           __func__,
                           report);
                gvm_close_sentry ();
                semaphore_op (SEMAPHORE_REPORTS_PROCESSING, +1, 0);
                exit (EXIT_FAILURE);
              }

            lockfile_unlock (&lockfile);
            if (unlink (lockfile_path))
              g_warning ("%s: Failed to delete lock file %s: %s",
                         __func__,
                         lockfile_path,
                         strerror (errno));
            g_free (lockfile_path);
            semaphore_op (SEMAPHORE_REPORTS_PROCESSING, +1, 0);

            cleanup_manage_process (TRUE);
            gvm_close_sentry ();
            exit (EXIT_SUCCESS);

          case -1:
            /* Parent when error. */
            g_warning ("%s: fork: %s", __func__, strerror (errno));
            lockfile_unlock (&lockfile);
            if (unlink (lockfile_path))
              g_warning ("%s: Failed to delete lock file %s: %s",
                         __func__,
                         lockfile_path,
                         strerror (errno));
            g_free (lockfile_path);
            cleanup_iterator (&reports);
            return;

          default:
            /* Parent. */
            g_debug ("%s: %i forked %i", __func__, getpid (), pid);
            lockfile_unlock (&lockfile);
            g_free (lockfile_path);
            continue;
          }
    }
  cleanup_iterator (&reports);
}

/**
 * @brief Adds a switch statement for handling the return value of a
 *        gvmd data rebuild.
 * @param type  The type as a description string, e.g. "port lists"
 */
#define REBUILD_SWITCH(type) \
  switch (ret)                                                              \
    {                                                                       \
      case 0:                                                               \
        g_message ("Rebuilt %s from feed.", type);                          \
        break;                                                              \
      case 1:                                                               \
        if (error_msg)                                                      \
          *error_msg = g_strdup_printf ("No %s feed directory.",            \
                                        type);                              \
        return -1;                                                          \
      case 2:                                                               \
        if (error_msg)                                                      \
          *error_msg = g_strdup_printf ("Feed owner not set or invalid"     \
                                        " while rebuilding %s.",            \
                                        type);                              \
        return -1;                                                          \
      case 3:                                                               \
        if (error_msg)                                                      \
          *error_msg = g_strdup_printf ("NVTs must be available"            \
                                        " while rebuilding %s.",            \
                                        type);                              \
        return -1;                                                          \
      default:                                                              \
        if (error_msg)                                                      \
          *error_msg = g_strdup_printf ("Internal error"                    \
                                        " while rebuilding %s.",            \
                                        type);                              \
        return -1;                                                          \
    }

/**
 * @brief Rebuild configs, port lists and report formats from feed.
 *
 * @param[in]  types      Comma-separated lists of types to rebuild or "all".
 * @param[in]  log_config Logging configuration list.
 * @param[in]  database   Connection info for manage database.
 * @param[out] error_msg  Error message.
 *
 * @return 0 success, -1 failed.
 */
int
manage_rebuild_gvmd_data_from_feed (const char *types,
                                    GSList *log_config,
                                    const db_conn_info_t *database,
                                    gchar **error_msg)
{
  int ret;
  lockfile_t lockfile;
  gboolean sync_configs, sync_port_lists, sync_report_formats;

  sync_configs = sync_port_lists = sync_report_formats = FALSE;

  if (strcasecmp (types, "all") == 0)
    {
      sync_configs = TRUE;
      sync_port_lists = TRUE;
      sync_report_formats = TRUE;
    }
  else
    {
      gchar **split, **split_iter;
      split = g_strsplit (types, ",", -1);

      if (*split == NULL)
        {
          g_free (split);
          if (error_msg)
            *error_msg = g_strdup ("No types given.");
          return -1;
        }

      split_iter = split;
      while (*split_iter)
        {
          gchar *type = g_strstrip (*split_iter);

          if (strcasecmp (type, "configs") == 0)
            sync_configs = TRUE;
          else if (strcasecmp (type, "port_lists") == 0)
            sync_port_lists = TRUE;
          else if (strcasecmp (type, "report_formats") == 0)
            sync_report_formats = TRUE;
          else
            {
              if (error_msg)
                *error_msg = g_strdup_printf ("Invalid type \"%s\""
                                              " (must be \"configs\","
                                              " \"port_lists\","
                                              " \"report_formats\""
                                              " or \"all\")",
                                              type);
              g_strfreev (split);
              return -1;
            }
          split_iter ++;
        }
      g_strfreev (split);
    }

  ret = feed_lockfile_lock_timeout (&lockfile);
  if (ret == 1)
    {
      if (error_msg)
        *error_msg = g_strdup ("Feed locked.");
      return -1;
    }
  else if (ret)
    {
      if (error_msg)
        *error_msg = g_strdup ("Error acquiring feed lock.");
      return -1;
    }

  ret = manage_option_setup (log_config, database,
                             0 /* avoid_db_check_inserts */);
  if (ret)
    {
      if (error_msg)
        *error_msg = g_strdup ("Error setting up log config or"
                               " database connection.");
      feed_lockfile_unlock (&lockfile);
      return -1;
    }

  if (sync_configs)
    {
      g_message ("Rebuilding configs from feed...");
      ret = manage_rebuild_configs ();
      REBUILD_SWITCH ("configs")
    }

  if (sync_port_lists)
    {
      g_message ("Rebuilding port lists from feed...");
      ret = manage_rebuild_port_lists ();
      REBUILD_SWITCH ("port lists")
    }

  if (sync_report_formats)
    {
      g_message ("Rebuilding report formats from feed...");
      ret = manage_rebuild_report_formats ();
      REBUILD_SWITCH ("report formats")
    }

  feed_lockfile_unlock (&lockfile);
  return 0;
}

#undef REBUILD_SWITCH

/**
 * @brief Schedule any actions that are due.
 *
 * In gvmd, periodically called from the main daemon loop.
 *
 * @param[in]  run_tasks        Whether to run scheduled tasks.
 * @param[in]  sigmask_current  Sigmask to restore in child.
 *
 * @return 0 success, 1 failed to get lock, -1 error.
 */
int
manage_schedule (gboolean run_tasks,
                 sigset_t *sigmask_current)
{
  iterator_t schedules;
  int ret;
  task_t previous_start_task, previous_stop_task;

  scheduled_task_queue_init_once ();
  scheduled_task_check_runners_startup_status ();

  previous_start_task = 0;
  previous_stop_task = 0;

  auto_delete_reports ();

  if (manage_update_nvt_caches ())
    {
      g_warning ("%s: manage_update_nvt_caches error"
                 " (Perhaps the db went down?)",
                 __func__);
      /* Just ignore, in case the db went down temporarily. */
      return 0;
    }

  if (run_tasks == 0)
    return 0;

  if (sigmask_current == NULL)
    {
      g_warning ("%s: sigmask_current is NULL", __func__);
      return -1;
    }

  ret = init_task_schedule_iterator (&schedules);
  if (ret)
    return (ret == -1) ? 0 : ret;

  /* This iterator runs in a transaction. */
  while (next (&schedules))
   {
     if (task_schedule_iterator_start_due (&schedules))
       {
         const char *icalendar, *zone;
         int timed_out;
         scheduled_task_t *scheduled_task;
         task_t task_id;

         task_id = task_schedule_iterator_task (&schedules);

         /* Skip duplicates for same task withing the iterator loop to
          * avoid conflicts between multiple users with permissions. */
         if (previous_start_task == task_id)
           continue;
         previous_start_task = task_id;

         /* Check if task schedule is timed out before updating next due time */
         timed_out = task_schedule_iterator_timed_out (&schedules);

         /* Update the task schedule info to prevent multiple schedules. */

         icalendar = task_schedule_iterator_icalendar (&schedules);
         zone = task_schedule_iterator_timezone (&schedules);

         g_debug ("%s: start due for %llu, setting next_time",
                  __func__,
                  task_id);

         set_task_schedule_next_time (
           task_id,
           icalendar_next_time_from_string (icalendar, time(NULL), zone, 0));

         if (scans_blocked_by_maintenance_window (
               task_schedule_iterator_owner_uuid (&schedules))
             )
           {
             g_message ("%s: Skipping scheduled start for task %s"
                        " during the task owner's maintenance window", __func__,
                        task_schedule_iterator_task_uuid (&schedules));
             continue;
           }

         if (timed_out)
           {
             g_message (" %s: Task timed out: %s",
                        __func__,
                        task_schedule_iterator_task_uuid (&schedules));
             continue;
           }

         scheduled_task = scheduled_task_new
                          (task_schedule_iterator_task_uuid (&schedules),
                           task_schedule_iterator_owner_uuid (&schedules),
                           task_schedule_iterator_owner_name (&schedules));

         if (scheduled_task_queue_add (scheduled_task,
                                       SCHEDULED_TASK_ACTION_START))
           {
             g_warning ("%s: Failed to add task %s to scheduled task queue",
                        __func__,
                        task_schedule_iterator_task_uuid (&schedules));
             scheduled_task_free (scheduled_task);
           }
       }
     else if (task_schedule_iterator_stop_due (&schedules))
       {
         task_t task_id;
         scheduled_task_t *scheduled_task;

         task_id = task_schedule_iterator_task (&schedules);
         if (previous_stop_task == task_id)
           continue;
         previous_stop_task = task_id;

         scheduled_task = scheduled_task_new
                          (task_schedule_iterator_task_uuid (&schedules),
                           task_schedule_iterator_owner_uuid (&schedules),
                           task_schedule_iterator_owner_name (&schedules));

         if (scheduled_task_queue_add (scheduled_task,
                                       SCHEDULED_TASK_ACTION_STOP))
           {
             g_warning ("%s: Failed to add task %s to scheduled task queue",
                        __func__,
                        task_schedule_iterator_task_uuid (&schedules));
             scheduled_task_free (scheduled_task);
           }
       }
   }
  cleanup_task_schedule_iterator (&schedules);

  while (!g_queue_is_empty (scheduled_task_queue))
    {
      scheduled_task_item_t *item;

      item = g_queue_pop_head (scheduled_task_queue);

      if (!item || !item->task || !item->task->task_uuid || !item->task->owner_uuid)
        {
          g_warning ("%s: Invalid scheduled task item", __func__);
          if (item)
            {
              if (item->task)
                {
                  if (item->task->task_uuid)
                    scheduled_task_finalize (item->task, item->action);
                  else
                    scheduled_task_free (item->task);
                }
              g_free (item);
            }
          continue;
        }

      if (item->action == SCHEDULED_TASK_ACTION_START)
       {
         if (task_schedule_timed_out_uuid (item->task->task_uuid))
           {
             g_message (" %s: Skipping timed out scheduled task: %s",
                        __func__, item->task->task_uuid);
             scheduled_task_finalize (item->task, item->action);
             g_free (item);
             continue;
           }

         if (scans_blocked_by_maintenance_window (item->task->owner_uuid))
           {
             g_message ("%s: Skipping scheduled start for task %s"
                        " during the task owner's maintenance window",
                        __func__, item->task->task_uuid);
             scheduled_task_finalize (item->task, item->action);
             g_free (item);
             continue;
           }
       }

      ret = scheduled_task_fork_runner (item->task, item->action,
                                        sigmask_current);
      if (ret)
        {
          g_warning ("%s: Failed to fork runner for task %s",
                     __func__,
                     item->task->task_uuid);
          if (item->action == SCHEDULED_TASK_ACTION_START)
            reschedule_task (item->task->task_uuid);
          scheduled_task_finalize (item->task, item->action);
        }
      g_free (item);
    }

  clear_duration_schedules (0);
  update_duration_schedule_periods (0);
  return 0;
}

/**
 * @brief Get the current schedule timeout.
 *
 * @return The schedule timeout in minutes.
 */
int
get_schedule_timeout ()
{
  return schedule_timeout;
}

/**
 * @brief Set the schedule timeout.
 *
 * @param new_timeout The new schedule timeout in minutes.
 */
void
set_schedule_timeout (int new_timeout)
{
  if (new_timeout < 0)
    schedule_timeout = -1;
  else
    schedule_timeout = new_timeout;
}


/* SecInfo. */

/* Defined in gmp.c. */
void buffer_config_preference_xml (GString *, iterator_t *, config_t, int);

/**
 * @brief Compute the filename where a given CVE can be found.
 *
 * @param[in] item_id   Full CVE identifier ("CVE-YYYY-ZZZZ").
 *
 * @return A dynamically allocated string (to be g_free'd) containing the
 *         path to the desired file or NULL on error.
 */
static char *
get_cve_filename (char *item_id)
{
  int year;

  if (sscanf (item_id, "%*3s-%d-%*d", &year) == 1)
    {
      /* CVEs before 2002 are stored in the 2002 file. */
      if (year <= 2002)
        year = 2002;
      return g_strdup_printf (CVE_FILENAME_FMT, year);
    }
  return NULL;
}

/**
 * @brief Compute the filename where a given CERT-Bund Advisory can be found.
 *
 * @param[in] item_id   CERT-Bund identifier without version
 *                      ("CB-K??/????" or "WID-SEC-????-????")
 *
 * @return A dynamically allocated string (to be g_free'd) containing the
 *         path to the desired file or NULL on error.
 */
static char *
get_cert_bund_adv_filename (char *item_id)
{
  int year;

  if (sscanf (item_id, "CB-K%d-%*s", &year) == 1)
    {
      return g_strdup_printf (CERT_BUND_ADV_FILENAME_FMT, year);
    }
  if (sscanf (item_id, "WID-SEC-%d-%*s", &year) == 1)
    {
      // new year format is YYYY thus subtract 2000 from the int
      return g_strdup_printf (CERT_BUND_ADV_FILENAME_FMT, year - 2000);
    }
  return NULL;
}

/**
 * @brief Compute the filename where a given DFN-CERT Advisory can be found.
 *
 * @param[in] item_id   Full DFN-CERT identifier ("DFN-CERT-YYYY-ZZZZ").
 *
 * @return A dynamically allocated string (to be g_free'd) containing the
 *         path to the desired file or NULL on error.
 */
static char *
get_dfn_cert_adv_filename (char *item_id)
{
  int year;

  if (sscanf (item_id, "DFN-CERT-%d-%*s", &year) == 1)
    {
      return g_strdup_printf (DFN_CERT_ADV_FILENAME_FMT, year);
    }
  return NULL;
}

/**
 * @brief Run xsltproc in an external process.
 *
 * @param[in] stylesheet    XSL stylesheet to use.
 * @param[in] xmlfile       XML file to process.
 * @param[in] param_names   NULL terminated array of stringparam names (can
 *                          be NULL).
 * @param[in] param_values  NULL terminated array of stringparam values (can
 *                          be NULL).
 *
 * @return A dynamically allocated (to be g_free'd) string containing the
 *         result of the operation of NULL on failure.
 */
static gchar *
xsl_transform (gchar *stylesheet, gchar *xmlfile, gchar **param_names,
               gchar **param_values)
{
  int i, param_idx;
  gchar **cmd, *cmd_full;
  gint exit_status;
  gboolean success;
  gchar *standard_out = NULL, *standard_err = NULL;

  param_idx = 0;
  if (param_names && param_values)
    while (param_names[param_idx] && param_values[param_idx])
      param_idx++;

  cmd = (gchar **)g_malloc ((4 + param_idx * 3) * sizeof (gchar *));

  i = 0;
  cmd[i++] = "xsltproc";
  if (param_idx)
    {
      int j;

      for (j = 0; j < param_idx; j++)
        {
          cmd[i++] = "--stringparam";
          cmd[i++] = param_names[j];
          cmd[i++] = param_values[j];
        }
    }
  cmd[i++] = stylesheet;
  cmd[i++] = xmlfile;
  cmd[i] = NULL;


  /* DEBUG: display the final command line. */
  cmd_full = g_strjoinv (" ", cmd);
  g_debug ("%s: Spawning in parent dir: %s",
           __func__, cmd_full);
  g_free (cmd_full);
  /* --- */

  if ((g_spawn_sync (NULL,
                     cmd,
                     NULL,                  /* Environment. */
                     G_SPAWN_SEARCH_PATH,
                     NULL,                  /* Setup function. */
                     NULL,
                     &standard_out,
                     &standard_err,
                     &exit_status,
                     NULL)
       == FALSE)
      || (WIFEXITED (exit_status) == 0)
      || WEXITSTATUS (exit_status))
    {
      g_warning ("%s: failed to transform the xml: %d (WIF %i, WEX %i)",
                 __func__,
                 exit_status,
                 WIFEXITED (exit_status),
                 WEXITSTATUS (exit_status));
      g_debug ("%s: stderr: %s", __func__, standard_err);
      g_debug ("%s: stdout: %s", __func__, standard_out);
      success = FALSE;
    }
  else if (strlen (standard_out) == 0)
    success = FALSE; /* execution succeeded but nothing was found */
  else
    success = TRUE; /* execution succeeded and we have a result */

  /* Cleanup. */
  g_free (cmd);
  g_free (standard_err);

  if (success)
    return standard_out;

  g_free (standard_out);
  return NULL;
}

/**
 * @brief Define a code snippet for get_nvti_xml.
 *
 * @param  x  Prefix for names in snippet.
 */
#define DEF(x)                                                    \
      const char* x = nvt_iterator_ ## x (nvts);                  \
      gchar* x ## _text = x                                       \
                          ? g_markup_escape_text (x, -1)          \
                          : g_strdup ("");

/**
 * @brief Create and return XML description for an NVT.
 *
 * @param[in]  nvts        The NVT.
 * @param[in]  details     If true, detailed XML, else simple XML.
 * @param[in]  pref_count  Preference count.  Used if details is true.
 * @param[in]  preferences If true, included preferences.
 * @param[in]  timeout     Timeout.  Used if details is true.
 * @param[in]  config      Config, used if preferences is true.
 * @param[in]  close_tag   Whether to close the NVT tag or not.
 * @param[in]  skip_cert_refs  Whether to exclude the CERT REFs.
 * @param[in]  skip_tags       Whether to exclude the tags.
 * @param[in]  lean            Whether to send fewer details.
 * @param[in]  include_tech_info  Whether to include technical information.
 *
 * @return A dynamically allocated string containing the XML description.
 */
gchar *
get_nvt_xml (iterator_t *nvts, int details, int pref_count,
             int preferences, const char *timeout, config_t config,
             int close_tag, int skip_cert_refs, int skip_tags, int lean,
             int include_tech_info)
{
  const char* oid = nvt_iterator_oid (nvts);
  const char* name = nvt_iterator_name (nvts);
  gchar *msg, *name_text;

  name_text = name
               ? g_markup_escape_text (name, strlen (name))
               : g_strdup ("");
  if (details)
    {
      int tag_count;
      GString *refs_str, *tags_str, *buffer;
      iterator_t cert_refs_iterator, tags;
      gchar *tag_name_esc, *tag_value_esc, *tag_comment_esc;

      DEF (family);

      refs_str = g_string_new ("");

      if (skip_cert_refs)
        {
          // Faster.
        }
      else if (manage_cert_loaded())
        {
          init_nvt_cert_bund_adv_iterator (&cert_refs_iterator, oid);
          while (next (&cert_refs_iterator))
            {
              xml_string_append (refs_str,
                                 "<ref type=\"cert-bund\" id=\"%s\"/>",
                                 nvt_cert_bund_adv_iterator_name
                                  (&cert_refs_iterator));
            }
          cleanup_iterator (&cert_refs_iterator);

          init_nvt_dfn_cert_adv_iterator (&cert_refs_iterator, oid);
          while (next (&cert_refs_iterator))
            {
              xml_string_append (refs_str,
                                 "<ref type=\"dfn-cert\" id=\"%s\"/>",
                                 nvt_dfn_cert_adv_iterator_name
                                  (&cert_refs_iterator));
            }
          cleanup_iterator (&cert_refs_iterator);
        }
      else
        {
          g_string_append (refs_str,
                           "<warning>database not available</warning>");
        }

      xml_append_nvt_refs (refs_str, oid, NULL);

      if (skip_tags)
        tags_str = NULL;
      else
        {
          tags_str = g_string_new ("");
          tag_count = resource_tag_count ("nvt",
                                          get_iterator_resource (nvts),
                                          1);
        }

      if (tags_str && tag_count)
        {
          g_string_append_printf (tags_str,
                                  "<user_tags>"
                                  "<count>%i</count>",
                                  tag_count);

          init_resource_tag_iterator (&tags, "nvt",
                                      get_iterator_resource (nvts),
                                      1, NULL, 1);
          while (next (&tags))
            {
              tag_name_esc = g_markup_escape_text (resource_tag_iterator_name
                                                    (&tags),
                                                  -1);
              tag_value_esc = g_markup_escape_text (resource_tag_iterator_value
                                                      (&tags),
                                                    -1);
              tag_comment_esc = g_markup_escape_text (resource_tag_iterator_comment
                                                        (&tags),
                                                      -1);
              g_string_append_printf (tags_str,
                                      "<tag id=\"%s\">"
                                      "<name>%s</name>"
                                      "<value>%s</value>"
                                      "<comment>%s</comment>"
                                      "</tag>",
                                      resource_tag_iterator_uuid (&tags),
                                      tag_name_esc,
                                      tag_value_esc,
                                      tag_comment_esc);
              g_free (tag_name_esc);
              g_free (tag_value_esc);
              g_free (tag_comment_esc);
            }
          cleanup_iterator (&tags);
          g_string_append_printf (tags_str,
                                  "</user_tags>");
        }

      buffer = g_string_new ("");

      g_string_append_printf (buffer,
                              "<nvt oid=\"%s\">"
                              "<name>%s</name>"
                              "%s" // user_tags
                              "<preference_count>%i</preference_count>"
                              "<timeout>%s</timeout>",
                              oid,
                              name_text,
                              tags_str ? tags_str->str : "",
                              pref_count,
                              timeout ? timeout : "");

      if (lean == 0)
        {
          char *default_timeout;
          GString *nvt_tags;

          DEF (tag);

#undef DEF

          nvt_tags = g_string_new (tag_text);
          g_free (tag_text);

          /* Add the elements that are expected as part of the pipe-separated tag list
           * via API although internally already explicitly stored. Once the API is
           * extended to have these elements explicitly, they do not need to be
           * added to this tag string anymore. */
          if (nvt_iterator_summary (nvts) && nvt_iterator_summary (nvts)[0])
            {
              if (nvt_tags->str)
                xml_string_append (nvt_tags, "|summary=%s",
                                   nvt_iterator_summary (nvts));
              else
                xml_string_append (nvt_tags, "summary=%s",
                                   nvt_iterator_summary (nvts));
            }
          if (nvt_iterator_insight (nvts) && nvt_iterator_insight (nvts)[0])
            {
              if (nvt_tags->str)
                xml_string_append (nvt_tags, "|insight=%s",
                                   nvt_iterator_insight (nvts));
              else
                xml_string_append (nvt_tags, "insight=%s",
                                   nvt_iterator_insight (nvts));
            }
          if (nvt_iterator_affected (nvts) && nvt_iterator_affected (nvts)[0])
            {
              if (nvt_tags->str)
                xml_string_append (nvt_tags, "|affected=%s",
                                   nvt_iterator_affected (nvts));
              else
                xml_string_append (nvt_tags, "affected=%s",
                                   nvt_iterator_affected (nvts));
            }
          if (nvt_iterator_impact (nvts) && nvt_iterator_impact (nvts)[0])
            {
              if (nvt_tags->str)
                xml_string_append (nvt_tags, "|impact=%s",
                                   nvt_iterator_impact (nvts));
              else
                xml_string_append (nvt_tags, "impact=%s",
                                   nvt_iterator_impact (nvts));
            }
          if (nvt_iterator_detection (nvts) && nvt_iterator_detection (nvts)[0])
            {
              if (nvt_tags->str)
                xml_string_append (nvt_tags, "|vuldetect=%s",
                                   nvt_iterator_detection (nvts));
              else
                xml_string_append (nvt_tags, "vuldetect=%s",
                                   nvt_iterator_detection (nvts));
            }

          g_string_append_printf (buffer,
                                  "<creation_time>%s</creation_time>",
                                  iso_if_time (get_iterator_creation_time (nvts)));

          g_string_append_printf (buffer,
                                  "<modification_time>%s</modification_time>",
                                  iso_if_time (get_iterator_modification_time (nvts)));

          default_timeout = nvt_default_timeout (oid);

          g_string_append_printf (buffer,
                                  "<default_timeout>%s</default_timeout>"
                                  "<category>%d</category>"
                                  "<family>%s</family>"
                                  "<qod>"
                                  "<value>%s</value>"
                                  "<type>%s</type>"
                                  "</qod>"
                                  "<refs>%s</refs>"
                                  "<tags>%s</tags>",
                                  default_timeout ? default_timeout : "",
                                  nvt_iterator_category (nvts),
                                  family_text,
                                  nvt_iterator_qod (nvts),
                                  nvt_iterator_qod_type (nvts),
                                  refs_str->str,
                                  nvt_tags->str);

          free (default_timeout);

          g_string_free (nvt_tags, 1);
        }

      g_string_append_printf (buffer,
                              "<cvss_base>%s</cvss_base>",
                              nvt_iterator_cvss_base (nvts)
                              ? nvt_iterator_cvss_base (nvts)
                              : "");

      if (lean == 0)
        {
          iterator_t severities;

          g_string_append_printf (buffer,
                                  "<severities score=\"%s\">",
                                  nvt_iterator_cvss_base (nvts)
                                  ? nvt_iterator_cvss_base (nvts)
                                  : "");

          init_nvt_severity_iterator (&severities, oid);
          while (next (&severities))
            {
              buffer_xml_append_printf
                (buffer,
                 "<severity type=\"%s\">"
                 "<origin>%s</origin>"
                 "<date>%s</date>"
                 "<score>%0.1f</score>"
                 "<value>%s</value>"
                 "</severity>",
                 nvt_severity_iterator_type (&severities),
                 nvt_severity_iterator_origin (&severities),
                 nvt_severity_iterator_date (&severities),
                 nvt_severity_iterator_score (&severities),
                 nvt_severity_iterator_value (&severities));
            }
          cleanup_iterator (&severities);

          g_string_append_printf (buffer,
                                  "</severities>");
        }

      g_free (family_text);
      g_string_free (refs_str, 1);
      if (tags_str)
        g_string_free (tags_str, 1);

      if (lean == 0
          && (nvt_iterator_solution (nvts)
              || nvt_iterator_solution_type (nvts)
              || nvt_iterator_solution_method (nvts)))
        {
          buffer_xml_append_printf (buffer, "<solution");

          if (nvt_iterator_solution_type (nvts))
            buffer_xml_append_printf (buffer, " type='%s'",
              nvt_iterator_solution_type (nvts));

          if (nvt_iterator_solution_method (nvts))
            buffer_xml_append_printf (buffer, " method='%s'",
              nvt_iterator_solution_method (nvts));

          if (nvt_iterator_solution (nvts))
            buffer_xml_append_printf (buffer, ">%s</solution>",
              nvt_iterator_solution (nvts));
          else
            buffer_xml_append_printf (buffer, "/>");
        }

      if (preferences)
        {
          iterator_t prefs;
          char *default_timeout;
          const char *nvt_oid;

          default_timeout = nvt_default_timeout (oid);
          nvt_oid = nvt_iterator_oid (nvts);

          /* Send the preferences for the NVT. */

          xml_string_append (buffer,
                             "<preferences>"
                             "<timeout>%s</timeout>"
                             "<default_timeout>%s</default_timeout>",
                             timeout ? timeout : "",
                             default_timeout ? default_timeout : "");

          init_nvt_preference_iterator (&prefs, nvt_oid, FALSE);
          while (next (&prefs))
            buffer_config_preference_xml (buffer, &prefs, config, 1);
          cleanup_iterator (&prefs);

          xml_string_append (buffer, "</preferences>");
          free (default_timeout);
        }

      if (nvt_iterator_epss_cve (nvts))
        {
          buffer_xml_append_printf
             (buffer,
              "<epss>"
              "<max_severity>"
              "<score>%0.5f</score>"
              "<percentile>%0.5f</percentile>"
              "<cve id=\"%s\">",
              nvt_iterator_epss_score (nvts),
              nvt_iterator_epss_percentile (nvts),
              nvt_iterator_epss_cve (nvts));

          if (nvt_iterator_has_epss_severity (nvts))
            {
              buffer_xml_append_printf
                 (buffer,
                  "<severity>%0.1f</severity>",
                  nvt_iterator_epss_severity (nvts));
            }

          buffer_xml_append_printf
             (buffer,
              "</cve>"
              "</max_severity>"
              "<max_epss>"
              "<score>%0.5f</score>"
              "<percentile>%0.5f</percentile>"
              "<cve id=\"%s\">",
              nvt_iterator_max_epss_score (nvts),
              nvt_iterator_max_epss_percentile (nvts),
              nvt_iterator_max_epss_cve (nvts));

          if (nvt_iterator_has_max_epss_severity (nvts))
            {
              buffer_xml_append_printf
                 (buffer,
                  "<severity>%0.1f</severity>",
                  nvt_iterator_max_epss_severity (nvts));
            }

          buffer_xml_append_printf
             (buffer,
              "</cve>"
              "</max_epss>"
              "</epss>");
        }

      /* add discovery value */
      buffer_xml_append_printf
        (buffer,
         "<discovery>%d</discovery>",
         nvt_iterator_discovery (nvts));

      if (include_tech_info)
        {
          gchar *description_md
            = vt_tech_info_description_md_by_vt_id (oid);

          xml_string_append (buffer,
                             "<tech_info>"
                             "<description_md>%s</description_md>"
                             "</tech_info>",
                             description_md ? description_md : "");

          g_free (description_md);
        }
      xml_string_append (buffer, close_tag ? "</nvt>" : "");
      msg = g_string_free (buffer, FALSE);
    }
  else
    {
      int tag_count;
      tag_count = resource_tag_count ("nvt",
                                      get_iterator_resource (nvts),
                                      1);

      GString *buffer = g_string_new (NULL);

      buffer_xml_append_printf (buffer,
                                "<nvt oid=\"%s\"><name>%s</name>",
                                oid, name_text);

      /* optional tags */
      if (tag_count)
        buffer_xml_append_printf (buffer,
                                  "<user_tags><count>%i</count></user_tags>",
                                  tag_count);

      /* add discovery value */
      buffer_xml_append_printf (buffer,
                                "<discovery>%d</discovery>",
                                nvt_iterator_discovery (nvts));

      /* close */
      xml_string_append (buffer, close_tag ? "</nvt>" : "");
      msg = g_string_free (buffer, FALSE);
    }
  g_free (name_text);
  return msg;
}

/**
 * @brief GET SCAP update time, as a string.
 *
 * @return Last update time as a static string, or "" on error.
 */
const char *
manage_scap_update_time ()
{
  gchar *content;
  GError *error;
  gsize content_size;
  struct tm update_time;

  /* Read in the contents. */

  error = NULL;
  if (g_file_get_contents (SCAP_TIMESTAMP_FILENAME,
                           &content,
                           &content_size,
                           &error)
      == FALSE)
    {
      if (error)
        {
          g_debug ("%s: failed to read %s: %s",
                   __func__, SCAP_TIMESTAMP_FILENAME, error->message);
          g_error_free (error);
        }
      return "";
    }

  memset (&update_time, 0, sizeof (struct tm));
  if (strptime (content, "%Y%m%d%H%M", &update_time))
    {
      static char time_string[100];
      #if !defined(__GLIBC__)
        strftime (time_string, 99, "%Y-%m-%dT%T.000", &update_time);
      #else
        strftime (time_string, 99, "%FT%T.000%z", &update_time);
      #endif
      g_free (content);
      return time_string;
    }
  g_free (content);
  return "";
}

/**
 * @brief Read raw information.
 *
 * @param[in]   type    Type of the requested information.
 * @param[in]   uid     Unique identifier of the requested information
 * @param[in]   name    Name or identifier of the requested information.
 * @param[out]  result  Pointer to the read information location. Will point
 *                      to NULL on error.
 *
 * @return 1 success, -1 error.
 */
int
manage_read_info (gchar *type, gchar *uid, gchar *name, gchar **result)
{
  gchar *fname;
  gchar *pnames[2] = { "refname", NULL };
  gchar *pvalues[2] = { name, NULL };

  assert (result != NULL);
  *result = NULL;

  if (g_ascii_strcasecmp ("CPE", type) == 0)
    {
      *result = cpe_details_xml(uid);
    }
  else if (g_ascii_strcasecmp ("CVE", type) == 0)
    {
      fname = get_cve_filename (uid);
      if (fname)
        {
          gchar *cve;
          cve = xsl_transform (CVE_GETBYNAME_XSL, fname, pnames, pvalues);
          g_free (fname);
          if (cve)
            *result = cve;
        }
    }
  else if (g_ascii_strcasecmp ("NVT", type) == 0)
    {
      iterator_t nvts;
      nvt_t nvt;

      if (!find_nvt (uid ? uid : name, &nvt) && nvt)
        {
          init_nvt_iterator (&nvts, nvt, 0, NULL, NULL, 0, NULL);

          if (next (&nvts))
            *result = get_nvt_xml (&nvts,
                                   1,    /* Include details. */
                                   0,    /* Preference count. */
                                   1,    /* Include preferences. */
                                   NULL, /* Timeout. */
                                   0,    /* Config. */
                                   1,    /* Close tag. */
                                   0,    /* Skip CERT refs. */
                                   0,    /* Skip tags. */
                                   0,    /* Lean. */
                                   0);   /* Include techncal information */

          cleanup_iterator (&nvts);
        }
    }
  else if (g_ascii_strcasecmp ("CERT_BUND_ADV", type) == 0)
    {
      fname = get_cert_bund_adv_filename (uid);
      if (fname)
        {
          gchar *adv;
          adv = xsl_transform (CERT_BUND_ADV_GETBYNAME_XSL, fname,
                               pnames, pvalues);
          g_free (fname);
          if (adv)
            *result = adv;
        }
    }
  else if (g_ascii_strcasecmp ("DFN_CERT_ADV", type) == 0)
    {
      fname = get_dfn_cert_adv_filename (uid);
      if (fname)
        {
          gchar *adv;
          adv = xsl_transform (DFN_CERT_ADV_GETBYNAME_XSL, fname,
                               pnames, pvalues);
          g_free (fname);
          if (adv)
            *result = adv;
        }
    }

  if (*result == NULL)
    return -1;

  return 1;
}


/* Users. */


/* Resource aggregates. */

/**
 * @brief Free a sort_data_t struct and its related resources.
 *
 * @param[in] sort_data  The sort_data struct to free.
 */
void
sort_data_free (sort_data_t *sort_data)
{
  g_free (sort_data->field);
  g_free (sort_data->stat);
  g_free (sort_data);
}


/* Feeds. */

/**
 * @brief Tests if the gvmd data feed directory and its subdirectories exist.
 *
 * @return TRUE if the directory exists.
 */
gboolean
manage_gvmd_data_feed_dirs_exist ()
{
  return gvm_file_is_readable (GVMD_FEED_DIR)
#if ENABLE_AGENTS
// TODO: Add this check once the agent installers are added to the feed
//         && agent_installers_feed_metadata_file_exists ()
#endif
         && configs_feed_dir_exists ()
         && port_lists_feed_dir_exists ()
         && report_formats_feed_dir_exists ();
}

/**
 * @brief Get the authentication cache timeout.
 *
 * @return The current timeout in minutes.
 */
int
get_auth_timeout ()
{
  return auth_timeout;
}

/**
 * @brief Set the authentication cache timeout.
 *
 * @param new_timeout The new timeout in minutes.
 */
void
set_auth_timeout (int new_timeout)
{
  if (new_timeout < 1)
    auth_timeout = 1;
  else
    auth_timeout = new_timeout;
}

/**
 * @brief Get the publish-subscribe messaging (MQTT) broker address.
 *
 * @return The current broker address.
 */
const gchar *
get_broker_address ()
{
  return broker_address;
}

/**
 * @brief Set the publish-subscribe messaging (MQTT) broker address.
 *
 * @param new_address The new broker address.
 */
void
set_broker_address (const char *new_address)
{
  g_free (broker_address);
  if (new_address && strcmp (new_address, ""))
    broker_address = g_strdup (new_address);
  else
    broker_address = NULL;
}

/**
 * @brief Get the feed lock file path.
 *
 * @return The current path to the lock file.
 */
const gchar *
get_feed_lock_path ()
{
  return feed_lock_path;
}

/**
 * @brief Set the feed lock file path.
 *
 * @param new_path The new path to the lock file.
 */
void
set_feed_lock_path (const char *new_path)
{
  g_free (feed_lock_path);
  if (new_path && strcmp (new_path, ""))
    feed_lock_path = g_strdup (new_path);
  else
    feed_lock_path = g_strdup (GVM_FEED_LOCK_PATH);
}

/**
 * @brief Get the feed lock timeout.
 *
 * @return The current timeout in seconds.
 */
int
get_feed_lock_timeout ()
{
  return feed_lock_timeout;
}

/**
 * @brief Set the feed lock timeout.
 *
 * @param new_timeout The new timeout in seconds.
 */
void
set_feed_lock_timeout (int new_timeout)
{
  if (new_timeout < 0)
    feed_lock_timeout = 0;
  else
    feed_lock_timeout = new_timeout;
}

/**
 * @brief Get the number of retries when waiting for memory to be available.
 *
 * @return The current number of retries.
 */
int
get_mem_wait_retries()
{
  return mem_wait_retries;
}

/**
 * @brief Set the number of retries when waiting for memory to be available.
 *
 * @param[in]  new_retries The new number of retries.
 */
void
set_mem_wait_retries (int new_retries)
{
  if (new_retries < 0)
    min_mem_feed_update = 0;
  else
    min_mem_feed_update = new_retries;
}

/**
 * @brief Check if the minimum memory for feed updates is available
 *
 * @return 1 if minimum memory amount is available, 0 if not
 */
int
check_min_mem_feed_update ()
{
  if (min_mem_feed_update)
    {
      guint64 min_mem_bytes = (guint64)min_mem_feed_update * 1048576llu;
      return phys_mem_available () >= min_mem_bytes ? 1 : 0;
    }
  return 1;
}

/**
 * @brief Get the minimum memory for feed updates.
 *
 * @return The current minimum memory for feed updates in MiB.
 */
int
get_min_mem_feed_update ()
{
  return min_mem_feed_update;
}

/**
 * @brief Get the minimum memory for feed updates.
 *
 * @param[in]  new_min_mem The new minimum memory for feed updates in MiB.
 */
void
set_min_mem_feed_update (int new_min_mem)
{
  guint64 min_mem_bytes = (guint64)new_min_mem * 1048576llu;
  if (new_min_mem < 0)
    min_mem_feed_update = 0;
  else if (min_mem_bytes > phys_mem_total ())
    {
      g_warning ("%s: requested feed minimum memory limit (%d MiB)"
                 " exceeds total physical memory (%lld MiB)."
                 " The setting is ignored.",
                 __func__,
                 new_min_mem,
                 phys_mem_total () / 1048576llu);
    }
  else
    min_mem_feed_update = new_min_mem;
}

/**
 * @brief Get the maximum number of concurrent scan updates.
 *
 * @return The current maximum number of concurrent scan updates.
 */
int
get_max_concurrent_scan_updates ()
{
  return max_concurrent_scan_updates;
}

/**
 * @brief Get the maximum number of database connections.
 *
 * @return The current maximum number of database connections.
 */
int
get_max_database_connections ()
{
  return max_database_connections;
}

/**
 * @brief Get the maximum number of table lock retries.
 *
 * @return The current maximum number of table lock retries.
 */
int
get_max_table_lock_retries ()
{
  return max_table_lock_retries;
}

/**
 * @brief Get the maximum number of reports to be processed concurrently.
 *
 * @return The current maximum number of reports to be processed concurrently.
 */
int
get_max_concurrent_report_processing ()
{
  return max_concurrent_report_processing;
}

/**
 * @brief Set the maximum number of concurrent scan updates.
 *
 * @param new_max The new maximum number of concurrent scan updates.
 */
void
set_max_concurrent_scan_updates (int new_max)
{
  if (new_max < 0)
    max_concurrent_scan_updates = 0;
  else
    max_concurrent_scan_updates = new_max;
}

/**
 * @brief Set the maximum number of database connections.
 *
 * @param new_max The current maximum number of database connections.
 */
void
set_max_database_connections (int new_max)
{
  if (new_max <= 0)
    max_database_connections = MAX_DATABASE_CONNECTIONS_DEFAULT;
  else
    max_database_connections = new_max;
}

/**
 * @brief Set the maximum number of table lock retries.
 *
 * @param new_max The current maximum number of table lock retries.
 */
void
set_max_table_lock_retries (int new_max)
{
  if (new_max <= 0)
    max_table_lock_retries = MAX_TABLE_LOCK_RETRIES_DEFAULT;
  else
    max_table_lock_retries = new_max;
}

/**
 * @brief Set the maximum number of concurrent imported report processing.
 *
 * @param new_max The current maximum number of concurrent report processing.
 */
void
set_max_concurrent_report_processing (int new_max)
{
  if (new_max <= 0)
  max_concurrent_report_processing = MAX_REPORT_PROCESSING_DEFAULT;
  else
  max_concurrent_report_processing = new_max;
}

/**
 * @brief Write start time to sync lock file.
 *
 * @param[in]  lockfile_fd  File descriptor of the lock file.
 */
void
write_sync_start (int lockfile_fd)
{
  time_t now;
  char now_string[26];
  char *now_string_ptr = now_string;

  now = time (NULL);
  ctime_r (&now, now_string);
  while (*now_string_ptr)
    {
      ssize_t count;
      count = write (lockfile_fd,
                     now_string,
                     strlen (now_string));
      if (count < 0)
        {
          if (errno == EAGAIN || errno == EINTR)
            /* Interrupted, try write again. */
            continue;
          g_warning ("%s: failed to write to lockfile: %s",
                     __func__,
                     strerror (errno));
          break;
        }
      now_string_ptr += count;
    }
}

/**
 * @brief Acquires the feed lock and writes the current time to the lockfile.
 *
 * @param[out] lockfile   Lockfile data struct.
 *
 * @return 0 success, 1 already locked, -1 error
 */
int
feed_lockfile_lock (lockfile_t *lockfile)
{
  int ret;

  /* Try to lock the file */
  ret = lockfile_lock_path_nb (lockfile, get_feed_lock_path ());
  if (ret)
    {
      return ret;
    }

  /* Write the file contents (timestamp) */
  write_sync_start (lockfile->fd);

  return 0;
}

/**
 * @brief Acquires the feed lock and writes the current time to the lockfile.
 *
 * @param[out] lockfile   Lockfile data struct.
 *
 * @return 0 success, 1 already locked, -1 error
 */
int
feed_lockfile_lock_timeout (lockfile_t *lockfile)
{
  int lock_status;
  gboolean log_timeout;
  time_t timeout_end;

  /* Try to lock the file */

  log_timeout = TRUE;
  timeout_end = time (NULL) + feed_lock_timeout;
  do
    {
      lock_status = feed_lockfile_lock (lockfile);
      if (lock_status == 1 /* already locked, but no error */
          && timeout_end > time (NULL))
        {
          if (log_timeout)
            {
              log_timeout = FALSE;
              g_message ("%s: Feed is currently locked by another process,"
                         " will retry until %s.",
                         __func__, iso_time (&timeout_end));
            }
          gvm_sleep (1);
        }
      else if (lock_status) /* error */
        {
          return lock_status;
        }
    } while (lock_status); /* lock is acquired when lock_status is 0 */

  return 0;
}

/**
 * @brief Releases the feed lock and clears the contents.
 *
 * @param[in] lockfile   Lockfile data struct.
 *
 * @return 0 success, -1 error
 */
int
feed_lockfile_unlock (lockfile_t *lockfile)
{
  int ret;

  /* Clear timestamp from lock file. */
  if (ftruncate (lockfile->fd, 0))
    g_warning ("%s: failed to ftruncate lockfile: %s",
               __func__,
               strerror (errno));

  /* Unlock the lockfile */
  ret = lockfile_unlock (lockfile);
  if (ret)
    {
      g_critical ("%s: Error releasing checking lock", __func__);
      return -1;
    }

  return 0;
}

/**
 * @brief Get VTs feed information from a scanner.
 *
 * @param[in]  update_socket  Socket to use to contact ospd-openvas scanner.
 * @param[out] vts_version    Output of scanner feed version.
 * @param[out] feed_name      Output of feed name.
 * @param[out] feed_vendor    Output of feed vendor.
 * @param[out] feed_home      Output of feed name home URL.
 *
 * @return 0 success, 1 connection to scanner failed, 2 scanner still starting,
 *         -1 other error.
 */
static int
nvts_feed_info_internal (const gchar *update_socket,
                         gchar **vts_version,
                         gchar **feed_name,
                         gchar **feed_vendor,
                         gchar **feed_home)
{
  osp_connection_t *connection;
  gchar *error;

  connection = osp_connection_new (update_socket, 0, NULL, NULL, NULL);
  if (!connection)
    {
      g_warning ("%s: failed to connect to %s", __func__, update_socket);
      return 1;
    }

  error = NULL;
  if (osp_get_vts_feed_info (connection,
                             vts_version,
                             feed_name,
                             feed_vendor,
                             feed_home,
                             &error))
    {
      if (error && strcmp (error, "OSPd OpenVAS is still starting") == 0)
        {
          g_free (error);
          osp_connection_close (connection);
          return 2;
        }
      g_warning ("%s: failed to get VT feed info. %s",
                 __func__, error ? : "");
      g_free (error);
      osp_connection_close (connection);
      return -1;
    }

  osp_connection_close (connection);

  return 0;
}

/**
 * @brief Get VTs feed information from the scanner using VT update socket.
 *
 * @param[out] vts_version  Output of scanner feed version.
 * @param[out] feed_name    Output of feed name.
 * @param[out] feed_vendor  Output of feed vendor.
 * @param[out] feed_home    Output of feed name home URL.
 *
 * @return 0 success, 1 connection to scanner failed, 2 scanner still starting,
 *         -1 other error.
 */
int
nvts_feed_info (gchar **vts_version, gchar **feed_name, gchar **feed_vendor,
                gchar **feed_home)
{
  scanner_type_t sc_type = get_scanner_type_by_uuid (SCANNER_UUID_DEFAULT);
  switch (sc_type)
  {
    case SCANNER_TYPE_OPENVAS:
      return nvts_feed_info_internal (get_osp_vt_update_socket (),
                                      vts_version,
                                      feed_name,
                                      feed_vendor,
                                      feed_home);
    case SCANNER_TYPE_OPENVASD:
      if (feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
        {
          return nvts_feed_info_internal_from_openvasd (SCANNER_UUID_DEFAULT,
            vts_version);
        }
      else
        {
          g_critical ("%s: Default scanner is an openvasd one,"
                      " but openvasd runtime flag is disabled.",
                      __func__);
          return -1;
        }
    default:
      g_critical ("%s: scanner type %d is not supported as default",
                  __func__, sc_type);
      return -1;
  }
}

/**
 * @brief Check the VTs feed sync for information using a OSP socket.
 *
 * @param[in]  update_socket  Socket to use to contact ospd-openvas scanner.
 * @param[out] lockfile_in_use       Whether the lockfile is in use.
 * @param[out] self_test_exit_error  Whether the sync script self check failed.
 * @param[out] self_test_error_msg   Self check error message if failed.
 *
 * @return 0 success, 1 connection to scanner failed, -1 other error.
 */
static int
nvts_check_feed_internal (const char *update_socket,
                         int *lockfile_in_use,
                         int *self_test_exit_error,
                         char **self_test_error_msg)
{
  osp_connection_t *connection;
  gchar *error;

  connection = osp_connection_new (update_socket, 0, NULL, NULL, NULL);
  if (!connection)
    {
      g_warning ("%s: failed to connect to %s", __func__, update_socket);
      return 1;
    }

  error = NULL;
  if (osp_check_feed (connection,
                      lockfile_in_use, self_test_exit_error,
                      self_test_error_msg, &error))
    {
      g_warning ("%s: failed to get VT feed info. %s",
                 __func__, error ? : "");
      g_free (error);
      osp_connection_close (connection);
      return -1;
    }

  osp_connection_close (connection);

  return 0;
}

/**
 * @brief Check the VTs feed sync for information using the default OSP socket.
 *
 * @param[out] lockfile_in_use       Whether the lockfile is in use.
 * @param[out] self_test_exit_error  Whether the sync script self check failed.
 * @param[out] self_test_error_msg   Self check error message if failed.
 *
 * @return 0 success, 1 connection to scanner failed, -1 other error.
 */
int
nvts_check_feed (int *lockfile_in_use,
                 int *self_test_exit_error,
                 char **self_test_error_msg)
{
  scanner_type_t sc_type = get_scanner_type_by_uuid (SCANNER_UUID_DEFAULT);
  switch (sc_type)
  {
    case SCANNER_TYPE_OPENVAS:
      return nvts_check_feed_internal (get_osp_vt_update_socket (),
                                       lockfile_in_use,
                                       self_test_exit_error,
                                       self_test_error_msg);
    case SCANNER_TYPE_OPENVASD:
      if (feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
        {
          int ret = 0;
          char *vts_version = NULL;

          ret = nvts_feed_info_internal_from_openvasd (SCANNER_UUID_DEFAULT,
            &vts_version);
          self_test_exit_error = 0;
          *self_test_error_msg = NULL;
          if (ret == 0 && vts_version)
            lockfile_in_use = 0;
          else if (ret == 2)
            {
              ret = 0;
              *lockfile_in_use = 1;
            }

          return ret;
        }
      else
        {
          g_critical ("%s: Default scanner is an openvasd one,"
                      " but openvasd runtime flag is disabled.",
                      __func__);
          return -1;
        }
    default:
      g_critical ("%s: scanner type %d is not supported as default",
                  __func__, sc_type);
      return -1;
  }
}

/**
 * @brief Migrates SCAP or CERT database, waiting until migration terminates.
 *
 * Calls a sync script to migrate the SCAP or CERT database.
 *
 * @param[in]  schema     The schema to check.
 *
 * @return 0 sync complete, 1 sync already in progress, -1 error
 */
int
gvm_migrate_secinfo (secinfo_schema_t schema)
{
  lockfile_t lockfile;
  int ret;

  if (schema != SECINFO_SCHEMA_SCAP
      && schema != SECINFO_SCHEMA_CERT
      && schema != SECINFO_SCHEMA_VTS)
    {
      g_warning ("%s: unsupported schema", __func__);
      return -1;
    }

  ret = feed_lockfile_lock_timeout (&lockfile);
  if (ret == 1)
    return 1;
  else if (ret)
    return -1;

  if (schema == SECINFO_SCHEMA_SCAP)
    ret = check_scap_db_version ();
  else if (schema == SECINFO_SCHEMA_CERT)
    ret = check_cert_db_version ();
  else if (schema == SECINFO_SCHEMA_VTS)
    ret = check_vts_db_version ();

  feed_lockfile_unlock (&lockfile);

  return ret;
}


/* Time zone info. */

/**
 * @brief Get a list of all supported timezones
 *
 * @return An array of supported timezones. Caller must free.
 */
array_t *
manage_get_timezones ()
{
  array_t *tzs_out = make_array ();
  iterator_t pg_iterator;

  init_pg_timezones_iterator (&pg_iterator);
  while (next (&pg_iterator))
    {
      const char *pg_tz_name = pg_timezones_iterator_name (&pg_iterator);

      icaltimezone *ical_tz = icalendar_timezone_from_string (pg_tz_name);
      if (ical_tz)
        array_add_new_string (tzs_out, pg_tz_name);
    }

  return tzs_out;
}

/**
 * @brief Check if a timezone is supported
 *
 * @param[in]  zone  Name of the timezone to check.
 *
 * @return TRUE if the timezone is supported, FALSE otherwise
 */
gboolean
manage_timezone_supported (const char *zone)
{
  if (icalendar_timezone_from_string (zone) == NULL)
    return FALSE;
  return pg_timezone_supported (zone);
}


/* Wizards. */

/**
 * @brief Run a wizard.
 *
 * @param[in]  wizard_name       Wizard name.
 * @param[in]  run_command       Function to run GMP command.
 * @param[in]  run_command_data  Argument for run_command.
 * @param[in]  params            Wizard params.  Array of name_value_t.
 * @param[in]  read_only         Whether to only allow wizards marked as
 *                               read only.
 * @param[in]  mode              Name of the mode to run the wizard in.
 * @param[out] command_error     Either NULL or an address for an error message
 *                               when return is 0, 4 or 6.
 * @param[out] command_error_code  Either NULL or an address for a status code
 *                                 from the failed command when return is 0
 *                                 or 4.
 * @param[out] ret_response      Address for response string of last command.
 *
 * @return 0 success,
 *         1 name error,
 *         4 command in wizard failed,
 *         5 wizard not read only,
 *         6 Parameter validation failed,
 *         -1 internal error,
 *         99 permission denied.
 */
int
manage_run_wizard (const gchar *wizard_name,
                   int (*run_command) (void*, gchar*, gchar**),
                   void *run_command_data,
                   array_t *params,
                   int read_only,
                   const char *mode,
                   gchar **command_error,
                   gchar **command_error_code,
                   gchar **ret_response)
{
  GString *params_xml;
  gchar *file, *file_name, *response, *extra, *extra_wrapped, *wizard;
  gsize wizard_len;
  GError *get_error;
  entity_t entity, mode_entity, params_entity, read_only_entity;
  entity_t param_def, step;
  entities_t modes, steps, param_defs;
  int ret;
  const gchar *point;

  if (acl_user_may ("run_wizard") == 0)
    return 99;

  if (command_error)
    *command_error = NULL;

  if (command_error_code)
    *command_error_code = NULL;

  if (ret_response)
    *ret_response = NULL;

  point = wizard_name;
  while (*point && (isalnum (*point) || *point == '_')) point++;
  if (*point)
    return 1;

  /* Read wizard from file. */

  file_name = g_strdup_printf ("%s.xml", wizard_name);
  file = g_build_filename (GVMD_DATA_DIR,
                           "wizards",
                           file_name,
                           NULL);
  g_free (file_name);

  get_error = NULL;
  g_file_get_contents (file,
                       &wizard,
                       &wizard_len,
                       &get_error);
  g_free (file);
  if (get_error)
    {
      g_warning ("%s: Failed to read wizard: %s",
                 __func__,
                 get_error->message);
      g_error_free (get_error);
      return -1;
    }

  /* Parse wizard. */

  entity = NULL;
  if (parse_entity (wizard, &entity))
    {
      g_warning ("%s: Failed to parse wizard", __func__);
      g_free (wizard);
      return -1;
    }
  g_free (wizard);

  /* Select mode */
  if (mode && strcmp (mode, ""))
    {
      modes = entity->entities;
      int mode_found = 0;
      while (mode_found == 0 && (mode_entity = first_entity (modes)))
        {
          if (strcasecmp (entity_name (mode_entity), "mode") == 0)
            {
              entity_t name_entity;
              name_entity = entity_child (mode_entity, "name");

              if (strcmp (entity_text (name_entity), mode) == 0)
                mode_found = 1;
            }
          modes = next_entities (modes);
        }

      if (mode_found == 0)
        {
          free_entity (entity);
          if (ret_response)
            *ret_response = g_strdup ("");

          return 0;
        }
    }
  else
    {
      mode_entity = entity;
    }

  /* If needed, check if wizard is marked as read only.
   * This does not check the actual commands.
   */
  if (read_only)
    {
      read_only_entity = entity_child (mode_entity, "read_only");
      if (read_only_entity == NULL)
        {
          free_entity (entity);
          return 5;
        }
    }

  /* Check params */
  params_xml = g_string_new ("");
  params_entity = entity_child (mode_entity, "params");
  if (params_entity)
    param_defs = params_entity->entities;

  while (params_entity && (param_def = first_entity (param_defs)))
    {
      if (strcasecmp (entity_name (param_def), "param") == 0)
        {
          entity_t name_entity, regex_entity, optional_entity;
          const char *name, *regex;
          int optional;
          int param_found = 0;

          name_entity = entity_child (param_def, "name");
          if ((name_entity == NULL)
              || (strcmp (entity_text (name_entity), "") == 0))
            {
              g_warning ("%s: Wizard PARAM missing NAME",
                         __func__);
              free_entity (entity);
              return -1;
            }
          else
            name = entity_text (name_entity);

          regex_entity = entity_child (param_def, "regex");
          if ((regex_entity == NULL)
              || (strcmp (entity_text (regex_entity), "") == 0))
            {
              g_warning ("%s: Wizard PARAM missing REGEX",
                         __func__);
              free_entity (entity);
              return -1;
            }
          else
            regex = entity_text (regex_entity);

          optional_entity = entity_child (param_def, "optional");
          optional = (optional_entity
                      && strcmp (entity_text (optional_entity), "")
                      && strcmp (entity_text (optional_entity), "0"));

          if (params)
            {
              guint index = params->len;
              while (index--)
                {
                  name_value_t *pair;

                  pair = (name_value_t*) g_ptr_array_index (params, index);

                  if (pair == NULL)
                    continue;

                  if ((pair->name)
                      && (pair->value)
                      && (strcmp (pair->name, name) == 0))
                    {
                      index = 0; // end loop;
                      param_found = 1;

                      if (g_regex_match_simple (regex, pair->value, 0, 0) == 0)
                        {
                          if (command_error)
                            {
                              *command_error
                                = g_strdup_printf ("Value '%s' is not valid for"
                                                  " parameter '%s'.",
                                                  pair->value, name);
                            }
                          free_entity (entity);
                          g_string_free (params_xml, TRUE);
                          return 6;
                        }
                    }
                }
            }

          if (optional == 0 && param_found == 0)
            {
              if (command_error)
                {
                  *command_error = g_strdup_printf ("Mandatory wizard param '%s'"
                                                    " missing",
                                                    name);
                }
              free_entity (entity);
              return 6;
            }


        }
      param_defs = next_entities (param_defs);
    }

  /* Buffer params */
  if (params)
    {
      guint index = params->len;
      while (index--)
        {
          name_value_t *pair;

          pair = (name_value_t*) g_ptr_array_index (params, index);
          xml_string_append (params_xml,
                             "<param>"
                             "<name>%s</name>"
                             "<value>%s</value>"
                             "</param>",
                             pair->name ? pair->name : "",
                             pair->value ? pair->value : "");
        }
    }

  /* Run each step of the wizard. */

  response = NULL;
  extra = NULL;
  steps = mode_entity->entities;
  while ((step = first_entity (steps)))
    {
      if (strcasecmp (entity_name (step), "step") == 0)
        {
          entity_t command, extra_xsl;
          gchar *gmp;
          int xsl_fd, xml_fd;
          char xsl_file_name[] = "/tmp/gvmd-xsl-XXXXXX";
          FILE *xsl_file, *xml_file;
          char xml_file_name[] = "/tmp/gvmd-xml-XXXXXX";
          char extra_xsl_file_name[] = "/tmp/gvmd-extra-xsl-XXXXXX";
          char extra_xml_file_name[] = "/tmp/gvmd-extra-xml-XXXXXX";

          /* Get the command element. */

          command = entity_child (step, "command");
          if (command == NULL)
            {
              g_warning ("%s: Wizard STEP missing COMMAND",
                         __func__);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          /* Save the command XSL from the element to a file. */

          xsl_fd = mkstemp (xsl_file_name);
          if (xsl_fd == -1)
            {
              g_warning ("%s: Wizard XSL file create failed",
                         __func__);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          xsl_file = fdopen (xsl_fd, "w");
          if (xsl_file == NULL)
            {
              g_warning ("%s: Wizard XSL file open failed",
                         __func__);
              close (xsl_fd);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          if (first_entity (command->entities))
            print_entity (xsl_file, first_entity (command->entities));

          /* Write the params as XML to a file. */

          xml_fd = mkstemp (xml_file_name);
          if (xml_fd == -1)
            {
              g_warning ("%s: Wizard XML file create failed",
                         __func__);
              fclose (xsl_file);
              unlink (xsl_file_name);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          xml_file = fdopen (xml_fd, "w");
          if (xml_file == NULL)
            {
              g_warning ("%s: Wizard XML file open failed",
                         __func__);
              fclose (xsl_file);
              unlink (xsl_file_name);
              close (xml_fd);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          if (fprintf (xml_file,
                       "<wizard>"
                       "<params>%s</params>"
                       "<previous>"
                       "<response>%s</response>"
                       "<extra_data>%s</extra_data>"
                       "</previous>"
                       "</wizard>\n",
                       params_xml->str ? params_xml->str : "",
                       response ? response : "",
                       extra ? extra : "")
              < 0)
            {
              fclose (xsl_file);
              unlink (xsl_file_name);
              fclose (xml_file);
              unlink (xml_file_name);
              free_entity (entity);
              g_warning ("%s: Wizard failed to write XML",
                         __func__);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          fflush (xml_file);

          /* Combine XSL and XML to get the GMP command. */

          gmp = xsl_transform (xsl_file_name, xml_file_name, NULL,
                               NULL);
          fclose (xsl_file);
          unlink (xsl_file_name);
          fclose (xml_file);
          unlink (xml_file_name);
          if (gmp == NULL)
            {
              g_warning ("%s: Wizard XSL transform failed",
                         __func__);
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          /* Run the GMP command. */

          g_free (response);
          response = NULL;
          ret = run_command (run_command_data, gmp, &response);
          if (ret == 0)
            {
              /* Command succeeded. */
            }
          else
            {
              free_entity (entity);
              g_free (response);
              g_free (extra);
              g_string_free (params_xml, TRUE);
              return -1;
            }

          /* Exit if the command failed. */

          if (response)
            {
              const char *status;
              entity_t response_entity;

              response_entity = NULL;
              if (parse_entity (response, &response_entity))
                {
                  g_warning ("%s: Wizard failed to parse response",
                             __func__);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              status = entity_attribute (response_entity, "status");
              if ((status == NULL)
                  || (strlen (status) == 0)
                  || (status[0] != '2'))
                {
                  g_debug ("response was %s", response);
                  if (command_error)
                    {
                      const char *text;
                      text = entity_attribute (response_entity, "status_text");
                      if (text)
                        *command_error = g_strdup (text);
                    }
                  if (command_error_code)
                    {
                      *command_error_code = g_strdup (status);
                    }
                  free_entity (response_entity);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return 4;
                }

              free_entity (response_entity);
            }

          /* Get the extra_data element. */

          extra_xsl = entity_child (step, "extra_data");
          if (extra_xsl)
            {
              /* Save the extra_data XSL from the element to a file. */

              xsl_fd = mkstemp (extra_xsl_file_name);
              if (xsl_fd == -1)
                {
                  g_warning ("%s: Wizard extra_data XSL file create failed",
                            __func__);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              xsl_file = fdopen (xsl_fd, "w");
              if (xsl_file == NULL)
                {
                  g_warning ("%s: Wizard extra_data XSL file open failed",
                            __func__);
                  close (xsl_fd);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              if (first_entity (extra_xsl->entities))
                print_entity (xsl_file, first_entity (extra_xsl->entities));

              /* Write the params as XML to a file. */

              xml_fd = mkstemp (extra_xml_file_name);
              if (xml_fd == -1)
                {
                  g_warning ("%s: Wizard XML file create failed",
                            __func__);
                  fclose (xsl_file);
                  unlink (xsl_file_name);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              xml_file = fdopen (xml_fd, "w");
              if (xml_file == NULL)
                {
                  g_warning ("%s: Wizard XML file open failed",
                            __func__);
                  fclose (xsl_file);
                  unlink (xsl_file_name);
                  close (xml_fd);
                  free_entity (entity);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              if (fprintf (xml_file,
                           "<wizard>"
                           "<params>%s</params>"
                           "<current>"
                           "<response>%s</response>"
                           "</current>"
                           "<previous>"
                           "<extra_data>%s</extra_data>"
                           "</previous>"
                           "</wizard>\n",
                           params_xml->str ? params_xml->str : "",
                           response ? response : "",
                           extra ? extra : "")
                  < 0)
                {
                  fclose (xsl_file);
                  unlink (extra_xsl_file_name);
                  fclose (xml_file);
                  unlink (extra_xml_file_name);
                  free_entity (entity);
                  g_warning ("%s: Wizard failed to write XML",
                            __func__);
                  g_free (response);
                  g_free (extra);
                  g_string_free (params_xml, TRUE);
                  return -1;
                }

              fflush (xml_file);

              g_free (extra);
              extra = xsl_transform (extra_xsl_file_name, extra_xml_file_name,
                                     NULL, NULL);
              fclose (xsl_file);
              unlink (extra_xsl_file_name);
              fclose (xml_file);
              unlink (extra_xml_file_name);
            }
        }
      steps = next_entities (steps);
    }

  if (extra)
    extra_wrapped = g_strdup_printf ("<extra_data>%s</extra_data>",
                                     extra);
  else
    extra_wrapped = NULL;
  g_free (extra);

  if (ret_response)
    *ret_response = response;

  if (extra_wrapped)
    {
      entity_t extra_entity, status_entity, status_text_entity;
      ret = parse_entity (extra_wrapped, &extra_entity);
      if (ret == 0)
        {
          status_entity = entity_child (extra_entity, "status");
          status_text_entity = entity_child (extra_entity, "status_text");

          if (status_text_entity && command_error)
            {
              *command_error = g_strdup (entity_text (status_text_entity));
            }

          if (status_entity && command_error_code)
            {
              *command_error_code = g_strdup (entity_text (status_entity));
            }
          free_entity (extra_entity);
        }
      else
        {
          g_warning ("%s: failed to parse extra data", __func__);
          free_entity (entity);
          g_string_free (params_xml, TRUE);
          return -1;
        }
    }

  free_entity (entity);
  g_string_free (params_xml, TRUE);

  /* All the steps succeeded. */

  return 0;
}


/* Resources. */

/**
 * @brief Delete a resource.
 *
 * @param[in]  type         Type of resource.
 * @param[in]  resource_id  UUID of resource.
 * @param[in]  ultimate     Whether to remove entirely, or to trashcan.
 *
 * @return 0 success, 1 resource in use, 2 failed to find resource,
 *         99 permission denied, -1 error.
 */
int
delete_resource (const char *type, const char *resource_id, int ultimate)
{
#if ENABLE_CONTAINER_SCANNING
  if (strcasecmp (type, "oci_image_target") == 0)
    return delete_oci_image_target (resource_id, ultimate);
#endif /* ENABLE_CONTAINER_SCANNING */
  if (strcasecmp (type, "report_config") == 0)
    return delete_report_config (resource_id, ultimate);
  if (strcasecmp (type, "ticket") == 0)
    return delete_ticket (resource_id, ultimate);
#if ENABLE_AGENTS
  if (strcasecmp (type, "agent_group") == 0)
    return delete_agent_group (resource_id, ultimate);
#endif
  if (strcasecmp (type, "tls_certificate") == 0)
    return delete_tls_certificate (resource_id, ultimate);
#if ENABLE_WEB_APPLICATION_SCANNING
  if (strcasecmp (type, "web_application_target") == 0)
    return delete_web_application_target (resource_id, ultimate);
#endif /* ENABLE_WEB_APPLICATION_SCANNING */
  assert (0);
  return -1;
}

/**
 * @brief Handles the semaphore for the start of a scan update.
 *
 * @param[in]  add_result_on_error  Whether to create a result on error.
 * @param[in]  task   The current task (for error result).
 * @param[in]  report The current report (for error result).
 *
 * @return 0 success, -1 error.
 */
int
scan_semaphore_update_start (int add_result_on_error,
                             task_t task, report_t report)
{
  if (get_max_concurrent_scan_updates () == 0)
    return 0;

  int sem_op_ret = semaphore_op (SEMAPHORE_SCAN_UPDATE, -1, 5);
  if (sem_op_ret == 1)
    return 1;
  else if (sem_op_ret)
    {
      g_warning ("%s: error waiting for scan update semaphore",
                __func__);
      if (add_result_on_error)
        {
          result_t result = make_osp_result
            (task, "", "", "",
              threat_message_type ("Error"),
              "Error waiting for scan update semaphore", "", "",
              QOD_DEFAULT, NULL, NULL);
          report_add_result (report, result);
        }
      return -1;
    }
  return 0;
}

/**
 * @brief Handles the semaphore for the end of a scan update.
 *
 * @param[in]  add_result_on_error  Whether to create a result on error.
 * @param[in]  task   The current task (for error result).
 * @param[in]  report The current report (for error result).
 *
 * @return 0 success, -1 error.
 */
int
scan_semaphore_update_end (int add_result_on_error,
                           task_t task, report_t report)
{
  if (get_max_concurrent_scan_updates () == 0)
    return 0;

  if (semaphore_op (SEMAPHORE_SCAN_UPDATE, +1, 0))
    {
      g_warning ("%s: error signaling scan update semaphore",
                __func__);
      if (add_result_on_error)
        {
          result_t result = make_osp_result
            (task, "", "", "",
              threat_message_type ("Error"),
              "Error signaling scan update semaphore", "", "",
              QOD_DEFAULT, NULL, NULL);
          report_add_result (report, result);
        }
      return -1;
    }
  return 0;
}

/* openvasd */

/**
 * @brief Send stop and deletion requests for a direct openvasd scan.
 *
 * @param[in]  task          Task associated with the scan.
 * @param[in]  report        Active scan report.
 * @param[in]  request_stop  Whether to mark the task Stop Requested.
 *
 * @return 0 on success, -1 on connection/stop error, or scan deletion result.
 */
static int
quiesce_direct_openvasd_scan_internal (task_t task, report_t report,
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
 * @brief Stop a direct openvasd scan.
 *
 * @param[in]  task    Task associated with the scan.
 * @param[in]  report  Active scan report.
 *
 * @return Result of the scanner stop/delete requests.
 */
static int
stop_direct_openvasd_scan (task_t task, report_t report)
{
  return quiesce_direct_openvasd_scan_internal (task, report, TRUE);
}

/**
 * @brief Stop and delete a direct openvasd scan before deleting its task.
 *
 * Preserve the task's pending deletion status.
 *
 * @param[in]  task    Task being deleted.
 * @param[in]  report  Report associated with the scan.
 *
 * @return Result of the scanner stop/delete requests.
 */
static int
quiesce_direct_openvasd_scan (task_t task, report_t report)
{
  return quiesce_direct_openvasd_scan_internal (task, report, FALSE);
}

/**
 * @brief Stop a direct or scan cluster openvasd task.
 *
 * Continue local stop finalization even if scanner stop or deletion requests
 * fail, returning the original stop result to the caller.
 *
 * @param[in]  task  Task to stop.
 *
 * @return 0 if stopped or inactive, 1 if stop requested,
 *         STOP_TASK_FEATURE_DISABLED if openvasd is disabled,
 *         -1 on error, or the backend scan deletion result.
 */
static int
stop_openvasd_task (task_t task)
{
  if (!feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
    {
      g_warning ("%s: openvasd runtime flag is disabled", __func__);
      return STOP_TASK_FEATURE_DISABLED;
    }

  report_t report = task_running_report (task);
  if (!report)
    return 0;

  int (*stop_scan) (task_t, report_t) = stop_direct_openvasd_scan;
  scan_lifecycle_result_t (*end_scan) (task_t, scan_lifecycle_result_t,
                                       gboolean) = handle_openvasd_scan_end;
#if ENABLE_SCAN_CLUSTER
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      stop_scan = stop_scan_cluster_openvasd_scan;
      end_scan = handle_scan_cluster_openvasd_scan_end;
    }
#endif

  task_t previous_task = current_scanner_task;
  report_t previous_report = global_current_report;
  current_scanner_task = task;
  global_current_report = report;

  int ret = stop_scan (task, report);
  /* Supply the stopped lifecycle outcome independently of the stop result.
   * Direct scans finalize even on failure; cluster scans preserve the stop
   * request for their handler. Return the original stop result to the caller.
   */
  end_scan (task, SCAN_LIFECYCLE_STOPPED, FALSE);

  current_scanner_task = previous_task;
  global_current_report = previous_report;
  return ret;
}

/**
 * @brief Complete a task deletion requested during scan handling.
 *
 * @param[in]  task    Task to delete.
 * @param[in]  report  Report owned by this handler.
 *
 * @return \ref scan_lifecycle_result_t deletion outcome.
 */
static scan_lifecycle_result_t
complete_openvasd_task_deletion (task_t task, report_t report)
{
  sql_begin_immediate ();
  /* Match existing task deletion: reports table, task row, then report row.
   * Take the table lock before holding any task row while waiting for it.
   * No network work occurs here. */
  int retries = get_max_table_lock_retries ();
  int locked = sql_table_lock_wait ("reports", LOCK_TIMEOUT);
  while (locked == 0 && retries-- > 0)
    locked = sql_table_lock_wait ("reports", LOCK_TIMEOUT);
  if (locked <= 0)
    {
      sql_rollback ();
      g_warning ("%s: reports table locked while deleting task %llu",
                 __func__, task);
      return SCAN_LIFECYCLE_DELETION_FAILED;
    }

  sql ("SELECT id FROM tasks WHERE id = %llu FOR UPDATE;", task);
  if (!resource_with_id_exists ("task", task))
    {
      sql_commit ();
      return SCAN_LIFECYCLE_DELETED;
    }

  task_status_t status = task_run_status (task);
  if (!task_status_deleting (status))
    {
      sql_rollback ();
      return SCAN_LIFECYCLE_DELETION_FAILED;
    }
  gboolean ultimate = status == TASK_STATUS_DELETE_ULTIMATE_REQUESTED
                      || status == TASK_STATUS_DELETE_ULTIMATE_WAITING;
  int hidden = sql_int ("SELECT hidden FROM tasks WHERE id = %llu;", task);
  if (hidden == 2 && !ultimate)
    {
      sql_commit ();
      return SCAN_LIFECYCLE_DELETED;
    }
  if (hidden == 1 || current_credentials.uuid == NULL)
    {
      sql_rollback ();
      g_warning ("%s: unable to complete deletion of task %llu", __func__, task);
      return SCAN_LIFECYCLE_DELETION_FAILED;
    }

  if (resource_with_id_exists ("report", report))
    {
      task_t report_owner;
      sql ("SELECT id FROM reports WHERE id = %llu FOR UPDATE;", report);
      if (report_task (report, &report_owner) || report_owner != task)
        {
          sql_rollback ();
          return SCAN_LIFECYCLE_DELETION_FAILED;
        }
      time_t now = time (NULL);
      set_task_run_status (task, TASK_STATUS_STOPPED);
      set_report_scan_run_status (report, TASK_STATUS_STOPPED);
      set_task_end_time_epoch (task, now);
      set_scan_end_time_epoch (report, now);
    }
  else
    {
      set_task_run_status (task, TASK_STATUS_STOPPED);
      set_task_end_time_epoch (task, time (NULL));
    }

  /* Stopped reports can be removed by ultimate deletion. Keep this transition
   * in the deletion transaction so failure restores the pending request.
   * TODO: Coordinate run_openvasd_task()/request_delete_task_uuid() state checks
   * with these locks. */
  if (delete_task (task, ultimate))
    {
      sql_rollback ();
      g_warning ("%s: failed to delete task %llu", __func__, task);
      return SCAN_LIFECYCLE_DELETION_FAILED;
    }
  sql_commit ();
  return SCAN_LIFECYCLE_DELETED;
}

/**
 * @brief Stop scan activity and complete requested task deletion.
 *
 * Attempt to cancel cluster setup or stop and delete the scanner scan before
 * deleting the task and its reports. Log failures of these requests and
 * continue task deletion.
 *
 * @param[in]  task    Task to delete.
 * @param[in]  report  Report associated with the scan.
 *
 * @return \ref scan_lifecycle_result_t deletion outcome, or
 *         SCAN_LIFECYCLE_CONTINUE if deletion is not requested.
 */
scan_lifecycle_result_t
handle_pending_openvasd_task_deletion (task_t task, report_t report)
{
  scan_lifecycle_result_t ret = SCAN_LIFECYCLE_DELETED;
  if (resource_with_id_exists ("task", task))
    {
      if (!task_status_deleting (task_run_status (task)))
        return SCAN_LIFECYCLE_CONTINUE;

      int (*quiesce_scan) (task_t, report_t) = quiesce_direct_openvasd_scan;
#if ENABLE_SCAN_CLUSTER
      if (scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
        quiesce_scan = quiesce_scan_cluster_openvasd_scan;
#endif
      if (resource_with_id_exists ("report", report))
        {
          task_t report_owner;
          if (report_task (report, &report_owner) || report_owner != task)
            return SCAN_LIFECYCLE_DELETION_FAILED;
          /* Network requests precede the deletion transaction. The callback
           * must preserve pending deletion flags, including on failure. */
          if (quiesce_scan (task, report))
            g_warning ("%s: unable to quiesce task %llu; continuing deletion",
                       __func__, task);
        }

      task_t previous_task = current_scanner_task;
      report_t previous_report = global_current_report;
      current_scanner_task = task;
      global_current_report = report;
      ret = complete_openvasd_task_deletion (task, report);
      current_scanner_task = previous_task;
      global_current_report = previous_report;
    }
  if (ret == SCAN_LIFECYCLE_DELETED && current_scanner_task == task)
    {
      current_scanner_task = 0;
      global_current_report = 0;
    }
  return ret;
}

/**
 * @brief Convert a terminal scan outcome to the existing handler exit code.
 *
 * @param[in]  result  Finalized scan outcome.
 *
 * @return Legacy process exit code; unexpected outcomes return -1.
 */
static int
scan_lifecycle_result_to_exit_code (scan_lifecycle_result_t result)
{
  switch (result)
    {
    case SCAN_LIFECYCLE_FINISHED:
      return 0;
    case SCAN_LIFECYCLE_STOPPED:
    case SCAN_LIFECYCLE_DELETED:
      return -2;
    case SCAN_LIFECYCLE_INTERRUPTED:
    case SCAN_LIFECYCLE_DELETION_FAILED:
    case SCAN_LIFECYCLE_INVALID_CONTEXT:
      return -3;
    case SCAN_LIFECYCLE_LOCAL_STOP:
      return -4;
    case SCAN_LIFECYCLE_RETRY:
      return 1;
    case SCAN_LIFECYCLE_ACTIVE:
      return 2;
    case SCAN_LIFECYCLE_POLL_FAILED:
    case SCAN_LIFECYCLE_START_FAILED:
    default:
      return -1;
    }
}

/**
 * @brief Fork a child to handle a direct or scan cluster openvasd scan.
 *
 * @param[in]   task       The task.
 * @param[in]   target     The target.
 * @param[in]   from       0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[out]  report_id_return   UUID of the report.
 *
 * @return Parent returns with 0 if success, -1 if failure. Child process
 *         doesn't return and simply exits.
 */
static int
fork_openvasd_scan_handler (task_t task, target_t target, int from,
                            char **report_id_return)
{
  char *report_id;
  gboolean discovery_scan = FALSE;
  scan_lifecycle_result_t rc;

  assert (task);
  assert (target);

  if (report_id_return)
    *report_id_return = NULL;

  if (run_osp_scan_get_report (task, from, &report_id))
    return -1;

  current_scanner_task = task;
  set_task_run_status (task, TASK_STATUS_REQUESTED);

  switch (fork ())
    {
      case 0:
        init_sentry ();
        break;
      case -1:
        /* Parent, failed to fork. */
        g_warning ("%s: Failed to fork: %s",
                   __func__,
                   strerror (errno));
        set_task_interrupted (task,
                              "Error forking scan handler."
                              "  Interrupting scan.");
        set_report_scan_run_status (global_current_report,
                                    TASK_STATUS_INTERRUPTED);
        global_current_report = (report_t) 0;
        current_scanner_task = 0;
        g_free (report_id);
        return -9;
      default:
        /* Parent, successfully forked. */
        global_current_report = 0;
        current_scanner_task = 0;
        if (report_id_return)
          *report_id_return = report_id;
        else
          g_free (report_id);
        return 0;
    }

  /* Child: Re-open DB after fork and periodically check scan progress.
   * If progress == 100%: Parse the report results and other info then exit(0).
   * Else, exit(1) in error cases like connection to scanner failure.
   */
  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  scan_lifecycle_result_t (*start_scan) (task_t, target_t, const char *, int,
                                         gboolean, gboolean *) =
    handle_openvasd_scan_start;
  scan_lifecycle_result_t (*handle_scan) (task_t, report_t, const char *,
                                          time_t) = handle_openvasd_scan;
  scan_lifecycle_result_t (*end_scan) (task_t, scan_lifecycle_result_t,
                                       gboolean) = handle_openvasd_scan_end;
  const char *scanner_name = "openvasd";
#if ENABLE_SCAN_CLUSTER
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    {
      start_scan = handle_scan_cluster_openvasd_scan_start;
      handle_scan = handle_scan_cluster_openvasd_scan;
      end_scan = handle_scan_cluster_openvasd_scan_end;
      scanner_name = "scan cluster";
    }
#endif

  if (start_scan (task, target, report_id, from, FALSE, &discovery_scan)
      != SCAN_LIFECYCLE_STARTED)
    {
      g_free (report_id);
      gvm_close_sentry ();
      exit (-1);
    }

  setproctitle ("%s: Handling scan %s", scanner_name, report_id);

  rc = handle_scan (task, global_current_report, report_id, 0);
  g_free (report_id);
  rc = end_scan (task, rc, discovery_scan);
  gvm_close_sentry ();
  exit (scan_lifecycle_result_to_exit_code (rc));
}

/**
 * @brief Check prerequisites for running a direct openvasd scan.
 *
 * @param[in]  task  Task to start.
 * @param[in]  from  Start or resume mode.
 *
 * @return \ref scan_pre_run_result_t prerequisite decision.
 */
static scan_pre_run_result_t
pre_run_direct_openvasd_scan (task_t task, int from)
{
  (void) task;
  (void) from;
  if (!feature_enabled (FEATURE_ID_OPENVASD_SCANNER))
    {
      g_warning ("%s: openvasd runtime flag is disabled", __func__);
      return SCAN_PRE_RUN_FEATURE_DISABLED;
    }
  return SCAN_PRE_RUN_OK;
}

#if ENABLE_SCAN_CLUSTER
/**
 * @brief Check prerequisites for running a scan cluster openvasd scan.
 *
 * @param[in]  task  Task to start.
 * @param[in]  from  0 for a new scan; resuming is unsupported.
 *
 * @return \ref scan_pre_run_result_t prerequisite decision.
 */
static scan_pre_run_result_t
pre_run_scan_cluster_openvasd_scan (task_t task, int from)
{
  if (from)
    return SCAN_PRE_RUN_RESUME_UNSUPPORTED;
  if (check_scanner_feature (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
      != SCANNER_FEATURE_OK)
    {
      g_warning ("%s: scan cluster or openvasd runtime flag is disabled", __func__);
      return SCAN_PRE_RUN_FEATURE_DISABLED;
    }
  /* TODO: Replace this provisional guard with shared atomic acceptance.
   * Concurrent starts can still race this status check. */
  task_status_t status = task_run_status (task);
  if (task_status_active (status))
    return SCAN_PRE_RUN_ACTIVE;
  if (task_status_deleting (status))
    return SCAN_PRE_RUN_DELETION_IN_PROGRESS;
  if (!scan_cluster_config_ready ())
    {
      g_warning ("%s: scan cluster configuration is unavailable; check startup"
                 " configuration diagnostics", __func__);
      return SCAN_PRE_RUN_NOT_CONFIGURED;
    }
  return SCAN_PRE_RUN_OK;
}
#endif /* ENABLE_SCAN_CLUSTER */

/**
 * @brief Map a pre-run decision to its corresponding run request result.
 *
 * @param[in]  result  Prerequisite decision before dispatch.
 *
 * @return \ref run_task_return_t result. SCAN_PRE_RUN_OK allows dispatch,
 *         not acceptance; unknown values map to RUN_TASK_INTERNAL_ERROR.
 */
static run_task_return_t
map_scan_pre_run_result_to_run_task_result (scan_pre_run_result_t result)
{
  switch (result)
    {
      case SCAN_PRE_RUN_OK: return RUN_TASK_OK_REQUESTED;
      case SCAN_PRE_RUN_ACTIVE: return RUN_TASK_ACTIVE;
      case SCAN_PRE_RUN_RESUME_UNSUPPORTED: return RUN_TASK_RESUME_UNSUPPORTED;
      case SCAN_PRE_RUN_NOT_CONFIGURED:
        return RUN_TASK_SCAN_CLUSTER_NOT_CONFIGURED;
      case SCAN_PRE_RUN_FEATURE_DISABLED:
        return RUN_TASK_FEATURE_DISABLED;
      case SCAN_PRE_RUN_DELETION_IN_PROGRESS:
        return RUN_TASK_DELETION_IN_PROGRESS;
      case SCAN_PRE_RUN_ERROR:
      default:
        return RUN_TASK_INTERNAL_ERROR;
    }
}

/**
 * @brief Start a task on a direct or scan cluster openvasd scanner.
 *
 * @param[in]   task       The task.
 * @param[in]   from       0 start from beginning, 1 continue from stopped,
 *                         2 continue if stopped else start from beginning.
 * @param[out]  report_id  The report ID.
 *
 * @return \ref run_task_return_t result, including pre-run rejections.
 *         Report setup and dispatch failures return RUN_TASK_INTERNAL_ERROR.
 */
static run_task_return_t
run_openvasd_task (task_t task, int from, char **report_id)
{
  scan_pre_run_result_t (*pre_run_scan) (task_t, int)
    = pre_run_direct_openvasd_scan;
#if ENABLE_SCAN_CLUSTER
  if (scanner_type (task_scanner (task)) == SCANNER_TYPE_SCAN_CLUSTER_OPENVASD)
    pre_run_scan = pre_run_scan_cluster_openvasd_scan;
#endif
  run_task_return_t result =
    map_scan_pre_run_result_to_run_task_result (pre_run_scan (task, from));
  if (result != RUN_TASK_OK_REQUESTED)
    return result;

  target_t target;

  target = task_target (task);
  if (target)
    {
      char *uuid;
      target_t found;

      uuid = target_uuid (target);
      if (find_target_with_permission (uuid, &found, "get_targets"))
        {
          g_free (uuid);
          return RUN_TASK_INTERNAL_ERROR;
        }
      g_free (uuid);
      if (found == 0)
        return RUN_TASK_PERMISSION_DENIED;
    }

  if (get_use_scan_queue ())
    {
      if (queue_scan_task (task, from, report_id))
        {
          g_warning ("Couldn't queue openvasd scan");
          return RUN_TASK_INTERNAL_ERROR;
        }
    }
  else
    {
      if (fork_openvasd_scan_handler (task, target, from, report_id))
        {
          g_warning ("Couldn't fork openvasd scan handler");
          return RUN_TASK_INTERNAL_ERROR;
        }
    }

  return RUN_TASK_OK_REQUESTED;
}

#if ENABLE_AGENTS

/**
 * @brief Check whether an agent record contains a result.
 *
 * @param[in] result  Scanner record.
 *
 * @return FALSE for host_detail, host_start and host_end; TRUE otherwise.
 */
static gboolean
agent_scan_record_has_result (http_scanner_result_t result)
{
  return g_strcmp0 (result->type, "host_detail")
         && g_strcmp0 (result->type, "host_start")
         && g_strcmp0 (result->type, "host_end");
}

/**
 * @brief Consolidate agent records under one report-host IP per agent ID.
 *
 * @param[in,out] results  Records updated to the selected report-host IP.
 * @param[out] identities_out  Owned IP-to-agentID map with borrowed records,
 *                            or NULL on failure.
 *
 * @return TRUE on success, FALSE for conflicting agent IDs on one IP.
 */
static gboolean
consolidate_agent_scan_results (GSList *results, GHashTable **identities_out)
{
  GHashTable *identities, *hosts;

  *identities_out = NULL;
  identities = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  hosts = g_hash_table_new (g_str_hash, g_str_equal);

  /* Identity details can follow the findings in the response. */
  for (GSList *item = results; item; item = item->next)
    {
      http_scanner_result_t result = item->data;
      http_scanner_result_t existing;

      if (g_strcmp0 (result->type, "host_detail")
          || g_strcmp0 (result->detail_name, "agentID") || !result->detail_value
          || !*result->detail_value || !result->ip_address
          || !*result->ip_address)
        continue;

      existing = g_hash_table_lookup (identities, result->ip_address);
      if (existing && g_strcmp0 (existing->detail_value, result->detail_value))
        {
          g_hash_table_destroy (hosts);
          g_hash_table_destroy (identities);
          return FALSE;
        }
      g_hash_table_insert (identities, g_strdup (result->ip_address), result);
    }

  for (GSList *item = results; item; item = item->next)
    {
      http_scanner_result_t result = item->data;
      http_scanner_result_t identity, host;

      if (!result->ip_address)
        continue;
      identity = g_hash_table_lookup (identities, result->ip_address);
      if (!identity)
        continue;
      host = g_hash_table_lookup (hosts, identity->detail_value);
      if (!host
          || (!agent_scan_record_has_result (host)
              && agent_scan_record_has_result (result)))
        g_hash_table_insert (hosts, identity->detail_value, result);
    }

  for (GSList *item = results; item; item = item->next)
    {
      http_scanner_result_t result = item->data;
      http_scanner_result_t identity, host;

      if (!result->ip_address)
        continue;
      identity = g_hash_table_lookup (identities, result->ip_address);
      if (!identity)
        continue;
      host = g_hash_table_lookup (hosts, identity->detail_value);
      if (g_strcmp0 (host->ip_address, result->ip_address))
        {
          g_free (result->ip_address);
          result->ip_address = g_strdup (host->ip_address);
        }
    }

  g_hash_table_destroy (hosts);
  *identities_out = identities;
  return TRUE;
}

/**
 * @brief Collect agent IP identifiers for their selected report hosts.
 *
 * @param[in] report      Report row ID.
 * @param[in] identities  Original IP-to-grouped agentID map.
 */
static void
store_agent_scan_addresses (report_t report, GHashTable *identities)
{
  GHashTableIter iterator;
  gpointer address, value;

  sql_begin_immediate ();
  g_hash_table_iter_init (&iterator, identities);
  while (g_hash_table_iter_next (&iterator, &address, &value))
    {
      http_scanner_result_t identity = value;

      host_add_agent_report_ip_identifier (report, identity->ip_address,
                                           address,
                                           identity->detail_source_name);
    }
  sql_commit ();
}

/**
 * @brief Fetch and import grouped Agent Controller results.
 *
 * @param[in] task     Scan task.
 * @param[in] report   Destination report.
 * @param[in] scan_id  Scan UUID on the Agent Controller.
 *
 * @return 0 on success, -1 on error.
 */
static int
handle_agent_controller_scan (task_t task, report_t report, const char *scan_id)
{
  scanner_t scanner = 0;
  http_scanner_connector_t connector = NULL;
  GSList *results = NULL;
  GHashTable *identities = NULL;

  if (!task || !report || !scan_id || !*scan_id)
    return -1;

  scanner = task_scanner (task);
  if (scanner == 0)
    {
      result_t r = make_osp_result (
          task, "", "", "",
          threat_message_type ("Error"),
          "Agent Controller: no scanner associated with task", "", "",
          QOD_DEFAULT, NULL, NULL);
      report_add_result (report, r);
      return -1;
    }

  connector = http_scanner_connect (scanner, scan_id);
  if (!connector)
    {
      result_t r = make_osp_result (
          task, "", "", "",
          threat_message_type ("Error"),
          "Agent Controller: failed to connect to scanner", "", "",
          QOD_DEFAULT, NULL, NULL);
      report_add_result (report, r);
      return -1;
    }

  int http_status = http_scanner_parsed_results (connector, 0, 0, &results);
  if (http_status != 200)
    {
      gchar *msg = g_strdup_printf (
          "Agent Controller: failed to fetch results (HTTP %d)", http_status);
      result_t r = make_osp_result (
          task, "", "", "",
          threat_message_type ("Error"),
          msg, "", "",
          QOD_DEFAULT, NULL, NULL);
      report_add_result (report, r);
      g_free (msg);

      http_scanner_connector_free (connector);
      return -1;
    }

  if (!consolidate_agent_scan_results (results, &identities))
    {
      result_t r = make_osp_result (
        task, "", "", "", threat_message_type ("Error"),
        "Agent Controller: an IP address has conflicting agent IDs", "", "",
        QOD_DEFAULT, NULL, NULL);
      report_add_result (report, r);
      g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
      http_scanner_connector_free (connector);
      return -1;
    }

  parse_http_scanner_report (task, report, results, time (NULL), time (NULL));
  store_agent_scan_addresses (report, identities);
  g_hash_table_destroy (identities);

  if (results)
    g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);

  http_scanner_connector_free (connector);
  return 0;
}

/**
 * @brief Launch an agent controller scan for the given task/group.
 *        Initialize the new report with the scan_id
 *
 * @param[in]  task        Task handle for which the scan should be launched.
 * @param[in]  agent_group Agent group containing the agents to scan.
 * @param[out] report_id   On success, set to newly allocated report ID string.
 *                         Caller must free with g_free. Set to NULL on failure.
 * @param[out] error       On failure, optionally set to a newly allocated error
 *                         string (caller must g_free). Ignored if NULL.
 *
 * @return 0 on success, -1 on failure.
 */
static int
launch_agent_control_task (task_t task,
                           agent_group_t agent_group,
                           char **report_id,
                           gchar **error)
{
  http_scanner_connector_t connection = NULL;
  agent_controller_agent_list_t agent_control_list = NULL;
  agent_uuid_list_t agent_uuids = NULL;
  http_scanner_resp_t http_scanner_resp = NULL;
  gchar *payload = NULL;
  scanner_t scanner = 0;
  int ret = -1;

  *report_id = NULL;

  // Get scanner
  scanner = task_scanner (task);
  if (scanner == 0)
    {
      if (error) *error = g_strdup ("Scanner is not found");
      goto make_report;
    }

  // Connect HTTP scanner
  connection = http_scanner_connect (scanner, NULL);
  if (!connection)
    {
      if (error) *error = g_strdup ("Could not connect to Scanner");
      goto make_report;
    }

  // Build agent UUID list from group
  agent_uuids = agent_uuid_list_from_group (agent_group);
  if (!agent_uuids || agent_uuids->count <= 0)
    {
      if (error) *error = g_strdup ("No Agents found");
      goto make_report;
    }

  // Map UUIDs to agent controller entries
  agent_control_list = agent_controller_agent_list_new (agent_uuids->count);
  if (!agent_control_list)
    {
      if (error) *error = g_strdup ("Allocation failure (agent list)");
      goto make_report;
    }

  if (get_agent_controller_agents_from_uuids (scanner, agent_uuids, agent_control_list) != 0)
    {
      if (error) *error = g_strdup ("Could not get Agents from database");
      goto make_report;
    }

  // Build create-scan payload
  payload = agent_controller_build_create_scan_payload (agent_control_list);
  if (!payload)
    {
      if (error) *error = g_strdup ("Could not create scan payload");
      goto make_report;
    }

  // Create scan
  http_scanner_resp = http_scanner_create_scan (connection, payload);
  if (!http_scanner_resp || http_scanner_resp->code < 200 || http_scanner_resp->code >= 300)
    {
      if (error) *error = g_strdup ("Scanner failed to create the scan");
      goto make_report;
    }

  // Extract scan id
  {
    gchar *scan_id = agent_controller_get_scan_id (http_scanner_resp->body);
    if (!scan_id)
      {
        if (error) *error = g_strdup ("Could not get scan id from response");
        goto make_report;
      }

    *report_id = g_strdup (scan_id);
    g_free (scan_id);
  }

  /* success */
  ret = 0;

make_report:
  // Always create a report with TASK_STATUS_REQUESTED
  {
    int report_resp = create_agent_task_current_report (
      task, *report_id, TASK_STATUS_REQUESTED);
    if (report_resp != 0)
      {
        if (error && !*error) *error = g_strdup ("Could not create current report");
        ret = -1;
      }
    goto cleanUp;
  }

cleanUp:
  if (http_scanner_resp)
    http_scanner_response_cleanup (http_scanner_resp);
  if (agent_control_list)
    agent_controller_agent_list_free (agent_control_list);
  if (agent_uuids)
    agent_uuid_list_free (agent_uuids);
  if (connection)
    http_scanner_connector_free (connection);

  g_free (payload);

  return ret;
}

/**
 * @brief Fork a child to handle an agent controller scan's fetching and inserting.
 *
 * @param[in]   task       The task.
 * @param[in]   agent_group     The Agent group.
 * @param[out]  report_id_return   UUID of the report.
 *
 * @return Parent returns with 0 if success, -1 if failure. Child process
 *         doesn't return and simply exits.
 */
static int
fork_agent_controller_scan_handler (task_t task, agent_group_t agent_group,
                       char **report_id_return)
{
  char *report_id, *error = NULL;
  int rc;

  assert (task);
  assert (agent_group);

  if (report_id_return)
    *report_id_return = NULL;

  current_scanner_task = task;
  set_task_run_status (task, TASK_STATUS_REQUESTED);

  switch (fork ())
    {
      case 0:
        init_sentry ();
        break;
      case -1:
        /* Parent, failed to fork. */
        global_current_report = 0;
        g_warning ("%s: Failed to fork: %s",
                   __func__,
                   strerror (errno));
        set_task_interrupted (task,
                              "Error forking scan handler."
                              "  Interrupting scan.");
        set_report_scan_run_status (global_current_report,
                                    TASK_STATUS_INTERRUPTED);
        global_current_report = (report_t) 0;
        current_scanner_task = 0;
        return -9;
      default:
        /* Parent, successfully forked. */
        global_current_report = 0;
        current_scanner_task = 0;
        return 0;
    }

  /* Child: Re-open DB after fork and periodically check scan progress.
   * If progress == 100%: Parse the report results and other info then exit(0).
   * Else, exit(1) in error cases like connection to scanner failure.
   */
  reinit_manage_process ();
  manage_session_init (current_credentials.uuid);

  rc = launch_agent_control_task (task, agent_group, &report_id , &error);

  if (rc < 0)
    {
      result_t result;

      g_warning ("Agent Controller start_scan %s: %s", report_id, error);
      result = make_osp_result (task, "", "", "",
                                threat_message_type ("Error"),
                                error, "", "", QOD_DEFAULT, NULL, NULL);
      report_add_result (global_current_report, result);
      set_task_run_status (task, TASK_STATUS_DONE);
      set_report_scan_run_status (global_current_report, TASK_STATUS_DONE);
      set_task_end_time_epoch (task, time (NULL));
      set_scan_end_time_epoch (global_current_report, time (NULL));

      g_free (error);
      g_free (report_id);
      gvm_close_sentry ();
      exit (-1);
    }

  setproctitle ("Agent Controller: Handling scan %s", report_id);

  rc = handle_agent_controller_scan (task, global_current_report, report_id);
  g_free (report_id);

  if (rc >= 0)
    {
      set_task_run_status (task, TASK_STATUS_PROCESSING);
      set_report_scan_run_status (global_current_report,
                                  TASK_STATUS_PROCESSING);
      hosts_set_identifiers (global_current_report);
      hosts_set_max_severity (global_current_report, NULL, NULL);
      hosts_set_details (global_current_report);
      asset_snapshots_agent (global_current_report, task);
      set_task_run_status (task, TASK_STATUS_DONE);
      set_report_scan_run_status (global_current_report, TASK_STATUS_DONE);
      if (feature_enabled (FEATURE_ID_SECURITY_INTELLIGENCE_EXPORT))
        {
          queue_integration_report_for_export (global_current_report);
        }
    }
  else if (rc == -1)
    {
      set_task_run_status (task, TASK_STATUS_INTERRUPTED);
      set_report_scan_run_status (global_current_report,
                                  TASK_STATUS_INTERRUPTED);
    }

  set_task_end_time_epoch (task, time (NULL));
  set_scan_end_time_epoch (global_current_report, time (NULL));
  global_current_report = 0;
  current_scanner_task = (task_t) 0;
  gvm_close_sentry ();
  exit (rc);
}

/**
 * @brief Start a task on an agent control scanner.
 *
 * @param[in]   task       The task.
 * @param[out]  report_id  The report ID.
 *
 * @return \ref run_task_return_t result.
 */
static run_task_return_t
run_agent_control_task (task_t task, char **report_id)
{
  if (!feature_enabled (FEATURE_ID_AGENTS))
    {
      g_warning ("%s: Agent runtime flag is disabled", __func__);
      return RUN_TASK_FEATURE_DISABLED;
    }
  agent_group_t agent_group;

  agent_group = task_agent_group (task);
  if (agent_group)
    {
      char *uuid;
      target_t found;

      uuid = agent_group_uuid (agent_group);
      if (find_resource_with_permission ("agent_group", uuid, &found,
                                         "get_agent_groups", 0))
        {
          g_free (uuid);
          return RUN_TASK_INTERNAL_ERROR;
        }

      g_free (uuid);

      if (found == 0)
        return RUN_TASK_PERMISSION_DENIED;
    }

  if (fork_agent_controller_scan_handler (task, agent_group, report_id))
    {
      g_warning ("Couldn't fork agent-controller scan handler");
      return RUN_TASK_INTERNAL_ERROR;
    }
  return RUN_TASK_OK_REQUESTED;
}

#endif
