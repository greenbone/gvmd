/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Greenbone Vulnerability Manager system configuration handling.
 */

#include "gvmd_config.h"
#include "utils.h"
#include <ctype.h>
#include <errno.h>
#include <gvm/osp/osp.h>

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain used for messages from this module.
 */
#define G_LOG_DOMAIN "md manage"

#define DEFAULT_OSP_CONNECTION_TIMEOUT 900

/**
 * @brief Parsed config file.
 */
static GKeyFile *parsed_config_file = NULL;

/**
 * @brief Scanner type used when creating the default scanner.
 */
static const char *default_scanner_type = "osp";

/**
 * @brief Get the default runtime configuration file path for gvmd.
 *
 * @return Path to the gvmd runtime configuration file.
 */
static const char *
get_sysconf_gvmd_config_file_path (void)
{
  static char *path;

  if (!path)
    path = g_build_filename (GVM_SYSCONF_DIR, "gvmd.conf", NULL);

  return path;
}

/**
 * @brief Read and validate the default scanner type from env or config.
 *
 * @param[in] kf  Parsed configuration, or NULL if unavailable.
 *
 * @return 0 success, -1 invalid value or read error.
 */
static int
load_default_scanner_type (GKeyFile *kf)
{
  gboolean read_error;
  gchar *value = gvmd_get_env_or_config_string_full (
    "GVMD_DEFAULT_SCANNER_TYPE", kf, "scanner", "default_scanner_type",
    &read_error);

  if (read_error
      || (value && strcmp (value, "osp") && strcmp (value, "openvasd")))
    {
      g_warning ("Invalid GVMD_DEFAULT_SCANNER_TYPE or [scanner]"
                 " default_scanner_type: expected osp or openvasd");
      g_free (value);
      return -1;
    }

  default_scanner_type = value && strcmp (value, "openvasd") == 0
                          ? "openvasd" : "osp";
  g_free (value);
  return 0;
}

/**
 * @brief Apply the OSP socket timeout from env, config, or the gvmd default.
 *
 * @param[in] kf  Parsed configuration, or NULL if unavailable.
 */
static void
load_osp_connection_timeout (GKeyFile *kf)
{
  gchar *value, *end;
  gint64 timeout;

  osp_set_connection_timeout (DEFAULT_OSP_CONNECTION_TIMEOUT);
  value = gvmd_get_env_or_config_string ("GVMD_OSP_CONNECTION_TIMEOUT",
                                         kf, "osp", "connection_timeout");
  if (value == NULL)
    return;

  g_strstrip (value);
  errno = 0;
  timeout = g_ascii_strtoll (value, &end, 10);
  if (errno == ERANGE || end == value || *end != '\0'
      || timeout <= 0 || timeout > G_MAXINT)
    g_warning ("%s: Invalid OSP connection timeout '%s'; using default %d seconds",
               __func__, value, DEFAULT_OSP_CONNECTION_TIMEOUT);
  else
    osp_set_connection_timeout ((time_t) timeout);

  g_free (value);
}

/**
 * @brief Load the gvmd system configuration file.
 *
 * @param[in]  path_override  Path to override the default path with or
 *                            NULL to fall back to default path.
 *
 * @return 0 success, -1 error.
 */
int
load_gvmd_config (const char *path_override)
{
  const char *config_path;
  gboolean allow_file_not_found = FALSE;
  GKeyFile *kf;
  GError *error = NULL;

  if (parsed_config_file)
    g_key_file_free (parsed_config_file);
  parsed_config_file = NULL;
  default_scanner_type = "osp";

  if (path_override && strcmp (path_override, ""))
    config_path = path_override;
  else
    {
      config_path = get_sysconf_gvmd_config_file_path ();
      allow_file_not_found = TRUE;
    }

  kf = g_key_file_new ();
  if (!g_key_file_load_from_file (kf, config_path, G_KEY_FILE_NONE, &error))
    {
      if (error && error->domain == G_FILE_ERROR
          && error->code == G_FILE_ERROR_NOENT)
        {
          g_key_file_unref (kf);

          if (allow_file_not_found)
            {
              g_clear_error (&error);
              if (load_default_scanner_type (NULL))
                return -1;
              load_osp_connection_timeout (NULL);
              return 0;
            }
          else
            {
              g_warning ("Failed to load gvmd config '%s': %s",
                        config_path, error->message);
              g_clear_error (&error);
              return -1;
            }
        }

      if (error)
        {
          g_warning ("Failed to load gvmd config '%s': %s",
                     config_path, error->message);
          g_clear_error (&error);
        }
      else
        {
          g_warning ("Failed to load gvmd config '%s'", config_path);
        }
      g_key_file_unref (kf);
      return -1;
    }

  if (load_default_scanner_type (kf))
    {
      g_key_file_unref (kf);
      return -1;
    }

  g_debug ("Using gvmd config file '%s'", config_path);
  parsed_config_file = kf;
  load_osp_connection_timeout (kf);
  return 0;
}

/**
 * @brief Get the parsed gvmd system config file.
 *
 * @return The parsed config file or NULL.
 */
GKeyFile *
get_gvmd_config ()
{
  return parsed_config_file;
}

/**
 * @brief Get the scanner type used when creating the default scanner.
 *
 * @return "osp" or "openvasd". Defaults to "osp".
 */
const char *
get_default_scanner_type (void)
{
  return default_scanner_type;
}

/**
 * @brief Load a single boolean flag from a GKeyFile.
 *
 * @param[in]  kf          Key file handle.
 * @param[in]  group       Group name in the key file.
 * @param[in]  key         Key name inside the group.
 * @param[out] has_flag    Set to 1 if the key was found.
 * @param[out] flag_value  Set to 1 or 0 based on the key value.
 */
void
gvmd_config_get_boolean (GKeyFile *kf,
                         const char *group,
                         const char *key,
                         int *has_flag,
                         int *flag_value)
{
  gboolean b;

  if (!has_flag || !flag_value)
    return;

  if (!kf || !group || !key || !g_key_file_has_key (kf, group, key, NULL))
    {
      *has_flag = 0;
      *flag_value = 0;
      return;
    }

  b = g_key_file_get_boolean (kf, group, key, NULL);
  *has_flag = 1;
  *flag_value = b ? 1 : 0;
}

/**
 * @brief Parse a textual boolean value into an integer.
 *
 * Recognized true values: "1", "true", "yes", "on"
 * Recognized false values: "0", "false", "no", "off"
 * Comparison is case-insensitive and ignores whitespaces.
 *
 * @param[in]  str  Input string to parse.
 * @param[out] out  Parsed value (1 or 0) on success.
 *
 * @return 0 on success, -1 on invalid input or NULL arguments.
 */
static int
parse_bool_string (const char *str, int *out)
{
  char buf[32];
  char *p;

  if (!str || !out)
    return -1;

  strncpy (buf, str, sizeof (buf) - 1);
  buf[sizeof (buf) - 1] = '\0';

  g_strstrip (buf);

  for (p = buf; *p; ++p)
    *p = (char) tolower ((unsigned char) *p);

  if (!strcmp (buf, "1") ||
      !strcmp (buf, "true") ||
      !strcmp (buf, "yes") ||
      !strcmp (buf, "on"))
    {
      *out = 1;
      return 0;
    }

  if (!strcmp (buf, "0") ||
      !strcmp (buf, "false") ||
      !strcmp (buf, "no") ||
      !strcmp (buf, "off"))
    {
      *out = 0;
      return 0;
    }

  return -1;
}

/**
 * @brief Read a boolean value from an environment variable.
 *
 * @param[in]  env_name  Name of the environment variable.
 * @param[out] out       Parsed value on success. May be NULL.
 *
 * @return  1 if the variable existed and was parsed successfully,
 *          0 if the variable was not set,
 *         -1 if the variable was set but had an invalid value.
 */
static int
read_env_bool (const char *env_name, int *out)
{
  const char *val = getenv (env_name);
  int tmp;

  if (!val)
    return 0;

  if (parse_bool_string (val, &tmp) == 0)
    {
      if (out)
        *out = tmp;
      return 1;
    }

  /* Invalid env value, ignore but could be logged by caller. */
  return -1;
}

/**
 * @brief Resolve the effective state of a single boolean config flag.
 *
 * Resolution order:
 *  - If an environment variable is set and valid, use that.
 *  - Else, if a config file value exists, use that.
 *  - Else, use previously set default value.
 *
 * @param[in]     env_name       Environment variable name.
 * @param[in]     conf_has_value Non-zero if configuration provided a value.
 * @param[in]     conf_value     Value from configuration (1 or 0).
 * @param[out]    output         Pointer to boolean result.
 */
void
gvmd_config_resolve_boolean (const char *env_name,
                             gboolean conf_has_value,
                             gboolean conf_value,
                             gboolean *output)
{
  gboolean env_value;
  int env_result;

  if (output == NULL)
    return;

  env_result = read_env_bool (env_name, &env_value);
  if (env_result == 1)
    {
      *output = env_value;
      return;
    }

  if (conf_has_value)
    *output = conf_value ? TRUE : FALSE;
}

/**
 * @brief Load a single integer value from a GKeyFile.
 *
 * @param[in]  kf             Key file handle.
 * @param[in]  group          Group name in the key file.
 * @param[in]  key            Key name inside the group.
 * @param[out] has_value   Set to 1 if the key was found, else set to 0.
 * @param[out] value       Set to the key value if it was found, else set to 0.
 */
void
gvmd_config_get_int (GKeyFile *kf,
                     const char *group,
                     const char *key,
                     int *has_value,
                     int *value)
{
  int tmp;
  GError *error = NULL;

  if (!has_value || !value)
    return;

  if (!kf || !group || !key || !g_key_file_has_key (kf, group, key, NULL))
    {
      *has_value = 0;
      *value = 0;
      return;
    }

  tmp = g_key_file_get_integer (kf, group, key, &error);
  if (error)
    {
      g_error_free (error);
      *has_value = 0;
      *value = 0;
      return;
    }

  *value = tmp;
  *has_value = 1;
}

/**
 * @brief Read an integer value from an environment variable.
 *
 * @param[in]  env_name  Name of the environment variable.
 * @param[out] out       Parsed value on success. May be NULL.
 *
 * @return  1 if the variable existed and was parsed successfully,
 *          0 if the variable was not set,
 *         -1 if the variable was set but had an invalid value.
 */
static int
read_env_int (const char *env_name, int *out)
{
  char *end = NULL;
  const char *val = getenv (env_name);
  long tmp;

  if (!val)
    return 0;

  tmp = strtol (val, &end, 10);
  if (end != NULL && end != val && str_blank (end))
    {
      if (out)
        *out = tmp;
      return 1;
    }

  /* Invalid env value, ignore but could be logged by caller. */
  return -1;
}

/**
 * @brief Resolve the effective state of a single integer config value.
 *
 * Resolution order:
 *  - If an environment variable is set and valid, use that.
 *  - Else, if a config file value exists, use that.
 *  - Else, use previously set default value.
 *
 * @param[in]     env_name       Environment variable name.
 * @param[in]     conf_has_value Non-zero if configuration provided a value.
 * @param[in]     conf_value     Value from configuration.
 * @param[out]    output         Pointer to integer result.
 */
void
gvmd_config_resolve_int (const char *env_name,
                         gboolean conf_has_value,
                         int conf_value,
                         int *output)
{
  int env_value;
  int env_result;

  if (output == NULL)
    return;

  env_result = read_env_int (env_name, &env_value);
  if (env_result == 1)
    {
      *output = env_value;
      return;
    }

  if (conf_has_value)
    *output = conf_value;
}

/**
 * @brief Get a string from env variable or a config file value.
 *
 * A set environment variable takes precedence, including an empty value.
 * Missing configuration, groups, and keys return NULL silently. Other string
 * read or decoding errors warn with only the group/key, never the raw error
 * message or value, and return NULL.
 *
 * @param[in]  env_name   Non-NULL name of the environment variable.
 * @param[in]  kf         Borrowed configuration, or NULL if unavailable.
 * @param[in]  kf_group   Non-NULL group in the config to get value from.
 * @param[in]  kf_key     Non-NULL key in the config to get value from.
 *
 * @return Newly allocated value, including an empty string, or NULL if absent
 *         or unreadable. The caller must free the value with g_free().
 */
gchar *
gvmd_get_env_or_config_string (const char *env_name,
                               GKeyFile *kf,
                               const char *kf_group,
                               const char *kf_key)
{
  return gvmd_get_env_or_config_string_full (env_name, kf, kf_group, kf_key,
                                            NULL);
}

/**
 * @brief Select an environment/config string, distinguishing read errors.
 *
 * Environment values (including empty strings) take precedence and are copied
 * literally; overridden file values are not read. Missing configuration, groups
 * and keys return NULL silently. Other string read/decoding errors warn with
 * only the group/key, free any partial value, and return NULL.
 *
 * @param[in] env_name    Non-NULL environment variable name.
 * @param[in] kf          Borrowed configuration, or NULL if unavailable.
 * @param[in] kf_group    Non-NULL configuration group.
 * @param[in] kf_key      Non-NULL configuration key.
 * @param[out] read_error Optional caller-owned flag, always initialized: TRUE
 *                       only for a selected file value's read/decoding failure,
 *                       FALSE for absence or a successfully selected value.
 *
 * @return Newly allocated string (possibly empty), or NULL for absence/error.
 *         Free with g_free(). No input ownership is transferred.
 */
gchar *
gvmd_get_env_or_config_string_full (const char *env_name, GKeyFile *kf,
                                    const char *kf_group, const char *kf_key,
                                    gboolean *read_error)
{
  const char *env_value = g_getenv (env_name);
  gchar *value;
  GError *error = NULL;

  if (read_error)
    *read_error = FALSE;
  if (env_value)
    return g_strdup (env_value);
  if (kf == NULL)
    return NULL;

  value = g_key_file_get_string (kf, kf_group, kf_key, &error);
  if (error)
    {
      if (!g_error_matches (error, G_KEY_FILE_ERROR,
                            G_KEY_FILE_ERROR_KEY_NOT_FOUND)
          && !g_error_matches (error, G_KEY_FILE_ERROR,
                               G_KEY_FILE_ERROR_GROUP_NOT_FOUND))
        {
          if (read_error)
            *read_error = TRUE;
          g_warning ("gvmd_get_env_or_config_string: %s.%s: could not read string",
                     kf_group, kf_key);
        }
      g_free (value);
      g_clear_error (&error);
      return NULL;
    }

  return value;
}
