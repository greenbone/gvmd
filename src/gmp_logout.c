/* Copyright (C) 2021-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief GVM GMP layer: Logout handling
 *
 * This includes functions for GMP handling of the user logout.
 */

#include "gmp_logout.h"

#include "manage.h"
#include "manage_auth_tokens.h"
#include "manage_runtime_flags.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md    gmp"

/**
 * @brief The logout command.
 */
typedef struct
{
  context_data_t *context; ///< XML parser context.
  gboolean token_requested; ///< Whether token logout was requested.
} logout_t;

/**
 * @brief Parser callback data.
 *
 * This is initially 0 because it's a global variable.
 */
static logout_t logout_data;

/**
 * @brief Reset command data.
 */
static void
logout_reset ()
{
  if (logout_data.context == NULL)
    return;

  if (logout_data.context->first)
    {
      free_entity (logout_data.context->first->data);
      g_slist_free_1 (logout_data.context->first);
    }
  g_free (logout_data.context);
  memset (&logout_data, 0, sizeof (logout_t));
}

/**
 * @brief Start a command.
 *
 * @param[in]  gmp_parser        GMP parser.
 * @param[in]  attribute_names   All attribute names.
 * @param[in]  attribute_values  All attribute values.
 */
void
logout_start (gmp_parser_t *gmp_parser, const gchar **attribute_names,
              const gchar **attribute_values)
{
  const gchar *attribute;

  logout_reset ();
  if (find_attribute (attribute_names, attribute_values, "token", &attribute))
    logout_data.token_requested = strcmp (attribute, "0");
  logout_data.context = g_malloc0 (sizeof (context_data_t));
  logout_element_start (gmp_parser, "logout", attribute_names,
                        attribute_values);
}

/**
 * @brief Start element.
 *
 * @param[in]  gmp_parser        GMP parser.
 * @param[in]  name              Element name.
 * @param[in]  attribute_names   All attribute names.
 * @param[in]  attribute_values  All attribute values.
 */
void
logout_element_start (gmp_parser_t *gmp_parser, const gchar *name,
                      const gchar **attribute_names,
                      const gchar **attribute_values)
{
  xml_handle_start_element (logout_data.context, name, attribute_names,
                            attribute_values);
}

/**
 * @brief Execute command.
 *
 * @param[in]  gmp_parser   GMP parser.
 * @param[in]  error        Error parameter.
 *
 * @return 1 logged out, 2 command failed.
 */
static int
logout_run (gmp_parser_t *gmp_parser, GError **error)
{
  if (logout_data.token_requested)
    {
#if ENABLE_JWT_AUTH
      entity_t entity, token, refresh_token;
      const gchar *access, *refresh;
      int ret;

      if (!feature_enabled (FEATURE_ID_JWT_AUTH))
        {
          SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (
            2, XML_ERROR_UNAVAILABLE ("logout", "Token logout unavailable"));
          return 2;
        }

      entity = logout_data.context->first->data;
      token = entity_child (entity, "token");
      refresh_token = entity_child (entity, "refresh_token");
      access = token ? token->text : NULL;
      refresh = refresh_token ? refresh_token->text : NULL;

      ret = logout_tokens (access, refresh);
      if (ret == 1)
        {
          SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (2,
                                              XML_ERROR_AUTH_FAILED ("logout"));
          return 2;
        }
      if (ret)
        {
          SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (2, XML_INTERNAL_ERROR ("logout"));
          return 2;
        }
#else
      SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (
        2, XML_ERROR_UNAVAILABLE ("logout", "Token logout unavailable"));
      return 2;
#endif /* ENABLE_JWT_AUTH */
    }
  else if (current_credentials.uuid == NULL)
    {
      SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (2, XML_ERROR_AUTH_FAILED ("logout"));
      return 2;
    }

  if (current_credentials.uuid)
    logout_user ();
  SEND_TO_CLIENT_OR_FAIL_WITH_RETURN (
    1, "<logout_response status=\"200\" status_text=\"User logged out\"/>");
  return 1;
}

/**
 * @brief End element.
 *
 * @param[in]  gmp_parser   GMP parser.
 * @param[in]  error        Error parameter.
 * @param[in]  name         Element name.
 *
 * @return 0 parsing continues, 1 logged out, 2 command failed.
 */
int
logout_element_end (gmp_parser_t *gmp_parser, GError **error, const gchar *name)
{
  xml_handle_end_element (logout_data.context, name);
  if (logout_data.context->done)
    {
      int ret = logout_run (gmp_parser, error);
      logout_reset ();
      return ret;
    }
  return 0;
}

/**
 * @brief Add text to the current element.
 *
 * @param[in] text      Text.
 * @param[in] text_len  Text length.
 */
void
logout_element_text (const gchar *text, gsize text_len)
{
  xml_handle_text (logout_data.context, text, text_len);
}
