/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief GMP handlers for refreshing authentication tokens.
 */

#include "gmp_refresh_tokens.h"

#include "manage_auth_tokens.h"
#include "manage_runtime_flags.h"

#include <string.h>

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md    gmp"

/**
 * @brief The refresh_token command.
 */
typedef struct
{
  context_data_t *context; ///< XML parser context.
} refresh_token_command_t;

/**
 * @brief Parser callback data.
 */
static refresh_token_command_t refresh_token_data;

/**
 * @brief Reset command data.
 */
static void
refresh_token_reset ()
{
  if (refresh_token_data.context == NULL)
    return;

  if (refresh_token_data.context->first)
    {
      free_entity (refresh_token_data.context->first->data);
      g_slist_free_1 (refresh_token_data.context->first);
    }
  g_free (refresh_token_data.context);
  memset (&refresh_token_data, 0, sizeof (refresh_token_command_t));
}

/**
 * @brief Start the refresh_token command.
 *
 * @param[in] gmp_parser        GMP parser.
 * @param[in] attribute_names   All attribute names.
 * @param[in] attribute_values  All attribute values.
 */
void
refresh_token_start (gmp_parser_t *gmp_parser, const gchar **attribute_names,
                     const gchar **attribute_values)
{
  refresh_token_reset ();
  refresh_token_data.context = g_malloc0 (sizeof (context_data_t));
  refresh_token_element_start (gmp_parser, "refresh_token", attribute_names,
                               attribute_values);
}

/**
 * @brief Start an element.
 *
 * @param[in] gmp_parser        GMP parser.
 * @param[in] name              Element name.
 * @param[in] attribute_names   All attribute names.
 * @param[in] attribute_values  All attribute values.
 */
void
refresh_token_element_start (gmp_parser_t *gmp_parser, const gchar *name,
                             const gchar **attribute_names,
                             const gchar **attribute_values)
{
  (void) gmp_parser;
  xml_handle_start_element (refresh_token_data.context, name, attribute_names,
                            attribute_values);
}

/**
 * @brief Execute the refresh_token command.
 *
 * @param[in]  gmp_parser  GMP parser.
 * @param[out] error       Error on failure to send the response.
 */
static void
refresh_token_run (gmp_parser_t *gmp_parser, GError **error)
{
#if ENABLE_JWT_AUTH
  entity_t entity, token, refresh_token;
  auth_token_pair_t pair = NULL;
  token_rotation_result_t ret;
  gchar *response;
  int send_ret;
  const gchar *renew;

  if (!feature_enabled (FEATURE_ID_JWT_AUTH))
    {
      SEND_TO_CLIENT_OR_FAIL (
        XML_ERROR_UNAVAILABLE ("refresh_token", "Command unavailable"));
      return;
    }

  entity = refresh_token_data.context->first->data;
  token = entity_child (entity, "token");
  refresh_token = entity_child (entity, "refresh_token");

  renew = entity_attribute (entity, "renew");
  if (renew && strcmp (renew, "0") && strcmp (renew, "1"))
    {
      SEND_TO_CLIENT_OR_FAIL (
        XML_ERROR_SYNTAX ("refresh_token", "Invalid renew attribute"));
      return;
    }
  ret = rotate_tokens (token ? token->text : NULL,
                       refresh_token ? refresh_token->text : NULL,
                       renew == NULL || strcmp (renew, "0"), &pair);
  switch (ret)
    {
    case TOKEN_ROTATION_OK:
      response = g_markup_printf_escaped (
        "<refresh_token_response status=\"" STATUS_OK
        "\" status_text=\"" STATUS_OK_TEXT "\">"
        "<token>%s</token><refresh_token>%s</refresh_token>"
        "<refresh_token_expiration_time>%" G_GINT64_FORMAT
        "</refresh_token_expiration_time>"
        "</refresh_token_response>",
        pair->access_token, pair->refresh_token,
        (gint64) pair->refresh_token_expiration_time);
      break;

    case TOKEN_ROTATION_INVALID:
    case TOKEN_ROTATION_REUSED:
      response = g_strdup (XML_ERROR_AUTH_FAILED ("refresh_token"));
      break;

    case TOKEN_ROTATION_ERROR:
    default:
      response = g_strdup (XML_INTERNAL_ERROR ("refresh_token"));
      break;
    }
  auth_token_pair_free (pair);

  send_ret = send_to_client (response, gmp_parser->client_writer,
                             gmp_parser->client_writer_data);
  g_free (response);
  if (send_ret)
    error_send_to_client (error);
#else
  SEND_TO_CLIENT_OR_FAIL (
    XML_ERROR_UNAVAILABLE ("refresh_token", "Command unavailable"));
#endif
}

/**
 * @brief End an element and execute the completed command.
 *
 * @param[in]  gmp_parser  GMP parser.
 * @param[out] error       Error on failure to send the response.
 * @param[in]  name        Element name.
 *
 * @return 0 parsing continues, 1 command finished.
 */
int
refresh_token_element_end (gmp_parser_t *gmp_parser, GError **error,
                           const gchar *name)
{
  xml_handle_end_element (refresh_token_data.context, name);
  if (refresh_token_data.context->done)
    {
      refresh_token_run (gmp_parser, error);
      refresh_token_reset ();
      return 1;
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
refresh_token_element_text (const gchar *text, gsize text_len)
{
  xml_handle_text (refresh_token_data.context, text, text_len);
}
