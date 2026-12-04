/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Management of authentication tokens.
 */

#include "manage_auth_tokens.h"

#include "manage_authentication.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Allocate and initialize a token pair.
 *
 * @return Zero-initialized pair. Free with auth_token_pair_free.
 */
auth_token_pair_t
auth_token_pair_new ()
{
  return g_malloc0 (sizeof (struct auth_token_pair));
}

/**
 * @brief Free a token pair and its tokens.
 *
 * @param[in] pair  Pair to free, or NULL.
 */
void
auth_token_pair_free (auth_token_pair_t pair)
{
  if (pair == NULL)
    return;

  g_free (pair->access_token);
  g_free (pair->refresh_token);
  g_free (pair);
}

/**
 * @brief Allocate and initialize refresh token data.
 *
 * @return Zero-initialized data. Free with refresh_token_data_free.
 */
refresh_token_data_t
refresh_token_data_new ()
{
  return g_malloc0 (sizeof (struct refresh_token_data));
}

/**
 * @brief Free refresh token data.
 *
 * @param[in] data  Data to free, or NULL.
 */
void
refresh_token_data_free (refresh_token_data_t data)
{
  if (data == NULL)
    return;

  g_free (data->session_id);
  g_free (data->token_hash);
  g_free (data);
}

#if ENABLE_JWT_AUTH

/**
 * @brief Generate a new JSON web token for the given user UUID.
 *
 * @param[in]  user_uuid  UUID of the user to generate token for.
 * @param[out] token_ret  Return pointer for newly allocated token.
 *
 * @return 0 success, -1 error.
 */
int
generate_jwt_for_user (const char *user_uuid, gchar **token_ret)
{
  gvm_jwt_generate_token_err_t generate_token_err =
    GVM_JWT_GENERATE_TOKEN_ERR_INTERNAL_ERROR;

  gvm_jwt_encode_secret_t secret;
  char *token;

  *token_ret = NULL;

  secret = get_jwt_encode_secret ();
  if (secret == NULL)
    {
      g_warning ("%s: No JWT encode secret set", __func__);
      return -1;
    }

  token = gvm_jwt_generate_token (secret, user_uuid, get_jwt_access_duration (),
                                  &generate_token_err);

  if (generate_token_err != GVM_JWT_GENERATE_TOKEN_ERR_OK)
    {
      g_warning ("%s: Error getting token: %s", __func__,
                 gvm_jwt_generate_token_strerror (generate_token_err));
      return -1;
    }

  // Duplicate string to ensure it can be freed with g_free.
  *token_ret = token ? g_strdup (token) : NULL;
  gvm_auth_str_free (token);
  return 0;
}

#endif /* ENABLE_JWT_AUTH */
