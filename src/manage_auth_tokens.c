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
#include "manage_runtime_flags.h"
#include "manage_sql_auth_tokens.h"
#include "manage_users.h"

#include <gnutls/crypto.h>
#include <gvm/util/uuidutils.h>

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
 * @brief Revoke a login session using its access JWT and refresh token.
 *
 * @param[in] access_token   Access JWT identifying the user.
 * @param[in] refresh_token  Raw refresh token identifying the session.
 *
 * @return 0 success, 1 invalid credentials, -1 error or JWT auth disabled.
 */
int
logout_tokens (const gchar *access_token, const gchar *refresh_token)
{
  gvm_jwt_decode_secret_t secret;
  gvm_jwt_claims_t claims = NULL;
  gvm_jwt_validate_token_err_t validation_ret;
  const gchar *subject;
  gchar *token_hash;
  int ret;

  if (!feature_enabled (FEATURE_ID_JWT_AUTH))
    return -1;

  if (access_token == NULL || *access_token == '\0')
    return 1;
  if (refresh_token == NULL || *refresh_token == '\0')
    return 1;

  secret = get_jwt_decode_secret ();
  if (secret == NULL)
    return -1;

  validation_ret = gvm_jwt_validate_token_with_expiration (secret, access_token,
                                                           &claims, false);
  if (validation_ret != GVM_JWT_VALIDATE_TOKEN_ERR_OK)
    {
      gvm_jwt_claims_free (claims);
      if (validation_ret == GVM_JWT_VALIDATE_TOKEN_ERR_VALIDATION_FAILED
          || validation_ret == GVM_JWT_VALIDATE_TOKEN_MALFORMED_CLAIMS
          || validation_ret == GVM_JWT_VALIDATE_TOKEN_ERR_NO_TOKEN)
        return 1;
      return -1;
    }

  subject = gvm_jwt_claims_get_sub (claims);
  if (subject == NULL || *subject == '\0')
    {
      gvm_jwt_claims_free (claims);
      return 1;
    }

  token_hash = hash_refresh_token (refresh_token);
  ret = revoke_refresh_token (subject, token_hash);
  g_free (token_hash);
  gvm_jwt_claims_free (claims);
  return ret;
}

/**
 * @brief Rotate tokens using a verified access JWT and an active refresh token.
 *
 * @param[in]  access_token   Access JWT identifying the user.
 * @param[in]  refresh_token  Raw refresh token.
 * @param[in]  renew          Whether to extend the session deadline.
 * @param[out] pair_ret       New pair, or NULL on failure.
 *                           Free with auth_token_pair_free.
 *
 * @return Token rotation result. Reuse commits revocation of the session.
 */
token_rotation_result_t
rotate_tokens (const gchar *access_token, const gchar *refresh_token,
               gboolean renew, auth_token_pair_t *pair_ret)
{
  gvm_jwt_decode_secret_t secret;
  gvm_jwt_claims_t claims = NULL;
  gvm_jwt_validate_token_err_t validation_ret;
  auth_token_pair_t pair;
  const gchar *subject;
  gchar *old_hash, *new_hash;
  token_rotation_result_t ret;

  g_return_val_if_fail (pair_ret, TOKEN_ROTATION_ERROR);
  *pair_ret = NULL;

  if (!feature_enabled (FEATURE_ID_JWT_AUTH))
    {
      g_warning ("%s: JWT Authentication Feature is not enabled", __func__);
      return TOKEN_ROTATION_ERROR;
    }

  if (access_token == NULL || *access_token == '\0' || refresh_token == NULL
      || *refresh_token == '\0')
    return TOKEN_ROTATION_INVALID;

  secret = get_jwt_decode_secret ();
  if (secret == NULL)
    return TOKEN_ROTATION_ERROR;

  validation_ret = gvm_jwt_validate_token_with_expiration (secret, access_token,
                                                           &claims, false);
  if (validation_ret != GVM_JWT_VALIDATE_TOKEN_ERR_OK)
    {
      gvm_jwt_claims_free (claims);
      if (validation_ret == GVM_JWT_VALIDATE_TOKEN_ERR_VALIDATION_FAILED
          || validation_ret == GVM_JWT_VALIDATE_TOKEN_MALFORMED_CLAIMS
          || validation_ret == GVM_JWT_VALIDATE_TOKEN_ERR_NO_TOKEN)
        return TOKEN_ROTATION_INVALID;
      return TOKEN_ROTATION_ERROR;
    }

  subject = gvm_jwt_claims_get_sub (claims);
  if (subject == NULL || *subject == '\0')
    {
      gvm_jwt_claims_free (claims);
      return TOKEN_ROTATION_INVALID;
    }

  pair = auth_token_pair_new ();
  if (generate_jwt_for_user (subject, &pair->access_token))
    goto generation_error;

  if (pair->access_token == NULL)
    goto generation_error;

  if (generate_refresh_token (&pair->refresh_token))
    goto generation_error;

  old_hash = hash_refresh_token (refresh_token);
  new_hash = hash_refresh_token (pair->refresh_token);
  ret = rotate_refresh_token (subject, old_hash, new_hash,
                              get_refresh_token_duration (), renew,
                              &pair->refresh_token_expiration_time);
  g_free (old_hash);
  g_free (new_hash);
  gvm_jwt_claims_free (claims);
  if (ret != TOKEN_ROTATION_OK)
    {
      auth_token_pair_free (pair);
      return ret;
    }

  *pair_ret = pair;
  return TOKEN_ROTATION_OK;

generation_error:
  gvm_jwt_claims_free (claims);
  auth_token_pair_free (pair);
  return TOKEN_ROTATION_ERROR;
}

/**
 * @brief Issue an access and refresh token pair for a new login.
 *
 * @param[in]  owner     Authenticated user row ID.
 * @param[out] pair_ret  Token pair, or NULL on failure.
 *                      Free with auth_token_pair_free.
 *
 * @return Session creation result.
 */
token_session_result_t
generate_auth_token_pair (user_t owner, auth_token_pair_t *pair_ret)
{
  auth_token_pair_t pair;
  gchar *owner_uuid, *session_id;
  refresh_token_t token_id;
  token_session_result_t ret;

  if (pair_ret)
    *pair_ret = NULL;

  g_return_val_if_fail (owner > 0, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (pair_ret, TOKEN_SESSION_ERROR);

  if (!feature_enabled (FEATURE_ID_JWT_AUTH))
    {
      g_warning ("%s: JWT Authentication Feature is not enabled", __func__);
      return TOKEN_SESSION_ERROR;
    }

  owner_uuid = user_uuid (owner);
  if (owner_uuid == NULL)
    return TOKEN_SESSION_ERROR;

  pair = auth_token_pair_new ();
  if (generate_jwt_for_user (owner_uuid, &pair->access_token)
      || pair->access_token == NULL)
    {
      g_free (owner_uuid);
      auth_token_pair_free (pair);
      return TOKEN_SESSION_ERROR;
    }
  g_free (owner_uuid);

  if (generate_refresh_token (&pair->refresh_token))
    {
      auth_token_pair_free (pair);
      return TOKEN_SESSION_ERROR;
    }

  session_id = gvm_uuid_make ();
  if (session_id == NULL)
    {
      auth_token_pair_free (pair);
      return TOKEN_SESSION_ERROR;
    }

  ret = store_refresh_token (owner, session_id, pair->refresh_token, &token_id,
                             &pair->refresh_token_expiration_time);
  if (ret != TOKEN_SESSION_OK)
    {
      g_free (session_id);
      auth_token_pair_free (pair);
      return ret;
    }
  g_free (session_id);

  *pair_ret = pair;
  return TOKEN_SESSION_OK;
}

/**
 * @brief Generate an opaque refresh token from 32 random bytes.
 *
 * @param[out] token_ret  Unpadded base64url token, or NULL on failure.
 *                       Free with g_free.
 *
 * @return 0 success, -1 error.
 */
int
generate_refresh_token (gchar **token_ret)
{
  unsigned char token_bytes[32];
  gchar *token;
  int ret;

  g_return_val_if_fail (token_ret, -1);
  *token_ret = NULL;

  ret = gnutls_rnd (GNUTLS_RND_RANDOM, token_bytes, sizeof (token_bytes));
  if (ret < 0)
    {
      g_warning ("%s: Could not generate refresh token: %s", __func__,
                 gnutls_strerror (ret));
      return -1;
    }

  token = g_base64_encode (token_bytes, sizeof (token_bytes));
  for (gchar *p = token; *p; p++)
    {
      if (*p == '+')
        *p = '-';
      else if (*p == '/')
        *p = '_';
      else if (*p == '=')
        {
          *p = '\0';
          break;
        }
    }

  *token_ret = token;
  return 0;
}

/**
 * @brief Hash an opaque refresh token for storage or lookup.
 *
 * @param[in] token  Raw refresh token.
 *
 * @return Newly allocated SHA-256 hash in hexadecimal, or NULL on error.
 *         Free with g_free.
 */
gchar *
hash_refresh_token (const gchar *token)
{
  g_return_val_if_fail (token && *token, NULL);

  return g_compute_checksum_for_string (G_CHECKSUM_SHA256, token, -1);
}

/**
 * @brief Store a new login's refresh token with the configured lifetime and limit.
 *
 * @param[in]  owner       User row ID.
 * @param[in]  session_id  Identifier shared by tokens from one login.
 * @param[in]  token       Raw refresh token. Only its hash is stored.
 * @param[out] token_id    New token row ID, or zero on failure.
 * @param[out] expiration_time  Stored expiration as Unix seconds, or zero
 *                             on failure.
 *
 * @return Session creation result.
 */
token_session_result_t
store_refresh_token (user_t owner, const gchar *session_id, const gchar *token,
                     refresh_token_t *token_id, time_t *expiration_time)
{
  gchar *token_hash;
  time_t now, expiration;
  token_session_result_t ret;

  if (token_id)
    *token_id = 0;
  if (expiration_time)
    *expiration_time = 0;

  g_return_val_if_fail (owner > 0, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (session_id && *session_id, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (token && *token, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (token_id, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (expiration_time, TOKEN_SESSION_ERROR);

  now = time (NULL);
  expiration = now + get_refresh_token_duration ();

  token_hash = hash_refresh_token (token);
  if (token_hash == NULL)
    return TOKEN_SESSION_ERROR;

  ret = create_refresh_token_session (owner, session_id, token_hash, expiration,
                                      get_jwt_session_limit (), token_id);
  g_free (token_hash);
  if (ret == TOKEN_SESSION_OK)
    *expiration_time = expiration;
  return ret;
}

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

  if (!feature_enabled (FEATURE_ID_JWT_AUTH))
    {
      g_warning ("%s: JWT Authentication Feature is not enabled", __func__);
      return -1;
    }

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
