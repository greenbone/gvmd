/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief SQL management of authentication tokens.
 */

#include "manage_sql_auth_tokens.h"

#include "sql.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Get id of the current refresh token.
 */
refresh_token_t
refresh_token_iterator_id (iterator_t *iterator)
{
  return iterator_int64 (iterator, 0);
}

/**
 * @brief Get owner of the current refresh token.
 */
user_t
refresh_token_iterator_owner (iterator_t *iterator)
{
  return iterator_int64 (iterator, 1);
}

/**
 * @brief Get session id of the current refresh token.
 */
const gchar *
refresh_token_iterator_session_id (iterator_t *iterator)
{
  return iterator_string (iterator, 2);
}

/**
 * @brief Get token hash of the current refresh token.
 */
const gchar *
refresh_token_iterator_token_hash (iterator_t *iterator)
{
  return iterator_string (iterator, 3);
}

/**
 * @brief Get creation time of the current refresh token.
 */
time_t
refresh_token_iterator_creation_time (iterator_t *iterator)
{
  return iterator_int64 (iterator, 4);
}

/**
 * @brief Get modification time of the current refresh token.
 */
time_t
refresh_token_iterator_modification_time (iterator_t *iterator)
{
  return iterator_int64 (iterator, 5);
}

/**
 * @brief Get expiration time of the current refresh token.
 */
time_t
refresh_token_iterator_expiration_time (iterator_t *iterator)
{
  return iterator_int64 (iterator, 6);
}

/**
 * @brief Get consumption time of the current refresh token, or zero if unset.
 */
time_t
refresh_token_iterator_consumption_time (iterator_t *iterator)
{
  return iterator_null (iterator, 7) ? 0 : iterator_int64 (iterator, 7);
}

/**
 * @brief Get revocation time of the current refresh token, or zero if unset.
 */
time_t
refresh_token_iterator_revocation_time (iterator_t *iterator)
{
  return iterator_null (iterator, 8) ? 0 : iterator_int64 (iterator, 8);
}

/**
 * @brief Store a refresh token hash.
 *
 * @param[in]  owner            User row ID.
 * @param[in]  session_id       Identifier shared by tokens from one login.
 * @param[in]  token_hash       Hash of the refresh token, never the raw token.
 * @param[in]  expiration_time  Expiration time as Unix seconds.
 * @param[out] token_id         New token row ID, or zero on failure.
 *
 * @return 0 success, -1 error.
 */
int
create_refresh_token (user_t owner, const gchar *session_id,
                      const gchar *token_hash, time_t expiration_time,
                      refresh_token_t *token_id)
{
  int ret;

  if (token_id)
    *token_id = 0;

  g_return_val_if_fail (owner > 0, -1);
  g_return_val_if_fail (session_id && *session_id, -1);
  g_return_val_if_fail (token_hash && *token_hash, -1);
  g_return_val_if_fail (token_id, -1);

  ret = sql_int64_ps (
    token_id,
    "INSERT INTO refresh_tokens"
    " (owner, session_id, token_hash, creation_time, modification_time,"
    "  expiration_time)"
    " VALUES ($1, $2, $3, m_now (), m_now (), $4)"
    " RETURNING id;",
    SQL_RESOURCE_PARAM (owner), SQL_STR_PARAM (session_id),
    SQL_STR_PARAM (token_hash), SQL_RESOURCE_PARAM (expiration_time), NULL);

  return ret == 0 ? 0 : -1;
}

/**
 * @brief Find a refresh token, including consumed, revoked or expired tokens.
 *
 * @param[in]  owner       User row ID.
 * @param[in]  token_hash  Hash of the supplied refresh token.
 * @param[out] token       Allocated data, or NULL if not found or on error.
 *                        Free with refresh_token_data_free.
 *
 * @return 0 found, 1 not found, -1 invalid argument.
 */
int
find_refresh_token (user_t owner, const gchar *token_hash,
                    refresh_token_data_t *token)
{
  iterator_t iterator;
  refresh_token_data_t data;

  if (token)
    *token = NULL;

  g_return_val_if_fail (owner > 0, -1);
  g_return_val_if_fail (token_hash && *token_hash, -1);
  g_return_val_if_fail (token, -1);

  init_ps_iterator (
    &iterator,
    "SELECT " REFRESH_TOKEN_ITERATOR_COLUMNS " FROM refresh_tokens"
    " WHERE owner = $1 AND token_hash = $2;",
    SQL_RESOURCE_PARAM (owner), SQL_STR_PARAM (token_hash), NULL);
  if (!next (&iterator))
    {
      cleanup_iterator (&iterator);
      return 1;
    }

  data = refresh_token_data_new ();
  data->id = refresh_token_iterator_id (&iterator);
  data->owner = refresh_token_iterator_owner (&iterator);
  data->session_id = g_strdup (refresh_token_iterator_session_id (&iterator));
  data->token_hash = g_strdup (refresh_token_iterator_token_hash (&iterator));
  data->creation_time = refresh_token_iterator_creation_time (&iterator);
  data->modification_time =
    refresh_token_iterator_modification_time (&iterator);
  data->expiration_time = refresh_token_iterator_expiration_time (&iterator);
  data->consumption_time = refresh_token_iterator_consumption_time (&iterator);
  data->revocation_time = refresh_token_iterator_revocation_time (&iterator);

  cleanup_iterator (&iterator);
  *token = data;
  return 0;
}

/**
 * @brief Revoke all refresh tokens from one login.
 *
 * @param[in] owner       User row ID.
 * @param[in] session_id  Identifier shared by tokens from one login.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
int
revoke_refresh_token_session (user_t owner, const gchar *session_id)
{
  int ret;

  g_return_val_if_fail (owner > 0, -1);
  g_return_val_if_fail (session_id && *session_id, -1);

  ret =
    sql_error_ps ("UPDATE refresh_tokens"
                  " SET revocation_time = m_now (),"
                  "     modification_time = m_now ()"
                  " WHERE owner = $1 AND session_id = $2"
                  " AND revocation_time IS NULL;",
                  SQL_RESOURCE_PARAM (owner), SQL_STR_PARAM (session_id), NULL);

  return ret == 0 ? 0 : -1;
}

/**
 * @brief Revoke all refresh tokens owned by a user.
 *
 * @param[in] owner  User row ID.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
int
revoke_user_refresh_tokens (user_t owner)
{
  int ret;

  g_return_val_if_fail (owner > 0, -1);

  ret = sql_error_ps ("UPDATE refresh_tokens"
                      " SET revocation_time = m_now (),"
                      "     modification_time = m_now ()"
                      " WHERE owner = $1 AND revocation_time IS NULL;",
                      SQL_RESOURCE_PARAM (owner), NULL);

  return ret == 0 ? 0 : -1;
}

/**
 * @brief Delete session histories after their refresh tokens have expired.
 *
 * @param[in] retention_seconds  Time to retain history after the last token
 *                              expires, in seconds. Must be nonnegative.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
int
cleanup_refresh_tokens (time_t retention_seconds)
{
  int ret;

  g_return_val_if_fail (retention_seconds >= 0, -1);

  ret = sql_error_ps (
    "DELETE FROM refresh_tokens"
    " WHERE (owner, session_id) IN"
    " (SELECT owner, session_id FROM refresh_tokens"
    " GROUP BY owner, session_id"
    " HAVING max (expiration_time) <= m_now ()::bigint - $1::bigint);",
    SQL_RESOURCE_PARAM (retention_seconds), NULL);

  return ret == 0 ? 0 : -1;
}
