/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief SQL management of authentication tokens.
 */

#include "manage_sql_auth_tokens.h"

#include "manage_sql_resources.h"
#include "sql.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

/**
 * @brief Lock a session until the caller's transaction ends.
 *
 * @return 0 locked, 1 session not found, -1 error.
 */
static int
lock_refresh_token_session (user_t owner, const gchar *session_id)
{
  refresh_token_t first_token;

  return sql_int64_ps (
    &first_token,
    "SELECT id FROM refresh_tokens WHERE owner = $1 AND session_id = $2"
    " ORDER BY id LIMIT 1 FOR UPDATE;",
    SQL_RESOURCE_PARAM (owner), SQL_STR_PARAM (session_id), NULL);
}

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
 * @brief Create a login session subject to the per-user session limit.
 *
 * @param[in]  owner            User row ID.
 * @param[in]  session_id       Identifier for the new login.
 * @param[in]  token_hash       Hash of the refresh token.
 * @param[in]  expiration_time  Expiration as Unix seconds.
 * @param[in]  limit            Maximum active sessions, or zero for unlimited.
 * @param[out] token_id         New token row ID, or zero on failure.
 *
 * @return Session creation result.
 */
token_session_result_t
create_refresh_token_session (user_t owner, const gchar *session_id,
                              const gchar *token_hash, time_t expiration_time,
                              int limit, refresh_token_t *token_id)
{
  user_t locked_owner;
  long long int count;
  refresh_token_t new_token_id;

  g_return_val_if_fail (token_id, TOKEN_SESSION_ERROR);
  *token_id = 0;
  g_return_val_if_fail (owner > 0, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (session_id && *session_id, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (token_hash && *token_hash, TOKEN_SESSION_ERROR);
  g_return_val_if_fail (limit >= 0, TOKEN_SESSION_ERROR);

  sql_begin_immediate ();
  if (sql_int64_ps (&locked_owner,
                    "SELECT id FROM users WHERE id = $1 FOR UPDATE;",
                    SQL_RESOURCE_PARAM (owner), NULL))
    goto rollback;

  if (limit)
    {
      if (sql_int64_ps (
            &count,
            "SELECT count (DISTINCT session_id) FROM refresh_tokens"
            " WHERE owner = $1 AND consumption_time IS NULL"
            " AND revocation_time IS NULL AND expiration_time > m_now ();",
            SQL_RESOURCE_PARAM (owner), NULL))
        goto rollback;
      if (count >= limit)
        {
          sql_rollback ();
          return TOKEN_SESSION_LIMIT_REACHED;
        }
    }

  if (create_refresh_token (owner, session_id, token_hash, expiration_time,
                            &new_token_id))
    goto rollback;

  if (sql_commit_error ())
    goto rollback;

  *token_id = new_token_id;
  return TOKEN_SESSION_OK;

rollback:
  sql_rollback ();
  return TOKEN_SESSION_ERROR;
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
 * @brief Mark a refresh token as consumed while holding its session lock.
 *
 * @param[in] token_id  Refresh token row ID.
 *
 * @return 0 success, -1 error.
 */
static int
consume_refresh_token (refresh_token_t token_id)
{
  int ret;

  g_return_val_if_fail (token_id > 0, -1);

  ret = sql_error_ps ("UPDATE refresh_tokens SET consumption_time = m_now (),"
                      " modification_time = m_now () WHERE id = $1;",
                      SQL_RESOURCE_PARAM (token_id), NULL);

  return ret == 0 ? 0 : -1;
}

/**
 * @brief Revoke session rows while the caller holds its session lock.
 *
 * @param[in] owner       User row ID.
 * @param[in] session_id  Identifier shared by tokens from one login.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
static int
revoke_refresh_token_session_rows (user_t owner, const gchar *session_id)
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
 * @brief Revoke all refresh tokens from one login.
 *
 * Starts and ends its own transaction.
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

  sql_begin_immediate ();
  ret = lock_refresh_token_session (owner, session_id);
  if (ret < 0
      || (ret == 0 && revoke_refresh_token_session_rows (owner, session_id)))
    {
      sql_rollback ();
      return -1;
    }

  if (sql_commit_error ())
    {
      sql_rollback ();
      return -1;
    }
  return 0;
}

/**
 * @brief Revoke the session identified by a user's refresh token hash.
 *
 * @param[in] user_uuid   UUID from verified access-token claims.
 * @param[in] token_hash  Hash of the supplied refresh token.
 *
 * @return 0 success, 1 user or token not found, -1 error.
 */
int
revoke_refresh_token (const gchar *user_uuid, const gchar *token_hash)
{
  user_t owner = 0;
  refresh_token_data_t token = NULL;
  int ret;

  g_return_val_if_fail (user_uuid && *user_uuid, -1);
  g_return_val_if_fail (token_hash && *token_hash, -1);

  if (find_resource_no_acl ("user", user_uuid, &owner))
    return -1;
  if (owner == 0)
    return 1;

  ret = find_refresh_token (owner, token_hash, &token);
  if (ret)
    return ret;

  ret = revoke_refresh_token_session (owner, token->session_id);
  refresh_token_data_free (token);
  return ret;
}

/**
 * @brief Revoke refresh tokens in the user's existing sessions.
 *
 * The caller must start and end the transaction.
 *
 * @param[in] owner  User row ID.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
int
revoke_user_refresh_tokens (user_t owner)
{
  iterator_t sessions;
  user_t locked_owner;
  int ret;

  g_return_val_if_fail (owner > 0, -1);

  /* Serialize with new logins and refreshes before enumerating sessions. */
  if (sql_int64_ps (&locked_owner,
                    "SELECT id FROM users WHERE id = $1 FOR UPDATE;",
                    SQL_RESOURCE_PARAM (owner), NULL))
    return -1;

  init_ps_iterator (&sessions,
                    "SELECT session_id FROM refresh_tokens WHERE owner = $1"
                    " GROUP BY session_id ORDER BY min (id);",
                    SQL_RESOURCE_PARAM (owner), NULL);
  while (next (&sessions))
    {
      const gchar *session_id = iterator_string (&sessions, 0);

      ret = lock_refresh_token_session (owner, session_id);
      if (ret < 0
          || (ret == 0
              && revoke_refresh_token_session_rows (owner, session_id)))
        {
          cleanup_iterator (&sessions);
          return -1;
        }
    }
  cleanup_iterator (&sessions);

  return 0;
}

/**
 * @brief Consume a refresh token and store its replacement atomically.
 *
 * @param[in] user_uuid  UUID from verified access-token claims.
 * @param[in] old_hash   Hash of the supplied refresh token.
 * @param[in] new_hash   Hash of the replacement refresh token.
 * @param[in] duration   Lifetime for renewal, in seconds.
 * @param[in] renew      Whether to extend the session deadline.
 * @param[out] expiration_time  Stored expiration as Unix seconds, or zero
 *                             on failure.
 *
 * @return Token rotation result.
 */
token_rotation_result_t
rotate_refresh_token (const gchar *user_uuid, const gchar *old_hash,
                      const gchar *new_hash, time_t duration, gboolean renew,
                      time_t *expiration_time)
{
  user_t owner = 0;
  refresh_token_t new_token_id;
  refresh_token_data_t token = NULL;
  token_rotation_result_t ret = TOKEN_ROTATION_ERROR;
  time_t now, expiration = 0;
  int query_ret;

  g_return_val_if_fail (expiration_time, TOKEN_ROTATION_ERROR);
  *expiration_time = 0;

  g_return_val_if_fail (user_uuid && *user_uuid, TOKEN_ROTATION_ERROR);
  g_return_val_if_fail (old_hash && *old_hash, TOKEN_ROTATION_ERROR);
  g_return_val_if_fail (new_hash && *new_hash, TOKEN_ROTATION_ERROR);
  g_return_val_if_fail (duration > 0, TOKEN_ROTATION_ERROR);

  sql_begin_immediate ();

  query_ret = sql_int64_ps (&owner,
                            "SELECT id FROM users WHERE uuid = $1"
                            " FOR KEY SHARE;",
                            SQL_STR_PARAM (user_uuid), NULL);
  if (query_ret == 1)
    {
      ret = TOKEN_ROTATION_INVALID;
      goto rollback;
    }
  if (query_ret)
    goto rollback;

  query_ret = find_refresh_token (owner, old_hash, &token);
  if (query_ret == 1)
    {
      ret = TOKEN_ROTATION_INVALID;
      goto rollback;
    }
  if (query_ret)
    goto rollback;

  query_ret = lock_refresh_token_session (owner, token->session_id);
  if (query_ret == 1)
    {
      ret = TOKEN_ROTATION_INVALID;
      goto rollback;
    }
  if (query_ret)
    goto rollback;

  refresh_token_data_free (token);
  token = NULL;
  query_ret = find_refresh_token (owner, old_hash, &token);
  if (query_ret == 1)
    {
      ret = TOKEN_ROTATION_INVALID;
      goto rollback;
    }
  if (query_ret)
    goto rollback;

  if (token->revocation_time)
    {
      ret = TOKEN_ROTATION_INVALID;
      goto rollback;
    }
  if (token->consumption_time)
    {
      if (revoke_refresh_token_session_rows (owner, token->session_id))
        goto rollback;
      ret = TOKEN_ROTATION_REUSED;
    }
  else
    {
      now = time (NULL);
      if (now == (time_t) -1)
        goto rollback;
      if (token->expiration_time <= now)
        {
          ret = TOKEN_ROTATION_INVALID;
          goto rollback;
        }

      if (consume_refresh_token (token->id))
        goto rollback;

      expiration = renew ? now + duration : token->expiration_time;
      if (create_refresh_token (owner, token->session_id, new_hash, expiration,
                                &new_token_id))
        goto rollback;

      ret = TOKEN_ROTATION_OK;
    }

  refresh_token_data_free (token);
  if (sql_commit_error ())
    {
      sql_rollback ();
      return TOKEN_ROTATION_ERROR;
    }
  if (ret == TOKEN_ROTATION_OK)
    *expiration_time = expiration;
  return ret;

rollback:
  refresh_token_data_free (token);
  sql_rollback ();
  return ret;
}

/**
 * @brief Prune a locked session, preserving its oldest row if needed.
 *
 * @param[in] owner              User row ID.
 * @param[in] session_id         Session identifier.
 * @param[in] retention_seconds  Retention after token expiration, in seconds.
 *
 * @return 0 success, nonzero on error.
 */
static int
cleanup_refresh_token_session_rows (user_t owner, const gchar *session_id,
                                    time_t retention_seconds)
{
  return sql_error_ps (
    "DELETE FROM refresh_tokens WHERE owner = $1 AND session_id = $2"
    " AND expiration_time <= m_now ()::bigint - $3::bigint"
    " AND (id <> (SELECT min (id) FROM refresh_tokens"
    " WHERE owner = $1 AND session_id = $2)"
    " OR NOT EXISTS (SELECT 1 FROM refresh_tokens"
    " WHERE owner = $1 AND session_id = $2"
    " AND expiration_time > m_now ()::bigint - $3::bigint));",
    SQL_RESOURCE_PARAM (owner), SQL_STR_PARAM (session_id),
    SQL_RESOURCE_PARAM (retention_seconds), NULL);
}

/**
 * @brief Delete expired refresh token history after the retention period.
 *
 * Starts and ends its own transaction.
 * Keeps the oldest row as the session lock until all rows can be deleted.
 *
 * @param[in] retention_seconds  Time to retain each token after it
 *                              expires, in seconds. Must be nonnegative.
 *
 * @return 0 success (including no matching tokens), -1 error.
 */
int
manage_cleanup_refresh_tokens (time_t retention_seconds)
{
  iterator_t sessions;
  int ret;

  g_return_val_if_fail (retention_seconds >= 0, -1);

  sql_begin_immediate ();
  init_ps_iterator (
    &sessions,
    "SELECT owner, session_id FROM refresh_tokens"
    " GROUP BY owner, session_id"
    " HAVING min (expiration_time) <= m_now ()::bigint - $1::bigint"
    " ORDER BY min (id);",
    SQL_RESOURCE_PARAM (retention_seconds), NULL);
  while (next (&sessions))
    {
      user_t owner = iterator_int64 (&sessions, 0);
      const gchar *session_id = iterator_string (&sessions, 1);

      ret = lock_refresh_token_session (owner, session_id);
      if (ret == 1)
        continue;
      if (ret)
        goto cleanup;

      if (cleanup_refresh_token_session_rows (owner, session_id,
                                              retention_seconds))
        goto cleanup;
    }
  cleanup_iterator (&sessions);

  if (sql_commit_error ())
    goto rollback;
  return 0;

cleanup:
  cleanup_iterator (&sessions);
rollback:
  sql_rollback ();
  return -1;
}
