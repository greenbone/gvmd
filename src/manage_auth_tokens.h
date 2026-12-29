/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Management of authentication tokens.
 */

#ifndef _GVMD_MANAGE_AUTH_TOKENS_H
#define _GVMD_MANAGE_AUTH_TOKENS_H

#include "manage_resources_types.h"

#include <time.h>

#define REFRESH_TOKEN_RETENTION_SECONDS (24 * 60 * 60) // 1 DAY

/**
 * @brief Access and refresh tokens returned to the client.
 */
struct auth_token_pair
{
  gchar *access_token;
  gchar *refresh_token;
  time_t refresh_token_expiration_time;
};
typedef struct auth_token_pair *auth_token_pair_t;

auth_token_pair_t
auth_token_pair_new ();

void auth_token_pair_free (auth_token_pair_t);

/**
 * @brief Result of rotating authentication tokens.
 */
typedef enum
{
  TOKEN_ROTATION_ERROR = -1,
  TOKEN_ROTATION_OK = 0,
  TOKEN_ROTATION_INVALID = 1,
  TOKEN_ROTATION_REUSED = 2,
} token_rotation_result_t;

/**
 * @brief Result of creating an authentication token session.
 */
typedef enum
{
  TOKEN_SESSION_ERROR = -1,
  TOKEN_SESSION_OK = 0,
  TOKEN_SESSION_LIMIT_REACHED = 1,
} token_session_result_t;

#if ENABLE_JWT_AUTH

int
logout_tokens (const gchar *, const gchar *);

token_rotation_result_t
rotate_tokens (const gchar *, const gchar *, gboolean, auth_token_pair_t *);

token_session_result_t
generate_auth_token_pair (user_t, auth_token_pair_t *);

int
generate_refresh_token (gchar **);

gchar *
hash_refresh_token (const gchar *);

token_session_result_t
store_refresh_token (user_t, const gchar *, const gchar *, refresh_token_t *,
                     time_t *);

int
generate_jwt_for_user (const char *, gchar **);

#endif /* ENABLE_JWT_AUTH */

/**
 * @brief Stored refresh token data.
 */
struct refresh_token_data
{
  refresh_token_t id;
  user_t owner;
  gchar *session_id;
  gchar *token_hash;
  time_t creation_time;
  time_t modification_time;
  time_t expiration_time;
  time_t consumption_time; ///< Zero if not consumed.
  time_t revocation_time;  ///< Zero if not revoked.
};
typedef struct refresh_token_data *refresh_token_data_t;

refresh_token_data_t
refresh_token_data_new ();

void
refresh_token_data_free (refresh_token_data_t);

int
create_refresh_token (user_t, const gchar *, const gchar *, time_t,
                      refresh_token_t *);

int
find_refresh_token (user_t, const gchar *, refresh_token_data_t *);

int
revoke_refresh_token_session (user_t, const gchar *);

/* Requires a transaction owned by the caller. */
int
revoke_user_refresh_tokens (user_t);

int
manage_cleanup_refresh_tokens (time_t);

#endif /* _GVMD_MANAGE_AUTH_TOKENS_H */
