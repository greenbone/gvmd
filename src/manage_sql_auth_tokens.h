/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief SQL management of authentication tokens.
 */

#ifndef _GVMD_MANAGE_SQL_AUTH_TOKENS_H
#define _GVMD_MANAGE_SQL_AUTH_TOKENS_H

#include "manage_auth_tokens.h"

token_session_result_t
create_refresh_token_session (user_t, const gchar *, const gchar *, time_t, int,
                              refresh_token_t *);

int
revoke_refresh_token (const gchar *, const gchar *);

token_rotation_result_t
rotate_refresh_token (const gchar *, const gchar *, const gchar *, time_t,
                      gboolean, time_t *);

/**
 * @brief Columns in refresh token iterator order.
 */
#define REFRESH_TOKEN_ITERATOR_COLUMNS                                   \
  "id, owner, session_id, token_hash, creation_time, modification_time," \
  " expiration_time, consumption_time, revocation_time"

refresh_token_t
refresh_token_iterator_id (iterator_t *);

user_t
refresh_token_iterator_owner (iterator_t *);

const gchar *
refresh_token_iterator_session_id (iterator_t *);

const gchar *
refresh_token_iterator_token_hash (iterator_t *);

time_t
refresh_token_iterator_creation_time (iterator_t *);

time_t
refresh_token_iterator_modification_time (iterator_t *);

time_t
refresh_token_iterator_expiration_time (iterator_t *);

time_t
refresh_token_iterator_consumption_time (iterator_t *);

time_t
refresh_token_iterator_revocation_time (iterator_t *);

#endif /* _GVMD_MANAGE_SQL_AUTH_TOKENS_H */
