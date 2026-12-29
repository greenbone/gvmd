/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_users.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

static int begins, commits, rollbacks, sessions, session_index;
static int revocations, password_writes;
static gboolean transaction_active, reject_password, missing_user;
static gboolean fail_lock, fail_revocation, fail_password, fail_commit;
static int cache_deletions;
static gboolean fail_cache_delete, fail_cache_lock, cache_locked;
static gboolean cached_password_valid, cache_delete_pending;

Describe (manage_sql_users);
BeforeEach (manage_sql_users)
{
  begins = commits = rollbacks = session_index = 0;
  revocations = password_writes = 0;
  sessions = 2;
  transaction_active = reject_password = missing_user = FALSE;
  fail_lock = fail_revocation = fail_password = fail_commit = FALSE;
  cache_deletions = 0;
  fail_cache_delete = fail_cache_lock = cache_locked = FALSE;
  cached_password_valid = TRUE;
  cache_delete_pending = FALSE;
  current_credentials.uuid = g_strdup ("user-uuid");
  current_credentials.username = g_strdup ("user");
}
AfterEach (manage_sql_users)
{
  g_clear_pointer (&current_credentials.uuid, g_free);
  g_clear_pointer (&current_credentials.username, g_free);
}

int
__wrap_acl_user_may (const char *permission)
{
  assert_that (strcmp (permission, "modify_setting") == 0
                 || strcmp (permission, "modify_user") == 0,
               is_true);
  return 1;
}

char *
__wrap_gvm_validate_password (const char *password, const char *name)
{
  (void) password;
  assert_that (name, is_equal_to_string ("user"));
  return reject_password ? g_strdup ("rejected") : NULL;
}

char *
__wrap_manage_authentication_hash (const char *password)
{
  assert_that (password, is_equal_to_string ("password"));
  return g_strdup ("password-hash");
}

int
__wrap_find_resource_no_acl (const char *type, const char *uuid,
                             resource_t *owner)
{
  assert_that (type, is_equal_to_string ("user"));
  assert_that (uuid, is_equal_to_string ("user-uuid"));
  *owner = missing_user ? 0 : 42;
  return 0;
}

void
__wrap_sql_begin_immediate (void)
{
  assert_that (transaction_active, is_false);
  transaction_active = TRUE;
  begins++;
}

int
__wrap_sql_commit_error (void)
{
  assert_that (transaction_active, is_true);
  if (fail_commit)
    return -1;
  transaction_active = FALSE;
  if (cache_delete_pending)
    cached_password_valid = FALSE;
  cache_delete_pending = cache_locked = FALSE;
  commits++;
  return 0;
}

void
__wrap_sql_rollback (void)
{
  assert_that (transaction_active, is_true);
  transaction_active = FALSE;
  cache_delete_pending = cache_locked = FALSE;
  rollbacks++;
}

void
__wrap_sql_commit (void)
{
  assert_that (__wrap_sql_commit_error (), is_equal_to (0));
}

gboolean
__wrap_find_resource_with_permission (const char *type, const char *uuid,
                                      resource_t *owner, const char *permission,
                                      int trash)
{
  (void) permission;
  (void) trash;
  return __wrap_find_resource_no_acl (type, uuid, owner);
}

int
__wrap_acl_user_can_super_everyone (const char *uuid)
{
  (void) uuid;
  return 0;
}

int
__wrap_acl_user_is_admin (const char *uuid)
{
  (void) uuid;
  return 0;
}

gchar *
__wrap_sql_string (const char *query, ...)
{
  return g_strdup (strstr (query, "SELECT uuid") ? "user-uuid" : "user");
}

gchar *
__wrap_sql_quote (const char *value)
{
  return g_strdup (value);
}

void
__wrap_sql (const char *query, ...)
{
  assert_that (transaction_active, is_true);
  if (strstr (query, "SET password"))
    password_writes++;
}

void
__wrap_cache_all_permissions_for_users (GArray *users)
{
  assert_that (users->len, is_equal_to (1));
}

int
__wrap_sql_int64_ps (long long int *result, const char *query, ...)
{
  assert_that (transaction_active, is_true);
  assert_that (cache_locked, is_true);
  assert_that (strstr (query, "FOR UPDATE"), is_non_null);
  if (strstr (query, "FROM users"))
    {
      assert_that (session_index, is_equal_to (0));
      if (fail_lock)
        return -1;
      *result = 42;
    }
  else
    {
      assert_that (strstr (query, "FROM refresh_tokens"), is_non_null);
      *result = session_index;
    }
  return 0;
}

int
__wrap_sql_table_lock_wait (const char *table, int timeout)
{
  assert_that (transaction_active, is_true);
  assert_that (table, is_equal_to_string ("auth_cache"));
  assert_that (timeout, is_equal_to (30000));
  assert_that (password_writes, is_equal_to (0));
  assert_that (revocations, is_equal_to (0));
  cache_locked = !fail_cache_lock;
  return cache_locked ? 1 : 0;
}

void
__wrap_init_ps_iterator (iterator_t *iterator, const char *query, ...)
{
  (void) iterator;
  assert_that (transaction_active, is_true);
  assert_that (strstr (query, "SELECT session_id FROM refresh_tokens"),
               is_non_null);
}

gboolean
__wrap_next (iterator_t *iterator)
{
  (void) iterator;
  return session_index++ < sessions;
}

const char *
__wrap_iterator_string (iterator_t *iterator, int column)
{
  (void) iterator;
  assert_that (column, is_equal_to (0));
  return session_index == 1 ? "session-1" : "session-2";
}

void
__wrap_cleanup_iterator (iterator_t *iterator)
{
  (void) iterator;
}

int
__wrap_sql_error_ps (const char *query, ...)
{
  assert_that (transaction_active, is_true);
  if (strstr (query, "DELETE FROM auth_cache"))
    {
      va_list args;
      const sql_param_t *owner;

      assert_that (cache_locked, is_true);
      assert_that (strstr (query, "WHERE username = (SELECT name FROM users"),
                   is_non_null);
      assert_that (strstr (query, "WHERE id = $1)"), is_non_null);
      va_start (args, query);
      owner = va_arg (args, const sql_param_t *);
      assert_that (owner->value.resource_value, is_equal_to (42));
      va_end (args);
      cache_deletions++;
      if (fail_cache_delete)
        return -1;
      cache_delete_pending = TRUE;
      return 0;
    }
  if (strstr (query, "UPDATE refresh_tokens"))
    {
      assert_that (strstr (query, "revocation_time = m_now ()"), is_non_null);
      assert_that (strstr (query, "owner = $1 AND session_id = $2"),
                   is_non_null);
      revocations++;
      return fail_revocation && revocations == 2 ? -1 : 0;
    }
  assert_that (strstr (query, "UPDATE users SET password"), is_non_null);
  assert_that (revocations, is_equal_to (sessions));
  password_writes++;
  return fail_password ? -1 : 0;
}

static int
change_password (void)
{
  return modify_setting (NULL, "Password", "cGFzc3dvcmQ=", NULL);
}

Ensure (manage_sql_users, password_change_revokes_all_sessions_atomically)
{
  assert_that (change_password (), is_equal_to (0));
  assert_that (begins, is_equal_to (1));
  assert_that (commits, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (0));
  assert_that (revocations, is_equal_to (2));
  assert_that (password_writes, is_equal_to (1));
  assert_that (cache_deletions, is_equal_to (1));
  assert_that (cached_password_valid, is_false);
}

Ensure (manage_sql_users, password_change_without_sessions_succeeds)
{
  sessions = 0;
  assert_that (change_password (), is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (revocations, is_equal_to (0));
  assert_that (password_writes, is_equal_to (1));
  assert_that (cache_deletions, is_equal_to (1));
  assert_that (cached_password_valid, is_false);
}

Ensure (manage_sql_users, revocation_failure_rolls_back_password_change)
{
  fail_revocation = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (password_writes, is_equal_to (0));
}

Ensure (manage_sql_users, password_write_failure_rolls_back_revocation)
{
  fail_password = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (revocations, is_equal_to (2));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

Ensure (manage_sql_users, commit_failure_is_reported)
{
  fail_commit = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
  assert_that (cached_password_valid, is_true);
}

Ensure (manage_sql_users, missing_user_or_lock_failure_prevents_password_write)
{
  missing_user = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  missing_user = FALSE;
  fail_lock = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (rollbacks, is_equal_to (2));
  assert_that (password_writes, is_equal_to (0));
  assert_that (revocations, is_equal_to (0));
}

Ensure (manage_sql_users, rejected_password_preserves_sessions)
{
  reject_password = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (revocations, is_equal_to (0));
  assert_that (password_writes, is_equal_to (0));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (cache_deletions, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

static int
reset_password (const char *password)
{
  gchar *name = "user";

  return modify_user ("user-uuid", &name, NULL, password, NULL, NULL, 0, NULL,
                      NULL, NULL, NULL, NULL, NULL);
}

Ensure (manage_sql_users, administrative_reset_revokes_sessions)
{
  assert_that (reset_password ("password"), is_equal_to (0));
  assert_that (revocations, is_equal_to (2));
  assert_that (password_writes, is_equal_to (1));
  assert_that (begins, is_equal_to (1));
  assert_that (commits, is_equal_to (1));
  assert_that (cache_deletions, is_equal_to (1));
  assert_that (cached_password_valid, is_false);
}

Ensure (manage_sql_users, administrative_reset_rolls_back_on_revocation_failure)
{
  fail_revocation = TRUE;
  assert_that (reset_password ("password"), is_equal_to (-1));
  assert_that (revocations, is_equal_to (2));
  assert_that (password_writes, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

Ensure (manage_sql_users, user_update_without_password_preserves_sessions)
{
  assert_that (reset_password (NULL), is_equal_to (0));
  assert_that (revocations, is_equal_to (0));
  assert_that (password_writes, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (cache_deletions, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

Ensure (manage_sql_users, cache_deletion_failure_aborts_password_changes)
{
  fail_cache_delete = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (reset_password ("password"), is_equal_to (-1));
  assert_that (password_writes, is_equal_to (0));
  assert_that (revocations, is_equal_to (0));
  assert_that (rollbacks, is_equal_to (2));
  assert_that (commits, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

Ensure (manage_sql_users, cache_lock_failure_aborts_password_changes)
{
  fail_cache_lock = TRUE;
  assert_that (change_password (), is_equal_to (-1));
  assert_that (reset_password ("password"), is_equal_to (-1));
  assert_that (cache_deletions, is_equal_to (0));
  assert_that (password_writes, is_equal_to (0));
  assert_that (revocations, is_equal_to (0));
  assert_that (rollbacks, is_equal_to (2));
  assert_that (commits, is_equal_to (0));
  assert_that (cached_password_valid, is_true);
}

int
main (int argc, char **argv)
{
  TestSuite *suite = create_test_suite ();
  int ret;

  add_test_with_context (suite, manage_sql_users,
                         password_change_revokes_all_sessions_atomically);
  add_test_with_context (suite, manage_sql_users,
                         password_change_without_sessions_succeeds);
  add_test_with_context (suite, manage_sql_users,
                         revocation_failure_rolls_back_password_change);
  add_test_with_context (suite, manage_sql_users,
                         password_write_failure_rolls_back_revocation);
  add_test_with_context (suite, manage_sql_users, commit_failure_is_reported);
  add_test_with_context (suite, manage_sql_users,
                         missing_user_or_lock_failure_prevents_password_write);
  add_test_with_context (suite, manage_sql_users,
                         rejected_password_preserves_sessions);
  add_test_with_context (suite, manage_sql_users,
                         administrative_reset_revokes_sessions);
  add_test_with_context (suite, manage_sql_users,
                         administrative_reset_rolls_back_on_revocation_failure);
  add_test_with_context (suite, manage_sql_users,
                         user_update_without_password_preserves_sessions);
  add_test_with_context (suite, manage_sql_users,
                         cache_deletion_failure_aborts_password_changes);
  add_test_with_context (suite, manage_sql_users,
                         cache_lock_failure_aborts_password_changes);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());
  destroy_test_suite (suite);
  return ret;
}
