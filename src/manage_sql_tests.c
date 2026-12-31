/* Copyright (C) 2020-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

static gboolean cluster_scanner_exists;
static scanner_type_t stored_scanner_type;
/* SQL writes and transaction counts are shared by the tests in this suite. */
static GPtrArray *sql_writes;
static int commits, rollbacks;
static int scanner_permission, scanner_begins;
static gboolean check_read_permissions, lookup_error;
static gboolean check_grant_ownership;
static gboolean owns_grant_target;
static int grant_ownership_checks;
static gboolean grant_user_has_everything;
static gboolean mock_permission_restore;
static int permission_restore_checks;
static gboolean mock_stored_permission;
static const char *missing_resource_type;
static gboolean mock_task_deletion, deletion_in_trash;
static int deletion_lock_calls, deletion_stop_calls;
static int deletion_lock_result, deletion_hidden, deletion_reports_result;
static int deletion_report_calls, deletion_side_effects, saved_lock_retries;
static int saved_host_limit;
static task_status_t deletion_written_status;
static stop_task_return_t deletion_stop_result;

Describe (manage_sql);
BeforeEach (manage_sql)
{
  cluster_scanner_exists = FALSE;
  stored_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  sql_writes = g_ptr_array_new_with_free_func (g_free);
  scanner_permission = 1;
  commits = rollbacks = 0;
  scanner_begins = 0;
  check_read_permissions = lookup_error = FALSE;
  check_grant_ownership = FALSE;
  owns_grant_target = FALSE;
  grant_ownership_checks = 0;
  grant_user_has_everything = FALSE;
  mock_permission_restore = FALSE;
  permission_restore_checks = 0;
  mock_stored_permission = FALSE;
  missing_resource_type = NULL;
  mock_task_deletion = deletion_in_trash = FALSE;
  deletion_lock_calls = deletion_stop_calls = 0;
  deletion_hidden = deletion_reports_result = deletion_report_calls = 0;
  deletion_side_effects = 0;
  deletion_written_status = TASK_STATUS_NEW;
  deletion_lock_result = 1;
  deletion_stop_result = STOP_TASK_OK_STOPPED;
  saved_lock_retries = get_max_table_lock_retries ();
  set_max_table_lock_retries (1);
  current_credentials.uuid = g_strdup ("test-user");
  saved_host_limit = manage_max_hosts ();
}
AfterEach (manage_sql)
{
  set_max_table_lock_retries (saved_lock_retries);
  manage_set_max_hosts (saved_host_limit);
  g_ptr_array_free (sql_writes, TRUE);
  g_clear_pointer (&current_credentials.uuid, g_free);
}

gboolean
__real_feature_enabled (feature_id_t);

gboolean
__wrap_feature_enabled (feature_id_t feature)
{
  return feature == FEATURE_ID_JWT_AUTH ? TRUE : __real_feature_enabled (feature);
}

Ensure (manage_sql, bearer_authentication_cannot_request_a_new_session)
{
  credentials_t credentials = {0};

  credentials.jwt = "access-token";
  credentials.jwt_requested = 1;
  assert_that (authenticate (&credentials), is_equal_to (1));
  assert_that (credentials.refresh_token, is_null);
}

Ensure (manage_sql, target_read_access_does_not_authorize_a_grant)
{
  check_grant_ownership = TRUE;
  assert_that (create_permission ("get_targets", NULL, NULL, "target",
                                  "user", "recipient", NULL),
               is_equal_to (99));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, effective_owner_can_create_a_grant)
{
  check_grant_ownership = owns_grant_target = TRUE;
  assert_that (create_permission ("get_targets", NULL, NULL, "target",
                                  "user", "recipient", NULL),
               is_equal_to (0));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (1));
  if (sql_writes->len == 1)
    assert_that (g_ptr_array_index (sql_writes, 0),
                 contains_string ("INSERT INTO permissions"));
}

Ensure (manage_sql, access_only_grant_does_not_require_target_ownership)
{
  check_grant_ownership = TRUE;
  owns_grant_target = FALSE;

  sql_begin_immediate ();
  assert_that (create_permission_internal (PERMISSION_CHECK_ACCESS,
                                           "get_targets", NULL, NULL, "target",
                                           "user", "recipient", NULL),
               is_equal_to (0));
  sql_commit ();

  assert_that (grant_ownership_checks, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (1));
  if (sql_writes->len == 1)
    assert_that (g_ptr_array_index (sql_writes, 0),
                 contains_string ("INSERT INTO permissions"));
}

Ensure (manage_sql, everything_alone_cannot_authorize_a_grant)
{
  check_grant_ownership = grant_user_has_everything = TRUE;
  assert_that (create_permission ("get_targets", NULL, NULL, "target",
                                  "user", "recipient", NULL),
               is_equal_to (99));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, modify_grant_requires_target_ownership)
{
  check_grant_ownership = TRUE;
  assert_that (modify_permission ("permission", "modify_target", NULL, NULL,
                                  NULL, NULL, NULL),
               is_equal_to (99));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, effective_owner_can_modify_a_grant)
{
  check_grant_ownership = owns_grant_target = TRUE;
  assert_that (modify_permission ("permission", "modify_target", NULL, NULL,
                                  NULL, NULL, NULL),
               is_equal_to (0));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (1));
  if (sql_writes->len == 1)
    assert_that (
      g_ptr_array_index (sql_writes, 0),
      contains_string ("UPDATE permissions SET name = 'modify_target'"));
}

Ensure (manage_sql, permission_comment_edit_requires_target_ownership)
{
  check_grant_ownership = TRUE;
  assert_that (modify_permission ("permission", NULL, "new comment", NULL,
                                  NULL, NULL, NULL),
               is_equal_to (99));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (1));
  if (sql_writes->len != 1)
    return;
  assert_that (
    g_ptr_array_index (sql_writes, 0),
    contains_string ("UPDATE permissions SET comment = 'new comment'"));
}

Ensure (manage_sql, effective_owner_can_edit_a_permission_comment)
{
  check_grant_ownership = owns_grant_target = TRUE;
  assert_that (modify_permission ("permission", NULL, "new comment", NULL,
                                  NULL, NULL, NULL),
               is_equal_to (0));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (2));
  if (sql_writes->len != 2)
    return;
  assert_that (
    g_ptr_array_index (sql_writes, 0),
    contains_string ("UPDATE permissions SET comment = 'new comment'"));
  assert_that (g_ptr_array_index (sql_writes, 1),
               contains_string ("UPDATE permissions SET name = 'get_targets'"));
}

Ensure (manage_sql, copy_grant_requires_target_ownership)
{
  permission_t copy = 0;

  check_grant_ownership = mock_stored_permission = TRUE;
  assert_that (copy_permission (NULL, "permission", &copy), is_equal_to (99));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (copy, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, denied_permission_restore_leaves_the_grant_in_trash)
{
  mock_permission_restore = TRUE;
  check_grant_ownership = mock_stored_permission = TRUE;
  assert_that (manage_restore ("permission"), is_equal_to (99));
  assert_that (permission_restore_checks, is_equal_to (1));
  assert_that (grant_ownership_checks, is_equal_to (1));
  assert_that (scanner_begins, is_equal_to (1));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

int __real_acl_user_may (const char *);

int
__wrap_acl_user_may (const char *permission)
{
  if (grant_user_has_everything)
    return __real_acl_user_may (permission);
  return scanner_permission;
}

void
__wrap_sql_begin_immediate (void)
{
  scanner_begins++;
}

void
__wrap_sql_rollback (void)
{
  rollbacks++;
}

gchar *
__wrap_sql_quote (const char *value)
{
  return g_strdup (value);
}

int
__wrap_sql_int (const char *format, ...)
{
  va_list args;
  gchar *statement;
  int result;

  va_start (args, format);
  statement = g_strdup_vprintf (format, args);
  va_end (args);

  if (mock_task_deletion)
    {
      assert_that (statement, contains_string ("SELECT hidden"));
      result = strstr (statement, "hidden = 2")
                 ? deletion_hidden == 2 : deletion_hidden;
    }
  else if (g_str_has_prefix (statement,
                        "SELECT count(*) FROM scanners WHERE uuid = "))
    result = strstr (statement, SCANNER_UUID_SCAN_CLUSTER_OPENVASD)
               ? cluster_scanner_exists
               : 1;
  else if (check_grant_ownership
           && g_str_has_prefix (statement, "SELECT user_can_everything"))
    result = grant_user_has_everything;
  else if (g_str_has_prefix (statement,
                             "SELECT COUNT(*) FROM scanners WHERE name = ")
           || g_str_has_prefix (statement,
                                "SELECT COUNT(*) FROM targets WHERE name = ")
           || g_str_has_prefix (statement,
                                "SELECT COUNT(*) FROM users WHERE name = ")
           || g_str_has_prefix (statement,
                                "SELECT count(*) FROM tasks WHERE target = ")
           || g_str_has_prefix (statement,
                                " SELECT EXISTS (SELECT * FROM permissions")
           || g_str_has_prefix (statement, "SELECT count (*) FROM role_users"))
    result = 0;
  else if (g_str_has_prefix (statement, "SELECT NOT EXISTS (SELECT * FROM "
                                        "targets_login_data"))
    result = 1;
  else
    {
      assert_that (statement,
                   contains_string ("SELECT type FROM scanners WHERE id="));
      result = stored_scanner_type;
    }
  g_free (statement);
  return result;
}

void
__wrap_sql (const char *format, ...)
{
  va_list args;
  gchar *statement;

  va_start (args, format);
  statement = g_strdup_vprintf (format, args);
  va_end (args);
  g_ptr_array_add (sql_writes, statement);
  if (mock_task_deletion)
    {
      unsigned int status;
      if (sscanf (statement, "UPDATE tasks SET run_status = %u", &status) == 1)
        deletion_written_status = status;
    }
  if (g_str_has_prefix (statement, "INSERT INTO scanners")
      && strstr (statement, SCANNER_UUID_SCAN_CLUSTER_OPENVASD))
    cluster_scanner_exists = TRUE;
}

char *
__wrap_sql_string (const char *format, ...)
{
  if (check_grant_ownership)
    {
      if (g_str_has_prefix (format, "SELECT name FROM permissions"))
        return g_strdup ("get_targets");
      if (g_str_has_prefix (format, "SELECT subject_type FROM permissions"))
        return g_strdup ("user");
      if (g_str_has_prefix (format, "SELECT resource_type FROM permissions"))
        return g_strdup ("target");
      if (g_str_has_prefix (format, "SELECT resource_uuid FROM permissions"))
        return g_strdup ("target");
      if (strstr (format, "users.id = subject"))
        return g_strdup ("recipient");
    }
  if (g_str_has_prefix (format, "SELECT uuid FROM users WHERE id = "))
    return g_strdup ("test-user");
  if (g_str_has_prefix (format, "SELECT hosts FROM targets WHERE id = "))
    return g_strdup ("192.0.2.1-192.0.2.3");
  if (g_str_has_prefix (format, "SELECT exclude_hosts FROM targets WHERE id = "))
    return g_strdup ("192.0.2.3");
  if (mock_task_deletion)
    return g_strdup ("request-task");
  assert_that (format,
               contains_string ("SELECT type FROM scanners WHERE id ="));
  return g_strdup_printf ("%d", stored_scanner_type);
}

int
__wrap_sql_int64 (long long int *resource, const char *format, ...)
{
  if (mock_permission_restore)
    {
      assert_that (format, contains_string ("SELECT id FROM %ss_trash"));
      *resource = 7;
      return 0;
    }
  if (check_grant_ownership)
    {
      if (g_str_has_prefix (format, "SELECT id FROM %ss"))
        *resource = 7;
      else if (g_str_has_prefix (format, "SELECT resource FROM permissions"))
        *resource = 1;
      else
        {
          assert_that (format,
                       contains_string ("SELECT subject FROM permissions"));
          *resource = 2;
        }
      return 0;
    }
  if (mock_task_deletion)
    {
      assert_that (format, contains_string ("AND hidden = 2"));
      *resource = deletion_in_trash ? 42 : 0;
      return 0;
    }
  assert_that (strstr (format, "SELECT config FROM tasks")
                 || strstr (format, "SELECT scanner FROM tasks"),
               is_true);
  *resource = 1;
  return 0;
}

gboolean
__wrap_find_resource_no_acl (const char *type, const char *uuid,
                             resource_t *resource)
{
  (void) type;
  (void) uuid;
  *resource = mock_task_deletion ? 42 : 1;
  return FALSE;
}

gboolean
__wrap_find_resource_with_permission (const char *type, const char *uuid,
                                      resource_t *resource,
                                      const char *permission, int trash)
{
  (void) trash;
  if (check_read_permissions)
    assert_that (permission, is_equal_to_string (strcmp (type, "config") == 0
                                                   ? "get_configs"
                                                   : "get_scanners"));
  if (lookup_error)
    return TRUE;
  if (g_strcmp0 (missing_resource_type, type) == 0)
    {
      *resource = 0;
      return FALSE;
    }
  return __wrap_find_resource_no_acl (type, uuid, resource);
}

int
__wrap_copy_resource_lock (const char *type, const char *name,
                           const char *comment, const char *resource_id,
                           const char *columns, int make_name_unique,
                           resource_t *new_resource, resource_t *old_resource)
{
  assert_that (type, is_equal_to_string ("target"));
  assert_that (resource_id, is_equal_to_string ("test-target"));
  *new_resource = 2;
  *old_resource = 1;
  return 0;
}

void __real_sql_commit (void);
int __real_sql_table_lock_wait (const char *, int);
stop_task_return_t __real_stop_task_internal (task_t);
int __real_acl_user_owns (const char *, resource_t, int);
int __real_acl_user_owns_trash_uuid (const char *, const char *);
int __real_acl_user_owns_uuid (const char *, const char *, int);
int __real_check_existing_permission_grant (permission_t, gboolean);
int __real_delete_reports (task_t);
void __real_event (event_t, void *, resource_t, resource_t);
void __real_cache_permissions_for_resource (const char *, resource_t, GArray *);
GHashTable *__real_reports_hashtable (void);
int __real_setting_auto_cache_rebuild_int (void);
gboolean __real_next (iterator_t *);
const char *__real_iterator_string (iterator_t *, int);
long long int __real_iterator_int64 (iterator_t *, int);
int __real_iterator_int (iterator_t *, int);

gboolean
__wrap_next (iterator_t *iterator)
{
  if (!mock_stored_permission)
    return __real_next (iterator);

  if (iterator->done)
    return FALSE;
  iterator->done = TRUE;
  return TRUE;
}

const char *
__wrap_iterator_string (iterator_t *iterator, int column)
{
  if (!mock_stored_permission)
    return __real_iterator_string (iterator, column);

  assert_that (column == 0 || column == 1, is_true);
  return column == 0 ? "get_targets" : "target";
}

long long int
__wrap_iterator_int64 (iterator_t *iterator, int column)
{
  if (!mock_stored_permission)
    return __real_iterator_int64 (iterator, column);

  assert_that (column, is_equal_to (2));
  return 1;
}

int
__wrap_iterator_int (iterator_t *iterator, int column)
{
  if (!mock_stored_permission)
    return __real_iterator_int (iterator, column);

  assert_that (column, is_equal_to (3));
  return LOCATION_TABLE;
}

int
__wrap_acl_user_owns_trash_uuid (const char *type, const char *uuid)
{
  if (!mock_permission_restore)
    return __real_acl_user_owns_trash_uuid (type, uuid);

  if (strcmp (type, "permission"))
    return 0;

  assert_that (uuid, is_equal_to_string ("permission"));
  return 1;
}

int
__wrap_check_existing_permission_grant (permission_t permission, gboolean trash)
{
  if (mock_permission_restore)
    {
      assert_that (permission, is_equal_to (7));
      assert_that (trash, is_true);
      permission_restore_checks++;
    }

  return __real_check_existing_permission_grant (permission, trash);
}

void
__wrap_cache_permissions_for_resource (const char *type, resource_t resource,
                                       GArray *cache_users)
{
  if (!check_grant_ownership)
    {
      __real_cache_permissions_for_resource (type, resource, cache_users);
      return;
    }

  assert_that (type, is_equal_to_string ("target"));
  assert_that (resource, is_equal_to (1));
}

GHashTable *
__wrap_reports_hashtable (void)
{
  /* modify_permission currently loads all reports for ordinary grants. */
  if (check_grant_ownership)
    return new_resources_hashtable ();
  return __real_reports_hashtable ();
}

int
__wrap_setting_auto_cache_rebuild_int (void)
{
  if (check_grant_ownership)
    return 1;
  return __real_setting_auto_cache_rebuild_int ();
}

void
__wrap_sql_commit (void)
{
  if (check_grant_ownership || mock_permission_restore || mock_task_deletion)
    commits++;
  else
    __real_sql_commit ();
}

int
__wrap_sql_table_lock_wait (const char *table, int timeout)
{
  if (!mock_task_deletion)
    return __real_sql_table_lock_wait (table, timeout);
  assert_that (table, is_equal_to_string ("reports"));
  assert_that (timeout, is_equal_to (LOCK_TIMEOUT));
  deletion_lock_calls++;
  return deletion_lock_result;
}

stop_task_return_t
__wrap_stop_task_internal (task_t task)
{
  if (!mock_task_deletion)
    return __real_stop_task_internal (task);
  assert_that (task, is_equal_to (42));
  deletion_stop_calls++;
  return deletion_stop_result;
}

int
__wrap_acl_user_owns (const char *type, resource_t resource, int trash)
{
  if (!check_grant_ownership)
    return __real_acl_user_owns (type, resource, trash);
  grant_ownership_checks++;
  assert_that (type, is_equal_to_string ("target"));
  assert_that (resource, is_equal_to (1));
  assert_that (trash, is_equal_to (0));
  return owns_grant_target;
}

int
__wrap_acl_user_owns_uuid (const char *type, const char *uuid, int trash)
{
  if (check_grant_ownership)
    return strcmp (type, "permission") == 0;
  if (!mock_task_deletion)
    return __real_acl_user_owns_uuid (type, uuid, trash);
  assert_that (type, is_equal_to_string ("task"));
  assert_that (trash, is_equal_to (1));
  return deletion_in_trash;
}

int
__wrap_delete_reports (task_t task)
{
  if (!mock_task_deletion)
    return __real_delete_reports (task);
  assert_that (task, is_equal_to (42));
  deletion_report_calls++;
  return deletion_reports_result;
}

void
__wrap_event (event_t type, void *data, resource_t resource, resource_t report)
{
  if (!mock_task_deletion)
    __real_event (type, data, resource, report);
}

Ensure (manage_sql, deletion_request_checks_and_private_busy_codes)
{
  mock_task_deletion = TRUE;
  scanner_permission = 0;
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_PERMISSION_DENIED));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (deletion_stop_calls, is_equal_to (0));

  scanner_permission = 1;
  lookup_error = TRUE;
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_INTERNAL_ERROR));
  lookup_error = FALSE;
  missing_resource_type = "task";
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_NOT_FOUND));
  missing_resource_type = NULL;

  deletion_lock_result = 0;
  int before = rollbacks;
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_REPORTS_BUSY));
  assert_that (rollbacks, is_equal_to (before + 1));
  assert_that (deletion_report_calls, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));

  task_t task = 42;
  /* CREATE_TASK cleanup keeps its legacy busy 3; public busy is 4. */
  assert_that (request_delete_task (&task), is_equal_to (3));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, pending_deletion_and_private_hidden_are_distinct)
{
  mock_task_deletion = TRUE;
  task_t task = 42;
  deletion_hidden = 1;
  assert_that (delete_task_lock (task, 1), is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));

  deletion_hidden = 0;
  deletion_stop_result = STOP_TASK_OK_STOP_REQUESTED;
  for (int ultimate = 0; ultimate <= 1; ultimate++)
    {
      g_ptr_array_set_size (sql_writes, 0);
      assert_that (request_delete_task_uuid ("request-task", ultimate),
                   is_equal_to (DELETE_TASK_OK_REQUESTED));
      assert_that (deletion_written_status,
                   is_equal_to (ultimate ? TASK_STATUS_DELETE_ULTIMATE_REQUESTED
                                         : TASK_STATUS_DELETE_REQUESTED));
      assert_that (sql_writes->len, is_equal_to (1));
    }
  assert_that (commits, is_equal_to (2));
  assert_that (deletion_report_calls, is_equal_to (0));
}

Ensure (manage_sql, synchronous_deletion_preserves_trash_and_ultimate_paths)
{
  mock_task_deletion = TRUE;
  assert_that (request_delete_task_uuid ("request-task", 0),
               is_equal_to (DELETE_TASK_OK_DELETED));
  assert_that (deletion_lock_calls, is_equal_to (0));
  assert_that (deletion_side_effects > 0, is_true);
  assert_that ((char *) g_ptr_array_index (sql_writes, sql_writes->len - 1),
               contains_string ("UPDATE tasks SET hidden = 2"));

  g_ptr_array_set_size (sql_writes, 0);
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_OK_DELETED));
  assert_that (deletion_lock_calls, is_equal_to (1));
  assert_that (deletion_report_calls, is_equal_to (1));
  assert_that ((char *) g_ptr_array_index (sql_writes, sql_writes->len - 1),
               contains_string ("DELETE FROM tasks"));
  assert_that (commits, is_equal_to (2));

  int before = rollbacks;
  deletion_reports_result = 1;
  g_ptr_array_set_size (sql_writes, 0);
  assert_that (request_delete_task_uuid ("request-task", 1),
               is_equal_to (DELETE_TASK_INTERNAL_ERROR));
  assert_that (rollbacks, is_equal_to (before + 1));
  assert_that (commits, is_equal_to (2));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, already_trashed_request_preserves_existing_behavior)
{
  mock_task_deletion = TRUE;
  missing_resource_type = "task";
  deletion_in_trash = TRUE;
  assert_that (request_delete_task_uuid ("request-task", 0),
               is_equal_to (DELETE_TASK_OK_DELETED));
  assert_that (deletion_stop_calls, is_equal_to (0));
  assert_that (deletion_report_calls, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
  assert_that (commits, is_equal_to (1));
}

void __real_permissions_set_locations (const char *type, resource_t old, resource_t new, int location);
void
__wrap_permissions_set_locations (const char *type, resource_t old, resource_t new, int location)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_permissions_set_locations (type, old, new, location);
}

void __real_tags_set_locations (const char *type, resource_t old, resource_t new, int location);
void
__wrap_tags_set_locations (const char *type, resource_t old, resource_t new, int location)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_tags_set_locations (type, old, new, location);
}

void __real_permissions_set_orphans (const char *type, resource_t resource, int location);
void
__wrap_permissions_set_orphans (const char *type, resource_t resource, int location)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_permissions_set_orphans (type, resource, location);
}

void __real_tags_remove_resource (const char *type, resource_t resource, int location);
void
__wrap_tags_remove_resource (const char *type, resource_t resource, int location)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_tags_remove_resource (type, resource, location);
}

void __real_tickets_trash_task (task_t task);
void
__wrap_tickets_trash_task (task_t task)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_tickets_trash_task (task);
}

void __real_tickets_remove_task (task_t task);
void
__wrap_tickets_remove_task (task_t task)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_tickets_remove_task (task);
}

void __real_delete_permissions_cache_for_resource (const char *type, resource_t resource);
void
__wrap_delete_permissions_cache_for_resource (const char *type, resource_t resource)
{
  if (mock_task_deletion)
    deletion_side_effects++;
  else
    __real_delete_permissions_cache_for_resource (type, resource);
}

Ensure (manage_sql, scan_cluster_task_accepts_an_openvas_config)
{
  const scanner_type_t compatible_types[] = {
    SCANNER_TYPE_OPENVAS, SCANNER_TYPE_OPENVASD,
    SCANNER_TYPE_SCAN_CLUSTER_OPENVASD};

  for (size_t i = 0; i < G_N_ELEMENTS (compatible_types); i++)
    {
      stored_scanner_type = compatible_types[i];
      assert_that (create_task_check_scanner_type (1), is_equal_to (1));
      assert_that (scanner_type_requires_config (stored_scanner_type), is_true);
    }
  stored_scanner_type = SCANNER_TYPE_NONE;
  assert_that (create_task_check_scanner_type (1), is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, unsupported_scanners_reject_performance_reports)
{
  const scanner_type_t types[] = {
    SCANNER_TYPE_CVE, SCANNER_TYPE_AGENT_CONTROLLER,
    SCANNER_TYPE_AGENT_CONTROLLER_SENSOR, SCANNER_TYPE_CONTAINER_IMAGE,
    SCANNER_TYPE_WEB_APPLICATION, SCANNER_TYPE_SCAN_CLUSTER_OPENVASD,
    SCANNER_TYPE_NONE, 1, 4, SCANNER_TYPE_MAX, (scanner_type_t) -1
  };

  check_read_permissions = TRUE;
  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      report_type_iterator_t iterator = {0};
      char *report = NULL;

      stored_scanner_type = types[i];
      assert_that (init_system_report_type_iterator (
                     &iterator, NULL, "scanner-uuid"),
                   is_equal_to (SYSTEM_REPORT_UNSUPPORTED_SCANNER));
      assert_that (iterator.start, is_null);
      assert_that (manage_system_report ("load", "60", NULL, NULL,
                                         "scanner-uuid", &report),
                   is_equal_to (SYSTEM_REPORT_UNSUPPORTED_SCANNER));
      assert_that (report, is_null);
    }
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_task_modification_keeps_config_compatibility)
{
  const struct
  {
    const char *config;
    const char *scanner;
  } cases[] = {{NULL, SCANNER_UUID_SCAN_CLUSTER_OPENVASD},
               {"0", SCANNER_UUID_SCAN_CLUSTER_OPENVASD},
               {"config-uuid", NULL},
               {"config-uuid", "0"},
               {"config-uuid", SCANNER_UUID_SCAN_CLUSTER_OPENVASD}};

  check_read_permissions = TRUE;
  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    assert_that (
      modify_task_check_config_scanner (1, cases[i].config, cases[i].scanner),
      is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_task_compatibility_preserves_lookup_errors)
{
  check_read_permissions = TRUE;
  missing_resource_type = "config";
  assert_that (modify_task_check_config_scanner (
                 1, "config-uuid", SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
               is_equal_to (2));
  missing_resource_type = "scanner";
  assert_that (modify_task_check_config_scanner (
                 1, "config-uuid", SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
               is_equal_to (3));
  lookup_error = TRUE;
  assert_that (modify_task_check_config_scanner (
                 1, "config-uuid", SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
               is_equal_to (-1));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_is_provisioned_once)
{
  assert_that (g_uuid_string_is_valid (SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
               is_equal_to (TRUE));
  assert_that (check_db_scanners (), is_equal_to (0));
  assert_that (check_db_scanners (), is_equal_to (0));
#if ENABLE_SCAN_CLUSTER
  assert_that (sql_writes->len, is_equal_to (1));
  assert_that (g_ptr_array_index (sql_writes, 0),
               contains_string ("VALUES ('" SCANNER_UUID_SCAN_CLUSTER_OPENVASD
                                "', NULL, 'Scan Cluster OpenVASD', '', 0, 12,"
                                " NULL, NULL, m_now (), m_now ())"));
#else
  assert_that (sql_writes->len, is_equal_to (0));
#endif
}

Ensure (manage_sql, existing_scan_cluster_scanner_is_preserved)
{
  cluster_scanner_exists = TRUE;
  assert_that (check_db_scanners (), is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_creation_is_rejected)
{
  scanner_t scanner = 0;

  assert_that (create_scanner ("cluster", NULL, "localhost", "3000", "12",
                               &scanner, NULL, NULL, NULL, NULL),
               is_equal_to (CREATE_SCANNER_INVALID_TYPE));
  assert_that (scanner, is_equal_to (0));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_modification_is_rejected)
{
  const char *types[] = {NULL, "2", "12"};

  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    assert_that (modify_scanner (SCANNER_UUID_SCAN_CLUSTER_OPENVASD, "changed",
                                 NULL, NULL, NULL, types[i], NULL, NULL, NULL,
                                 NULL),
                 is_equal_to (MODIFY_SCANNER_INVALID_TYPE));
  assert_that (rollbacks, is_equal_to (3));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, conversion_to_scan_cluster_scanner_is_rejected)
{
  stored_scanner_type = SCANNER_TYPE_OPENVAS;
  assert_that (modify_scanner (SCANNER_UUID_DEFAULT, NULL, NULL, NULL, NULL,
                               "12", NULL, NULL, NULL, NULL),
               is_equal_to (MODIFY_SCANNER_INVALID_TYPE));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_copy_is_rejected)
{
  scanner_t scanner = 0;

  assert_that (
    copy_scanner ("copy", NULL, SCANNER_UUID_SCAN_CLUSTER_OPENVASD, &scanner),
    is_equal_to (96));
  assert_that (scanner, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, predefined_scanner_deletion_is_rejected_and_rolled_back)
{
  const char *uuids[] = {SCANNER_UUID_SCAN_CLUSTER_OPENVASD, SCANNER_UUID_CVE,
                         SCANNER_UUID_DEFAULT};

  for (size_t i = 0; i < G_N_ELEMENTS (uuids); i++)
    for (int ultimate = 0; ultimate <= 1; ultimate++)
      assert_that (delete_scanner (uuids[i], ultimate), is_equal_to (3));
  assert_that (scanner_begins, is_equal_to (6));
  assert_that (rollbacks, is_equal_to (6));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_deletion_preserves_permission_check)
{
  scanner_permission = 0;
  assert_that (delete_scanner (SCANNER_UUID_SCAN_CLUSTER_OPENVASD, 1),
               is_equal_to (99));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, cli_scan_cluster_scanner_deletion_is_rejected_before_setup)
{
  assert_that (
    manage_delete_scanner (NULL, NULL, SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
    is_equal_to (3));
  assert_that (scanner_begins, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

/* truncate_text */

#define PASS(port) assert_that (validate_results_port (port), is_equal_to (0))
#define FAIL(port) assert_that (validate_results_port (port), is_equal_to (1))

Ensure (manage_sql, validate_results_port_validates)
{
  PASS ("cpe:/a:.joomclan:com_joomclip");
  PASS ("cpe:two");
  PASS ("general/tcp");
  PASS ("general/udp");
  PASS ("general/Host_Details");
  PASS ("20/udp");
  PASS ("20/UDP");
  PASS ("20/dccp");
  PASS ("1/tcp");
  PASS ("8080/tcp");
  PASS ("65535/tcp");
  PASS ("package");

  FAIL (NULL);
  FAIL ("cpe:/a:.joomclan:com_joomclip cpe:two");
  FAIL ("0/tcp");
  FAIL ("65536/tcp");
  FAIL ("20/tcp (IANA: ftp-data)");
  FAIL ("20/tcp,21/tcp");
  FAIL ("20/tcp;21/tcp");
  FAIL ("20/tcp 21/tcp");
  FAIL ("20-21/tcp");
  FAIL ("20/tcp-21/tcp");
  FAIL ("-1/tcp");
  FAIL ("ftp-data (20/tcp)");
  FAIL ("80");
  FAIL ("ftp-data");
  FAIL ("udp");
}

/* ensure_term_has_qod_and_overrides */

Ensure (manage_sql, ensure_term_has_qod_and_overrides_adds_defaults)
{
  gchar *term;

  // Test with NULL input
  term = ensure_term_has_qod_and_overrides (NULL);
  assert_that (term, contains_string ("min_qod="));
  assert_that (term, contains_string ("apply_overrides="));
  g_free (term);

  // Test with empty string
  term = ensure_term_has_qod_and_overrides (g_strdup (""));
  assert_that (term, contains_string ("min_qod="));
  assert_that (term, contains_string ("apply_overrides="));
  g_free (term);

  // Test with existing filter but no min_qod or apply_overrides
  term = ensure_term_has_qod_and_overrides (g_strdup ("severity>5"));
  assert_that (term, contains_string ("min_qod="));
  assert_that (term, contains_string ("apply_overrides="));
  assert_that (term, contains_string ("severity>5"));
  g_free (term);

  // Test with existing min_qod but no apply_overrides
  term = ensure_term_has_qod_and_overrides (g_strdup ("min_qod=50"));
  assert_that (term, contains_string ("min_qod=50"));
  assert_that (term, contains_string ("apply_overrides="));
  g_free (term);

  // Test with existing apply_overrides but no min_qod
  term = ensure_term_has_qod_and_overrides (g_strdup ("apply_overrides=1"));
  assert_that (term, contains_string ("apply_overrides=1"));
  assert_that (term, contains_string ("min_qod="));
  g_free (term);

  // Test with both min_qod and apply_overrides already present
  term = g_strdup ("min_qod=70 apply_overrides=0");
  term = ensure_term_has_qod_and_overrides (term);
  assert_that (term, contains_string ("min_qod=70"));
  assert_that (term, contains_string ("apply_overrides=0"));
  // Should not add defaults again
  assert_that (term, is_equal_to_string ("min_qod=70 apply_overrides=0"));
  g_free (term);
}

/* print_report_clean_filter */

static int
dummy_setting_value (const char *uuid, char **value)
{
  if (value == NULL || uuid == NULL)
    return -1;

  *value = g_strdup ("abc");
  return 0;
}

static int
dummy_setting_value_int (const char *uuid, int *value)
{
  if (value == NULL || uuid == NULL)
    return -1;

  *value = 10;
  return 0;
}

Ensure (manage_sql, print_report_clean_filter_handles_null_term)
{
  get_data_t get;
  gchar *term;

  init_manage_settings_funcs (dummy_setting_value, dummy_setting_value_int);

  // Test with NULL term and NULL get->filter
  get.filter = NULL;
  get.ignore_max_rows_per_page = 0;
  term = NULL;
  print_report_clean_filter (&term, &get);
  assert_that (term, is_not_equal_to (NULL));
  g_free (term);

  // Test with NULL term but valid get->filter
  get.filter = "severity>5";
  term = NULL;
  print_report_clean_filter (&term, &get);
  assert_that (term, is_not_equal_to (NULL));
  assert_that (term, contains_string ("severity>5"));
  g_free (term);
}

/* Test suite. */

static void
assert_target_host_rejection (const char *hosts, const char *exclude_hosts,
                              int expected)
{
  int previous_rollbacks = rollbacks;

  assert_that (create_target ("test-target", NULL, hosts, exclude_hosts, NULL,
                              "test-port-list", NULL, 0, 0, NULL, 0, 0, 0, 0,
                              NULL, NULL, NULL, NULL, NULL, NULL, NULL),
               is_equal_to (expected));
  assert_that (rollbacks, is_equal_to (previous_rollbacks + 1));
  assert_that (modify_target ("test-target", NULL, hosts, exclude_hosts, NULL,
                              NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                              NULL, NULL, NULL, NULL, NULL, NULL),
               is_equal_to (expected));
  assert_that (rollbacks, is_equal_to (previous_rollbacks + 2));
}

Ensure (manage_sql, target_host_validation_rolls_back_rejections)
{
  manage_set_max_hosts (2);
  assert_target_host_rejection ("192.0.2.1-192.0.2.3", "", 3);
  assert_target_host_rejection ("invalid-host-!!!", "", 2);
  assert_target_host_rejection ("192.0.2.1", "192.0.2.1", 2);
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, copy_target_rejects_an_oversized_stored_target)
{
  target_t copied_target = 0;

  manage_set_max_hosts (2);
  assert_that (copy_target ("test-target-copy", NULL, "test-target",
                            &copied_target),
               is_equal_to (3));
  assert_that (rollbacks, is_equal_to (1));
  assert_that (copied_target, is_equal_to (0));
  assert_that (sql_writes->len, is_equal_to (0));
}

Ensure (manage_sql, user_host_validation_rejects_malformed_restrictions)
{
  gchar *name = NULL;
  const char *hosts = "invalid-host-!!!";

  gvm_disable_password_policy ();
  manage_set_max_hosts (2);
  assert_that (create_user ("test-user", "Example-password-726!", NULL, hosts,
                            1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0),
               is_equal_to (3));
  assert_that (manage_max_hosts (), is_equal_to (2));
  assert_that (modify_user ("test-user", &name, NULL, NULL, NULL, hosts, 1,
                            NULL, NULL, NULL, NULL, NULL, NULL),
               is_equal_to (6));
  assert_that (rollbacks, is_equal_to (2));
  assert_that (sql_writes->len, is_equal_to (0));
  assert_that (manage_max_hosts (), is_equal_to (2));
  g_free (name);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, manage_sql,
                         bearer_authentication_cannot_request_a_new_session);
  add_test_with_context (suite, manage_sql,
                         target_read_access_does_not_authorize_a_grant);
  add_test_with_context (suite, manage_sql, effective_owner_can_create_a_grant);
  add_test_with_context (suite, manage_sql,
                         access_only_grant_does_not_require_target_ownership);
  add_test_with_context (suite, manage_sql,
                         everything_alone_cannot_authorize_a_grant);
  add_test_with_context (suite, manage_sql,
                         modify_grant_requires_target_ownership);
  add_test_with_context (suite, manage_sql, effective_owner_can_modify_a_grant);
  add_test_with_context (suite, manage_sql,
                         permission_comment_edit_requires_target_ownership);
  add_test_with_context (suite, manage_sql,
                         effective_owner_can_edit_a_permission_comment);
  add_test_with_context (suite, manage_sql,
                         copy_grant_requires_target_ownership);
  add_test_with_context (suite, manage_sql,
                         denied_permission_restore_leaves_the_grant_in_trash);
  add_test_with_context (suite, manage_sql,
                         target_host_validation_rolls_back_rejections);
  add_test_with_context (suite, manage_sql,
                         copy_target_rejects_an_oversized_stored_target);
  add_test_with_context (suite, manage_sql,
                         user_host_validation_rejects_malformed_restrictions);

  add_test_with_context (suite, manage_sql,
                         deletion_request_checks_and_private_busy_codes);
  add_test_with_context (suite, manage_sql,
                         pending_deletion_and_private_hidden_are_distinct);
  add_test_with_context (suite, manage_sql,
                         synchronous_deletion_preserves_trash_and_ultimate_paths);
  add_test_with_context (suite, manage_sql,
                         already_trashed_request_preserves_existing_behavior);

  add_test_with_context (suite, manage_sql,
                         scan_cluster_task_accepts_an_openvas_config);
  add_test_with_context (suite, manage_sql,
                         unsupported_scanners_reject_performance_reports);
  add_test_with_context (suite, manage_sql,
                         scan_cluster_task_modification_keeps_config_compatibility);
  add_test_with_context (suite, manage_sql,
                         scan_cluster_task_compatibility_preserves_lookup_errors);

  add_test_with_context (suite, manage_sql,
                         scan_cluster_scanner_is_provisioned_once);
  add_test_with_context (suite, manage_sql,
                         existing_scan_cluster_scanner_is_preserved);
  add_test_with_context (suite, manage_sql,
                         scan_cluster_scanner_creation_is_rejected);
  add_test_with_context (suite, manage_sql,
                         scan_cluster_scanner_modification_is_rejected);
  add_test_with_context (suite, manage_sql,
                         conversion_to_scan_cluster_scanner_is_rejected);
  add_test_with_context (suite, manage_sql,
                         scan_cluster_scanner_copy_is_rejected);
  add_test_with_context (
    suite, manage_sql, predefined_scanner_deletion_is_rejected_and_rolled_back);
  add_test_with_context (
    suite, manage_sql,
    scan_cluster_scanner_deletion_preserves_permission_check);
  add_test_with_context (
    suite, manage_sql,
    cli_scan_cluster_scanner_deletion_is_rejected_before_setup);

  add_test_with_context (suite, manage_sql, validate_results_port_validates);
  add_test_with_context (suite, manage_sql,
                         ensure_term_has_qod_and_overrides_adds_defaults);
  add_test_with_context (suite, manage_sql,
                         print_report_clean_filter_handles_null_term);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
