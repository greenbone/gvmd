
/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_port_lists.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

Describe (manage_sql_port_lists);

static int sql_int64_ps_result;
static int rollback_count;
static gchar *insert_sql;
static int commit_count;

BeforeEach (manage_sql_port_lists)
{
  current_credentials.uuid = g_strdup ("test-user");
  sql_int64_ps_result = 1;
  rollback_count = 0;
  insert_sql = NULL;
  commit_count = 0;
}

AfterEach (manage_sql_port_lists)
{
  g_clear_pointer (&current_credentials.uuid, g_free);
  g_clear_pointer (&insert_sql, g_free);
}

int
__wrap_acl_user_may (const char *permission)
{
  (void) permission;
  return 1;
}

void
__wrap_sql_begin_immediate ()
{
}

void
__wrap_sql_rollback ()
{
  rollback_count++;
}

gchar *
__wrap_sql_quote (const char *string)
{
  return sql_nquote (string, strlen (string));
}

int
__wrap_acl_user_owns_uuid (const char *type, const char *uuid, int trash)
{
  (void) type;
  (void) uuid;
  (void) trash;
  return 1;
}

int
__wrap_sql_int64 (long long int *result, const char *format, ...)
{
  (void) format;
  *result = 17;
  return 0;
}

void
__wrap_sql (const char *format, ...)
{
  va_list args;

  va_start (args, format);
  g_free (insert_sql);
  insert_sql = g_strdup_vprintf (format, args);
  va_end (args);
}

void
__wrap_sql_commit (void)
{
  commit_count++;
}

Ensure (manage_sql_port_lists, create_preserves_quoted_comment)
{
  assert_that (create_port_range ("port-list", "TCP", "80", "81",
                                  "owner's web ports", NULL), is_equal_to (0));
  assert_that (insert_sql, contains_string ("'owner''s web ports', 0)"));
  assert_that (commit_count, is_equal_to (1));
}

Ensure (manage_sql_port_lists, create_accepts_absent_and_empty_comments)
{
  assert_that (create_port_range ("port-list", "UDP", "53", "53",
                                  NULL, NULL), is_equal_to (0));
  assert_that (insert_sql, contains_string ("'', 0)"));
  assert_that (create_port_range ("port-list", "TCP", "443", "443",
                                  "", NULL), is_equal_to (0));
  assert_that (insert_sql, contains_string ("'', 0)"));
  assert_that (commit_count, is_equal_to (2));
}

int
__wrap_sql_int (const char *sql, ...)
{
  (void) sql;
  return 0;
}

int
__wrap_sql_int64_ps (long long int *ret, const char *sql, ...)
{
  (void) ret;
  (void) sql;
  return sql_int64_ps_result;
}

Ensure (manage_sql_port_lists, delete_port_range_returns_not_found)
{
  assert_that (delete_port_range ("nonexistent-port-range", 0),
               is_equal_to (2));
  assert_that (rollback_count, is_equal_to (1));
}

Ensure (manage_sql_port_lists, delete_port_range_returns_database_error)
{
  sql_int64_ps_result = -1;

  assert_that (delete_port_range ("test-port-range", 0),
               is_equal_to (-1));
  assert_that (rollback_count, is_equal_to (1));
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, manage_sql_port_lists,
                        create_preserves_quoted_comment);
  add_test_with_context (suite, manage_sql_port_lists,
                        create_accepts_absent_and_empty_comments);

  add_test_with_context (suite, manage_sql_port_lists,
                         delete_port_range_returns_not_found);
  add_test_with_context (suite, manage_sql_port_lists,
                         delete_port_range_returns_database_error);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
