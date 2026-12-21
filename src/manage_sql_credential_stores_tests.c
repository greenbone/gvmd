/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_credential_stores.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

Describe (manage_sql_credential_stores);

static gchar *update_sql;

BeforeEach (manage_sql_credential_stores)
{
  update_sql = NULL;
}

AfterEach (manage_sql_credential_stores)
{
  g_clear_pointer (&update_sql, g_free);
}

void
__wrap_sql (const char *format, ...)
{
  va_list args;

  va_start (args, format);
  g_free (update_sql);
  update_sql = g_strdup_vprintf (format, args);
  va_end (args);
}

int
__wrap_sql_int (const char *format, ...)
{
  (void) format;
  return 0;
}

Ensure (manage_sql_credential_stores, reset_selects_named_preference_and_store)
{
  credential_store_set_preference (17, "api_url", NULL, NULL);
  assert_that (update_sql, is_equal_to_string (
    "UPDATE credential_store_preferences SET value = default_value"
    " WHERE credential_store = 17 AND name = 'api_url'"));
}

Ensure (manage_sql_credential_stores, reset_quotes_preference_name)
{
  credential_store_set_preference (23, "provider's_url", NULL, NULL);
  assert_that (update_sql, is_equal_to_string (
    "UPDATE credential_store_preferences SET value = default_value"
    " WHERE credential_store = 23 AND name = 'provider''s_url'"));
}

Ensure (manage_sql_credential_stores, empty_value_is_not_a_reset)
{
  credential_store_set_preference (17, "api_url", "", NULL);
  assert_that (update_sql, is_equal_to_string (
    "UPDATE credential_store_preferences SET value = ''"
    " WHERE credential_store = 17 AND name = 'api_url'"));
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite = create_test_suite ();

  add_test_with_context (suite, manage_sql_credential_stores,
                        reset_selects_named_preference_and_store);
  add_test_with_context (suite, manage_sql_credential_stores,
                        reset_quotes_preference_name);
  add_test_with_context (suite, manage_sql_credential_stores,
                        empty_value_is_not_a_reset);
  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());
  destroy_test_suite (suite);
  return ret;
}
