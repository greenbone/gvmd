/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_report_configs.c"

#include <cgreen/cgreen.h>

Describe (manage_sql_report_configs);
BeforeEach (manage_sql_report_configs) {}
AfterEach (manage_sql_report_configs) {}

static column_t trash_columns[] = REPORT_CONFIG_ITERATOR_TRASH_COLUMNS;

Ensure (manage_sql_report_configs, columns_build_select_includes_trash_columns)
{
  gchar *select;

  select = columns_build_select (trash_columns);

  assert_that (select, is_not_null);
  assert_that (select, contains_string ("report_configs_trash.owner"));
  assert_that (select, contains_string ("report_format_rowid"));

  g_free (select);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, manage_sql_report_configs,
                         columns_build_select_includes_trash_columns);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
