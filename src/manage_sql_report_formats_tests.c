/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_report_formats.c"

#include <cgreen/cgreen.h>

Describe (manage_sql_report_formats);
BeforeEach (manage_sql_report_formats) {}
AfterEach (manage_sql_report_formats) {}

Ensure (manage_sql_report_formats, save_files_rejects_paths_before_writing)
{
  const char *invalid[] = {
    "/tmp/generate", "../generate", "./generate", "subdir/generate",
    "subdir/../generate", "generate/", "/",
  };

  for (unsigned int index = 0; index < G_N_ELEMENTS (invalid); index++)
    {
      array_t *files = g_ptr_array_new ();
      gchar *dir = NULL;

      g_ptr_array_add (files, "generate\0b3JpZ2luYWw=\0" "1");
      g_ptr_array_add (files, (gpointer) invalid[index]);
      g_ptr_array_add (files, NULL);

      assert_that (save_report_format_files (
                     "01234567-89ab-cdef-0123-456789abcdef", files, &dir),
                   is_equal_to (-1));
      assert_that (dir, is_null);

      g_ptr_array_free (files, TRUE);
    }
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();
  add_test_with_context (suite, manage_sql_report_formats,
                         save_files_rejects_paths_before_writing);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);
  return ret;
}
