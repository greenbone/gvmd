/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_alerts.c"

#include <cgreen/cgreen.h>

static gchar *test_dir, *reports_dir, *export_format, *task_title;
static GPtrArray *local_paths;
static guint attachment_count, script_calls;
static gint script_status;
static guint generated_reports, written_reports;
static gboolean fail_generation, fail_write;
static int credential_result;
static credential_t found_credential;

Describe (manage_alerts);
BeforeEach (manage_alerts)
{
  test_dir = g_dir_make_tmp ("gvmd-vfire-test-XXXXXX", NULL);
  assert_that (test_dir, is_not_null);
  reports_dir = NULL;
  export_format = g_strdup ("%N");
  task_title = g_strdup ("report");
  local_paths = g_ptr_array_new_with_free_func (g_free);
  attachment_count = 1;
  script_calls = 0;
  script_status = 1;
  generated_reports = written_reports = 0;
  fail_generation = fail_write = FALSE;
  credential_result = 0;
  found_credential = 1;
}
AfterEach (manage_alerts)
{
  if (reports_dir && g_file_test (reports_dir, G_FILE_TEST_EXISTS))
    gvm_file_remove_recurse (reports_dir);
  gvm_file_remove_recurse (test_dir);
  g_free (test_dir);
  g_free (reports_dir);
  g_free (export_format);
  g_free (task_title);
  g_ptr_array_free (local_paths, TRUE);
}

Ensure (manage_alerts, tippingpoint_rejects_missing_certificate)
{
  assert_that (send_to_tippingpoint ("report", 6, "user", "secret",
                                     "sms.example", NULL, 0, NULL),
               is_equal_to (-1));
}

Ensure (manage_alerts, tippingpoint_validates_fields)
{
  assert_that (validate_tippingpoint_field ("hostname", "sms.example"),
               is_true);
  assert_that (validate_tippingpoint_field ("hostname", NULL), is_false);
  assert_that (validate_tippingpoint_field ("hostname", ""), is_false);
  assert_that (validate_tippingpoint_field ("hostname", "sms example"),
               is_false);
  assert_that (validate_tippingpoint_field ("hostname", "sms\texample"),
               is_false);
  assert_that (validate_tippingpoint_field ("username", "user\rname"),
               is_false);
  assert_that (validate_tippingpoint_field ("password", "sec\nret"), is_false);
  assert_that (validate_tippingpoint_field ("password", "sec\vret"), is_false);
  assert_that (validate_tippingpoint_field ("password", "sec\fret"), is_false);
}

/* Keep report generation and delivery local to the test process. */
char *
__real_mkdtemp (char *);

char *
__wrap_mkdtemp (char *template)
{
  char *result = __real_mkdtemp (template);
  g_free (reports_dir);
  reports_dir = g_strdup (result);
  return result;
}

char *
__wrap_alert_filter_id (alert_t alert)
{
  return NULL;
}

char *
__wrap_alert_data (alert_t alert, const char *part, const char *name)
{
  if (strcmp (name, "report_formats") == 0)
    return g_strdup (attachment_count == 2 ? "format1,format2" : "format1");
  if (strcmp (name, "vfire_credential") == 0)
    return g_strdup ("test-credential");
  if (strcmp (name, "vfire_base_url") == 0)
    return g_strdup ("https://vfire.example.invalid");
  if (strcmp (name, "vfire_client_id") == 0)
    return g_strdup ("test-client");
  if (strcmp (name, "vfire_call_description") == 0)
    return g_strdup ("");
  return NULL;
}

int
__wrap_find_report_format_with_permission (const char *uuid,
                                           report_format_t *format,
                                           const char *permission)
{
  *format = 1;
  return 0;
}

gchar *
__wrap_manage_report (report_t report, report_t delta, const get_data_t *get,
                      report_format_t format, report_config_t config, int notes,
                      int overrides, gsize *length, gchar **extension,
                      gchar **content_type, gchar **term, gchar **zone,
                      gchar **summary)
{
  generated_reports++;
  if (zone)
    *zone = g_strdup ("UTC");
  if (summary)
    *summary = g_strdup ("test summary");
  if (fail_generation && generated_reports == 2)
    return NULL;
  *length = 3;
  *content_type = g_strdup ("application/xml");
  return g_memdup2 ("a\0b", *length);
}

char *
__wrap_report_format_name (report_format_t format)
{
  return g_strdup ("XML");
}

int
__wrap_setting_value (const char *uuid, char **value)
{
  *value = g_strdup (export_format);
  return 0;
}

char *
__wrap_report_uuid (report_t report)
{
  return g_strdup ("report-id");
}

char *
__wrap_report_creation_time (report_t report)
{
  return g_strdup ("2026-01-01T00:00:00Z");
}

char *
__wrap_report_modification_time (report_t report)
{
  return g_strdup ("2026-01-01T00:00:00Z");
}

int
__wrap_report_task (report_t report, task_t *task)
{
  *task = 1;
  return 0;
}

char *
__wrap_task_name (task_t task)
{
  return g_strdup (task_title);
}

char *
__wrap_report_format_extension (report_format_t format)
{
  return g_strdup ("xml");
}

int
__wrap_find_credential_with_permission (const char *uuid,
                                        credential_t *credential,
                                        const char *permission)
{
  *credential = found_credential;
  return credential_result;
}

gchar *
__wrap_credential_value (credential_t credential, const char *name)
{
  return g_strdup ("user");
}

gchar *
__wrap_credential_encrypted_value (credential_t credential, const char *name)
{
  return g_strdup ("secret");
}

void
__wrap_init_alert_vfire_call_iterator (iterator_t *iterator, alert_t alert)
{
}

int
__wrap_next (iterator_t *iterator)
{
  return 0;
}

void
__wrap_cleanup_iterator (iterator_t *iterator)
{
}

gboolean
__real_g_file_set_contents (const gchar *, const gchar *, gssize, GError **);

gboolean
__wrap_g_file_set_contents (const gchar *filename, const gchar *contents,
                            gssize length, GError **error)
{
  written_reports++;
  if (fail_write && written_reports == 2)
    {
      g_set_error_literal (error, G_FILE_ERROR, G_FILE_ERROR_NOSPC,
                           "simulated write failure");
      return FALSE;
    }
  return __real_g_file_set_contents (filename, contents, length, error);
}

gboolean
__wrap_g_spawn_sync (const gchar *working_directory, gchar **argv, gchar **envp,
                     GSpawnFlags flags, GSpawnChildSetupFunc child_setup,
                     gpointer user_data, gchar **standard_output,
                     gchar **standard_error, gint *wait_status, GError **error)
{
  gchar *xml = NULL;
  assert_that (g_file_get_contents (argv[1], &xml, NULL, NULL), is_true);
  GRegex *regex = g_regex_new ("<src_path>([^<]*)</src_path>"
                               "<dest_filename>([^<]*)</dest_filename>",
                               0, 0, NULL);
  GMatchInfo *match = NULL;
  g_regex_match (regex, xml, 0, &match);
  gchar *base = gvm_export_file_name (export_format, NULL, NULL, NULL, NULL,
                                      NULL, task_title, NULL);
  gchar *expected = g_strconcat (base, ".xml", NULL);
  while (g_match_info_matches (match))
    {
      gchar *path = g_match_info_fetch (match, 1);
      gchar *remote = g_match_info_fetch (match, 2);
      gchar *parent = g_path_get_dirname (path);
      gchar *content = NULL;
      gsize length = 0;
      assert_that (parent, is_equal_to_string (reports_dir));
      assert_that (remote, is_equal_to_string (expected));
      assert_that (g_file_get_contents (path, &content, &length, NULL),
                   is_true);
      assert_that (length, is_equal_to (3));
      assert_that (memcmp (content, "a\0b", 3), is_equal_to (0));
      g_ptr_array_add (local_paths, path);
      g_free (content);
      g_free (parent);
      g_free (remote);
      g_match_info_next (match, NULL);
    }
  g_free (expected);
  g_free (base);
  g_match_info_free (match);
  g_regex_unref (regex);
  g_free (xml);
  script_calls++;
  *standard_error = g_strdup ("simulated delivery failure");
  *wait_status = script_status;
  return TRUE;
}

static void
check_vfire_report_storage (void)
{
  get_data_t get = {0};
  gchar *message = NULL;
  assert_that (trigger_to_vfire (1, 1, 1, EVENT_TASK_RUN_STATUS_CHANGED, NULL,
                                 ALERT_METHOD_VFIRE, 0, &get, 0, 0, &message),
               is_equal_to (script_status ? -5 : 0));
  assert_that (script_calls, is_equal_to (1));
  assert_that (local_paths->len, is_equal_to (attachment_count));
  assert_that (g_file_test (reports_dir, G_FILE_TEST_EXISTS), is_false);
  for (guint index = 0; index < local_paths->len; index++)
    assert_that (
      g_file_test (g_ptr_array_index (local_paths, index), G_FILE_TEST_EXISTS),
      is_false);
  gchar *escaped = g_build_filename (test_dir, "escaped_report.xml", NULL);
  assert_that (g_file_test (escaped, G_FILE_TEST_EXISTS), is_false);
  g_free (escaped);
  g_free (message);
}

static void
check_vfire_early_failure (int expected)
{
  get_data_t get = {0};
  gchar *message = NULL;

  attachment_count = 2;
  assert_that (trigger_to_vfire (1, 1, 1, EVENT_TASK_RUN_STATUS_CHANGED, NULL,
                                 ALERT_METHOD_VFIRE, 0, &get, 0, 0, &message),
               is_equal_to (expected));
  assert_that (generated_reports, is_equal_to (2));
  assert_that (script_calls, is_equal_to (0));
  assert_that (reports_dir, is_not_null);
  assert_that (g_file_test (reports_dir, G_FILE_TEST_EXISTS), is_false);
  g_free (message);
}

Ensure (manage_alerts, vfire_cleans_reports_after_generation_failure)
{
  fail_generation = TRUE;
  check_vfire_early_failure (-1);
}

Ensure (manage_alerts, vfire_cleans_reports_after_write_failure)
{
  fail_write = TRUE;
  check_vfire_early_failure (-1);
}

Ensure (manage_alerts, vfire_cleans_reports_after_credential_lookup_failure)
{
  credential_result = -1;
  check_vfire_early_failure (-1);
}

Ensure (manage_alerts, vfire_cleans_reports_after_missing_credential)
{
  found_credential = 0;
  check_vfire_early_failure (-4);
}

Ensure (manage_alerts, vfire_cleans_reports_after_successful_delivery)
{
  script_status = 0;
  check_vfire_report_storage ();
}

Ensure (manage_alerts, vfire_contains_export_setting_traversal)
{
  g_free (export_format);
  gchar *basename = g_path_get_basename (test_dir);
  export_format = g_strdup_printf ("../%s/escaped_report", basename);
  g_free (basename);
  check_vfire_report_storage ();
}

Ensure (manage_alerts, vfire_contains_task_name_traversal)
{
  g_free (task_title);
  gchar *basename = g_path_get_basename (test_dir);
  task_title = g_strdup_printf ("../%s/escaped_report", basename);
  g_free (basename);
  check_vfire_report_storage ();
}

Ensure (manage_alerts, vfire_keeps_reports_with_identical_export_names_separate)
{
  attachment_count = 2;
  check_vfire_report_storage ();
  if (local_paths->len != 2)
    return;
  assert_that (g_ptr_array_index (local_paths, 0),
               is_not_equal_to_string (g_ptr_array_index (local_paths, 1)));
}

int
main (int argc, char **argv)
{
  TestSuite *suite = create_test_suite ();
  int ret;

  add_test_with_context (suite, manage_alerts,
                         tippingpoint_rejects_missing_certificate);
  add_test_with_context (suite, manage_alerts, tippingpoint_validates_fields);

  add_test_with_context (suite, manage_alerts,
                         vfire_cleans_reports_after_successful_delivery);
  add_test_with_context (suite, manage_alerts,
                         vfire_contains_export_setting_traversal);
  add_test_with_context (suite, manage_alerts,
                         vfire_contains_task_name_traversal);
  add_test_with_context (
    suite, manage_alerts,
    vfire_keeps_reports_with_identical_export_names_separate);

  add_test_with_context (suite, manage_alerts,
                         vfire_cleans_reports_after_generation_failure);
  add_test_with_context (suite, manage_alerts,
                         vfire_cleans_reports_after_write_failure);
  add_test_with_context (suite, manage_alerts,
                         vfire_cleans_reports_after_credential_lookup_failure);
  add_test_with_context (suite, manage_alerts,
                         vfire_cleans_reports_after_missing_credential);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);
  return ret;
}
