/* Copyright (C) 2020-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

static gboolean cluster_scanner_exists;
static scanner_type_t stored_scanner_type;
static GPtrArray *scanner_writes;
static int scanner_permission, scanner_begins, scanner_rollbacks;
static gboolean check_read_permissions, lookup_error;
static const char *missing_resource_type;

Describe (manage_sql);
BeforeEach (manage_sql)
{
  cluster_scanner_exists = FALSE;
  stored_scanner_type = SCANNER_TYPE_SCAN_CLUSTER_OPENVASD;
  scanner_writes = g_ptr_array_new_with_free_func (g_free);
  scanner_permission = 1;
  scanner_begins = scanner_rollbacks = 0;
  check_read_permissions = lookup_error = FALSE;
  missing_resource_type = NULL;
  current_credentials.uuid = g_strdup ("test-user");
}
AfterEach (manage_sql)
{
  g_ptr_array_free (scanner_writes, TRUE);
  g_clear_pointer (&current_credentials.uuid, g_free);
}

int
__wrap_acl_user_may (const char *permission)
{
  (void) permission;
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
  scanner_rollbacks++;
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

  if (g_str_has_prefix (statement,
                        "SELECT count(*) FROM scanners WHERE uuid = "))
    result = strstr (statement, SCANNER_UUID_SCAN_CLUSTER_OPENVASD)
               ? cluster_scanner_exists
               : 1;
  else if (g_str_has_prefix (statement,
                             "SELECT COUNT(*) FROM scanners WHERE name = "))
    result = 0;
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
  g_ptr_array_add (scanner_writes, statement);
  if (g_str_has_prefix (statement, "INSERT INTO scanners")
      && strstr (statement, SCANNER_UUID_SCAN_CLUSTER_OPENVASD))
    cluster_scanner_exists = TRUE;
}

char *
__wrap_sql_string (const char *format, ...)
{
  assert_that (format,
               contains_string ("SELECT type FROM scanners WHERE id ="));
  return g_strdup_printf ("%d", stored_scanner_type);
}

int
__wrap_sql_int64 (long long int *resource, const char *format, ...)
{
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
  *resource = 1;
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
  assert_that (scanner_writes->len, is_equal_to (0));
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
  assert_that (scanner_writes->len, is_equal_to (0));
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
  assert_that (scanner_writes->len, is_equal_to (0));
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
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_is_provisioned_once)
{
  assert_that (g_uuid_string_is_valid (SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
               is_equal_to (TRUE));
  assert_that (check_db_scanners (), is_equal_to (0));
  assert_that (check_db_scanners (), is_equal_to (0));
#if ENABLE_SCAN_CLUSTER
  assert_that (scanner_writes->len, is_equal_to (1));
  assert_that (g_ptr_array_index (scanner_writes, 0),
               contains_string ("VALUES ('" SCANNER_UUID_SCAN_CLUSTER_OPENVASD
                                "', NULL, 'Scan Cluster OpenVASD', '', 0, 12,"
                                " NULL, NULL, m_now (), m_now ())"));
#else
  assert_that (scanner_writes->len, is_equal_to (0));
#endif
}

Ensure (manage_sql, existing_scan_cluster_scanner_is_preserved)
{
  cluster_scanner_exists = TRUE;
  assert_that (check_db_scanners (), is_equal_to (0));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_creation_is_rejected)
{
  scanner_t scanner = 0;

  assert_that (create_scanner ("cluster", NULL, "localhost", "3000", "12",
                               &scanner, NULL, NULL, NULL, NULL),
               is_equal_to (CREATE_SCANNER_INVALID_TYPE));
  assert_that (scanner, is_equal_to (0));
  assert_that (scanner_rollbacks, is_equal_to (1));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_modification_is_rejected)
{
  const char *types[] = {NULL, "2", "12"};

  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    assert_that (modify_scanner (SCANNER_UUID_SCAN_CLUSTER_OPENVASD, "changed",
                                 NULL, NULL, NULL, types[i], NULL, NULL, NULL,
                                 NULL),
                 is_equal_to (MODIFY_SCANNER_INVALID_TYPE));
  assert_that (scanner_rollbacks, is_equal_to (3));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, conversion_to_scan_cluster_scanner_is_rejected)
{
  stored_scanner_type = SCANNER_TYPE_OPENVAS;
  assert_that (modify_scanner (SCANNER_UUID_DEFAULT, NULL, NULL, NULL, NULL,
                               "12", NULL, NULL, NULL, NULL),
               is_equal_to (MODIFY_SCANNER_INVALID_TYPE));
  assert_that (scanner_rollbacks, is_equal_to (1));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_copy_is_rejected)
{
  scanner_t scanner = 0;

  assert_that (
    copy_scanner ("copy", NULL, SCANNER_UUID_SCAN_CLUSTER_OPENVASD, &scanner),
    is_equal_to (96));
  assert_that (scanner, is_equal_to (0));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, predefined_scanner_deletion_is_rejected_and_rolled_back)
{
  const char *uuids[] = {SCANNER_UUID_SCAN_CLUSTER_OPENVASD, SCANNER_UUID_CVE,
                         SCANNER_UUID_DEFAULT};

  for (size_t i = 0; i < G_N_ELEMENTS (uuids); i++)
    for (int ultimate = 0; ultimate <= 1; ultimate++)
      assert_that (delete_scanner (uuids[i], ultimate), is_equal_to (3));
  assert_that (scanner_begins, is_equal_to (6));
  assert_that (scanner_rollbacks, is_equal_to (6));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, scan_cluster_scanner_deletion_preserves_permission_check)
{
  scanner_permission = 0;
  assert_that (delete_scanner (SCANNER_UUID_SCAN_CLUSTER_OPENVASD, 1),
               is_equal_to (99));
  assert_that (scanner_rollbacks, is_equal_to (1));
  assert_that (scanner_writes->len, is_equal_to (0));
}

Ensure (manage_sql, cli_scan_cluster_scanner_deletion_is_rejected_before_setup)
{
  assert_that (
    manage_delete_scanner (NULL, NULL, SCANNER_UUID_SCAN_CLUSTER_OPENVASD),
    is_equal_to (3));
  assert_that (scanner_begins, is_equal_to (0));
  assert_that (scanner_writes->len, is_equal_to (0));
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

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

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
