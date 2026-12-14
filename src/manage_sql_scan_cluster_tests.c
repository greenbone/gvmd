/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Scan cluster persistence unit tests with mocked SQL responses.
 */
#include "manage_sql_scan_cluster.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

#define INSTANCE_UUID "33333333-3333-4333-8333-333333333333"

Describe (manage_sql_scan_cluster);

static struct
{
  const char *statement;
  int result;
  long long value;
} responses[8];
static guint response_count, response_index;
static gboolean inspect_instance_parameters;
static gvm_scan_cluster_instance_t instance;

BeforeEach (manage_sql_scan_cluster)
{
  response_count = response_index = 0;
  inspect_instance_parameters = FALSE;
  memset (&instance, 0, sizeof (instance));
  instance.instance_id = INSTANCE_UUID;
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
}

AfterEach (manage_sql_scan_cluster)
{
  assert_that (response_index, is_equal_to (response_count));
}

/**
 * @brief Queue one SQL response without reproducing database state.
 */
static void
expect_sql (const char *statement, int result, long long value)
{
  g_assert (response_count < G_N_ELEMENTS (responses));
  responses[response_count].statement = statement;
  responses[response_count].result = result;
  responses[response_count++].value = value;
}

/**
 * @brief Consume the next expected SQL call.
 */
static int
sql_response (const char *statement, long long *value)
{
  assert_that (response_index < response_count, is_true);
  if (response_index >= response_count)
    return -1;

  assert_that (statement,
               contains_string (responses[response_index].statement));
  if (value)
    *value = responses[response_index].value;

  return responses[response_index++].result;
}

int
__wrap_sql_int64_ps (long long *value, const char *statement, ...)
{
  if (inspect_instance_parameters
      && g_str_has_prefix (statement, "INSERT INTO scan_cluster_instances"))
    {
      va_list args;
      va_start (args, statement);
      const sql_param_t *operation = va_arg (args, const sql_param_t *);
      const sql_param_t *id = va_arg (args, const sql_param_t *);
      const sql_param_t *url = va_arg (args, const sql_param_t *);
      const sql_param_t *cert = va_arg (args, const sql_param_t *);
      assert_that (operation->value.resource_value, is_equal_to (42));
      assert_that (id->value.str_value, is_equal_to_string (INSTANCE_UUID));
      assert_that (url->type, is_equal_to (SQL_PARAM_TYPE_NULL));
      assert_that (cert->value.str_value,
                   is_equal_to_string ("scanner's certificate"));
      va_end (args);
    }

  return sql_response (statement, value);
}

int
__wrap_sql_error_ps (const char *statement, ...)
{
  return sql_response (statement, NULL);
}

Ensure (manage_sql_scan_cluster, invalid_input_does_not_access_database)
{
  resource_t operation = 99;

  assert_that (
    scan_cluster_start_create (1, 1, "invalid", INSTANCE_UUID, &operation),
    is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (operation, is_equal_to (0));
  assert_that (scan_cluster_start_store_instance (42, NULL),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED;
  assert_that (scan_cluster_start_store_instance (42, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (scan_cluster_cleanup_finish (42, SCAN_CLUSTER_CLEANUP_PENDING),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
}

Ensure (manage_sql_scan_cluster, lock_failure_prevents_mutation)
{
  expect_sql ("FOR UPDATE", 1, 0);
  assert_that (scan_cluster_start_store_instance (42, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));

  expect_sql ("FOR UPDATE", -1, 0);
  assert_that (scan_cluster_handler_claim (42, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
}

Ensure (manage_sql_scan_cluster, guarded_update_maps_sql_results)
{
  const int sql_results[] = {0, 1, -1};
  const scan_cluster_sql_result_t expected[] = {
    SCAN_CLUSTER_SQL_OK, SCAN_CLUSTER_SQL_CONFLICT, SCAN_CLUSTER_SQL_ERROR};

  for (guint i = 0; i < G_N_ELEMENTS (sql_results); i++)
    {
      expect_sql ("FOR UPDATE", 0, 42);
      expect_sql ("UPDATE scan_cluster_start_operations", sql_results[i], 42);
      assert_that (scan_cluster_start_finish (42,
                                              SCAN_CLUSTER_START_INSTANCE_SETUP,
                                              SCAN_CLUSTER_START_FAILED),
                   is_equal_to (expected[i]));
    }
}

Ensure (manage_sql_scan_cluster, creation_resets_output_on_conflict)
{
  resource_t operation = 99;

  expect_sql ("FROM reports", 0, 1);
  expect_sql ("INSERT INTO scan_cluster_start_operations", 1, 0);
  assert_that (
    scan_cluster_start_create (1, 1, INSTANCE_UUID, INSTANCE_UUID, &operation),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (operation, is_equal_to (0));
}

Ensure (manage_sql_scan_cluster, instance_storage_binds_nullable_metadata)
{
  inspect_instance_parameters = TRUE;
  instance.scanner_server_certificate = "scanner's certificate";
  expect_sql ("FOR UPDATE", 0, 42);
  expect_sql ("INSERT INTO scan_cluster_instances", 0, 79);
  expect_sql ("SET instance=$2", 0, 0);

  assert_that (scan_cluster_start_store_instance (42, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
}

Ensure (manage_sql_scan_cluster, second_write_failure_is_returned_to_caller)
{
  expect_sql ("FOR UPDATE", 0, 42);
  expect_sql ("INSERT INTO scan_cluster_instances", 0, 79);
  expect_sql ("SET instance=$2", -1, 0);

  assert_that (scan_cluster_start_store_instance (42, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (suite, manage_sql_scan_cluster,
                         invalid_input_does_not_access_database);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         lock_failure_prevents_mutation);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         guarded_update_maps_sql_results);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         creation_resets_output_on_conflict);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         instance_storage_binds_nullable_metadata);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         second_write_failure_is_returned_to_caller);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
