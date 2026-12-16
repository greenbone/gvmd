/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/* Native PostgreSQL accessor tests. Run only against an isolated test server.
 */
#include "ipc.h"
#include "manage_sql.h"
#include "manage_sql_scan_cluster.c"

#include <cgreen/cgreen.h>

#define OP_UUID "11111111-1111-4111-8111-111111111111"
#define KEY_UUID "22222222-2222-4222-8222-222222222222"
#define INSTANCE_UUID "33333333-3333-4333-8333-333333333333"
#define OTHER_UUID "44444444-4444-4444-8444-444444444444"
static resource_t operation;
static gvm_scan_cluster_instance_t instance;

Describe (manage_sql_scan_cluster);

/* The scratch database does not share the daemon's connection semaphore. */
int
__wrap_semaphore_op (semaphore_index_t index, short int value, time_t timeout)
{
  (void) index;
  (void) value;
  (void) timeout;
  return 0;
}

BeforeEach (manage_sql_scan_cluster)
{
  db_conn_info_t database = {
    .name = "postgres",
    .host = (gchar *) g_getenv ("GVMD_TEST_POSTGRES_SOCKET"),
    .port = (gchar *) g_getenv ("GVMD_TEST_POSTGRES_PORT")};
  assert_that (sql_open (&database), is_equal_to (0));
  sql ("DROP SCHEMA IF EXISTS cluster_test CASCADE;");
  sql ("CREATE SCHEMA cluster_test;");
  sql ("SET search_path TO cluster_test;");
  sql ("CREATE TABLE tasks (id SERIAL PRIMARY KEY, run_status integer);");
  sql ("CREATE TABLE reports (id SERIAL PRIMARY KEY, task integer REFERENCES "
       "tasks(id),"
       " scan_run_status integer, processing_required integer DEFAULT 0,"
       " end_time text);");
  sql (
    "CREATE TABLE scan_queue (report integer UNIQUE,queued_time_secs integer,"
    " queued_time_nano integer,handler_pid integer);");
  create_scan_cluster_tables ();
  create_scan_cluster_indexes ();
  sql ("INSERT INTO tasks VALUES (1,%d);", TASK_STATUS_REQUESTED);
  sql ("INSERT INTO reports(id,task,scan_run_status) VALUES (1,1,%d);",
       TASK_STATUS_REQUESTED);
  sql_begin_immediate ();
  sql ("SELECT id FROM tasks WHERE id=1 FOR UPDATE;");
  sql ("SELECT id FROM reports WHERE id=1 FOR UPDATE;");
  operation = 0;
  memset (&instance, 0, sizeof (instance));
  instance.instance_id = INSTANCE_UUID;
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
}
AfterEach (manage_sql_scan_cluster)
{
  sql_rollback ();
  sql_close ();
}

static void
create_operation (void)
{
  assert_that (scan_cluster_start_create (1, 1, OP_UUID, KEY_UUID, &operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (operation > 0, is_true);
}

static void
create_ready_assignment (void)
{
  create_operation ();
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING;
  instance.base_url = "https://scanner.test/gateway///";
  instance.scanner_server_certificate = "server's leaf metadata";
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
}

Ensure (manage_sql_scan_cluster,
        schema_and_create_preserve_existing_records_and_uniqueness)
{
  create_operation ();
  create_scan_cluster_tables ();
  create_scan_cluster_indexes ();
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations;"),
               is_equal_to (1));
  assert_that (
    sql_int ("SELECT count(*) FROM pg_indexes WHERE schemaname='cluster_test' "
             "AND indexname='scan_cluster_start_handling';"),
    is_equal_to (1));
  assert_that (
    sql_int ("SELECT start_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_START_INSTANCE_SETUP));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
  resource_t duplicate = 99;
  assert_that (
    scan_cluster_start_create (1, 1, OTHER_UUID, OTHER_UUID, &duplicate),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (duplicate, is_equal_to (0));
  assert_that (
    scan_cluster_start_create (1, 99, OTHER_UUID, OTHER_UUID, &duplicate),
    is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));
  assert_that (
    scan_cluster_start_create (2, 1, OTHER_UUID, OTHER_UUID, &duplicate),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (
    scan_cluster_start_create (1, 1, "invalid", KEY_UUID, &duplicate),
    is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  sql ("INSERT INTO reports(id,task,scan_run_status) VALUES(2,1,%d);",
       TASK_STATUS_REQUESTED);
  assert_that (
    scan_cluster_start_create (1, 2, OTHER_UUID, KEY_UUID, &duplicate),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations;"),
               is_equal_to (1));
}

Ensure (manage_sql_scan_cluster, assignments_are_owned_immutable_and_validated)
{
  create_operation ();
  gvm_scan_cluster_instance_t *snapshot = NULL;
  assert_that (scan_cluster_instance_for_report (1, &snapshot),
               is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED;
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (scan_cluster_instance_for_report (1, &snapshot),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (snapshot->instance_id, is_equal_to_string (INSTANCE_UUID));
  assert_that (snapshot->base_url, is_null);
  assert_that (snapshot->state,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;
  instance.base_url = "http://scanner.test";
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  instance.base_url = "https://scanner.test/gateway///";
  instance.instance_id = OTHER_UUID;
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  instance.instance_id = INSTANCE_UUID;
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_STOP_REQUESTED);
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_REQUESTED);
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (snapshot->base_url,
               is_null); /* Earlier snapshot does not change. */
  gvm_scan_cluster_instance_free (snapshot);
  assert_that (scan_cluster_instance_for_report (1, &snapshot),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (snapshot->base_url,
               is_equal_to_string ("https://scanner.test/gateway"));
  gvm_scan_cluster_instance_free (snapshot);
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_INSTANCE_SETUP,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
}

Ensure (manage_sql_scan_cluster,
        handover_claim_and_yield_guard_queue_and_lifecycle)
{
  create_ready_assignment ();
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_handler_yield (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  sql ("INSERT INTO scan_queue VALUES (1,1,0,1234);");
  assert_that (scan_cluster_handler_yield (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_WAITING));
  assert_that (sql_int ("SELECT handler_pid FROM scan_queue;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT queued_time_secs>1 FROM scan_queue;"),
               is_equal_to (1));
  assert_that (scan_cluster_handler_claim (operation, 2, 1),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (scan_cluster_handler_claim (operation, 1, 2),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (scan_cluster_handler_claim (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_handler_claim (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_DELETE_REQUESTED);
  assert_that (scan_cluster_handler_yield (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
  assert_that (scan_cluster_handler_unclaim (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_handler_claim (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  scan_cluster_operation_t snapshot;
  assert_that (scan_cluster_operation_for_report (1, &snapshot),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (snapshot.id, is_equal_to (operation));
  assert_that (snapshot.report, is_equal_to (1));
  assert_that (snapshot.instance_id, is_equal_to_string (INSTANCE_UUID));
  assert_that (snapshot.start_state,
               is_equal_to (SCAN_CLUSTER_START_HANDED_OVER));
  assert_that (snapshot.handler_state,
               is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
  assert_that (snapshot.cleanup_state, is_equal_to (-1));
  assert_that (scan_cluster_operation_for_report (999, &snapshot),
               is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));
  assert_that (snapshot.id, is_equal_to (0));
}

Ensure (manage_sql_scan_cluster,
        cleanup_and_detachment_preserve_pending_work_then_retire)
{
  create_ready_assignment ();
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_DONE);
  sql ("UPDATE reports SET scan_run_status=%d;", TASK_STATUS_DONE);
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_HANDED_OVER),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (scan_cluster_cleanup_require (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_begin (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_begin (operation),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (scan_cluster_detach_report (1),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations "
                        "WHERE report IS NULL;"),
               is_equal_to (1));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (1));
  iterator_t iterator;
  init_scan_cluster_abandoned_iterator (&iterator);
  assert_that (next (&iterator), is_true);
  assert_that (scan_cluster_operation_iterator_id (&iterator),
               is_equal_to (operation));
  assert_that (scan_cluster_operation_iterator_uuid (&iterator),
               is_equal_to_string (OP_UUID));
  assert_that (scan_cluster_operation_iterator_report (&iterator),
               is_equal_to (0));
  assert_that (scan_cluster_operation_iterator_task (&iterator),
               is_equal_to (0));
  cleanup_iterator (&iterator);
  assert_that (
    scan_cluster_cleanup_finish (operation, SCAN_CLUSTER_CLEANUP_FAILED),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_require (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (sql_int ("SELECT cleanup_state FROM scan_cluster_instances;"),
               is_equal_to (SCAN_CLUSTER_CLEANUP_FAILED));
  assert_that (scan_cluster_cleanup_begin (operation),
               is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_HANDED_OVER),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT scan_run_status FROM reports WHERE id=1;"),
               is_equal_to (TASK_STATUS_DONE));
}

Ensure (manage_sql_scan_cluster,
        finished_records_retire_only_after_report_detachment)
{
  create_ready_assignment ();
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_FAILED),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_require (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_begin (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (
    scan_cluster_cleanup_finish (operation, SCAN_CLUSTER_CLEANUP_ACCEPTED),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_FAILED),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  sql ("UPDATE reports SET processing_required=1;");
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_FAILED),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations;"),
               is_equal_to (1));
  assert_that (scan_cluster_detach_report (1),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (0));
  assert_that (scan_cluster_detach_report (1),
               is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));
}

Ensure (manage_sql_scan_cluster,
        ended_report_keeps_its_identity_through_finalization)
{
  create_ready_assignment ();
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_RUNNING);
  sql ("UPDATE reports SET scan_run_status=%d,end_time='2026-12-16T12:00:00Z';",
       TASK_STATUS_RUNNING);
  assert_that (task_running_report (1), is_equal_to (0));
  report_t latest;
  assert_that (task_last_report_any_status (1, &latest), is_equal_to (0));
  assert_that (latest, is_equal_to (1));

  assert_that (scan_cluster_cleanup_require (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_cleanup_begin (operation),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (
    scan_cluster_cleanup_finish (operation, SCAN_CLUSTER_CLEANUP_ACCEPTED),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  /* An end timestamp alone does not permit finishing handler ownership. */
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_HANDED_OVER),
    is_equal_to (SCAN_CLUSTER_SQL_CONFLICT));
  sql ("UPDATE tasks SET run_status=%d;", TASK_STATUS_DONE);
  sql ("UPDATE reports SET scan_run_status=%d;", TASK_STATUS_DONE);
  assert_that (
    scan_cluster_handler_finish (operation, SCAN_CLUSTER_START_HANDED_OVER),
    is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_FINISHED));
}

Ensure (manage_sql_scan_cluster, invalid_state_values_are_rejected_by_accessors)
{
  create_operation ();
  const int invalid[] = {-1, 0, 99};
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      instance.state = (gvm_scan_cluster_instance_state_t) invalid[i];
      assert_that (scan_cluster_start_store_instance (operation, &instance),
                   is_equal_to (SCAN_CLUSTER_SQL_ERROR));
      instance.base_url = "https://scanner.test";
      assert_that (scan_cluster_start_mark_ready (operation, &instance),
                   is_equal_to (SCAN_CLUSTER_SQL_ERROR));
    }
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (0));
  assert_that (scan_cluster_start_finish (operation,
                                          (scan_cluster_start_state_t) 99,
                                          SCAN_CLUSTER_START_FAILED),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_INSTANCE_SETUP,
                                          (scan_cluster_start_state_t) 99),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (
    scan_cluster_handler_finish (operation, (scan_cluster_start_state_t) 99),
    is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (
    scan_cluster_cleanup_finish (operation, (scan_cluster_cleanup_state_t) 99),
    is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  assert_that (
    sql_int ("SELECT start_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_START_INSTANCE_SETUP));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
}

Ensure (manage_sql_scan_cluster,
        foreign_keys_constraints_and_caller_rollback_are_preserved)
{
  create_operation ();
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  sql ("DELETE FROM reports WHERE id=1;");
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations "
                        "WHERE report IS NULL;"),
               is_equal_to (1));
  sql ("SAVEPOINT referenced_instance;");
  assert_that (sql_error ("DELETE FROM scan_cluster_instances;"),
               is_not_equal_to (0));
  sql ("ROLLBACK TO referenced_instance;");
  sql_rollback ();
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT count(*) FROM reports;"), is_equal_to (1));
  sql_begin_immediate ();
  assert_that (scan_cluster_start_finish (9999,
                                          SCAN_CLUSTER_START_INSTANCE_SETUP,
                                          SCAN_CLUSTER_START_FAILED),
               is_equal_to (SCAN_CLUSTER_SQL_NOT_FOUND));
  sql ("SAVEPOINT sql_failure;");
  sql ("DROP TABLE scan_cluster_start_operations;");
  assert_that (scan_cluster_start_finish (9999,
                                          SCAN_CLUSTER_START_INSTANCE_SETUP,
                                          SCAN_CLUSTER_START_FAILED),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  sql ("ROLLBACK TO sql_failure;");
}

/**
 * @brief Make the second write fail without hiding the caller's rollback.
 */
static void
reject_operation_updates (void)
{
  sql ("CREATE TRIGGER reject_update BEFORE UPDATE ON "
       "scan_cluster_start_operations FOR EACH ROW EXECUTE PROCEDURE "
       "pg_temp.reject_cluster_update();");
}

Ensure (manage_sql_scan_cluster, partial_mutations_are_rolled_back_by_caller)
{
  create_operation ();
  sql ("CREATE FUNCTION pg_temp.reject_cluster_update() RETURNS trigger "
       "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected update failure';"
       " END $$;");
  sql ("SAVEPOINT partial_write;");
  reject_operation_updates ();
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  sql ("ROLLBACK TO partial_write;");
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances;"),
               is_equal_to (0));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_start_operations "
                        "WHERE instance IS NULL;"),
               is_equal_to (1));
  assert_that (scan_cluster_start_store_instance (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  instance.state = GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;
  instance.base_url = "https://scanner.test";
  sql ("SAVEPOINT readiness;");
  reject_operation_updates ();
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  sql ("ROLLBACK TO readiness;");
  assert_that (sql_int ("SELECT instance_state FROM scan_cluster_instances;"),
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED));
  assert_that (sql_int ("SELECT count(*) FROM scan_cluster_instances "
                        "WHERE base_url IS NULL;"),
               is_equal_to (1));
  assert_that (scan_cluster_start_mark_ready (operation, &instance),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  assert_that (scan_cluster_start_finish (operation,
                                          SCAN_CLUSTER_START_SCAN_START,
                                          SCAN_CLUSTER_START_HANDED_OVER),
               is_equal_to (SCAN_CLUSTER_SQL_OK));
  sql ("INSERT INTO scan_queue VALUES (1,1,0,1234);");
  sql ("SAVEPOINT queue_handover;");
  reject_operation_updates ();
  assert_that (scan_cluster_handler_yield (operation, 1, 1),
               is_equal_to (SCAN_CLUSTER_SQL_ERROR));
  sql ("ROLLBACK TO queue_handover;");
  assert_that (sql_int ("SELECT handler_pid FROM scan_queue;"),
               is_equal_to (1234));
  assert_that (sql_int ("SELECT queued_time_secs FROM scan_queue;"),
               is_equal_to (1));
  assert_that (
    sql_int ("SELECT handler_state FROM scan_cluster_start_operations;"),
    is_equal_to (SCAN_CLUSTER_HANDLER_HANDLING));
}

int
main (void)
{
  const char *socket = g_getenv ("GVMD_TEST_POSTGRES_SOCKET");
  if (!socket)
    {
      g_print ("Set GVMD_TEST_POSTGRES_SOCKET to an isolated PostgreSQL "
               "server.\n");
      return 77;
    }
  TestSuite *suite = create_test_suite ();
  add_test_with_context (suite, manage_sql_scan_cluster,
                         ended_report_keeps_its_identity_through_finalization);
  add_test_with_context (
    suite, manage_sql_scan_cluster,
    schema_and_create_preserve_existing_records_and_uniqueness);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         assignments_are_owned_immutable_and_validated);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         handover_claim_and_yield_guard_queue_and_lifecycle);
  add_test_with_context (
    suite, manage_sql_scan_cluster,
    cleanup_and_detachment_preserve_pending_work_then_retire);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         finished_records_retire_only_after_report_detachment);
  add_test_with_context (
    suite, manage_sql_scan_cluster,
    foreign_keys_constraints_and_caller_rollback_are_preserved);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         invalid_state_values_are_rejected_by_accessors);
  add_test_with_context (suite, manage_sql_scan_cluster,
                         partial_mutations_are_rolled_back_by_caller);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
