/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Shared scan file-lock and transaction-lock tests.
 */
#include "manage_scan_locks.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <unistd.h>

#define TASK 42
#define REPORT 84
#define BASENAME "gvm-test-scan.lock"

static scan_lock_context_t context;
static gchar *lock_path;
static GPtrArray *statements;
static int lock_result, lock_calls, last_descriptor, table_lock_result;
static int begins, commits, rollbacks;
static gboolean transaction, fail_close_on_exec;

Describe (manage_scan_locks);
BeforeEach (manage_scan_locks)
{
  memset (&context, 0, sizeof (context));
  int fd = g_file_open_tmp ("gvmd-scan-lock-test-XXXXXX", &lock_path, NULL);
  assert_that (fd >= 0, is_true);
  close (fd);
  statements = g_ptr_array_new_with_free_func (g_free);
  lock_result = lock_calls = begins = commits = rollbacks = 0;
  last_descriptor = -1;
  table_lock_result = 1;
  transaction = fail_close_on_exec = FALSE;
}
AfterEach (manage_scan_locks)
{
  assert_that (transaction, is_false);
  scan_lock_release (&context);
  g_ptr_array_free (statements, TRUE);
  unlink (lock_path);
  g_free (lock_path);
}

int
__wrap_lockfile_lock_nb (lockfile_t *lock, const gchar *basename)
{
  assert_that (transaction, is_false);
  assert_that (basename, is_equal_to_string (BASENAME));
  lock_calls++;
  if (lock_result)
    return lock_result;
  int result = lockfile_lock_path_nb (lock, lock_path);
  if (result == 0)
    last_descriptor = lock->fd;
  return result;
}

/* Match the fcntl symbol selected by the system headers for large-file mode. */
#if defined(__GLIBC__) && defined(__USE_FILE_OFFSET64)
#define REAL_FCNTL __real_fcntl64
#else
#define REAL_FCNTL __real_fcntl
#endif
int
REAL_FCNTL (int, int, ...);
static int
wrap_fcntl (int fd, int command, va_list args)
{
  if (command == F_GETFD)
    return REAL_FCNTL (fd, command);

  /* The real lockfile helpers also use fcntl for record locking. */
  if (command == F_GETLK || command == F_SETLK || command == F_SETLKW)
    return REAL_FCNTL (fd, command, va_arg (args, struct flock *));

  int flags = va_arg (args, int);
  assert_that (command, is_equal_to (F_SETFD));
  if (fail_close_on_exec)
    {
      errno = EIO;
      return -1;
    }
  return REAL_FCNTL (fd, command, flags);
}

/* Linked objects can use either symbol, independently of this file's mode. */
int
__wrap_fcntl (int fd, int command, ...)
{
  va_list args;
  va_start (args, command);
  int result = wrap_fcntl (fd, command, args);
  va_end (args);
  return result;
}

int
__wrap_fcntl64 (int fd, int command, ...)
{
  va_list args;
  va_start (args, command);
  int result = wrap_fcntl (fd, command, args);
  va_end (args);
  return result;
}

void
__wrap_sql_begin_immediate (void)
{
  assert_that (transaction, is_false);
  transaction = TRUE;
  begins++;
}
void
__wrap_sql_commit (void)
{
  assert_that (transaction, is_true);
  transaction = FALSE;
  commits++;
}
void
__wrap_sql_rollback (void)
{
  assert_that (transaction, is_true);
  transaction = FALSE;
  rollbacks++;
}
int
__wrap_sql_table_shared_lock_wait (const char *table, int timeout)
{
  assert_that (transaction, is_true);
  assert_that (table, is_equal_to_string ("reports"));
  assert_that (timeout, is_equal_to (LOCK_TIMEOUT));
  assert_that (statements->len, is_equal_to (0));
  return table_lock_result;
}
void
__wrap_sql (const char *format, ...)
{
  assert_that (transaction, is_true);
  va_list args;
  va_start (args, format);
  gchar *statement = g_strdup_vprintf (format, args);
  va_end (args);
  g_ptr_array_add (statements, statement);
}

Ensure (manage_scan_locks, acquisition_and_release_manage_context_and_descriptor)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  assert_that (context.task, is_equal_to (TASK));
  assert_that (context.report, is_equal_to (REPORT));
  assert_that (context.lock.name, is_non_null);
  int fd = context.lock.fd;
  assert_that (fcntl (fd, F_GETFD) & FD_CLOEXEC, is_equal_to (FD_CLOEXEC));
  scan_lock_release (&context);
  assert_that (context.lock.name, is_null);
  assert_that (context.lock.fd, is_equal_to (-1));
  assert_that (context.task, is_equal_to (0));
  assert_that (context.report, is_equal_to (0));
  assert_that (fcntl (fd, F_GETFD), is_equal_to (-1));
  scan_lock_release (&context);
  scan_lock_release (NULL);
  assert_that (begins, is_equal_to (0));
}
Ensure (manage_scan_locks, repeated_acquisition_preserves_the_original_owner)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  int fd = context.lock.fd;
  assert_that (scan_lock_acquire (&context, TASK + 1, REPORT + 1, BASENAME),
               is_equal_to (SCAN_LOCK_BUSY));
  assert_that (context.lock.fd, is_equal_to (fd));
  assert_that (context.task, is_equal_to (TASK));
  assert_that (context.report, is_equal_to (REPORT));
  assert_that (lock_calls, is_equal_to (1));
}
Ensure (manage_scan_locks, contention_leaves_the_contender_empty)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  scan_lock_context_t contender = {0};
  assert_that (scan_lock_acquire (&contender, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_BUSY));
  assert_that (contender.lock.name, is_null);
  assert_that (contender.lock.fd, is_equal_to (-1));
  assert_that (contender.task, is_equal_to (0));
  assert_that (contender.report, is_equal_to (0));
}
Ensure (manage_scan_locks, file_lock_failure_leaves_the_context_empty)
{
  lock_result = -1;
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (context.lock.name, is_null);
  assert_that (context.lock.fd, is_equal_to (-1));
  assert_that (context.task, is_equal_to (0));
  assert_that (context.report, is_equal_to (0));
  assert_that (begins, is_equal_to (0));
}
Ensure (manage_scan_locks, close_on_exec_failure_releases_the_file_lock)
{
  fail_close_on_exec = TRUE;
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (context.lock.name, is_null);
  assert_that (context.lock.fd, is_equal_to (-1));
  assert_that (context.task, is_equal_to (0));
  assert_that (context.report, is_equal_to (0));
  assert_that (fcntl (last_descriptor, F_GETFD), is_equal_to (-1));
  fail_close_on_exec = FALSE;
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
}
Ensure (manage_scan_locks, invalid_requests_do_not_acquire_a_file_lock)
{
  assert_that (scan_lock_acquire (NULL, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (scan_lock_acquire (&context, 0, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (scan_lock_acquire (&context, TASK, 0, BASENAME),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (scan_lock_acquire (&context, TASK, REPORT, NULL),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (scan_lock_acquire (&context, TASK, REPORT, ""),
               is_equal_to (SCAN_LOCK_ERROR));
  assert_that (lock_calls, is_equal_to (0));
  assert_that (context.lock.name, is_null);
}
Ensure (manage_scan_locks, transactions_lock_table_then_task_then_report)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  assert_that (scan_lock_begin_transaction (&context), is_true);
  assert_that (transaction, is_true);
  assert_that (begins, is_equal_to (1));
  assert_that (commits, is_equal_to (0));
  assert_that (statements->len, is_equal_to (2));
  assert_that (
    g_ptr_array_index (statements, 0),
    is_equal_to_string ("SELECT id FROM tasks WHERE id=42 FOR UPDATE;"));
  assert_that (
    g_ptr_array_index (statements, 1),
    is_equal_to_string ("SELECT id FROM reports WHERE id=84 FOR UPDATE;"));
  sql_commit ();
  assert_that (context.lock.name, is_non_null);
}
Ensure (manage_scan_locks,
        table_lock_failure_rolls_back_but_preserves_file_ownership)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  for (int result = -1; result <= 0; result++)
    {
      table_lock_result = result;
      assert_that (scan_lock_begin_transaction (&context), is_false);
      assert_that (transaction, is_false);
      assert_that (statements->len, is_equal_to (0));
      assert_that (context.lock.name, is_non_null);
    }
  assert_that (rollbacks, is_equal_to (2));
  assert_that (commits, is_equal_to (0));
}
Ensure (manage_scan_locks, transactions_require_a_held_context)
{
  assert_that (scan_lock_begin_transaction (NULL), is_false);
  assert_that (scan_lock_begin_transaction (&context), is_false);
  assert_that (begins, is_equal_to (0));
}
Ensure (manage_scan_locks, inherited_lock_survives_parent_close)
{
  assert_that (scan_lock_acquire (&context, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  int ready[2], finish[2];
  assert_that (pipe (ready), is_equal_to (0));
  assert_that (pipe (finish), is_equal_to (0));
  pid_t child = fork ();
  if (child == 0)
    {
      close (ready[0]);
      close (finish[1]);
      char byte = 'x';
      if (write (ready[1], &byte, 1) != 1 || read (finish[0], &byte, 1) != 1)
        _exit (1);
      scan_lock_release (&context);
      _exit (0);
    }
  assert_that (child > 0, is_true);
  if (child < 0)
    {
      close (ready[0]);
      close (ready[1]);
      close (finish[0]);
      close (finish[1]);
      return;
    }
  close (ready[1]);
  close (finish[0]);
  char byte;
  assert_that (read (ready[0], &byte, 1), is_equal_to (1));
  scan_lock_release (&context);
  scan_lock_context_t contender = {0};
  assert_that (scan_lock_acquire (&contender, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_BUSY));
  assert_that (write (finish[1], "x", 1), is_equal_to (1));
  int status;
  assert_that (waitpid (child, &status, 0), is_equal_to (child));
  assert_that (WIFEXITED (status) && WEXITSTATUS (status) == 0, is_true);
  assert_that (scan_lock_acquire (&contender, TASK, REPORT, BASENAME),
               is_equal_to (SCAN_LOCK_ACQUIRED));
  scan_lock_release (&contender);
  close (ready[0]);
  close (finish[1]);
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
#define ADD(name) add_test_with_context (suite, manage_scan_locks, name)
  ADD (acquisition_and_release_manage_context_and_descriptor);
  ADD (repeated_acquisition_preserves_the_original_owner);
  ADD (contention_leaves_the_contender_empty);
  ADD (file_lock_failure_leaves_the_context_empty);
  ADD (close_on_exec_failure_releases_the_file_lock);
  ADD (invalid_requests_do_not_acquire_a_file_lock);
  ADD (transactions_lock_table_then_task_then_report);
  ADD (table_lock_failure_rolls_back_but_preserves_file_ownership);
  ADD (transactions_require_a_held_context);
  ADD (inherited_lock_survives_parent_close);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
