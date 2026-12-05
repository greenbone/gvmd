/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "manage_alerts.c"

#include <cgreen/cgreen.h>
#include <setjmp.h>

static jmp_buf child_exit;
static int exit_status, read_count, mode;
static gchar *saved_cwd, *saved_command;
static struct passwd nobody;

Describe (manage_alerts);
BeforeEach (manage_alerts)
{
  exit_status = -1;
  read_count = mode = 0;
  saved_cwd = saved_command = NULL;
}
AfterEach (manage_alerts)
{
  g_free (saved_cwd);
  g_free (saved_command);
}

int
__wrap_gvm_file_is_readable (const char *path)
{
  return 1;
}
char *
__wrap_getcwd (char *buf, size_t size)
{
  return saved_cwd = g_strdup ("/mock");
}
int
__wrap_chdir (const char *path)
{
  return 0;
}
uid_t
__wrap_geteuid (void)
{
  return 0;
}
struct passwd *
__wrap_getpwnam (const char *name)
{
  return &nobody;
}
int
__wrap_chown (const char *path, uid_t uid, gid_t gid)
{
  return 0;
}
pid_t
__wrap_fork (void)
{
  return 0;
}
void
__wrap_init_sentry (void)
{
}
void
__wrap_cleanup_manage_process (gboolean cleanup)
{
}
void
__wrap_setproctitle (const char *format, ...)
{
}
int
__wrap_setgroups (size_t count, const gid_t *groups)
{
  return 0;
}
int
__wrap_setgid (gid_t gid)
{
  return 0;
}
int
__wrap_setuid (uid_t uid)
{
  return 0;
}
int
__wrap_system (const char *command)
{
  saved_command = (gchar *) command;
  return 256;
}
void
__wrap_gvm_close_sentry (void)
{
}
void
__wrap_exit (int status)
{
  exit_status = status;
  longjmp (child_exit, 1);
}
gboolean
__wrap_g_file_get_contents (const gchar *path, gchar **contents, gsize *length,
                            GError **error)
{
  read_count++;
  if (contents == NULL)
    __wrap_exit (99);
  assert_that (*error, is_null);
  if (mode == 1)
    {
      *contents = NULL;
      g_set_error_literal (error, G_FILE_ERROR, G_FILE_ERROR_NOENT, "missing");
      return FALSE;
    }
  *contents = g_strdup (mode == 2 ? "" : "script failed");
  return TRUE;
}
gboolean
__wrap_g_file_set_contents (const gchar *path, const gchar *contents,
                            gssize length, GError **error)
{
  assert_that (contents, is_equal_to_string ("Exited with code 1."));
  return TRUE;
}

Ensure (manage_alerts, absent_message_is_not_passed_to_glib)
{
  if (setjmp (child_exit) == 0)
    alert_script_exec ("mock", "", "/report", "/mock", "/error", NULL, NULL);
  assert_that (exit_status, is_equal_to (EXIT_FAILURE));
  assert_that (read_count, is_equal_to (0));
}
Ensure (manage_alerts, missing_error_file_exits_cleanly)
{
  gchar *message = NULL;
  mode = 1;
  if (setjmp (child_exit) == 0)
    alert_script_exec ("mock", "", "/report", "/mock", "/error", NULL,
                       &message);
  assert_that (exit_status, is_equal_to (EXIT_FAILURE));
}
Ensure (manage_alerts, empty_error_file_gets_exit_message)
{
  gchar *message = NULL;
  mode = 2;
  if (setjmp (child_exit) == 0)
    alert_script_exec ("mock", "", "/report", "/mock", "/error", NULL,
                       &message);
  assert_that (exit_status, is_equal_to (2));
}
Ensure (manage_alerts, existing_error_message_is_preserved)
{
  gchar *message = NULL;
  if (setjmp (child_exit) == 0)
    alert_script_exec ("mock", "", "/report", "/mock", "/error", NULL,
                       &message);
  assert_that (exit_status, is_equal_to (2));
}
int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (suite, manage_alerts,
                         absent_message_is_not_passed_to_glib);
  add_test_with_context (suite, manage_alerts,
                         missing_error_file_exits_cleanly);
  add_test_with_context (suite, manage_alerts,
                         empty_error_file_gets_exit_message);
  add_test_with_context (suite, manage_alerts,
                         existing_error_message_is_preserved);
  int result = run_test_suite (suite, create_text_reporter ());
  destroy_test_suite (suite);
  return result;
}
