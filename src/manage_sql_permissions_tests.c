/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_permissions.c"

#include <cgreen/cgreen.h>

static gboolean owns_resource;
static int ownership_checks;
static const char *checked_type;
static resource_t checked_resource;
static int checked_trash;

Describe (manage_sql_permissions);

BeforeEach (manage_sql_permissions)
{
  owns_resource = FALSE;
  ownership_checks = 0;
  checked_type = NULL;
  checked_resource = 0;
  checked_trash = -1;
}

AfterEach (manage_sql_permissions)
{
}

int
__wrap_acl_user_owns (const char *type, resource_t resource, int trash)
{
  ownership_checks++;
  checked_type = type;
  checked_resource = resource;
  checked_trash = trash;
  return owns_resource;
}

Ensure (manage_sql_permissions, allows_grants_for_effective_owners)
{
  owns_resource = TRUE;
  assert_that (may_grant_resource_permission ("get_targets", "target", 17,
                                             LOCATION_TABLE),
               is_true);
  assert_that (ownership_checks, is_equal_to (1));
  assert_that (checked_type, is_equal_to_string ("target"));
  assert_that (checked_resource, is_equal_to (17));
  assert_that (checked_trash, is_equal_to (0));
}

Ensure (manage_sql_permissions, denies_a_grant_without_effective_ownership)
{
  assert_that (may_grant_resource_permission ("get_targets", "target", 17,
                                             LOCATION_TABLE),
               is_false);
  assert_that (ownership_checks, is_equal_to (1));
}

Ensure (manage_sql_permissions, checks_ownership_of_the_target_in_trash)
{
  owns_resource = TRUE;
  assert_that (may_grant_resource_permission ("get_targets", "target", 17,
                                             LOCATION_TRASH),
               is_true);
  assert_that (ownership_checks, is_equal_to (1));
  assert_that (checked_type, is_equal_to_string ("target"));
  assert_that (checked_resource, is_equal_to (17));
  assert_that (checked_trash, is_equal_to (1));
}

Ensure (manage_sql_permissions, invalid_targets_skip_ownership_check)
{
  assert_that (may_grant_resource_permission ("get_targets", "target", -1,
                                             LOCATION_TABLE),
               is_false);
  assert_that (may_grant_resource_permission ("get_targets", "invalid-type",
                                             17, LOCATION_TABLE),
               is_false);
  assert_that (may_grant_resource_permission ("get_targets", "target", 17, -1),
               is_false);
  assert_that (ownership_checks, is_equal_to (0));
}

Ensure (manage_sql_permissions, command_level_and_super_skip_ownership_check)
{
  assert_that (may_grant_resource_permission ("get_targets", NULL, 0,
                                             LOCATION_TABLE),
               is_true);
  assert_that (may_grant_resource_permission ("Super", "user", 17,
                                             LOCATION_TABLE),
               is_true);
  assert_that (ownership_checks, is_equal_to (0));
}

int
main (int argc, char **argv)
{
  TestSuite *suite = create_test_suite ();
  int ret;

  add_test_with_context (suite, manage_sql_permissions,
                         allows_grants_for_effective_owners);
  add_test_with_context (suite, manage_sql_permissions,
                         denies_a_grant_without_effective_ownership);
  add_test_with_context (suite, manage_sql_permissions,
                         checks_ownership_of_the_target_in_trash);
  add_test_with_context (suite, manage_sql_permissions,
                         invalid_targets_skip_ownership_check);
  add_test_with_context (suite, manage_sql_permissions,
                         command_level_and_super_skip_ownership_check);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);
  return ret;
}
