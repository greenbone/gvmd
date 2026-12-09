/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_alerts.c"

#include <cgreen/cgreen.h>

Describe (manage_alerts);
BeforeEach (manage_alerts)
{
}
AfterEach (manage_alerts)
{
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

int
main (int argc, char **argv)
{
  TestSuite *suite = create_test_suite ();
  int ret;

  add_test_with_context (suite, manage_alerts,
                         tippingpoint_rejects_missing_certificate);
  add_test_with_context (suite, manage_alerts,
                         tippingpoint_validates_fields);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);
  return ret;
}
