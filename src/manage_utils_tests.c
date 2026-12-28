/* Copyright (C) 2019-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_utils.c"

#include <cgreen/cgreen.h>
#include <cgreen/mocks.h>

Describe (manage_utils);
BeforeEach (manage_utils)
{
}
AfterEach (manage_utils)
{
}

/* add_months */

Ensure (manage_utils, add_months_0_months)
{
  assert_that (add_months (1572596056, 0), is_equal_to (1572596056));
}

Ensure (manage_utils, add_months_negative_months)
{
  assert_that (add_months (1554163199, -1), is_equal_to (1551484799));
  assert_that (add_months (1556755199, -2), is_equal_to (1551484799));
}

Ensure (manage_utils, add_months_positive_months)
{
  assert_that (add_months (1551484799, 1), is_equal_to (1554163199));
  assert_that (add_months (1551484799, 2), is_equal_to (1556755199));
}

/* icalendar_next_time_from_string */

#define EPOCH_2020JAN1_UTC 1577836800
#define EPOCH_2030JAN1_UTC 1893456000
#define EPOCH_2020JAN1_HAR 1577829600

static time_t
get_next_time (time_t first, time_t now, int period, int offset)
{
  time_t to_next;

  assert (offset > 0);

  to_next = ((now - first) + offset * period - 1);
  to_next -= to_next % period;

  return first + to_next;
}

static time_t
verify_next (time_t next, time_t first, time_t now, int period)
{
  /* There's a gap between getting now and getting next.  This means next
   * could be the first or second occurrence of the period after now. */

  return next == get_next_time (first, now, 2 * 60, 1)
         || next == get_next_time (first, now, 2 * 60, 2);
}

static GPtrArray *
make_str_array (const char **vals, size_t n)
{
  GPtrArray *a = g_ptr_array_new_with_free_func (g_free);
  for (size_t i = 0; i < n; ++i)
    {
      if (vals[i] == NULL)
        g_ptr_array_add (a, NULL);
      else
        g_ptr_array_add (a, g_strdup (vals[i]));
    }
  return a;
}

Ensure (manage_utils, icalendar_next_time_from_string_utc)
{
  time_t next, now;

  /* Start in past. */
  now = time (NULL);
  next = icalendar_next_time_from_string (
    "BEGIN:VCALENDAR\n"
    "VERSION:2.0\n"
    "BEGIN:VEVENT\n"
    "DTSTART:20200101T000000Z\n"
    "RRULE:FREQ=MINUTELY;INTERVAL=2\n"
    "DURATION:PT0S\n"
    "UID:a486116b-8058-4b1e-9fc5-0eeec5948792\n"
    "DTSTAMP:19700101T000000Z\n"
    "END:VEVENT\n"
    "END:VCALENDAR\n",
    now, "UTC", 0);
  assert_that (verify_next (next, EPOCH_2020JAN1_UTC, now, 2 * 60),
               is_equal_to (1));

  /* Start in future. */
  next = icalendar_next_time_from_string (
    "BEGIN:VCALENDAR\n"
    "VERSION:2.0\n"
    "BEGIN:VEVENT\n"
    "DTSTART:20300101T000000Z\n"
    "RRULE:FREQ=MINUTELY;INTERVAL=2\n"
    "DURATION:PT0S\n"
    "UID:a486116b-8058-4b1e-9fc5-0eeec5948792\n"
    "DTSTAMP:19700101T000000Z\n"
    "END:VEVENT\n"
    "END:VCALENDAR\n",
    now, "UTC", 0);
  assert_that (next, is_equal_to (EPOCH_2030JAN1_UTC));
}

Ensure (manage_utils, icalendar_next_time_from_string_tz)
{
  time_t next, now;

  now = time (NULL);

  next = icalendar_next_time_from_string (
    "BEGIN:VCALENDAR\n"
    "VERSION:2.0\n"
    /* Timezone definition. */
    "BEGIN:VTIMEZONE\n"
    "TZID:/freeassociation.sourceforge.net/Africa/Harare\n"
    "X-LIC-LOCATION:Africa/Harare\n"
    "BEGIN:STANDARD\n"
    "TZNAME:CAT\n"
    "DTSTART:19030301T000000\n"
    "TZOFFSETFROM:+021020\n"
    "TZOFFSETTO:+0200\n"
    "END:STANDARD\n"
    "END:VTIMEZONE\n"
    /* Event. */
    "BEGIN:VEVENT\n"
    "DTSTART;TZID=/freeassociation.sourceforge.net/Africa/Harare:\n"
    " 20200101T000000\n"
    "RRULE:FREQ=MINUTELY;INTERVAL=2\n"
    "DURATION:PT0S\n"
    "UID:a486116b-8058-4b1e-9fc5-0eeec5948792\n"
    "DTSTAMP:19700101T000000Z\n"
    "END:VEVENT\n"
    "END:VCALENDAR\n",
    now, "Africa/Harare", 0);

  assert_that (verify_next (next, EPOCH_2020JAN1_HAR, now, 2 * 60),
               is_equal_to (1));
}

Ensure (manage_utils, icalendar_is_window_active_returns_true_when_active)
{
  time_t now = 1577838600; /* 2020-01-01T00:30:00Z */

  const char *ical_string =
      "BEGIN:VCALENDAR\n"
      "PRODID:-//Greenbone.net//NONSGML Greenbone Security Assistant\n"
      "VERSION:2.0\n"
      "BEGIN:VEVENT\n"
      "UID:4fc7a885-423f-4d10-9bfc-118581a9dee5\n"
      "DTSTART:20200101T000000\n"
      "DURATION:PT1H\n"
      "RRULE:FREQ=DAILY\n"
      "SUMMARY:Maintenance Window\n"
      "END:VEVENT\n"
      "END:VCALENDAR\n";

   assert_that (icalendar_is_window_active (ical_string, now, "UTC"), is_true);
}

Ensure (manage_utils, icalendar_is_window_active_returns_false_when_inactive)
{
  time_t now = 1577838600; /* 2020-01-01T00:30:00Z */

  const char *ical_string =
      "BEGIN:VCALENDAR\n"
      "PRODID:-//Greenbone.net//NONSGML Greenbone Security Assistant\n"
      "VERSION:2.0\n"
      "BEGIN:VEVENT\n"
      "UID:4fc7a885-423f-4d10-9bfc-118581a9dee5\n"
      "DTSTART:20200101T020000\n"
      "DURATION:PT1H\n"
      "RRULE:FREQ=DAILY\n"
      "SUMMARY:Maintenance Window\n"
      "END:VEVENT\n"
      "END:VCALENDAR\n";

   assert_that (icalendar_is_window_active (ical_string, now, "UTC"), is_false);
}

Ensure (manage_utils, icalendar_open_ended_window_starts_and_stays_active)
{
  const time_t start = 1577836800; /* 2020-01-01T00:00:00Z */
  const char *ical_string =
    "BEGIN:VCALENDAR\n"
    "PRODID:-//Greenbone.net//NONSGML Greenbone Security Assistant\n"
    "VERSION:2.0\n"
    "BEGIN:VEVENT\n"
    "UID:open-ended-window\n"
    "DTSTART:20200101T000000Z\n"
    "END:VEVENT\n"
    "END:VCALENDAR\n";

  assert_that (icalendar_is_window_active (ical_string, start - 1, "UTC"),
               is_false);
  assert_that (icalendar_is_window_active (ical_string, start, "UTC"), is_true);
  assert_that (icalendar_is_window_active (ical_string, start + 86400, "UTC"),
               is_true);
}

Ensure (manage_utils, icalendar_explicit_zero_duration_window_is_open_ended)
{
  const time_t after_start = 1577836801; /* 2020-01-01T00:00:01Z */
  const char *ical_string =
    "BEGIN:VEVENT\n"
    "UID:zero-duration-window\n"
    "DTSTART:20200101T000000Z\n"
    "DURATION:PT0S\n"
    "END:VEVENT\n";

  assert_that (icalendar_is_window_active (ical_string, after_start, "UTC"),
               is_true);
}

Ensure (manage_utils, icalendar_negative_duration_window_is_inactive)
{
  const time_t after_start = 1577836801; /* 2020-01-01T00:00:01Z */
  const char *ical_string =
    "BEGIN:VEVENT\n"
    "UID:negative-duration-window\n"
    "DTSTART:20200101T000000Z\n"
    "DTEND:20191231T230000Z\n"
    "END:VEVENT\n";

  assert_that (icalendar_is_window_active (ical_string, after_start, "UTC"),
               is_false);
}

Ensure (manage_utils, icalendar_open_ended_daily_window_stays_active)
{
  const time_t start = 1577836800; /* 2020-01-01T00:00:00Z */
  const char *ical_string =
    "BEGIN:VEVENT\n"
    "UID:open-ended-daily-window\n"
    "DTSTART:20200101T000000Z\n"
    "RRULE:FREQ=DAILY\n"
    "END:VEVENT\n";

  assert_that (icalendar_is_window_active (ical_string, start - 1, "UTC"),
               is_false);
  assert_that (icalendar_is_window_active (ical_string, start, "UTC"), is_true);
  assert_that (icalendar_is_window_active (ical_string, start + 86401, "UTC"),
               is_true);
}

Ensure (manage_utils, icalendar_window_with_end_time_ends_at_boundary)
{
  const time_t end = 1577840400; /* 2020-01-01T01:00:00Z */
  const char *ical_string =
    "BEGIN:VEVENT\n"
    "UID:window-with-end-time\n"
    "DTSTART:20200101T000000Z\n"
    "DTEND:20200101T010000Z\n"
    "END:VEVENT\n";

  assert_that (icalendar_is_window_active (ical_string, end - 1, "UTC"),
               is_true);
  assert_that (icalendar_is_window_active (ical_string, end, "UTC"), is_false);
}

/* clean_hosts tests */

Ensure (manage_utils, clean_hosts_simple_host)
{
  gchar *clean_str;

  clean_str = clean_hosts ("192.168.1.1", NULL);
  assert_that (clean_str, is_equal_to_string ("192.168.1.1"));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_removes_duplicates)
{
  gchar *clean_str;
  int max = 5;

  clean_str = clean_hosts ("host1, host2, host1, host3", &max);
  assert_that (clean_str, is_equal_to_string ("host1, host2, host3"));
  assert_that (max, is_equal_to (4));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_converts_newlines_to_commas)
{
  gchar *clean_str;

  clean_str = clean_hosts ("host1\nhost2\nhost3", NULL);
  assert_that (clean_str, is_equal_to_string ("host1, host2, host3"));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_handles_whitespace)
{
  gchar *clean_str;

  clean_str = clean_hosts ("  host1  ,   host2  ,  host3  ", NULL);
  assert_that (clean_str, is_equal_to_string ("host1, host2, host3"));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_empty_string)
{
  gchar *clean_str;

  clean_str = clean_hosts ("", NULL);
  assert_that (clean_str, is_equal_to_string (""));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_single_host)
{
  gchar *clean_str;

  clean_str = clean_hosts ("example.com", NULL);
  assert_that (clean_str, is_equal_to_string ("example.com"));
  g_free (clean_str);
}

Ensure (manage_utils, clean_hosts_all_duplicates)
{
  gchar *clean_str;
  int max = 3;

  clean_str = clean_hosts ("host, host, host", &max);
  assert_that (clean_str, is_equal_to_string ("host"));
  assert_that (max, is_equal_to (1));
  g_free (clean_str);
}

/* Hosts test */

Ensure (manage_utils, clean_hosts_string_zeroes)
{
  gchar *clean_str;

  // Simple IP address
  clean_str = clean_hosts_string ("000.001.002.003");
  assert_that (clean_str, is_equal_to_string ("0.1.2.3"));
  g_free (clean_str);

  // Long form range
  clean_str = clean_hosts_string ("000.001.002.003-000.001.010.100");
  assert_that (clean_str, is_equal_to_string ("0.1.2.3-0.1.10.100"));
  g_free (clean_str);

  // Short form range
  clean_str = clean_hosts_string ("000.001.002.003-004");
  assert_that (clean_str, is_equal_to_string ("0.1.2.3-4"));
  g_free (clean_str);

  // CIDR notation range
  clean_str = clean_hosts_string ("000.001.002.003/004");
  assert_that (clean_str, is_equal_to_string ("0.1.2.3/4"));
  g_free (clean_str);

  // Hostname with multiple zeroes (should stay the same)
  clean_str = clean_hosts_string ("server001.example.com");
  assert_that (clean_str, is_equal_to_string ("server001.example.com"));
  g_free (clean_str);

  // List of addresses and ranges
  clean_str = clean_hosts_string ("000.001.002.003,  040.050.060.070-80,"
                                  " 123.012.001.001-123.012.001.010");
  assert_that (clean_str, is_equal_to_string ("0.1.2.3, 40.50.60.70-80,"
                                              " 123.12.1.1-123.12.1.10"));
  g_free (clean_str);
}

/* manage_count_hosts_max */

Ensure (manage_utils, manage_count_hosts_max_normalizes_before_excluding)
{
  size_t count = 42;

  assert_that (
    manage_count_hosts_max ("192.0.2.001,192.0.2.2", "192.0.2.1", 2, &count),
    is_equal_to (MANAGE_HOST_COUNT_OK));
  assert_that (count, is_equal_to (1));
}

Ensure (manage_utils, manage_count_hosts_max_accepts_zero_remaining_hosts)
{
  size_t count = 42;

  assert_that (manage_count_hosts_max ("192.0.2.1", "192.0.2.1", 2, &count),
               is_equal_to (MANAGE_HOST_COUNT_OK));
  assert_that (count, is_equal_to (0));
}

Ensure (manage_utils, manage_count_hosts_max_invalid_include)
{
  size_t count = 42;

  assert_that (manage_count_hosts_max ("invalid-host-!!!", NULL, 2, &count),
               is_equal_to (MANAGE_HOST_COUNT_INVALID));
  assert_that (count, is_equal_to (42));
}

Ensure (manage_utils, manage_count_hosts_max_invalid_exclude)
{
  size_t count = 42;

  assert_that (
    manage_count_hosts_max ("192.0.2.1", "invalid-host-!!!", 2, &count),
    is_equal_to (MANAGE_HOST_COUNT_INVALID));
  assert_that (count, is_equal_to (42));
}

Ensure (manage_utils, manage_count_hosts_max_reports_include_limit)
{
  size_t count = 42;

  assert_that (
    manage_count_hosts_max ("192.0.2.1-192.0.2.3", "192.0.2.3", 2, &count),
    is_equal_to (MANAGE_HOST_COUNT_LIMIT_EXCEEDED));
  assert_that (count, is_equal_to (42));
}

Ensure (manage_utils, manage_count_hosts_max_reports_exclude_limit)
{
  size_t count = 42;

  assert_that (
    manage_count_hosts_max ("192.0.2.1", "192.0.2.2-192.0.2.4", 2, &count),
    is_equal_to (MANAGE_HOST_COUNT_LIMIT_EXCEEDED));
  assert_that (count, is_equal_to (42));
}

Ensure (manage_utils, manage_count_hosts_max_accepts_zero_as_unlimited)
{
  size_t count = 42;

  assert_that (manage_count_hosts_max ("192.168.0.0-192.168.16.0",
                                       "192.168.0.1", 0, &count),
               is_equal_to (MANAGE_HOST_COUNT_OK));
  assert_that (count, is_equal_to (4096));
}

/* concat_error_messages tests */

Ensure (manage_utils, concat_error_messages_null_array_returns_null)
{
  gchar *s = concat_error_messages (NULL, NULL, "Validation failed for : ");
  assert_that (s, is_null);
}

Ensure (manage_utils, concat_error_messages_empty_array_returns_null)
{
  GPtrArray *arr = g_ptr_array_new_with_free_func (g_free);
  gchar *s = concat_error_messages (arr, NULL, "Validation failed for : ");
  assert_that (s, is_null);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_single_item_with_prefix)
{
  const char *vals[] = {"attempts must be >= 0"};
  GPtrArray *arr = make_str_array (vals, 1);

  gchar *s = concat_error_messages (arr, NULL, "Validation failed for : ");
  assert_that (
    s, is_equal_to_string ("Validation failed for : attempts must be >= 0"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_multiple_default_sep_and_prefix)
{
  const char *vals[] = {"period_in_seconds required",
                        "bulk_size must be positive", "cron invalid"};
  GPtrArray *arr = make_str_array (vals, 3);

  gchar *s = concat_error_messages (arr, NULL, "Validation failed for : ");
  assert_that (s, is_equal_to_string (
                    "Validation failed for : period_in_seconds required; "
                    "bulk_size must be positive; cron invalid"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_custom_separator)
{
  const char *vals[] = {"a", "b", "c"};
  GPtrArray *arr = make_str_array (vals, 3);

  gchar *s = concat_error_messages (arr, " | ", "Validation failed for : ");
  assert_that (s, is_equal_to_string ("Validation failed for : a | b | c"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_skips_null_and_empty)
{
  const char *vals[] = {NULL, "", "first", "", "second", NULL};
  GPtrArray *arr = make_str_array (vals, sizeof (vals) / sizeof (vals[0]));

  gchar *s = concat_error_messages (arr, NULL, "Validation failed for : ");
  assert_that (s, is_equal_to_string ("Validation failed for : first; second"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_all_null_or_empty_returns_null)
{
  const char *vals[] = {NULL, "", NULL, ""};
  GPtrArray *arr = make_str_array (vals, sizeof (vals) / sizeof (vals[0]));

  gchar *s = concat_error_messages (arr, NULL, "Validation failed for : ");
  assert_that (s, is_null);

  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_null_prefix_means_no_prefix)
{
  const char *vals[] = {"x", "y"};
  GPtrArray *arr = make_str_array (vals, 2);

  gchar *s = concat_error_messages (arr, NULL, NULL);
  assert_that (s, is_equal_to_string ("x; y"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

Ensure (manage_utils, concat_error_messages_empty_separator)
{
  const char *vals[] = {"aa", "bb", "cc"};
  GPtrArray *arr = make_str_array (vals, 3);

  gchar *s = concat_error_messages (arr, "", "P: ");
  assert_that (s, is_equal_to_string ("P: aabbcc"));

  g_free (s);
  g_ptr_array_free (arr, TRUE);
}

/* combine_excluded_hosts */

Ensure (manage_utils, combine_excluded_hosts_empty_and_populated)
{
  const char *excluded[] = { NULL, "", "192.0.2.1", "192.0.2.1", NULL };
  const char *finished[] = { "192.0.2.2", "192.0.2.2", "192.0.2.2", "", NULL };
  const char *expected[] = { "192.0.2.2", "192.0.2.2", "192.0.2.1,192.0.2.2",
                             "192.0.2.1", "" };
  for (unsigned int i = 0; i < G_N_ELEMENTS (excluded); i++)
    {
      gchar *clean_excluded = clean_hosts_string (excluded[i]);
      gchar *clean_finished = clean_hosts_string (finished[i]);
      gchar *combined = combine_excluded_hosts (clean_excluded, clean_finished);
      assert_that (combined, is_equal_to_string (expected[i]));
      g_free (combined);
      g_free (clean_finished);
      g_free (clean_excluded);
    }
}

/* Test suite. */

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();
  add_test_with_context (suite, manage_utils,
                         combine_excluded_hosts_empty_and_populated);

  add_test_with_context (suite, manage_utils, add_months_0_months);
  add_test_with_context (suite, manage_utils, add_months_negative_months);
  add_test_with_context (suite, manage_utils, add_months_positive_months);

  add_test_with_context (suite, manage_utils,
                         icalendar_next_time_from_string_utc);
  add_test_with_context (suite, manage_utils,
                         icalendar_next_time_from_string_tz);
  add_test_with_context (suite, manage_utils,
                         icalendar_is_window_active_returns_true_when_active);
  add_test_with_context (suite, manage_utils,
                         icalendar_is_window_active_returns_false_when_inactive);
  add_test_with_context (suite, manage_utils,
                         icalendar_open_ended_window_starts_and_stays_active);
  add_test_with_context (suite, manage_utils,
                         icalendar_open_ended_daily_window_stays_active);
  add_test_with_context (suite, manage_utils,
                         icalendar_explicit_zero_duration_window_is_open_ended);
  add_test_with_context (suite, manage_utils,
                         icalendar_negative_duration_window_is_inactive);
  add_test_with_context (suite, manage_utils,
                         icalendar_window_with_end_time_ends_at_boundary);

  add_test_with_context (suite, manage_utils, clean_hosts_string_zeroes);

  add_test_with_context (suite, manage_utils, clean_hosts_simple_host);
  add_test_with_context (suite, manage_utils, clean_hosts_removes_duplicates);
  add_test_with_context (suite, manage_utils, clean_hosts_converts_newlines_to_commas);
  add_test_with_context (suite, manage_utils, clean_hosts_handles_whitespace);
  add_test_with_context (suite, manage_utils, clean_hosts_empty_string);
  add_test_with_context (suite, manage_utils, clean_hosts_single_host);
  add_test_with_context (suite, manage_utils, clean_hosts_all_duplicates);

  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_normalizes_before_excluding);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_accepts_zero_remaining_hosts);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_invalid_include);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_invalid_exclude);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_reports_include_limit);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_reports_exclude_limit);
  add_test_with_context (suite, manage_utils,
                         manage_count_hosts_max_accepts_zero_as_unlimited);

  add_test_with_context (suite, manage_utils,
                         concat_error_messages_null_array_returns_null);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_empty_array_returns_null);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_single_item_with_prefix);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_multiple_default_sep_and_prefix);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_custom_separator);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_skips_null_and_empty);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_all_null_or_empty_returns_null);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_null_prefix_means_no_prefix);
  add_test_with_context (suite, manage_utils,
                         concat_error_messages_empty_separator);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
