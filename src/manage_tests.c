/* Copyright (C) 2019-2022 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage.c"

#include <cgreen/cgreen.h>

Describe (manage);
BeforeEach (manage)
{
}
AfterEach (manage)
{
}

/* Scanner type policies are independent of enabled features and permissions. */

Ensure (manage, configurable_scanner_type_policies)
{
  const struct
  {
    scanner_type_t type;
    int can_clone;
  } cases[] = {{SCANNER_TYPE_OPENVAS, 1},
               {SCANNER_TYPE_OSP_SENSOR, 1},
               {SCANNER_TYPE_OPENVASD, 1},
               {SCANNER_TYPE_AGENT_CONTROLLER, 0},
               {SCANNER_TYPE_OPENVASD_SENSOR, 1},
               {SCANNER_TYPE_AGENT_CONTROLLER_SENSOR, 0},
               {SCANNER_TYPE_CONTAINER_IMAGE, 1},
               {SCANNER_TYPE_WEB_APPLICATION, 1}};

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      assert_that (scanner_type_creatable (cases[i].type), is_equal_to (1));
      assert_that (scanner_type_modifyable (cases[i].type), is_equal_to (1));
      assert_that (scanner_type_cloneable (cases[i].type),
                   is_equal_to (cases[i].can_clone));
    }
}

Ensure (manage, cve_scanner_type_is_valid_but_cannot_be_managed)
{
  assert_that (scanner_type_valid (SCANNER_TYPE_CVE), is_equal_to (1));
  assert_that (scanner_type_creatable (SCANNER_TYPE_CVE), is_equal_to (0));
  assert_that (scanner_type_modifyable (SCANNER_TYPE_CVE), is_equal_to (0));
  assert_that (scanner_type_cloneable (SCANNER_TYPE_CVE), is_equal_to (0));
}

Ensure (manage, invalid_scanner_types_cannot_be_managed)
{
  const scanner_type_t types[] = {(scanner_type_t) -1,
                                  SCANNER_TYPE_NONE,
                                  1,
                                  4,
                                  SCANNER_TYPE_MAX,
                                  (scanner_type_t) (SCANNER_TYPE_MAX + 1)};

  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      assert_that (scanner_type_creatable (types[i]), is_equal_to (0));
      assert_that (scanner_type_modifyable (types[i]), is_equal_to (0));
      assert_that (scanner_type_cloneable (types[i]), is_equal_to (0));
    }
}

Ensure (manage, scan_cluster_scanner_type_is_predefined_only)
{
  assert_that (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD, is_equal_to (12));
  assert_that (SCANNER_TYPE_MAX, is_equal_to (13));
  assert_that (scanner_type_valid (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (1));
  assert_that (scanner_type_creatable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (scanner_type_modifyable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (scanner_type_cloneable (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
               is_equal_to (0));
  assert_that (
    scanner_type_supports_unix_sockets (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
    is_equal_to (0));
}

Ensure (manage, scan_cluster_scanner_requires_both_features)
{
  const struct
  {
    const char *cluster;
    const char *openvasd;
    scanner_feature_status_t expected;
  } cases[] = {{"0", "0", SCANNER_FEATURE_SCAN_CLUSTER_DISABLED},
               {"0", "1", SCANNER_FEATURE_SCAN_CLUSTER_DISABLED},
               {"1", "0", SCANNER_FEATURE_OPENVASD_DISABLED},
               {"1", "1", SCANNER_FEATURE_OK}};
  gchar *saved_cluster = g_strdup (g_getenv ("GVMD_ENABLE_SCAN_CLUSTER"));
  gchar *saved_openvasd = g_strdup (g_getenv ("GVMD_ENABLE_OPENVASD"));

  for (size_t i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      scanner_feature_status_t expected = cases[i].expected;

#if !ENABLE_SCAN_CLUSTER
      expected = SCANNER_FEATURE_SCAN_CLUSTER_DISABLED;
#endif
      g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", cases[i].cluster, TRUE);
      g_setenv ("GVMD_ENABLE_OPENVASD", cases[i].openvasd, TRUE);
      runtime_flags_init ();

      assert_that (check_scanner_feature (SCANNER_TYPE_SCAN_CLUSTER_OPENVASD),
                   is_equal_to (expected));
      assert_that (check_scanner_feature (SCANNER_TYPE_OPENVASD),
                   is_equal_to (cases[i].openvasd[0] == '1'
                                  ? SCANNER_FEATURE_OK
                                  : SCANNER_FEATURE_OPENVASD_DISABLED));
    }

  if (saved_cluster)
    g_setenv ("GVMD_ENABLE_SCAN_CLUSTER", saved_cluster, TRUE);
  else
    g_unsetenv ("GVMD_ENABLE_SCAN_CLUSTER");
  if (saved_openvasd)
    g_setenv ("GVMD_ENABLE_OPENVASD", saved_openvasd, TRUE);
  else
    g_unsetenv ("GVMD_ENABLE_OPENVASD");
  runtime_flags_init ();
  g_free (saved_cluster);
  g_free (saved_openvasd);
}

/* truncate_certificate */

Ensure (manage, truncate_certificate_given_truncated)
{
  const gchar *given;
  gchar *truncated;

  given = "-----BEGIN CERTIFICATE-----\n"
          "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
          "BgNVBAsTIUNlcnRpZmljYXRlIEF1dGhvcml0eSBmb3IgYy5sb2NhbDESMBAGA1UE\n"
          "ChMJR1ZNIFVzZXJzMRMwEQYDVQQHEwpPc25hYnJ1ZWNrMQswCQYDVQQGEwJERTAe\n"
          "Fw0xODA0MTgxNzE2MzFaFw0yODA0MTcxNzE2MzFaMGIxKjAoBgNVBAsTIUNlcnRp\n"
          "ZmljYXRlIEF1dGhvcml0eSBmb3IgYy5sb2NhbDESMBAGA1UEChMJR1ZNIFVzZXJz\n"
          "MRMwEQYDVQQHEwpPc25hYnJ1ZWNrMQswCQYDVQQGEwJERTCCAaIwDQYJKoZIhvcN\n"
          "AQEBBQADggGPADCCAYoCggGBAN7Xjg8ZUAVg3URxV8DJ7DhArjEzR7m1BKYC3PPu\n"
          "yaAnRZqed4eZo9t6Gk+EvZxjkyN79Sooz9xpYV43naBLzTJlgbTIhkKDi9t9kB9O\n"
          "5kA8b5YxKDHaVmmJ1oxR3k115fLtBcwyjt6juL4FvyP+zJ7v1bLcXSjgUytuAce1\n"
          "C2BTLP8IaLde1bkhxINnD6moEarsZex0THQffPof6nI1gaPiDOXorzWCTegMnT1s\n"
          "26jRvQog8H7Tw+TvGwENW28MwrTy5ZnzwWIND64vmPy3oC5LQhTacd++84CstuZ9\n"
          "nI4mXh++gXRqP7lx9CSpVH+z7/Lo9S3JkWvl756m1ieJtX6bJtAadDdOsofbgasN\n"
          "xhJ42oxjjxdYdH5s0AX2frv+OvnBIWCGN9/6Tws1VCAF1SjIB7GRuyM7FcUoONtx\n"
          "svQiwNal/hOCN6DbCSM/ff76G4VwKOUlpY3GJdveTugum7V7VN9hYBSBcK45diAd\n"
          "b0ZZiRSq9T61/zFayeVQWPiWfwIDAQABo0MwQTAPBgNVHRMBAf8EBTADAQH/MA8G\n"
          "A1UdDwEB/wQFAwMHBgAwHQYDVR0OBBYEFBHD0+uQ+JXQmoUvLIJGldpGgaUdMA0G\n"
          "CSqGSIb3DQEBCwUAA4IBgQCqW2XCz2zMW14oKUu0jq33MKUE0MKG2VUy/JjVyUl9\n"
          "Vg2ZIuDFnX3qpGZJaHDOeFz3xYGcLny0QuKm4I+zYL6/rmDMhcHyuO3N+cOc+x4X\n"
          "4PRz8jydhrOMED16Tg0+o5L3JDplWpmsqUKu+sY378ZNdGPBIE1LIIzOjH296SWe\n"
          "0fztTTHLr56ftmakwC241Etmgf8ow95kxhFxbxB0hUFcIkCvi0S9eZ4ip0v/Yo2z\n"
          "lZ/DYl9GnkdnwlHB/f1/iZzrn7arEKwhqE8L/STJH+K0nJT4IGQZnyUfId7Jb+lO\n"
          "HWIyYyrUHkqIRqfybZrDXPTYGW/NvheOm8OTQmz65ySLWWNVpy2TRoLD3198GSF9\n"
          "fnkIVNvsMB5h5uCzboV+HqkYX72wg1Vfda0/8M/riYbEaxNcKKfuReoPNoCOBC8h\n"
          "NKOM6mBOCkc7MifVDVwCxaVlvGX5fKzHDhfSoNreotdL2mFJfk15Jjk4w3bmgiVT\n"
          "u1UuTizi5guqzOf+57s4o7Q=\n"
          "-----END CERTIFICATE-----\n";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_equal_to_string (given));
  g_free (truncated);
}

Ensure (manage, truncate_certificate_empty_string)
{
  const gchar *given;
  gchar *truncated;

  given = "";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_null);
  g_free (truncated);
}

Ensure (manage, truncate_certificate_invalid_certificate)
{
  const gchar *given;
  gchar *truncated;

  given = "foo bar baz";

  truncated = truncate_certificate (given);
  assert_that (truncated, is_null);
  g_free (truncated);
}

Ensure (manage, truncate_certificate_extra_data)
{
  const gchar *given, *expected;
  gchar *truncated;
  given = "-----BEGIN CERTIFICATE-----\n"
          "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
          "-----END CERTIFICATE-----\n"
          "u1UuTizi5guqzOf+57s4o7Q=\n";
  expected =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIEjTCCAvWgAwIBAgIMWtd9bxgrX+9SgEHXMA0GCSqGSIb3DQEBCwUAMGIxKjAo\n"
    "-----END CERTIFICATE-----\n";
  truncated = truncate_certificate (given);
  assert_that (truncated, is_equal_to_string (expected));
  g_free (truncated);
}

/* truncate_text */

Ensure (manage, truncate_text_truncates)
{
  gchar *given;

  given = g_strdup ("1234567890");

  truncate_text (given, 4, 0 /* Not XML. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string ("1234"));
  g_free (given);
}

Ensure (manage, truncate_text_preserves_utf8_characters)
{
  gchar at_boundary[] = "AéZ";
  gchar inside_character[] = "AéZ";

  truncate_text (at_boundary, 1, FALSE, NULL);
  assert_that (at_boundary, is_equal_to_string ("A"));

  truncate_text (inside_character, 2, FALSE, NULL);
  assert_that (inside_character, is_equal_to_string ("A"));
}

Ensure (manage, truncate_text_does_not_truncate)
{
  const gchar *original;
  gchar *given;

  original = "1234567890";
  given = g_strdup (original);
  truncate_text (given, 40, 0 /* Not XML. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string (original));
  g_free (given);
}

Ensure (manage, truncate_text_handles_null)
{
  truncate_text (NULL, 40, 0 /* Not XML. */, NULL /* No suffix. */);
}

Ensure (manage, truncate_text_appends_suffix)
{
  const gchar *suffix;
  gchar *given;

  suffix = "abc";
  given = g_strdup ("1234567890");

  truncate_text (given, strlen (suffix) + 1, 0 /* Not XML. */, suffix);
  assert_that (given, is_equal_to_string ("1abc"));
  g_free (given);
}

Ensure (manage, truncate_text_skips_suffix)
{
  const gchar *suffix;
  gchar *given;

  suffix = "abc";
  given = g_strdup ("1234567890");

  truncate_text (given,
                 /* Too little space for suffix. */
                 strlen (suffix) - 1,
                 /* Not XML. */
                 0, suffix);
  assert_that (given, is_equal_to_string ("12"));
  g_free (given);
}

Ensure (manage, truncate_text_preserves_xml)
{
  gchar *given;

  given = g_strdup ("12&nbsp;90");

  truncate_text (given, 5, 1 /* Preserve entities. */, NULL /* No suffix. */);
  assert_that (given, is_equal_to_string ("12"));
  g_free (given);
}

/* xml_escape_text_truncated */

Ensure (manage, xml_escape_text_truncated_at_string_end)
{
  gchar *escaped;

  escaped = xml_escape_text_truncated ("Aé", 2, NULL);
  assert_that (escaped, is_equal_to_string ("A"));
  g_free (escaped);
}

/* get_certificate_info */

Ensure (manage, get_certificate_info_returns_serial)
{
  const gchar *certificate;
  gchar *serial;

  certificate = "-----BEGIN CERTIFICATE-----\n"
                "MIIDBzCCAe+gAwIBAgIQASNFZ4mrze8BI0VniavN7zANBgkqhkiG9w0BAQsFADAU\n"
                "MRIwEAYDVQQDDAlndm1kLXRlc3QwIBcNMjYxMTI4MjEyMjI0WhgPMjEyNjExMDQy\n"
                "MTIyMjRaMBQxEjAQBgNVBAMMCWd2bWQtdGVzdDCCASIwDQYJKoZIhvcNAQEBBQAD\n"
                "ggEPADCCAQoCggEBAJAM9g09jUg/gtk4zTzSi8+seUSrDoIlPAyDb3i3ZY3siwc7\n"
                "ku6EJhQ3Dd0uadc4kL2Pch4UUIqOxnEP03fkdNdQ9/j7ubtdtFi6YBvI+TqrwRxG\n"
                "T32EyYutup2CsoVACcTZ9vGuD9s7HKJ0E2TBGbJW/iUSOkTV485ORBzoqRdE8oXV\n"
                "bEFWpGr1njAc+H1GkhKiHERkYOwumBV3sY1jpllXfJ6ddg1YOIYX9E+9yM0lDbiF\n"
                "RXXa6O9FbXw4zbb6EVdr/+ShM09YB8IZI07OU+2uf4rbbvXKmj0YLbU66KmkrmPe\n"
                "JKBtB4fb0/qzCAbJ7wunJ4XD8aOx9jUqi/y2R6ECAwEAAaNTMFEwHQYDVR0OBBYE\n"
                "FENGry7WdEbZdLhLdYeKB4daJT2aMB8GA1UdIwQYMBaAFENGry7WdEbZdLhLdYeK\n"
                "B4daJT2aMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADtCPtYF\n"
                "hCk/J9UzZkQcoOTYLgLN+ZVXOONHKJnkFKecaZfe1c50FGuntSHabk4r+mCd9hgB\n"
                "H5IsTaLuso9qeIRIKxTpMOF6Ixk2T7kCxhRdnXYUSnKviZuQ1qH6iH31CDRZYJvC\n"
                "l7hNoxJGNFph5b/exxhBmxjw0KpMMmqDxh97DTFcGL4mnJ3lwotgB+iHhhKbhPrK\n"
                "9O2BHhfNXC+fdacRxfc5buFhkzQ//+QOe58jaoT+cPSI+JCumMoBGss/YNAwGG0N\n"
                "v0gC/i3QfOU2I7yFrid3Hh9XYqWdFOlnOHlDz5F8YUh8LVPNQCwM6sgkR8xx24E2\n"
                "zphf6bJ+1hyF3U8=\n"
                "-----END CERTIFICATE-----\n";

  serial = NULL;
  assert_that (get_certificate_info (certificate, -1, FALSE,
                                     NULL, NULL, NULL, NULL, NULL, NULL,
                                     &serial, NULL),
               is_equal_to (0));
  assert_that (serial,
               is_equal_to_string ("0123456789ABCDEF0123456789ABCDEF"));
  g_free (serial);
}

/* delete_reports */

// TODO
//
// To test this kind of function we need to isolate the code in the manage.c
// module.  So we need to create stubs/mocks in manage_tests.c that simulate
// init_report_iterator, next_report, delete_report_internal and
// cleanup_iterator.  Then we can use these stubs/mocks to create simple
// tests of delete_reports, like delete_reports_deletes_each_report_once or
// delete_reports_returns_negative_1_on_error.
//
// Should be easier to do after splitting Manager source code up.

/* Test suite. */

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, manage, configurable_scanner_type_policies);
  add_test_with_context (suite, manage,
                         cve_scanner_type_is_valid_but_cannot_be_managed);
  add_test_with_context (suite, manage,
                         invalid_scanner_types_cannot_be_managed);
  add_test_with_context (suite, manage,
                         scan_cluster_scanner_type_is_predefined_only);
  add_test_with_context (suite, manage,
                         scan_cluster_scanner_requires_both_features);

  add_test_with_context (suite, manage, truncate_certificate_given_truncated);
  add_test_with_context (suite, manage, truncate_certificate_empty_string);
  add_test_with_context (suite, manage,
                         truncate_certificate_invalid_certificate);
  add_test_with_context (suite, manage, truncate_certificate_extra_data);

  add_test_with_context (suite, manage, truncate_text_truncates);
  add_test_with_context (suite, manage, truncate_text_preserves_utf8_characters);
  add_test_with_context (suite, manage, truncate_text_does_not_truncate);
  add_test_with_context (suite, manage, truncate_text_handles_null);
  add_test_with_context (suite, manage, truncate_text_appends_suffix);
  add_test_with_context (suite, manage, truncate_text_skips_suffix);
  add_test_with_context (suite, manage, truncate_text_preserves_xml);

  add_test_with_context (suite, manage,
                         xml_escape_text_truncated_at_string_end);

  add_test_with_context (suite, manage, get_certificate_info_returns_serial);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
