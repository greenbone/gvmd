/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_asset_keys.c"

#include <cgreen/cgreen.h>
#include <errno.h>
#include <sys/wait.h>

Describe (manage_asset_keys);

BeforeEach (manage_asset_keys)
{
}

AfterEach (manage_asset_keys)
{
}

/**
 * @brief Add an IP identifier to a test observation.
 *
 * @param[in,out] obs  Observation.
 * @param[in]     ip   IP value.
 */
static void
obs_add_ip (asset_target_obs_t *obs, const char *ip)
{
  asset_identifier_map_add (obs->identifiers, ASSET_IDENTIFIER_TYPE_IP, ip);
}

/**
 * @brief Add a hostname identifier to a test observation.
 *
 * @param[in,out] obs       Observation.
 * @param[in]     hostname  Hostname value.
 */
static void
obs_add_hostname (asset_target_obs_t *obs, const char *hostname)
{
  asset_identifier_map_add (obs->identifiers,
                            ASSET_IDENTIFIER_TYPE_HOSTNAME,
                            hostname);
}

/**
 * @brief Add a MAC identifier to a test observation.
 *
 * @param[in,out] obs  Observation.
 * @param[in]     mac  MAC value.
 */
static void
obs_add_mac (asset_target_obs_t *obs, const char *mac)
{
  asset_identifier_map_add (obs->identifiers, ASSET_IDENTIFIER_TYPE_MAC, mac);
}

/**
 * @brief Create a test candidate.
 *
 * @param[in] key        Asset key.
 * @param[in] last_seen  Last seen timestamp.
 *
 * @return Initialized candidate. Must be freed with asset_candidate_free.
 */
static asset_candidate_t *
candidate_new_test (const char *key, time_t last_seen)
{
  asset_candidate_t *candidate;

  candidate = asset_candidate_new (key);
  if (!candidate)
    return NULL;

  candidate->last_seen = last_seen;

  return candidate;
}

/**
 * @brief Add an IP identifier to a test candidate.
 *
 * @param[in,out] candidate  Candidate.
 * @param[in]     ip         IP value.
 */
static void
candidate_add_ip (asset_candidate_t *candidate, const char *ip)
{
  asset_identifier_map_add (candidate->identifiers,
                            ASSET_IDENTIFIER_TYPE_IP,
                            ip);
}

/**
 * @brief Add a hostname identifier to a test candidate.
 *
 * @param[in,out] candidate  Candidate.
 * @param[in]     hostname   Hostname value.
 */
static void
candidate_add_hostname (asset_candidate_t *candidate, const char *hostname)
{
  asset_identifier_map_add (candidate->identifiers,
                            ASSET_IDENTIFIER_TYPE_HOSTNAME,
                            hostname);
}

/**
 * @brief Add a MAC identifier to a test candidate.
 *
 * @param[in,out] candidate  Candidate.
 * @param[in]     mac        MAC value.
 */
static void
candidate_add_mac (asset_candidate_t *candidate, const char *mac)
{
  asset_identifier_map_add (candidate->identifiers,
                            ASSET_IDENTIFIER_TYPE_MAC,
                            mac);
}

/**
 * @brief Copy candidate pointers into a flat array.
 *
 * The returned array is a shallow copy. The original candidates must stay alive
 * while the array is used.
 *
 * @param[in] candidates      Candidate pointer array.
 * @param[in] candidates_len  Number of candidates.
 *
 * @return Flat candidate array. Must be freed with g_free.
 */
static asset_candidate_t *
candidate_array_from_ptrs (asset_candidate_t **candidates,
                           size_t candidates_len)
{
  asset_candidate_t *array;

  array = g_malloc0 (candidates_len * sizeof (*array));

  for (size_t i = 0; i < candidates_len; i++)
    array[i] = *candidates[i];

  return array;
}

/**
 * @brief Free test candidates.
 *
 * @param[in] candidates      Candidate pointer array.
 * @param[in] candidates_len  Number of candidates.
 */
static void
candidate_ptrs_free (asset_candidate_t **candidates, size_t candidates_len)
{
  for (size_t i = 0; i < candidates_len; i++)
    asset_candidate_free (candidates[i]);
}

/**
 * @brief Assert merge indices match an expected list.
 *
 * @param[in] d             Decision.
 * @param[in] expected      Expected indices.
 * @param[in] expected_len  Number of expected indices.
 */
static void
assert_merge_indices_equal (const asset_merge_decision_t *d,
                            const size_t *expected,
                            size_t expected_len)
{
  if (expected_len == 0)
    {
      if (d->merge_indices)
        assert_that (d->merge_indices->len, is_equal_to (0));
      return;
    }

  assert_that (d->merge_indices, is_not_null);
  assert_that (d->merge_indices->len, is_equal_to (expected_len));

  for (size_t i = 0; i < expected_len; i++)
    {
      size_t got = g_array_index (d->merge_indices, size_t, i);
      assert_that (got, is_equal_to (expected[i]));
    }
}

/**
 * @brief Call target matching and check for errors.
 *
 * @param[in] observation      Incoming identifiers.
 * @param[in] candidates       Stored snapshots.
 * @param[in] candidate_count  Snapshot count.
 * @param[out] decision        Matching result. The caller must reset it.
 */
static void
assert_target_decision (const asset_target_obs_t *observation,
                        const asset_candidate_t *candidates,
                        size_t candidate_count,
                        asset_merge_decision_t *decision)
{
  GError *error = NULL;
  assert_true (asset_keys_target_merge_decide (
    observation, candidates, candidate_count, decision, &error));
  assert_that (error, is_null);
  g_clear_error (&error);
}

Ensure (manage_asset_keys, rejects_null_observation)
{
  asset_candidate_t *c1 = candidate_new_test ("k1", 10);
  candidate_add_mac (c1, "02:00:00:00:00:01");

  asset_candidate_t *ptrs[] = {c1};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  GError *error = NULL;
  assert_false (
    asset_keys_target_merge_decide (NULL, candidates, 1, &d, &error));
  assert_that (error, is_not_null);
  g_clear_error (&error);

  assert_false (d.needs_new_key);
  assert_that (d.selected_key, is_null);
  assert_that (d.merge_indices, is_null);

  asset_merge_decision_reset (&d);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, returns_new_key_if_observed_has_no_identifiers)
{
  asset_target_obs_t *o = asset_target_obs_new ();

  asset_candidate_t *c1 = candidate_new_test ("k1", 10);
  candidate_add_mac (c1, "02:00:00:00:00:01");

  asset_candidate_t *ptrs[] = {c1};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  assert_true (d.needs_new_key);
  assert_that (d.selected_key, is_null);
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, returns_new_key_if_no_candidates)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");

  asset_merge_decision_t d;
  assert_target_decision (o, NULL, 0, &d);

  assert_true (d.needs_new_key);
  assert_that (d.selected_key, is_null);
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
}

Ensure (manage_asset_keys, returns_new_key_if_candidates_do_not_match)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");
  obs_add_hostname (o, "h");
  obs_add_mac (o, "02:00:00:00:00:01");

  asset_candidate_t *c1 = candidate_new_test ("k1", 100);
  candidate_add_ip (c1, "9.9.9.9");

  asset_candidate_t *c2 = candidate_new_test ("k2", 200);
  candidate_add_mac (c2, "02:00:00:00:00:02");

  asset_candidate_t *ptrs[] = {c1, c2};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 2, &d);

  assert_true (d.needs_new_key);
  assert_that (d.selected_key, is_null);
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, rejects_empty_asset_keys)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");

  asset_candidate_t empty_key;
  memset (&empty_key, 0, sizeof (empty_key));
  empty_key.asset_key = "";
  empty_key.identifiers = asset_identifier_map_new ();
  asset_identifier_map_add (empty_key.identifiers,
                            ASSET_IDENTIFIER_TYPE_IP,
                            "1.2.3.4");

  asset_candidate_t null_key;
  memset (&null_key, 0, sizeof (null_key));
  null_key.asset_key = NULL;
  null_key.identifiers = asset_identifier_map_new ();
  asset_identifier_map_add (null_key.identifiers,
                            ASSET_IDENTIFIER_TYPE_IP,
                            "1.2.3.4");

  asset_candidate_t *valid = candidate_new_test ("k3", 10);
  candidate_add_ip (valid, "1.2.3.4");

  asset_candidate_t candidates[] = {empty_key, null_key, *valid};

  asset_merge_decision_t d;
  GError *error = NULL;
  assert_false (asset_keys_target_merge_decide (o, candidates, 3, &d, &error));
  assert_that (error, is_not_null);
  g_clear_error (&error);

  assert_false (d.needs_new_key);
  assert_that (d.selected_key, is_null);
  assert_that (d.selected_index, is_equal_to (0));
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_hash_table_destroy (empty_key.identifiers);
  g_hash_table_destroy (null_key.identifiers);
  asset_candidate_free (valid);
}

Ensure (manage_asset_keys, reuses_ip_and_hostname_match_when_mac_is_missing)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");
  obs_add_hostname (o, "h");
  obs_add_mac (o, "02:00:00:00:00:01");

  asset_candidate_t *ip_and_hostname =
    candidate_new_test ("ip_and_hostname", 999);
  candidate_add_ip (ip_and_hostname, "1.2.3.4");
  candidate_add_hostname (ip_and_hostname, "h");

  asset_candidate_t *mac_only = candidate_new_test ("mac_only", 1);
  candidate_add_mac (mac_only, "02:00:00:00:00:01");

  asset_candidate_t *ptrs[] = {ip_and_hostname, mac_only};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 2, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "ip_and_hostname");
  assert_that (d.selected_index, is_equal_to (0));

  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, selects_newest_qualifying_snapshot)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");

  asset_candidate_t *older = candidate_new_test ("older", 10);
  candidate_add_ip (older, "1.2.3.4");

  asset_candidate_t *newer = candidate_new_test ("newer", 20);
  candidate_add_ip (newer, "1.2.3.4");

  asset_candidate_t *ptrs[] = {older, newer};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 2, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "newer");
  assert_that (d.selected_index, is_equal_to (1));

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, shared_mac_does_not_override_ip_and_hostname_match)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "1.2.3.4");
  obs_add_hostname (o, "host");
  obs_add_mac (o, "aa:bb:cc:dd:ee:ff");

  asset_candidate_t *mac_match = candidate_new_test ("mac-match", 10);
  candidate_add_mac (mac_match, "aa:bb:cc:dd:ee:ff");

  asset_candidate_t *ip_and_hostname_match =
    candidate_new_test ("ip-host-match", 20);
  candidate_add_ip (ip_and_hostname_match, "1.2.3.4");
  candidate_add_hostname (ip_and_hostname_match, "host");

  asset_candidate_t candidates[] = {*mac_match, *ip_and_hostname_match};
  asset_merge_decision_t decision = {0};
  assert_target_decision (o, candidates, 2, &decision);
  assert_false (decision.needs_new_key);
  assert_string_equal (decision.selected_key, "ip-host-match");
  assert_merge_indices_equal (&decision, NULL, 0);
  asset_merge_decision_reset (&decision);

  asset_target_obs_free (o);
  asset_candidate_free (mac_match);
  asset_candidate_free (ip_and_hostname_match);
}

Ensure (manage_asset_keys,
        reuses_existing_key_when_candidate_contains_observation)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");
  obs_add_ip (o, "192.0.2.2");

  asset_candidate_t *candidate = candidate_new_test ("old", 10);
  candidate_add_ip (candidate, "192.0.2.1");
  candidate_add_ip (candidate, "192.0.2.2");
  candidate_add_ip (candidate, "192.0.2.3");

  asset_candidate_t *ptrs[] = {candidate};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "old");
  assert_that (d.selected_index, is_equal_to (0));
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, reuses_key_when_observation_adds_ip_addresses)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");
  obs_add_ip (o, "192.0.2.2");
  obs_add_ip (o, "192.0.2.3");

  asset_candidate_t *candidate = candidate_new_test ("old", 10);
  candidate_add_ip (candidate, "192.0.2.1");
  candidate_add_ip (candidate, "192.0.2.2");

  asset_candidate_t *ptrs[] = {candidate};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "old");

  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, reuses_partial_ip_overlap_without_merges)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");
  obs_add_ip (o, "192.0.2.3");

  asset_candidate_t *candidate = candidate_new_test ("old", 10);
  candidate_add_ip (candidate, "192.0.2.1");
  candidate_add_ip (candidate, "192.0.2.2");

  asset_candidate_t *ptrs[] = {candidate};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "old");
  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, selects_newest_weak_match_without_merging_subsets)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");
  obs_add_ip (o, "192.0.2.2");
  obs_add_hostname (o, "host");

  asset_candidate_t *c1 = candidate_new_test ("old-ip-a", 10);
  candidate_add_ip (c1, "192.0.2.1");

  asset_candidate_t *c2 = candidate_new_test ("old-host", 20);
  candidate_add_hostname (c2, "host");

  asset_candidate_t *c3 = candidate_new_test ("not-subset", 30);
  candidate_add_ip (c3, "192.0.2.1");
  candidate_add_ip (c3, "192.0.2.4");

  asset_candidate_t *ptrs[] = {c1, c2, c3};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 3);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 3, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "not-subset");

  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 3);
}

Ensure (manage_asset_keys, empty_candidate_does_not_match_or_merge)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");

  asset_candidate_t *candidate = candidate_new_test ("empty", 10);

  asset_candidate_t *ptrs[] = {candidate};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  assert_true (d.needs_new_key);

  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, duplicate_identifiers_are_stored_once)
{
  GHashTable *map;
  GHashTable *values;

  map = asset_identifier_map_new ();

  asset_identifier_map_add (map, ASSET_IDENTIFIER_TYPE_IP, "1.2.3.4");
  asset_identifier_map_add (map, ASSET_IDENTIFIER_TYPE_IP, "1.2.3.4");

  values = g_hash_table_lookup (map,
                                GINT_TO_POINTER (ASSET_IDENTIFIER_TYPE_IP));

  assert_that (values, is_not_null);
  assert_that (g_hash_table_size (values), is_equal_to (1));

  g_hash_table_destroy (map);
}

Ensure (manage_asset_keys, cleanup_asset_merge_decision)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.0.2.1");
  obs_add_ip (o, "192.0.2.2");

  asset_candidate_t *candidate = candidate_new_test ("old", 10);
  candidate_add_ip (candidate, "192.0.2.1");

  asset_candidate_t *ptrs[] = {candidate};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 1);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 1, &d);

  asset_merge_decision_reset (&d);

  assert_that (d.merge_indices, is_null);
  assert_that (d.selected_key, is_null);
  assert_that (d.selected_index, is_equal_to (0));
  assert_that (d.needs_new_key, is_equal_to (0));

  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 1);
}

Ensure (manage_asset_keys, cleanup_asset_merge_decision_null_is_safe)
{
  asset_merge_decision_t *d = NULL;

  asset_merge_decision_reset (d);

  assert_that (d, is_null);
}

Ensure (manage_asset_keys, asset_candidate_new_returns_null_for_empty_key)
{
  assert_that (asset_candidate_new (NULL), is_null);
  assert_that (asset_candidate_new (""), is_null);
}

Ensure (manage_asset_keys, reuses_newest_equivalent_candidate_without_merging)
{
  asset_target_obs_t *o = asset_target_obs_new ();
  obs_add_ip (o, "192.168.178.64");
  obs_add_hostname (o, "gateway.fritz.box");
  obs_add_mac (o, "08:00:27:06:62:DB");

  asset_candidate_t *older = candidate_new_test ("old-key", 10);
  candidate_add_ip (older, "192.168.178.64");
  candidate_add_hostname (older, "gateway.fritz.box");
  candidate_add_mac (older, "08:00:27:06:62:DB");

  asset_candidate_t *newer = candidate_new_test ("selected-key", 20);
  candidate_add_ip (newer, "192.168.178.64");
  candidate_add_hostname (newer, "gateway.fritz.box");
  candidate_add_mac (newer, "08:00:27:06:62:DB");

  asset_candidate_t *ptrs[] = {older, newer};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  asset_merge_decision_t d;
  assert_target_decision (o, candidates, 2, &d);

  assert_false (d.needs_new_key);
  assert_string_equal (d.selected_key, "selected-key");
  assert_that (d.selected_index, is_equal_to (1));

  assert_merge_indices_equal (&d, NULL, 0);

  asset_merge_decision_reset (&d);
  asset_target_obs_free (o);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

/* Keep Go unloaded in the parent so each worker can load it after fork. */
Ensure (manage_asset_keys, library_loads_in_processing_child_only)
{
  void *loaded = dlopen (GVM_ASSET_IDENTITY_LIBRARY, RTLD_NOW | RTLD_NOLOAD);
  assert_that (loaded, is_null);
  if (loaded)
    return;
  pid_t child = fork ();
  assert_true (child >= 0);
  if (child < 0)
    return;
  if (child == 0)
    {
      alarm (10);
      asset_target_obs_t *observation = asset_target_obs_new ();
      obs_add_ip (observation, "192.0.2.1");
      for (int i = 0; i < 10000; i++)
        {
          asset_merge_decision_t result = {0};
          GError *error = NULL;
          if (!asset_keys_target_merge_decide (observation, NULL, 0, &result,
                                               &error))
            _exit (1);
          if (!result.needs_new_key || result.selected_key)
            _exit (1);
          asset_merge_decision_reset (&result);
        }
      asset_target_obs_free (observation);
      _exit (0);
    }
  int status = 0;
  pid_t waited;
  do
    waited = waitpid (child, &status, 0);
  while (waited < 0 && errno == EINTR);
  assert_that (waited, is_equal_to (child));
  assert_true (WIFEXITED (status));
  if (WIFEXITED (status))
    assert_that (WEXITSTATUS (status), is_equal_to (0));
  loaded = dlopen (GVM_ASSET_IDENTITY_LIBRARY, RTLD_NOW | RTLD_NOLOAD);
  assert_that (loaded, is_null);
}

Ensure (manage_asset_keys, library_rejects_inherited_runtime_before_go_call)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_merge_decision_t result = {0};
  GError *error = NULL;
  assert_true (
    asset_keys_target_merge_decide (observation, NULL, 0, &result, &error));
  asset_merge_decision_reset (&result);
  pid_t child = fork ();
  assert_true (child >= 0);
  if (child == 0)
    {
      alarm (5);
      gboolean success =
        asset_keys_target_merge_decide (observation, NULL, 0, &result, &error);
      gboolean rejected = !success && !result.selected_key
                          && !result.merge_indices && error
                          && error->code == GVM_ASSET_IDENTITY_ERROR_INTERNAL;
      g_clear_error (&error);
      _exit (rejected ? 0 : 1);
    }
  if (child > 0)
    {
      int status = 0;
      pid_t waited;
      do
        waited = waitpid (child, &status, 0);
      while (waited < 0 && errno == EINTR);
      assert_that (waited, is_equal_to (child));
      assert_true (WIFEXITED (status));
      if (WIFEXITED (status))
        assert_that (WEXITSTATUS (status), is_equal_to (0));
    }
  g_clear_error (&error);
  asset_target_obs_free (observation);
}

/**
 * @brief Check a fuzzy decision and its empty merge plan.
 *
 * @param[in] observation  Incoming identifiers.
 * @param[in] candidates  Stored snapshots.
 * @param[in] candidate_count  Snapshot count.
 * @param[in] key  Expected key. NULL expects CREATE.
 * @param[in] selected_index  Expected index when key is not NULL.
 */
static void
assert_library_fuzzy_decision (const asset_target_obs_t *observation,
                               const asset_candidate_t *candidates,
                               size_t candidate_count, const char *key,
                               size_t selected_index)
{
  asset_merge_decision_t result = {0};
  GError *error = NULL;
  gboolean success = asset_keys_target_merge_decide (
    observation, candidates, candidate_count, &result, &error);

  assert_true (success);
  assert_that (error, is_null);
  if (success)
    {
      assert_true (result.needs_new_key == (key == NULL));
      assert_that (g_strcmp0 (result.selected_key, key), is_equal_to (0));
      if (key)
        {
          assert_that (result.selected_index, is_equal_to (selected_index));
          assert_true (result.selected_key
                       == candidates[selected_index].asset_key);
        }
      assert_that (result.merge_indices->len, is_equal_to (0));
    }
  asset_merge_decision_reset (&result);
  g_clear_error (&error);
}

Ensure (manage_asset_keys, library_fuzzy_case_a_preserves_survivor_and_indices)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *unmatched = candidate_new_test ("unmatched", 100);
  asset_candidate_t *survivor = candidate_new_test ("survivor", 20);
  asset_candidate_t *subset = candidate_new_test ("subset", 10);
  asset_candidate_t *ptrs[] = {unmatched, survivor, subset};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 3);

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (unmatched, "192.0.2.4");
  candidate_add_ip (survivor, "192.0.2.1");
  candidate_add_hostname (survivor, "host.example");
  candidate_add_hostname (subset, "host.example");
  assert_library_fuzzy_decision (observation, candidates, 3, "survivor", 1);
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 3);
}

Ensure (manage_asset_keys, library_fuzzy_case_b_reuses_key_without_merges)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *narrow = candidate_new_test ("narrow", 10);
  asset_candidate_t *empty = candidate_new_test ("empty", 20);
  asset_candidate_t *ptrs[] = {narrow, empty};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  obs_add_ip (observation, "192.0.2.1");
  obs_add_ip (observation, "192.0.2.2");
  candidate_add_ip (narrow, "192.0.2.1");
  assert_library_fuzzy_decision (observation, candidates, 2, "narrow", 0);
  assert_string_equal (narrow->asset_key, "narrow");
  assert_that (g_hash_table_size (empty->identifiers), is_equal_to (0));
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys,
        library_partial_ip_overlap_reuses_and_no_candidates_create)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("partial", 10);

  obs_add_ip (observation, "192.0.2.1");
  obs_add_ip (observation, "192.0.2.2");
  candidate_add_ip (row, "192.0.2.2");
  candidate_add_ip (row, "192.0.2.3");
  assert_library_fuzzy_decision (observation, row, 1, "partial", 0);
  assert_library_fuzzy_decision (observation, NULL, 0, NULL, 0);
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

Ensure (manage_asset_keys, library_mac_alone_does_not_select_an_asset)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *z = candidate_new_test ("Z", 0);
  asset_candidate_t *a = candidate_new_test ("A", 0);
  asset_candidate_t *ptrs[] = {z, a};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);

  obs_add_mac (observation, "02:00:00:00:00:01");
  candidate_add_mac (z, "02:00:00:00:00:01");
  candidate_add_mac (a, "02:00:00:00:00:01");
  assert_library_fuzzy_decision (observation, candidates, 2, NULL, 0);
  candidates[0].last_seen = -2;
  candidates[1].last_seen = -1;
  assert_library_fuzzy_decision (observation, candidates, 2, NULL, 0);
  candidates[0].last_seen = 10;
  candidates[1].last_seen = 20;
  assert_library_fuzzy_decision (observation, candidates, 2, NULL, 0);
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, library_shared_agent_uses_fuzzy_time_without_merges)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *weak = candidate_new_test ("weak", 100);
  asset_candidate_t *a = candidate_new_test ("A", 10);
  asset_candidate_t *z = candidate_new_test ("Z", 20);
  asset_candidate_t *ptrs[] = {weak, a, z};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 3);
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;

  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "agent");
  obs_add_ip (observation, "192.0.2.2");
  candidate_add_ip (weak, "192.0.2.2");
  asset_identifier_map_add (a->identifiers, ASSET_IDENTIFIER_TYPE_AGENT_ID,
                            "agent");
  asset_identifier_map_add (z->identifiers, ASSET_IDENTIFIER_TYPE_AGENT_ID,
                            "agent");
  candidate_add_ip (a, "192.0.2.2");
  candidate_add_ip (z, "192.0.2.2");
  assert_true (
    asset_identity_decide (observation, candidates, 3, NULL, &result, &error));
  assert_that (error, is_null);
  assert_that (result->action, is_equal_to (GVM_ASSET_IDENTITY_REUSE));
  assert_string_equal (result->selected_key, "Z");
  assert_that (result->selected_index, is_equal_to (2));
  assert_that (result->merge_indices->len, is_equal_to (0));
  asset_identity_api.decision_free (result);
  candidates[1].last_seen = 20;
  assert_true (
    asset_identity_decide (observation, candidates, 3, NULL, &result, &error));
  assert_string_equal (result->selected_key, "A");
  asset_identity_api.decision_free (result);
  g_clear_error (&error);
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 3);
}

Ensure (manage_asset_keys, library_custom_strong_priority_is_absolute)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *agent = candidate_new_test ("agent", 100);
  asset_candidate_t *mac = candidate_new_test ("mac", 1);
  asset_candidate_t *ptrs[] = {agent, mac};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);
  GError *load_error = NULL;
  gboolean loaded = asset_identity_load (&load_error);
  assert_that (load_error, is_null);
  g_clear_error (&load_error);
  assert_true (loaded);
  if (!loaded)
    return;
  gvm_asset_identity_policy_t *policy =
    asset_identity_api.policy_new_default (NULL);
  gvm_asset_identity_identifier_type_t order[] = {GVM_ASSET_IDENTITY_MAC,
                                                  GVM_ASSET_IDENTITY_AGENT_ID};
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;

  g_array_set_size (policy->strong_order, 0);
  g_array_set_size (policy->continuity, 0);
  g_array_set_size (policy->fuzzy, 0);
  g_array_append_vals (policy->strong_order, order, 2);
  obs_add_mac (observation, "02:00:00:00:00:01");
  candidate_add_mac (mac, "02:00:00:00:00:01");
  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "a");
  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "b");
  asset_identifier_map_add (agent->identifiers, ASSET_IDENTIFIER_TYPE_AGENT_ID,
                            "a");
  assert_true (asset_identity_decide (observation, candidates, 2, policy,
                                      &result, &error));
  assert_that (error, is_null);
  assert_string_equal (result->selected_key, "mac");
  assert_that (result->selected_index, is_equal_to (1));
  asset_identity_api.decision_free (result);
  g_array_index (policy->strong_order, gvm_asset_identity_identifier_type_t,
                 0) = GVM_ASSET_IDENTITY_AGENT_ID;
  g_array_index (policy->strong_order, gvm_asset_identity_identifier_type_t,
                 1) = GVM_ASSET_IDENTITY_MAC;
  assert_true (asset_identity_decide (observation, candidates, 2, policy,
                                      &result, &error));
  assert_that (result->action, is_equal_to (GVM_ASSET_IDENTITY_REUSE));
  asset_identity_api.decision_free (result);
  asset_identity_api.policy_free (policy);
  g_clear_error (&error);
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, library_unmatched_agent_allows_fuzzy_reuse)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("weak", 10);
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (row, "192.0.2.1");
  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "unmatched");
  assert_true (
    asset_identity_decide (observation, row, 1, NULL, &result, &error));
  assert_that (error, is_null);
  assert_that (result->action, is_equal_to (GVM_ASSET_IDENTITY_REUSE));
  assert_that (result->stage, is_equal_to (GVM_ASSET_IDENTITY_STAGE_FUZZY));
  assert_that (result->needs_new_key, is_equal_to (FALSE));
  assert_that (result->merge_indices->len, is_equal_to (0));
  asset_identity_api.decision_free (result);
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

Ensure (manage_asset_keys, library_multiple_strong_values_reuse_owned_result)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("K", 10);
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;

  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "a");
  asset_identifier_map_add (observation->identifiers,
                            ASSET_IDENTIFIER_TYPE_AGENT_ID, "b");
  asset_identifier_map_add (row->identifiers, ASSET_IDENTIFIER_TYPE_AGENT_ID,
                            "a");
  assert_true (
    asset_identity_decide (observation, row, 1, NULL, &result, &error));
  asset_target_obs_free (observation);
  asset_candidate_free (row);
  assert_that (error, is_null);
  assert_that (result->action, is_equal_to (GVM_ASSET_IDENTITY_REUSE));
  assert_string_equal (result->selected_key, "K");
  assert_that (result->has_selected_index, is_equal_to (TRUE));
  assert_that (result->needs_new_key, is_equal_to (FALSE));
  assert_that (result->merge_indices->len, is_equal_to (0));
  asset_identity_api.decision_free (result);
  g_clear_error (&error);
}

Ensure (manage_asset_keys, library_normalizes_equivalent_ipv6_addresses)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("K", 10);
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;

  obs_add_ip (observation, "2001:0DB8::1");
  candidate_add_ip (row, "2001:db8::1");
  assert_true (
    asset_identity_decide (observation, row, 1, NULL, &result, &error));
  assert_that (error, is_null);
  assert_that (result->action, is_equal_to (GVM_ASSET_IDENTITY_REUSE));
  asset_identity_api.decision_free (result);
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

Ensure (manage_asset_keys, library_rejects_unrepresentable_identifiers)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("K", 10);
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;
  int types[] = {ASSET_IDENTIFIER_TYPE_CONTAINER_DIGEST, 99};

  for (size_t i = 0; i < G_N_ELEMENTS (types); i++)
    {
      GHashTable *map = asset_identifier_map_new ();
      asset_identifier_map_add (map, types[i], "unsupported");
      assert_false (asset_identity_decide (&(asset_target_obs_t) {map}, NULL, 0,
                                           NULL, &result, &error));
      assert_that (result, is_null);
      assert_that (error->domain, is_equal_to (asset_identity_error_quark ()));
      assert_that (error->code,
                   is_equal_to (GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT));
      g_clear_error (&error);
      g_hash_table_destroy (row->identifiers);
      row->identifiers = map;
      assert_false (
        asset_identity_decide (observation, row, 1, NULL, &result, &error));
      assert_that (result, is_null);
      assert_that (error, is_not_null);
      g_clear_error (&error);
      row->identifiers = asset_identifier_map_new ();
      g_hash_table_destroy (map);
    }
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

Ensure (manage_asset_keys, library_rejects_invalid_input_and_policy)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t rows[] = {{"K", 0, NULL}, {"K", 0, NULL}};
  gvm_asset_identity_decision_t *result = NULL;
  GError *error = NULL;
  GError *load_error = NULL;
  gboolean loaded = asset_identity_load (&load_error);
  assert_that (load_error, is_null);
  g_clear_error (&load_error);
  assert_true (loaded);
  if (!loaded)
    return;
  gvm_asset_identity_policy_t *policy =
    asset_identity_api.policy_new_default (NULL);
  gvm_asset_identity_fuzzy_member_t member = {GVM_ASSET_IDENTITY_IP, 0};

  assert_false (asset_identity_decide (NULL, NULL, 0, NULL, &result, &error));
  assert_that (result, is_null);
  g_clear_error (&error);
  assert_false (
    asset_identity_decide (observation, NULL, 1, NULL, &result, &error));
  g_clear_error (&error);
  size_t invalid_counts[] = {ASSET_IDENTITY_MAX_CANDIDATES + 1u, G_MAXSIZE};
  for (size_t i = 0; i < G_N_ELEMENTS (invalid_counts); i++)
    {
      assert_false (asset_identity_decide (observation, rows, invalid_counts[i],
                                           NULL, &result, &error));
      assert_that (result, is_null);
      assert_that (error, is_not_null);
      assert_that (error->code,
                   is_equal_to (GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT));
      g_clear_error (&error);
    }
  assert_true (
    asset_identity_decide (observation, rows, 2, NULL, &result, &error));
  asset_identity_api.decision_free (result);
  result = NULL;
  g_clear_error (&error);
  rows[0].asset_key = "";
  assert_false (
    asset_identity_decide (observation, rows, 1, NULL, &result, &error));
  g_clear_error (&error);
  rows[0].asset_key = "K";
  rows[0].last_seen = (time_t) 253402300800LL;
  assert_false (
    asset_identity_decide (observation, rows, 1, NULL, &result, &error));
  g_clear_error (&error);
  rows[0].last_seen = 0;
  g_array_append_val (policy->fuzzy, member);
  assert_false (
    asset_identity_decide (observation, rows, 1, policy, &result, &error));
  assert_that (error->code,
               is_equal_to (GVM_ASSET_IDENTITY_ERROR_INVALID_POLICY));
  assert_that (result, is_null);
  g_clear_error (&error);
  asset_identity_api.policy_free (policy);
  asset_target_obs_free (observation);
}

Ensure (manage_asset_keys, library_repeated_decisions_and_errors_cleanup)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("K", 10);
  gboolean valid = TRUE;

  obs_add_ip (observation, "192.0.2.1");
  obs_add_ip (observation, "192.0.2.2");
  candidate_add_ip (row, "192.0.2.1");
  for (size_t i = 0; i < 1000; i++)
    {
      gvm_asset_identity_decision_t *result = NULL;
      GError *error = NULL;
      if (!asset_identity_decide (observation, row, 1, NULL, &result, &error))
        valid = FALSE;
      if (!result || result->action != GVM_ASSET_IDENTITY_REUSE
          || result->needs_new_key || result->merge_indices->len != 0)
        valid = FALSE;
      asset_identity_api.decision_free (result);
      g_clear_error (&error);
      if (asset_identity_decide (NULL, NULL, 0, NULL, &result, &error) || !error
          || result)
        valid = FALSE;
      g_clear_error (&error);
    }
  assert_that (valid, is_equal_to (TRUE));
  assert_string_equal (row->asset_key, "K");
  assert_that (g_hash_table_size (observation->identifiers), is_equal_to (1));
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

Ensure (manage_asset_keys,
        domain_adapter_returns_borrowed_key_and_owned_indices)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *a = candidate_new_test ("A", 20);
  asset_candidate_t *b = candidate_new_test ("B", 10);
  asset_candidate_t *ptrs[] = {a, b};
  asset_candidate_t *candidates = candidate_array_from_ptrs (ptrs, 2);
  asset_merge_decision_t decision = {0};
  GError *error = NULL;

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (a, "192.0.2.1");
  candidate_add_ip (b, "192.0.2.1");
  assert_true (asset_keys_target_merge_decide (observation, candidates, 2,
                                               &decision, &error));
  assert_that (error, is_null);
  assert_that (decision.needs_new_key, is_equal_to (0));
  assert_true (decision.selected_key == a->asset_key);
  assert_that (decision.selected_index, is_equal_to (0));
  assert_that (decision.merge_indices->len, is_equal_to (0));
  asset_merge_decision_reset (&decision);

  obs_add_hostname (observation, "host.example");
  assert_true (asset_keys_target_merge_decide (observation, candidates, 2,
                                               &decision, &error));
  assert_that (decision.needs_new_key, is_equal_to (0));
  assert_true (decision.selected_key == a->asset_key);
  assert_that (decision.merge_indices->len, is_equal_to (0));
  asset_merge_decision_reset (&decision);
  asset_target_obs_free (observation);
  g_free (candidates);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, domain_adapter_clears_failed_output)
{
  asset_merge_decision_t decision = {0};
  GError *error = NULL;
  assert_false (
    asset_keys_target_merge_decide (NULL, NULL, 0, &decision, &error));
  assert_that (error, is_not_null);
  assert_that (decision.selected_key, is_null);
  assert_that (decision.merge_indices, is_null);
  asset_merge_decision_reset (&decision);
  g_clear_error (&error);
  assert_false (asset_keys_target_merge_decide (NULL, NULL, 0, NULL, &error));
  assert_that (error, is_not_null);
  g_clear_error (&error);
}

Ensure (manage_asset_keys, library_snapshot_recency_ignores_unrelated_scan)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *old_a = candidate_new_test ("A", 1);
  asset_candidate_t *b = candidate_new_test ("B", 14);
  asset_candidate_t *new_a = candidate_new_test ("A", 15);
  asset_candidate_t *ptrs[] = {old_a, b, new_a};
  asset_candidate_t *rows = candidate_array_from_ptrs (ptrs, 3);

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (old_a, "192.0.2.1");
  candidate_add_mac (old_a, "02:00:00:00:00:01");
  candidate_add_ip (b, "192.0.2.1");
  candidate_add_mac (b, "02:00:00:00:00:02");
  candidate_add_ip (new_a, "192.0.2.2");
  for (guint i = 0; i < 3; i++)
    {
      assert_library_fuzzy_decision (observation, rows, 3, "B", (1 + i) % 3);
      asset_candidate_t first = rows[0];
      rows[0] = rows[2];
      rows[2] = rows[1];
      rows[1] = first;
    }
  asset_target_obs_free (observation);
  g_free (rows);
  candidate_ptrs_free (ptrs, 3);
}

Ensure (manage_asset_keys, library_repeated_snapshots_keep_one_key)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *older = candidate_new_test ("K", 1);
  asset_candidate_t *newer = candidate_new_test ("K", 2);
  asset_candidate_t *ptrs[] = {older, newer};
  asset_candidate_t *rows = candidate_array_from_ptrs (ptrs, 2);

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (older, "192.0.2.1");
  candidate_add_ip (newer, "192.0.2.1");
  assert_library_fuzzy_decision (observation, rows, 2, "K", 1);
  asset_candidate_t first = rows[0];
  rows[0] = rows[1];
  rows[1] = first;
  assert_library_fuzzy_decision (observation, rows, 2, "K", 0);
  asset_target_obs_free (observation);
  g_free (rows);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, library_missing_snapshot_times_use_key_order)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *a = candidate_new_test ("A", 0);
  asset_candidate_t *b = candidate_new_test ("B", 0);
  asset_candidate_t *ptrs[] = {b, a};
  asset_candidate_t *rows = candidate_array_from_ptrs (ptrs, 2);

  obs_add_ip (observation, "192.0.2.1");
  candidate_add_ip (a, "192.0.2.1");
  candidate_add_ip (b, "192.0.2.1");
  assert_library_fuzzy_decision (observation, rows, 2, "A", 1);
  rows[0].last_seen = -1;
  assert_library_fuzzy_decision (observation, rows, 2, "B", 0);
  rows[0].last_seen = 10;
  rows[1].last_seen = 10;
  assert_library_fuzzy_decision (observation, rows, 2, "A", 1);
  asset_target_obs_free (observation);
  g_free (rows);
  candidate_ptrs_free (ptrs, 2);
}

Ensure (manage_asset_keys, library_mac_differences_do_not_veto_same_ip)
{
  asset_target_obs_t *observation = asset_target_obs_new ();
  asset_candidate_t *row = candidate_new_test ("K", 10);
  obs_add_ip (observation, "192.0.2.1");
  obs_add_mac (observation, "02:00:00:00:00:01");
  candidate_add_ip (row, "192.0.2.1");
  candidate_add_mac (row, "02:00:00:00:00:02");
  assert_library_fuzzy_decision (observation, row, 1, "K", 0);
  asset_target_obs_free (observation);
  asset_candidate_free (row);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite = create_test_suite ();

  add_test_with_context (suite, manage_asset_keys,
                         library_loads_in_processing_child_only);
  add_test_with_context (suite, manage_asset_keys,
                         library_rejects_inherited_runtime_before_go_call);

  add_test_with_context (suite, manage_asset_keys, rejects_null_observation);
  add_test_with_context (suite, manage_asset_keys,
                         returns_new_key_if_observed_has_no_identifiers);
  add_test_with_context (suite, manage_asset_keys,
                         returns_new_key_if_no_candidates);
  add_test_with_context (suite, manage_asset_keys,
                         returns_new_key_if_candidates_do_not_match);
  add_test_with_context (suite, manage_asset_keys, rejects_empty_asset_keys);
  add_test_with_context (suite, manage_asset_keys,
                         reuses_ip_and_hostname_match_when_mac_is_missing);
  add_test_with_context (suite, manage_asset_keys,
                         selects_newest_qualifying_snapshot);
  add_test_with_context (suite, manage_asset_keys,
                         shared_mac_does_not_override_ip_and_hostname_match);
  add_test_with_context (
    suite, manage_asset_keys,
    reuses_existing_key_when_candidate_contains_observation);
  add_test_with_context (suite, manage_asset_keys,
                         reuses_key_when_observation_adds_ip_addresses);
  add_test_with_context (suite, manage_asset_keys,
                         reuses_partial_ip_overlap_without_merges);
  add_test_with_context (suite, manage_asset_keys,
                         selects_newest_weak_match_without_merging_subsets);
  add_test_with_context (suite, manage_asset_keys,
                         empty_candidate_does_not_match_or_merge);
  add_test_with_context (suite, manage_asset_keys,
                         duplicate_identifiers_are_stored_once);
  add_test_with_context (suite, manage_asset_keys,
                         cleanup_asset_merge_decision);
  add_test_with_context (suite, manage_asset_keys,
                         cleanup_asset_merge_decision_null_is_safe);
  add_test_with_context (suite, manage_asset_keys,
                         asset_candidate_new_returns_null_for_empty_key);
  add_test_with_context (suite, manage_asset_keys,
                         reuses_newest_equivalent_candidate_without_merging);

  add_test_with_context (suite, manage_asset_keys,
                         library_fuzzy_case_a_preserves_survivor_and_indices);
  add_test_with_context (suite, manage_asset_keys,
                         library_fuzzy_case_b_reuses_key_without_merges);
  add_test_with_context (
    suite, manage_asset_keys,
    library_partial_ip_overlap_reuses_and_no_candidates_create);
  add_test_with_context (suite, manage_asset_keys,
                         library_mac_alone_does_not_select_an_asset);
  add_test_with_context (suite, manage_asset_keys,
                         library_shared_agent_uses_fuzzy_time_without_merges);
  add_test_with_context (suite, manage_asset_keys,
                         library_custom_strong_priority_is_absolute);
  add_test_with_context (suite, manage_asset_keys,
                         library_unmatched_agent_allows_fuzzy_reuse);
  add_test_with_context (suite, manage_asset_keys,
                         library_multiple_strong_values_reuse_owned_result);
  add_test_with_context (suite, manage_asset_keys,
                         library_normalizes_equivalent_ipv6_addresses);
  add_test_with_context (suite, manage_asset_keys,
                         library_rejects_unrepresentable_identifiers);
  add_test_with_context (suite, manage_asset_keys,
                         library_rejects_invalid_input_and_policy);
  add_test_with_context (suite, manage_asset_keys,
                         library_repeated_decisions_and_errors_cleanup);

  add_test_with_context (suite, manage_asset_keys,
                         domain_adapter_returns_borrowed_key_and_owned_indices);
  add_test_with_context (suite, manage_asset_keys,
                         domain_adapter_clears_failed_output);

  add_test_with_context (suite, manage_asset_keys,
                         library_snapshot_recency_ignores_unrelated_scan);
  add_test_with_context (suite, manage_asset_keys,
                         library_repeated_snapshots_keep_one_key);
  add_test_with_context (suite, manage_asset_keys,
                         library_missing_snapshot_times_use_key_order);
  add_test_with_context (suite, manage_asset_keys,
                         library_mac_differences_do_not_veto_same_ip);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);
  return ret;
}
