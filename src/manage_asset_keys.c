/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Manage asset_key merging for target assets.
 *
 * Functions for deciding and applying asset_key merges for asset snapshots of
 * type ASSET_TYPE_TARGET.
 */

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "md manage"

#include "manage_asset_keys.h"

#include <dlfcn.h>
#include <gvm_asset_identity.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/**
 * @brief Candidate limit of the asset-identity C API.
 */
#define ASSET_IDENTITY_MAX_CANDIDATES 1048576u

/**
 * @brief Free one identifier value set.
 *
 * @param[in] value_set  GHashTable used as set of strings.
 */
static void
asset_identifier_value_set_free (gpointer value_set)
{
  if (value_set)
    g_hash_table_destroy (value_set);
}

/**
 * @brief Create an identifier map.
 *
 * The returned hash table maps integer identifier types to string sets.
 *
 * Key:   GINT_TO_POINTER(identifier_type)
 * Value: GHashTable* used as a set of gchar* identifier values.
 *
 * @return New identifier map.
 */
GHashTable *
asset_identifier_map_new ()
{
  return g_hash_table_new_full (g_direct_hash,
                                g_direct_equal,
                                NULL,
                                asset_identifier_value_set_free);
}

/**
 * @brief Get or create the string set for an identifier type.
 *
 * @param[in,out] identifiers      Identifier map.
 * @param[in]     identifier_type  Identifier type.
 *
 * @return String set for the identifier type, or NULL on error.
 */
GHashTable *
asset_identifier_map_ensure_values (GHashTable *identifiers,
                                    int identifier_type)
{
  gpointer key;
  GHashTable *values;

  if (!identifiers)
    return NULL;

  key = GINT_TO_POINTER (identifier_type);
  values = g_hash_table_lookup (identifiers, key);

  if (!values)
    {
      values = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
      g_hash_table_insert (identifiers, key, values);
    }

  return values;
}

/**
 * @brief Add an identifier value to an identifier map.
 *
 * Duplicate values for the same identifier type are ignored.
 *
 * @param[in,out] identifiers       Identifier map.
 * @param[in]     identifier_type   Identifier type.
 * @param[in]     identifier_value  Identifier value.
 */
void
asset_identifier_map_add (GHashTable *identifiers,
                          int identifier_type,
                          const char *identifier_value)
{
  GHashTable *values;

  if (!identifiers || !identifier_value || !*identifier_value)
    return;

  values = asset_identifier_map_ensure_values (identifiers, identifier_type);
  if (!values)
    return;

  if (g_hash_table_contains (values, identifier_value))
    return;

  g_hash_table_add (values, g_strdup (identifier_value));
}

/**
 * @brief Create a new target observation.
 *
 * @return New target observation, or NULL on allocation failure.
 */
asset_target_obs_t *
asset_target_obs_new ()
{
  asset_target_obs_t *obs;

  obs = g_malloc0 (sizeof (*obs));
  obs->identifiers = asset_identifier_map_new ();

  return obs;
}

/**
 * @brief Free all identifiers inside a target observation.
 *
 * @param[in,out] obs  Observation to reset.
 */
void
asset_target_obs_free (asset_target_obs_t *obs)
{
  if (!obs)
    return;

  if (obs->identifiers)
    g_hash_table_destroy (obs->identifiers);

  g_free (obs);
}

/**
 * @brief Create a new empty asset candidate.
 *
 * @param[in] asset_key  Asset key for the candidate.
 *
 * @return New candidate, or NULL if @p asset_key is empty.
 */
asset_candidate_t *
asset_candidate_new (const char *asset_key)
{
  asset_candidate_t *candidate;

  if (!asset_key || !*asset_key)
    return NULL;

  candidate = g_malloc0 (sizeof (*candidate));
  candidate->asset_key = g_strdup (asset_key);
  candidate->last_seen = 0;
  candidate->identifiers = asset_identifier_map_new ();

  return candidate;
}

/**
 * @brief Free one asset candidate.
 *
 * @param[in] candidate  Candidate to free.
 */
void
asset_candidate_free (asset_candidate_t *candidate)
{
  if (!candidate)
    return;

  g_free ((gchar *) candidate->asset_key);

  if (candidate->identifiers)
    g_hash_table_destroy (candidate->identifiers);

  g_free (candidate);
}

/**
 * @brief Free heap-allocated fields inside a merge decision.
 *
 * @param[in,out] d  Decision to free/reset.
 */
void
asset_merge_decision_reset (asset_merge_decision_t *d)
{
  if (!d)
    return;

  if (d->merge_indices)
    g_array_free (d->merge_indices, TRUE);

  d->merge_indices = NULL;
  d->selected_key = NULL;
  d->selected_index = 0;
  d->needs_new_key = 0;
}

/*
 * Load Go in the worker after fork. A child cannot use an inherited runtime.
 * Call initialization serially. These variables track library loading only.
 */
static void *asset_identity_handle; ///< Retain the library until process exit.
static pid_t asset_identity_pid; ///< Reject calls from children of this worker.
static gboolean asset_identity_ready; ///< All symbols and the ABI were checked.

/* Resolve symbols after fork. */
static struct
{
  /**
   * @brief Check the library ABI.
   *
   * @return Library ABI version.
   */
  guint32
  (*abi_version) (void);

  /**
   * @brief Create an identifier owned by its observation or candidate.
   *
   * @param[in] type  Library identifier type.
   * @param[in] value  Raw value to copy.
   *
   * @return Owned identifier. Transfer it to an observation or candidate.
   */
  gvm_asset_identity_identifier_t *
  (*identifier_new) (
    gvm_asset_identity_identifier_type_t type, const gchar *value);

  /**
   * @brief Create a library observation.
   *
   * @return Owned empty observation.
   */
  gvm_asset_identity_observation_t *
  (*observation_new) (void);

  /**
   * @brief Free the observation and its identifiers.
   *
   * @param[in] observation  Observation to free. NULL is allowed.
   */
  void
  (*observation_free) (gvm_asset_identity_observation_t *observation);

  /**
   * @brief Create a library candidate.
   *
   * @param[in] asset_key  Asset key to copy.
   *
   * @return Owned empty candidate with the copied key.
   */
  gvm_asset_identity_candidate_t *
  (*candidate_new) (const gchar *asset_key);

  /**
   * @brief Free the candidate and its identifiers.
   *
   * @param[in] candidate  Candidate to free. NULL is allowed.
   */
  void
  (*candidate_free) (gvm_asset_identity_candidate_t *candidate);

  /**
   * @brief Get the library default policy.
   *
   * @param[out] error  Optional error output. Must be empty on entry.
   *
   * @return Owned default policy, or NULL on failure.
   */
  gvm_asset_identity_policy_t *
  (*policy_new_default) (GError **error);

  /**
   * @brief Free the policy.
   *
   * @param[in] policy  Policy to free. NULL is allowed.
   */
  void
  (*policy_free) (gvm_asset_identity_policy_t *policy);

  /**
   * @brief Match the converted inputs.
   *
   * @param[in] observation  Borrowed incoming identifiers.
   * @param[in] candidates  Borrowed stored snapshots.
   * @param[in] policy  Borrowed matching policy. Must not be NULL.
   * @param[out] decision  Owned result. NULL on failure.
   * @param[out] error  Optional error output. Must be empty on entry.
   *
   * @return TRUE on success, FALSE on failure.
   */
  gboolean
  (*decide) (const gvm_asset_identity_observation_t *observation,
             const GPtrArray *candidates,
             const gvm_asset_identity_policy_t *policy,
             gvm_asset_identity_decision_t **decision, GError **error);

  /**
   * @brief Free the library decision.
   *
   * @param[in] decision  Decision to free. NULL is allowed.
   */
  void
  (*decision_free) (gvm_asset_identity_decision_t *decision);
} asset_identity_api;

/**
 * @brief Get the library error domain without linking to Go.
 *
 * @return Library error domain.
 */
static GQuark
asset_identity_error_quark (void)
{
  return g_quark_from_static_string ("gvm-asset-identity-error");
}

/**
 * @brief Load and check the library once per worker.
 *
 * Keep the library loaded until exit, even if initialization fails.
 * Reject inherited runtimes and incomplete loads.
 *
 * @param[out] error  Optional error destination, initially empty.
 * @return TRUE if ready, FALSE on failure.
 */
static gboolean
asset_identity_load (GError **error)
{
  if (error && *error)
    return FALSE;
  if (asset_identity_handle)
    {
      if (asset_identity_pid != getpid () || !asset_identity_ready)
        {
          g_set_error_literal (
            error, asset_identity_error_quark (),
            GVM_ASSET_IDENTITY_ERROR_INTERNAL,
            "Asset identity runtime was inherited across fork "
            "or failed to initialize");
          return FALSE;
        }
      return TRUE;
    }
  asset_identity_handle =
    dlopen (GVM_ASSET_IDENTITY_LIBRARY, RTLD_NOW | RTLD_LOCAL);
  if (!asset_identity_handle)
    {
      g_set_error (error, asset_identity_error_quark (),
                   GVM_ASSET_IDENTITY_ERROR_INTERNAL,
                   "Cannot load asset identity library: %s", dlerror ());
      return FALSE;
    }
  asset_identity_pid = getpid ();

  /* Resolve a symbol and copy its address to the function pointer. */
#define LOAD_IDENTITY_SYMBOL(member)                                           \
  do                                                                           \
    {                                                                          \
      void *symbol;                                                            \
      const char *message;                                                     \
      dlerror ();                                                              \
      symbol = dlsym (asset_identity_handle, "gvm_asset_identity_" #member);   \
      message = dlerror ();                                                    \
      if (message || !symbol)                                                  \
        {                                                                      \
          g_set_error (error, asset_identity_error_quark (),                   \
                       GVM_ASSET_IDENTITY_ERROR_INTERNAL,                      \
                       "Cannot resolve asset identity symbol %s: %s", #member, \
                       message ? message : "NULL symbol");                     \
          return FALSE;                                                        \
        }                                                                      \
      G_STATIC_ASSERT (sizeof (asset_identity_api.member) == sizeof symbol);   \
      memcpy (&asset_identity_api.member, &symbol, sizeof symbol);             \
    }                                                                          \
  while (0)

  LOAD_IDENTITY_SYMBOL (abi_version);
  LOAD_IDENTITY_SYMBOL (identifier_new);
  LOAD_IDENTITY_SYMBOL (observation_new);
  LOAD_IDENTITY_SYMBOL (observation_free);
  LOAD_IDENTITY_SYMBOL (candidate_new);
  LOAD_IDENTITY_SYMBOL (candidate_free);
  LOAD_IDENTITY_SYMBOL (policy_new_default);
  LOAD_IDENTITY_SYMBOL (policy_free);
  LOAD_IDENTITY_SYMBOL (decide);
  LOAD_IDENTITY_SYMBOL (decision_free);
#undef LOAD_IDENTITY_SYMBOL

  if (asset_identity_api.abi_version () != GVM_ASSET_IDENTITY_ABI_VERSION)
    {
      g_set_error_literal (error, asset_identity_error_quark (),
                           GVM_ASSET_IDENTITY_ERROR_INTERNAL,
                           "Incompatible asset identity library ABI");
      return FALSE;
    }
  asset_identity_ready = TRUE;
  return TRUE;
}

/**
 * @brief Convert GVMD identifiers to library identifiers.
 *
 * The two enums use different values. Converted identifiers have no scope.
 * Reject unsupported types. The caller frees the output, including on error.
 *
 * @param[in] source          GVMD identifier map. NULL means no identifiers.
 * @param[in,out] identifiers  Library array to append to. Owns added values.
 * @param[out] error          Optional error output. Must be empty on entry.
 *
 * @return TRUE on success, FALSE for an unsupported type.
 */
static gboolean
asset_identifiers_to_library (GHashTable *source, GPtrArray *identifiers,
                              GError **error)
{
  GHashTableIter iter;
  gpointer key, value;

  if (!source)
    return TRUE;

  g_hash_table_iter_init (&iter, source);
  while (g_hash_table_iter_next (&iter, &key, &value))
    {
      gvm_asset_identity_identifier_type_t type;
      switch (GPOINTER_TO_INT (key))
        {
        case ASSET_IDENTIFIER_TYPE_IP:
          type = GVM_ASSET_IDENTITY_IP;
          break;
        case ASSET_IDENTIFIER_TYPE_HOSTNAME:
          type = GVM_ASSET_IDENTITY_HOSTNAME;
          break;
        case ASSET_IDENTIFIER_TYPE_MAC:
          type = GVM_ASSET_IDENTITY_MAC;
          break;
        case ASSET_IDENTIFIER_TYPE_AGENT_ID:
          type = GVM_ASSET_IDENTITY_AGENT_ID;
          break;
        case ASSET_IDENTIFIER_TYPE_CONTAINER_DIGEST:
          g_set_error_literal (
            error, asset_identity_error_quark (),
            GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT,
            "Container digest identifiers are unsupported by "
            "the installed asset identity library");
          return FALSE;
        default:
          g_set_error (error, asset_identity_error_quark (),
                       GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT,
                       "Unsupported gvmd asset identifier type %d",
                       GPOINTER_TO_INT (key));
          return FALSE;
        }

      if (value)
        {
          GList *values = g_hash_table_get_keys (value);
          values = g_list_sort (values, (GCompareFunc) g_strcmp0);
          for (GList *item = values; item; item = item->next)
            g_ptr_array_add (identifiers, asset_identity_api.identifier_new (
                               type, item->data));
          g_list_free (values);
        }
    }
  return TRUE;
}

/**
 * @brief Convert inputs and call the library.
 *
 * Borrow inputs and policy. NULL policy uses library defaults.
 * Free temporary data here. The caller frees the returned library decision.
 * On failure, return FALSE with a NULL decision and an error.
 *
 * @param[in] observation      Incoming snapshot identifiers.
 * @param[in] candidates       Stored scan snapshots.
 * @param[in] candidate_count  Snapshot count. Zero permits NULL candidates.
 * @param[in] policy           Borrowed policy. NULL uses library defaults.
 * @param[out] decision        Owned library decision. NULL on failure.
 * @param[out] error           Optional error output. Must be empty on entry.
 *
 * @return TRUE on success, FALSE on failure.
 */
static gboolean
asset_identity_decide (const asset_target_obs_t *observation,
                       const asset_candidate_t *candidates,
                       size_t candidate_count,
                       const gvm_asset_identity_policy_t *policy,
                       gvm_asset_identity_decision_t **decision, GError **error)
{
  gvm_asset_identity_observation_t *converted_observation;
  gvm_asset_identity_policy_t *default_policy = NULL;
  GPtrArray *converted_candidates;
  gboolean success = FALSE;

  if (decision)
    *decision = NULL;
  if (error && *error)
    return FALSE;
  if (!observation || !decision || (!candidates && candidate_count)
      || candidate_count > ASSET_IDENTITY_MAX_CANDIDATES)
    {
      g_set_error_literal (error, asset_identity_error_quark (),
                           GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT,
                           "Invalid asset reconciliation inputs or output");
      return FALSE;
    }

  if (!asset_identity_load (error))
    return FALSE;

  if (!policy)
    {
      default_policy = asset_identity_api.policy_new_default (error);
      if (!default_policy)
        return FALSE;
      policy = default_policy;
    }

  converted_observation = asset_identity_api.observation_new ();
  converted_candidates = g_ptr_array_new_with_free_func (
    (GDestroyNotify) asset_identity_api.candidate_free);
  if (!asset_identifiers_to_library (observation->identifiers,
                                     converted_observation->identifiers, error))
    goto cleanup;

  for (size_t i = 0; i < candidate_count; i++)
    {
      gvm_asset_identity_candidate_t *candidate;
      gint64 seconds = (gint64) candidates[i].last_seen;

      if ((time_t) seconds != candidates[i].last_seen
          || ((time_t) -1 > (time_t) 0 && seconds < 0))
        {
          g_set_error (error, asset_identity_error_quark (),
                       GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT,
                       "Candidate %zu timestamp cannot be represented", i);
          goto cleanup;
        }
      candidate = asset_identity_api.candidate_new (candidates[i].asset_key);
      candidate->last_seen =
        (gvm_asset_identity_timestamp_t){seconds != 0, seconds, 0};
      g_ptr_array_add (converted_candidates, candidate);
      if (!asset_identifiers_to_library (candidates[i].identifiers,
                                         candidate->identifiers, error))
        goto cleanup;
    }

  success = asset_identity_api.decide (
    converted_observation, converted_candidates, policy, decision, error);
cleanup:
  g_ptr_array_unref (converted_candidates);
  asset_identity_api.observation_free (converted_observation);
  asset_identity_api.policy_free (default_policy);
  return success;
}

/**
 * @brief Match target snapshots and return a GVMD decision.
 *
 * @param[in] observation      Incoming snapshot identifiers.
 * @param[in] candidates       Eligible snapshots in caller order.
 * @param[in] candidate_count  Snapshot count. Zero permits NULL candidates.
 * @param[out] decision        New or reset output. Empty on failure.
 * @param[out] error           Optional error output. Must be empty on entry.
 * @return TRUE on success, FALSE on failure.
 */
gboolean
asset_keys_target_merge_decide (const asset_target_obs_t *observation,
                                const asset_candidate_t *candidates,
                                size_t candidate_count,
                                asset_merge_decision_t *decision,
                                GError **error)
{
  gvm_asset_identity_decision_t *result = NULL;
  gboolean success = FALSE;

  if (decision)
    *decision = (asset_merge_decision_t){0};
  if (error && *error)
    return FALSE;
  if (!decision)
    {
      g_set_error_literal (error, asset_identity_error_quark (),
                           GVM_ASSET_IDENTITY_ERROR_INVALID_INPUT,
                           "Missing asset merge decision output");
      return FALSE;
    }
  if (!asset_identity_decide (observation, candidates, candidate_count, NULL,
                              &result, error))
    return FALSE;

  /* Check keys and indices before returning the result. */
  if (!result || !result->merge_indices
      || (result->action != GVM_ASSET_IDENTITY_CREATE
          && result->action != GVM_ASSET_IDENTITY_REUSE)
      || result->needs_new_key != (result->action == GVM_ASSET_IDENTITY_CREATE)
      || result->has_selected_index != !result->needs_new_key
      || (result->has_selected_index
          && (result->selected_index >= candidate_count
              || g_strcmp0 (result->selected_key,
                            candidates[result->selected_index].asset_key))))
    goto invalid_result;
  for (guint i = 0; i < result->merge_indices->len; i++)
    if (g_array_index (result->merge_indices, gsize, i) >= candidate_count)
      goto invalid_result;

  decision->needs_new_key = result->needs_new_key;
  if (result->has_selected_index)
    {
      decision->selected_index = result->selected_index;
      decision->selected_key = candidates[result->selected_index].asset_key;
    }
  decision->merge_indices = g_array_sized_new (FALSE, FALSE, sizeof (size_t),
                                               result->merge_indices->len);
  for (guint i = 0; i < result->merge_indices->len; i++)
    {
      size_t index = g_array_index (result->merge_indices, gsize, i);
      g_array_append_val (decision->merge_indices, index);
    }
  success = TRUE;
  goto cleanup;

invalid_result:
  g_set_error_literal (error, asset_identity_error_quark (),
                       GVM_ASSET_IDENTITY_ERROR_INTERNAL,
                       "Invalid asset identity library decision");
cleanup:
  asset_identity_api.decision_free (result);
  return success;
}
