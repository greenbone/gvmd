/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_sql_assets.c"

#include <cgreen/cgreen.h>
#include <stdarg.h>

typedef struct
{
  int kind, host, row;
} test_iterator_t;

static const gchar *host_ips[] = {"192.0.2.1", "192.0.2.2"};
static const gchar *details[][6][2] = {
  {{"agentID", "agent-a"},
   {"hostname", "machine-a"},
   {"MAC", "00:11:22:33:44:55"},
   {"NIC_IPS", "2001:db8::1"},
   {"MAC-Ifaces", "eth0|00:11:22:33:44:55|192.0.2.1"},
   {"MAC-Ifaces", "docker0|00:11:22:33:44:99|172.17.0.1"}},
  {{"agentID", "agent-b"},
   {"hostname", "machine-b"},
   {"MAC", "00:11:22:33:44:66"},
   {"NIC_IPS", "2001:db8::2"},
   {"MAC-Ifaces", "eth0|00:11:22:33:44:66|192.0.2.2"},
   {"MAC-Ifaces", "docker0|00:11:22:33:44:88|172.18.0.1"}}};
static GPtrArray *writes, *lookups;
static GHashTable *snapshot_values;
static gboolean in_assets, existing_hosts, dead;
static int stored_result_count, host_creations, snapshot_creations, commits;
static int reported_agents;
static resource_t last_id;

Describe (manage_sql_assets);
BeforeEach (manage_sql_assets)
{
  writes = g_ptr_array_new_with_free_func (g_free);
  lookups = g_ptr_array_new_with_free_func (g_free);
  snapshot_values =
    g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  in_assets = TRUE;
  existing_hosts = dead = FALSE;
  stored_result_count = host_creations = snapshot_creations = commits = 0;
  reported_agents = 2;
  last_id = 100;
  current_credentials.uuid = g_strdup ("test-user");
}

AfterEach (manage_sql_assets)
{
  if (identifiers)
    {
      for (guint i = 0; i < identifiers->len; i++)
        {
          identifier_t *id = g_ptr_array_index (identifiers, i);
          identifier_free (id);
        }
      array_free (identifiers);
      identifiers = NULL;
    }
  if (identifier_hosts)
    {
      array_free (identifier_hosts);
      identifier_hosts = NULL;
    }
  clear_snapshot_identifiers ();
  g_ptr_array_free (writes, TRUE);
  g_ptr_array_free (lookups, TRUE);
  g_hash_table_destroy (snapshot_values);
  g_clear_pointer (&current_credentials.uuid, g_free);
}

#if ENABLE_AGENTS
static void
seed_agent_identifiers (void)
{
  for (int host = 0; host < 2; host++)
    {
      for (int row = 0; row < 3; row++)
        add_host_identifier_to_arrays (&identifiers, &identifier_hosts,
                                       host_ips[host], details[host][row][0],
                                       details[host][row][1], "report-uuid",
                                       "Report Host Detail", "controller");
      host_add_agent_report_ip_identifier (42, host_ips[host], host_ips[host],
                                           "controller");
      host_add_agent_report_ip_identifier (42, host_ips[host],
                                           details[host][3][1], "controller");
    }
}
#endif /* ENABLE_AGENTS */

gchar *
__wrap_sql_quote (const gchar *value)
{
  return g_strdup (value);
}

void
__wrap_sql (const gchar *format, ...)
{
  va_list args;
  gchar *statement;

  va_start (args, format);
  statement = g_strdup_vprintf (format, args);
  va_end (args);
  if (g_str_has_prefix (statement, "INSERT into hosts"))
    {
      host_creations++;
      last_id++;
    }
  g_ptr_array_add (writes, statement);
}

int
__wrap_sql_int (const gchar *format, ...)
{
  if (strstr (format, "task_preferences"))
    return in_assets;
  if (strstr (format, "name = 'Host dead'"))
    return dead;
  assert_that (format, contains_string ("count(*) FROM report_hosts, results"));
  return stored_result_count;
}

int
__wrap_sql_int64 (long long *id, const gchar *format, ...)
{
  va_list args;
  gchar *statement;

  va_start (args, format);
  statement = g_strdup_vprintf (format, args);
  va_end (args);
  g_ptr_array_add (lookups, statement);
  *id = existing_hosts ? (strstr (statement, "agent-a") ? 501 : 502) : 0;
  return existing_hosts ? 0 : 1;
}

int
__wrap_sql_int64_ps (long long *id, const gchar *statement, ...)
{
  assert_that (statement, contains_string ("SELECT id FROM report_hosts"));
  *id = 1;
  return 0;
}

resource_t
__wrap_sql_last_insert_id (void)
{
  return last_id;
}

void
__wrap_sql_ps (const gchar *statement, ...)
{
  va_list args;
  const sql_param_t *first, *second, *third;

  va_start (args, statement);
  first = va_arg (args, const sql_param_t *);
  second = va_arg (args, const sql_param_t *);
  if (g_str_has_prefix (statement, "INSERT INTO asset_snapshots"))
    {
      const sql_param_t *type = va_arg (args, const sql_param_t *);
      const sql_param_t *scanner = va_arg (args, const sql_param_t *);
      const sql_param_t *identifier_type = va_arg (args, const sql_param_t *);
      const sql_param_t *agent_id = va_arg (args, const sql_param_t *);

      assert_that (type->value.int_value, is_equal_to (ASSET_TYPE_AGENT));
      assert_that (scanner->value.resource_value, is_equal_to (7));
      assert_that (identifier_type->value.int_value,
                   is_equal_to (ASSET_IDENTIFIER_TYPE_AGENT_ID));
      assert_that (agent_id->value.str_value,
                   is_equal_to_string (details[snapshot_creations][0][1]));
      assert_that (statement,
                   contains_string ("COALESCE ((SELECT s.asset_key"));
      assert_that (statement,
                   contains_string ("s.asset_type = $3 AND s.scanner = $4"));
      assert_that (statement, contains_string ("i.identifier_type = $5"));
      assert_that (statement, contains_string ("i.identifier_value = $6"));
      assert_that (statement, contains_string ("LIMIT 1), make_uuid ())"));
      snapshot_creations++;
      last_id++;
    }
  else if (g_str_has_prefix (statement,
                             "INSERT INTO asset_snapshot_identifiers"))
    {
      third = va_arg (args, const sql_param_t *);
      g_hash_table_add (
        snapshot_values,
        g_strdup_printf ("%lld:%d:%s", first->value.resource_value,
                         second->value.int_value, third->value.str_value));
    }
  else
    {
      assert_that (statement, contains_string ("UPDATE hosts SET name"));
      g_ptr_array_add (writes, g_strdup_printf ("host-name:%lld:%s",
                                                second->value.resource_value,
                                                first->value.str_value));
    }
  va_end (args);
}

void
__wrap_sql_begin_immediate (void)
{
}
void
__wrap_sql_commit (void)
{
  commits++;
}
gchar *
__wrap_report_uuid (report_t report)
{
  return g_strdup ("report-uuid");
}
scanner_t
__wrap_task_scanner (task_t task)
{
  return 7;
}

static void
test_iterator_init (iterator_t *iterator, int kind, int host)
{
  test_iterator_t *data = g_new0 (test_iterator_t, 1);
  data->kind = kind;
  data->host = host;
  data->row = -1;
  iterator->stmt = (sql_stmt_t *) data;
  iterator->done = FALSE;
}

void
__wrap_init_ps_iterator (iterator_t *iterator, const gchar *statement, ...)
{
  va_list args;
  const sql_param_t *param;
  const gchar *value;

  va_start (args, statement);
  param = va_arg (args, const sql_param_t *);
  if (g_str_has_prefix (statement, "SELECT DISTINCT rhd.value"))
    {
      assert_that (param->value.resource_value, is_equal_to (42));
      assert_that (statement, contains_string ("rh.report = $1"));
      assert_that (statement, contains_string ("rhd.name = 'agentID'"));
      assert_that (statement, contains_string ("rhd.value IS NOT NULL"));
      assert_that (statement, contains_string ("rhd.value <> ''"));
      test_iterator_init (iterator, 2, 0);
      va_end (args);
      return;
    }
  param = va_arg (args, const sql_param_t *);
  value = param->value.str_value;
  if (g_str_has_prefix (statement, "SELECT rh.host"))
    test_iterator_init (iterator, 1, strcmp (value, "agent-a") == 0 ? 0 : 1);
  else
    test_iterator_init (iterator,
                        strstr (statement, "'hostname', 'MAC'") ? 3 : 4,
                        strcmp (value, host_ips[0]) == 0 ? 0 : 1);
  va_end (args);
}

gboolean
__wrap_next (iterator_t *iterator)
{
  test_iterator_t *data = (test_iterator_t *) iterator->stmt;

  int rows = data->kind == 1 ? 1 : data->kind == 2 ? reported_agents : 6;
  while (++data->row < rows)
    {
      if (data->kind == 3 && data->row != 1 && data->row != 2)
        continue;
      if (data->kind == 4 && (data->row == 1 || data->row == 2))
        continue;
      return TRUE;
    }
  iterator->done = TRUE;
  return FALSE;
}

const gchar *
__wrap_iterator_string (iterator_t *iterator, int column)
{
  test_iterator_t *data = (test_iterator_t *) iterator->stmt;

  if (data->kind == 1)
    return host_ips[data->host];
  if (data->kind == 2)
    return details[data->row][0][1];
  return details[data->host][data->row][column];
}

void
__wrap_cleanup_iterator (iterator_t *iterator)
{
  g_free (iterator->stmt);
}

#if ENABLE_AGENTS
static gboolean
has_host_identifier (resource_t host, const gchar *name, const gchar *value)
{
  gchar *host_text = g_strdup_printf ("VALUES (make_uuid (), %lld,", host);
  gchar *identifier_text = g_strdup_printf ("'%s', '', '%s'", name, value);
  gboolean found = FALSE;

  for (guint i = 0; i < writes->len; i++)
    {
      const gchar *statement = g_ptr_array_index (writes, i);
      if (strstr (statement, "INSERT into host_identifiers")
          && strstr (statement, host_text)
          && strstr (statement, identifier_text))
        found = TRUE;
    }
  g_free (host_text);
  g_free (identifier_text);
  return found;
}

Ensure (manage_sql_assets, agents_store_separate_hosts_and_aliases)
{
  stored_result_count = 1;
  seed_agent_identifiers ();
  hosts_set_identifiers (42);
  assert_that (host_creations, is_equal_to (2));
  assert_that (has_host_identifier (101, "agentID", "agent-a"), is_true);
  assert_that (has_host_identifier (101, "ip", "192.0.2.1"), is_true);
  assert_that (has_host_identifier (101, "ip", "2001:db8::1"), is_true);
  assert_that (has_host_identifier (102, "agentID", "agent-b"), is_true);
  assert_that (has_host_identifier (102, "ip", "2001:db8::2"), is_true);
  assert_that (has_host_identifier (101, "ip", "2001:db8::2"), is_false);
  assert_that (has_host_identifier (101, "ip", "172.17.0.1"), is_false);
  assert_that (identifiers, is_null);
  assert_that (identifier_hosts, is_null);
}

Ensure (manage_sql_assets, agent_aliases_preserve_existing_host_selection)
{
  stored_result_count = 1;
  seed_agent_identifiers ();
  existing_hosts = TRUE;
  hosts_set_identifiers (42);
  assert_that (host_creations, is_equal_to (0));
  assert_that (has_host_identifier (501, "ip", "192.0.2.1"), is_true);
  assert_that (has_host_identifier (502, "ip", "2001:db8::2"), is_true);
  assert_that (g_ptr_array_index (lookups, 0),
               contains_string ("name = 'agentID'"));
  assert_that (g_ptr_array_index (lookups, 0),
               contains_string ("WHERE name = '192.0.2.1'"));
  assert_that (g_ptr_array_index (lookups, 0),
               does_not_contain_string ("2001:db8::1"));
}

Ensure (manage_sql_assets, disabled_asset_storage_and_dead_hosts_are_respected)
{
  stored_result_count = 1;
  in_assets = FALSE;
  host_add_agent_report_ip_identifier (42, host_ips[0], "2001:db8::1",
                                       "controller");
  assert_that (identifiers, is_null);
  assert_that (identifier_hosts, is_null);
  assert_that (writes->len, is_equal_to (0));
  in_assets = TRUE;
  dead = TRUE;
  seed_agent_identifiers ();
  hosts_set_identifiers (42);
  assert_that (writes->len, is_equal_to (0));
}
#endif /* ENABLE_AGENTS */

Ensure (manage_sql_assets, hosts_without_results_are_not_stored)
{
#if ENABLE_AGENTS
  seed_agent_identifiers ();
  hosts_set_identifiers (42);
  assert_that (writes->len, is_equal_to (0));
  assert_that (lookups->len, is_equal_to (0));
#endif /* ENABLE_AGENTS */
  add_host_identifier_to_arrays (&identifiers, &identifier_hosts, host_ips[0],
                                 "hostname", "network-host", "report-uuid",
                                 "Report Host Detail", "scanner");
  hosts_set_identifiers (42);
  assert_that (writes->len, is_equal_to (0));
  assert_that (lookups->len, is_equal_to (0));
}

#if ENABLE_AGENTS
Ensure (manage_sql_assets, snapshots_store_all_identifiers_on_the_correct_agent)
{
  in_assets = FALSE;
  asset_snapshot_add_report_host_identifier (host_ips[0], "agentID", "agent-a",
                                             "report-uuid", "controller");
  asset_snapshots_agent (42, 43);
  assert_that (snapshot_creations, is_equal_to (2));
  assert_that (commits, is_equal_to (2));
  const int types[] = {ASSET_IDENTIFIER_TYPE_AGENT_ID, ASSET_IDENTIFIER_TYPE_IP,
                       ASSET_IDENTIFIER_TYPE_IP, ASSET_IDENTIFIER_TYPE_HOSTNAME,
                       ASSET_IDENTIFIER_TYPE_MAC};
  const gchar *values[] = {"agent-a", "192.0.2.1", "2001:db8::1", "machine-a",
                           "00:11:22:33:44:55"};
  for (guint i = 0; i < G_N_ELEMENTS (types); i++)
    {
      gchar *key = g_strdup_printf ("101:%d:%s", types[i], values[i]);
      assert_that (g_hash_table_contains (snapshot_values, key), is_true);
      g_free (key);
    }
  gchar *key = g_strdup_printf ("102:%d:2001:db8::2", ASSET_IDENTIFIER_TYPE_IP);
  assert_that (g_hash_table_contains (snapshot_values, key), is_true);
  g_free (key);
  key = g_strdup_printf ("101:%d:2001:db8::2", ASSET_IDENTIFIER_TYPE_IP);
  assert_that (g_hash_table_contains (snapshot_values, key), is_false);
  g_free (key);
  assert_that (g_hash_table_size (snapshot_values), is_equal_to (10));
  assert_that (snapshot_identifiers, is_null);
  assert_that (snapshot_identifier_hosts, is_null);
}

Ensure (manage_sql_assets, snapshots_include_only_reported_agents)
{
  reported_agents = 1;
  asset_snapshots_agent (42, 43);
  assert_that (snapshot_creations, is_equal_to (1));
  assert_that (g_hash_table_size (snapshot_values), is_equal_to (5));
}

Ensure (manage_sql_assets, snapshots_skip_reports_without_agent_ids)
{
  reported_agents = 0;
  asset_snapshot_add_report_host_identifier (host_ips[0], "hostname", "machine",
                                             "report-uuid", "controller");
  asset_snapshots_agent (42, 43);
  assert_that (snapshot_creations, is_equal_to (0));
  assert_that (commits, is_equal_to (0));
  assert_that (snapshot_identifiers, is_null);
  assert_that (snapshot_identifier_hosts, is_null);
}
#endif /* ENABLE_AGENTS */

int
main (int argc, char **argv)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (suite, manage_sql_assets,
                         hosts_without_results_are_not_stored);
#if ENABLE_AGENTS
  add_test_with_context (suite, manage_sql_assets,
                         agents_store_separate_hosts_and_aliases);
  add_test_with_context (suite, manage_sql_assets,
                         agent_aliases_preserve_existing_host_selection);
  add_test_with_context (suite, manage_sql_assets,
                         disabled_asset_storage_and_dead_hosts_are_respected);
  add_test_with_context (suite, manage_sql_assets,
                         snapshots_store_all_identifiers_on_the_correct_agent);
  add_test_with_context (suite, manage_sql_assets,
                         snapshots_include_only_reported_agents);
  add_test_with_context (suite, manage_sql_assets,
                         snapshots_skip_reports_without_agent_ids);
#endif /* ENABLE_AGENTS */
  int result = run_test_suite (suite, create_text_reporter ());
  destroy_test_suite (suite);
  return result;
}
