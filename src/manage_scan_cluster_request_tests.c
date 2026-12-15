/* Copyright (C) 2026 Greenbone AG
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "manage_scan_cluster.c"

#include <cgreen/cgreen.h>

static gint64 now_us, attempt_us;
static int attempts, failures, sleeps, connector_frees, server_delay,
  builder_failure, builder_failure_after, null_response_at;
static gboolean allowed, abort_in_wait, abort_after_request, partial_response,
  connector_new_fails, wait_fails;
static gvm_scan_node_manager_error_t request_error;
static int http_status;
static GArray *request_limits, *connect_limits;
static int connector_token;
static const char *expected_creation_key;
static int create_requests, get_requests, cancel_requests, success_http_status;
#define CREATION_KEY "22222222-2222-4222-8222-222222222222"
#define READINESS_INSTANCE_ID "33333333-3333-4333-8333-333333333333"
static const char *expected_instance_id, *readiness_response_id, *readiness_url;
static gboolean readiness_responses;
static gvm_scan_cluster_instance_type_t readiness_instance_type;
static gvm_scan_cluster_instance_state_t readiness_states[8];
static guint readiness_state_count, readiness_state_index;

Describe (manage_scan_cluster_request);
BeforeEach (manage_scan_cluster_request)
{
  cleanup_scan_cluster_config ();
  node_manager_base_url = g_strdup ("https://node-manager.test");
  node_manager_client_cert = g_strdup ("node-cert");
  node_manager_client_key = g_strdup ("node-key");
  node_manager_ca_cert = g_strdup ("node-ca");
  scan_cluster_scanner_client_cert = g_strdup ("scanner-cert");
  scan_cluster_scanner_client_key = g_strdup ("scanner-key");
  scan_cluster_scanner_ca_cert = g_strdup ("scanner-ca");
  for (guint i = 0; i < G_N_ELEMENTS (scan_cluster_timings); i++)
    scan_cluster_timings[i].value = scan_cluster_timings[i].default_value;
  now_us = G_TIME_SPAN_SECOND;
  attempt_us = 0;
  attempts = failures = sleeps = connector_frees = server_delay = 0;
  expected_instance_id = "stable-id";
  expected_creation_key = "stable-id";
  create_requests = get_requests = cancel_requests = 0;
  success_http_status = 200;
  readiness_responses = FALSE;
  readiness_response_id = READINESS_INSTANCE_ID;
  readiness_url = "https://scanner.test/gateway///";
  readiness_instance_type = GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;
  readiness_state_count = readiness_state_index = 0;
  builder_failure = -1;
  builder_failure_after = null_response_at = 0;
  connector_new_fails = wait_fails = FALSE;
  allowed = TRUE;
  abort_in_wait = abort_after_request = partial_response = FALSE;
  request_error = GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE;
  http_status = 503;
  request_limits = g_array_new (FALSE, FALSE, sizeof (long));
  connect_limits = g_array_new (FALSE, FALSE, sizeof (long));
}
AfterEach (manage_scan_cluster_request)
{
  cleanup_scan_cluster_config ();
  g_array_free (request_limits, TRUE);
  g_array_free (connect_limits, TRUE);
}

gint64
__wrap_g_get_monotonic_time (void)
{
  return now_us;
}
int
__wrap_gvm_usleep (unsigned int duration)
{
  assert_that (duration <= G_TIME_SPAN_SECOND, is_true);
  now_us += duration;
  sleeps++;
  if (abort_in_wait)
    allowed = FALSE;
  return wait_fails ? -1 : 0;
}

gvm_scan_node_manager_connector_t
__wrap_gvm_scan_node_manager_connector_new (void)
{
  return connector_new_fails
           ? NULL
           : (gvm_scan_node_manager_connector_t) &connector_token;
}
void
__wrap_gvm_scan_node_manager_connector_free (
  gvm_scan_node_manager_connector_t connector)
{
  assert_that (
    connector,
    is_equal_to ((gvm_scan_node_manager_connector_t) &connector_token));
  connector_frees++;
}

gvm_scan_node_manager_error_t
__wrap_gvm_scan_node_manager_connector_builder (
  gvm_scan_node_manager_connector_t connector,
  gvm_scan_node_manager_conn_opt_t opt, const void *value)
{
  assert_that (
    connector,
    is_equal_to ((gvm_scan_node_manager_connector_t) &connector_token));
  if ((int) opt == builder_failure && attempts >= builder_failure_after)
    return GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
  switch (opt)
    {
    case GVM_SCAN_NODE_MANAGER_BASE_URL:
      assert_that ((const char *) value,
                   is_equal_to_string ("https://node-manager.test"));
      break;
    case GVM_SCAN_NODE_MANAGER_CERT:
      assert_that ((const char *) value, is_equal_to_string ("node-cert"));
      break;
    case GVM_SCAN_NODE_MANAGER_KEY:
      assert_that ((const char *) value, is_equal_to_string ("node-key"));
      break;
    case GVM_SCAN_NODE_MANAGER_CA_CERT:
      assert_that ((const char *) value, is_equal_to_string ("node-ca"));
      break;
    case GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS:
      g_array_append_val (request_limits, *(const long *) value);
      break;
    case GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS:
      g_array_append_val (connect_limits, *(const long *) value);
      break;
    }
  return GVM_SCAN_NODE_MANAGER_OK;
}

static gboolean
check_lifecycle (gpointer lifecycle_context)
{
  assert_that (lifecycle_context, is_equal_to (&allowed));
  return allowed;
}

static gvm_scan_node_manager_response_t *
perform (void)
{
  attempts++;
  now_us += attempt_us;
  assert_that (request_limits->len, is_equal_to (attempts));
  assert_that (connect_limits->len, is_equal_to (attempts));
  long request_ms = g_array_index (request_limits, long, attempts - 1);
  long connect_ms = g_array_index (connect_limits, long, attempts - 1);
  assert_that (request_ms > 0 && connect_ms > 0 && connect_ms <= request_ms,
               is_true);
  if (attempts == null_response_at)
    return NULL;

  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_response_new ();
  response->error =
    attempts <= failures ? request_error : GVM_SCAN_NODE_MANAGER_OK;
  response->http_status =
    attempts <= failures ? http_status : success_http_status;
  if (attempts <= failures)
    response->error_message = g_strdup ("node-manager diagnostic");
  response->retry_after = server_delay;
  if (partial_response || abort_after_request)
    {
      response->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
      response->data.instance = gvm_scan_cluster_instance_new ();
      response->data.instance->instance_id = g_strdup ("returned-instance");
    }
  if (readiness_responses && response->error == GVM_SCAN_NODE_MANAGER_OK)
    {
      if (response->data_type == GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE)
        gvm_scan_cluster_instance_free (response->data.instance);
      response->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
      response->data.instance = gvm_scan_cluster_instance_new ();
      response->data.instance->instance_id = g_strdup (readiness_response_id);
      response->data.instance->base_url = g_strdup (readiness_url);
      response->data.instance->instance_type = readiness_instance_type;
      response->data.instance->state = readiness_states[MIN (
        readiness_state_index, readiness_state_count - 1)];
      readiness_state_index++;
    }
  if (abort_after_request)
    allowed = FALSE;
  return response;
}

gvm_scan_node_manager_response_t *
__wrap_gvm_scan_node_manager_create_instance (
  gvm_scan_node_manager_connector_t connector,
  gvm_scan_cluster_instance_type_t type, const char *cert, const char *key)
{
  (void) connector;
  assert_that (type,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE));
  assert_that (cert, is_equal_to_string ("scanner-cert"));
  assert_that (key, is_equal_to_string (expected_creation_key));
  create_requests++;
  return perform ();
}
gvm_scan_node_manager_response_t *
__wrap_gvm_scan_node_manager_get_instance (
  gvm_scan_node_manager_connector_t connector, const char *id)
{
  (void) connector;
  assert_that (id, is_equal_to_string (expected_instance_id));
  get_requests++;
  return perform ();
}
gvm_scan_node_manager_response_t *
__wrap_gvm_scan_node_manager_cancel_instance (
  gvm_scan_node_manager_connector_t connector, const char *id)
{
  (void) connector;
  assert_that (id, is_equal_to_string (expected_instance_id));
  cancel_requests++;
  return perform ();
}

static scan_cluster_request_result_t
run_request (scan_cluster_request_type_t type, gint64 deadline,
             gvm_scan_node_manager_response_t **response)
{
  if (type == SCAN_CLUSTER_REQUEST_GET && !deadline)
    return scan_cluster_node_manager_get_instance ("stable-id", check_lifecycle,
                                                   &allowed, response);

  /* Exercise shared retry/control behavior independently of classification. */
  return scan_cluster_node_manager_request (
    type, "stable-id", deadline, check_lifecycle, &allowed, response);
}

Ensure (manage_scan_cluster_request,
        retry_classification_keeps_creation_and_nontransient_errors_distinct)
{
  const struct
  {
    gvm_scan_node_manager_error_t error;
    gboolean retry;
  } cases[] = {
    {GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED, TRUE},
    {GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS, TRUE},
    {GVM_SCAN_NODE_MANAGER_SERVER_ERROR, TRUE},
    {GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE, TRUE},
    {GVM_SCAN_NODE_MANAGER_ACCESS_DENIED, FALSE},
    {GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST, FALSE},
    {GVM_SCAN_NODE_MANAGER_INVALID_REQUEST, FALSE},
    {GVM_SCAN_NODE_MANAGER_NOT_FOUND, FALSE},
    {GVM_SCAN_NODE_MANAGER_INVALID_OPT, FALSE},
    {GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED, FALSE},
    {GVM_SCAN_NODE_MANAGER_INVALID_VALUE, FALSE},
    {GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE, FALSE},
    {GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR, FALSE},
  };
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gvm_scan_node_manager_response_t response = {.error = cases[i].error};
      assert_that (
        scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_CREATE),
        is_equal_to (cases[i].retry));
    }
  gvm_scan_node_manager_response_t response = {
    .error = GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS};
  assert_that (
    scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_CREATE),
    is_true);
  assert_that (
    scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_GET),
    is_false);
  assert_that (
    scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_CANCEL),
    is_false);
  response.error = GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR;
  response.http_status = 502;
  assert_that (
    scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_GET),
    is_true);
  response.http_status = 504;
  assert_that (
    scan_cluster_request_retryable (&response, SCAN_CLUSTER_REQUEST_CANCEL),
    is_true);
}

Ensure (manage_scan_cluster_request,
        retry_delay_uses_maximum_and_keeps_body_and_timeouts_stable)
{
  const struct
  {
    int server, configured, delay;
  } cases[] = {{0, 5, 5}, {2, 5, 5}, {5, 5, 5}, {8, 5, 8},
               {5, 0, 5}, {0, 0, 0}, {-1, 5, 5}};
  for (int type = SCAN_CLUSTER_REQUEST_CREATE;
       type <= SCAN_CLUSTER_REQUEST_CANCEL; type++)
    for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
      {
        attempts = sleeps = connector_frees = 0;
        now_us = G_TIME_SPAN_SECOND;
        g_array_set_size (request_limits, 0);
        g_array_set_size (connect_limits, 0);
        failures = 1;
        server_delay = cases[i].server;
        scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_DELAY]
          .value = cases[i].configured;
        gvm_scan_node_manager_response_t *response = NULL;
        assert_that (run_request (type, 0, &response),
                     is_equal_to (SCAN_CLUSTER_REQUEST_COMPLETE));
        assert_that (attempts, is_equal_to (cases[i].delay ? 2 : 1));
        assert_that (
          now_us - G_TIME_SPAN_SECOND,
          is_equal_to ((gint64) cases[i].delay * G_TIME_SPAN_SECOND));
        assert_that (response->error,
                     is_equal_to (cases[i].delay ? GVM_SCAN_NODE_MANAGER_OK
                                                 : request_error));
        assert_that (connector_frees, is_equal_to (1));
        for (guint attempt = 0; attempt < request_limits->len; attempt++)
          {
            assert_that (g_array_index (request_limits, long, attempt),
                         is_equal_to (60000));
            assert_that (g_array_index (connect_limits, long, attempt),
                         is_equal_to (10000));
          }
        gvm_scan_node_manager_response_free (response);
      }
}

Ensure (manage_scan_cluster_request,
        minimum_window_honors_scheduled_retry_but_schedules_no_more)
{
  failures = 100;
  server_delay = 8;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW].value = 2;
  gvm_scan_node_manager_response_t *response = NULL;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_COMPLETE));
  assert_that (attempts, is_equal_to (2));
  assert_that (now_us, is_equal_to (9 * G_TIME_SPAN_SECOND));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        readiness_caps_each_request_and_overrides_retry_window)
{
  failures = 1;
  attempt_us = 250000;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_DELAY].value = 1;
  gvm_scan_node_manager_response_t *response = NULL;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_GET,
                            now_us + 3 * G_TIME_SPAN_SECOND, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_COMPLETE));
  assert_that (attempts, is_equal_to (2));
  assert_that (g_array_index (request_limits, long, 0), is_equal_to (3000));
  assert_that (g_array_index (request_limits, long, 1), is_equal_to (1750));
  gvm_scan_node_manager_response_free (response);
  attempts = 0;
  g_array_set_size (request_limits, 0);
  g_array_set_size (connect_limits, 0);
  failures = 100;
  server_delay = 10;
  attempt_us = 0;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_GET,
                            now_us + 2 * G_TIME_SPAN_SECOND, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_DEADLINE));
  assert_that (attempts, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
  assert_that (run_request (SCAN_CLUSTER_REQUEST_GET, now_us + 999, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_DEADLINE));
  assert_that (response, is_null);
  assert_that (attempts, is_equal_to (1));
}

Ensure (manage_scan_cluster_request,
        cancellation_is_checked_during_wait_and_after_creation)
{
  failures = 1;
  abort_in_wait = TRUE;
  gvm_scan_node_manager_response_t *response = NULL;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ABORTED));
  assert_that (attempts, is_equal_to (1));
  assert_that (sleeps, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
  allowed = TRUE;
  abort_in_wait = FALSE;
  abort_after_request = TRUE;
  failures = 0;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ABORTED));
  assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  assert_that (response->data.instance->instance_id,
               is_equal_to_string ("returned-instance"));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        disabled_retries_drop_partial_transfer_bodies_and_bound_connection_time)
{
  failures = 100;
  request_error = GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED;
  http_status = -1;
  partial_response = TRUE;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW].value = 0;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_CONNECT_TIMEOUT].value =
    90;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_REQUEST_TIMEOUT].value =
    10;
  gvm_scan_node_manager_response_t *response = NULL;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CANCEL, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_COMPLETE));
  assert_that (attempts, is_equal_to (1));
  assert_that (sleeps, is_equal_to (0));
  assert_that (response->data_type,
               is_equal_to (GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE));
  assert_that (response->data.instance, is_null);
  assert_that (g_array_index (connect_limits, long, 0), is_equal_to (10000));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        unavailable_configuration_and_builder_failures_send_nothing)
{
  gvm_scan_node_manager_response_t *response = NULL;
  for (int opt = GVM_SCAN_NODE_MANAGER_CA_CERT;
       opt <= GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS; opt++)
    {
      builder_failure = opt;
      assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
                   is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
      assert_that (attempts, is_equal_to (0));
      assert_that (response, is_null);
    }
  cleanup_scan_cluster_config ();
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
  assert_that (attempts, is_equal_to (0));
}

Ensure (manage_scan_cluster_request,
        local_failures_after_retry_are_not_complete)
{
  failures = 1;
  null_response_at = 2;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
  assert_that (attempts, is_equal_to (2));
  assert_that (response, is_null);
  assert_that (connector_frees, is_equal_to (1));

  attempts = connector_frees = 0;
  g_array_set_size (request_limits, 0);
  g_array_set_size (connect_limits, 0);
  null_response_at = 0;
  builder_failure = GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS;
  builder_failure_after = 1;

  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
  assert_that (attempts, is_equal_to (1));
  assert_that (response->error,
               is_equal_to (GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE));
  assert_that (connector_frees, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        initial_abort_and_local_failures_are_bounded)
{
  gvm_scan_node_manager_response_t *response = NULL;
  allowed = FALSE;

  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ABORTED));
  assert_that (attempts, is_equal_to (0));
  assert_that (connector_frees, is_equal_to (0));

  allowed = TRUE;
  connector_new_fails = TRUE;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_GET, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
  assert_that (attempts, is_equal_to (0));

  connector_new_fails = FALSE;
  failures = 1;
  wait_fails = TRUE;
  assert_that (run_request (SCAN_CLUSTER_REQUEST_CANCEL, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_ERROR));
  assert_that (attempts, is_equal_to (1));
  assert_that (sleeps, is_equal_to (1));
  assert_that (connector_frees, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        request_overrunning_deadline_preserves_known_instance)
{
  gvm_scan_node_manager_response_t *response = NULL;
  attempt_us = 2 * G_TIME_SPAN_SECOND;
  partial_response = TRUE;

  assert_that (run_request (SCAN_CLUSTER_REQUEST_CREATE,
                            now_us + G_TIME_SPAN_SECOND, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_DEADLINE));
  assert_that (attempts, is_equal_to (1));
  assert_that (response->data.instance->instance_id,
               is_equal_to_string ("returned-instance"));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        timeout_conversion_preserves_maximum_values)
{
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_REQUEST_TIMEOUT].value =
    MIN (G_MAXINT, LONG_MAX / 1000);
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_CONNECT_TIMEOUT].value =
    MIN (G_MAXINT, LONG_MAX / 1000);
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (run_request (SCAN_CLUSTER_REQUEST_GET, 0, &response),
               is_equal_to (SCAN_CLUSTER_REQUEST_COMPLETE));
  assert_that (g_array_index (request_limits, long, 0),
               is_equal_to ((long) MIN (G_MAXINT, LONG_MAX / 1000) * 1000));
  assert_that (g_array_index (connect_limits, long, 0),
               is_equal_to (g_array_index (request_limits, long, 0)));
  gvm_scan_node_manager_response_free (response);
}

/**
 * @brief Prepare a sequence of instance responses and reset request history.
 */
static void
prepare_readiness (const gvm_scan_cluster_instance_state_t *states, guint count)
{
  g_assert (count && count <= G_N_ELEMENTS (readiness_states));
  memcpy (readiness_states, states, count * sizeof (*states));
  readiness_state_count = count;
  readiness_state_index = 0;
  expected_instance_id = READINESS_INSTANCE_ID;
  readiness_responses = TRUE;
  attempts = sleeps = connector_frees = 0;
  create_requests = get_requests = cancel_requests = 0;
  now_us = G_TIME_SPAN_SECOND;
  g_array_set_size (request_limits, 0);
  g_array_set_size (connect_limits, 0);
}

static scan_cluster_readiness_result_t
wait_for_readiness (gvm_scan_node_manager_response_t **response)
{
  return scan_cluster_node_manager_wait_for_readiness (
    READINESS_INSTANCE_ID, check_lifecycle, &allowed, response);
}

Ensure (manage_scan_cluster_request, readiness_polls_with_one_deadline)
{
  const gvm_scan_cluster_instance_state_t states[] = {
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED,
    GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING,
    GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE};
  prepare_readiness (states, G_N_ELEMENTS (states));
  scan_cluster_timings[SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT].value =
    7;
  attempt_us = 250000;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_READY));
  assert_that (attempts, is_equal_to (3));
  assert_that (connector_frees, is_equal_to (3));
  assert_that (g_array_index (request_limits, long, 0), is_equal_to (7000));
  assert_that (g_array_index (request_limits, long, 1), is_equal_to (4750));
  assert_that (g_array_index (request_limits, long, 2), is_equal_to (2500));
  assert_that (now_us, is_equal_to (5750000));
  assert_that (response->data.instance->base_url,
               is_equal_to_string ("https://scanner.test/gateway"));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, readiness_accepts_available_and_idling)
{
  const gvm_scan_cluster_instance_state_t states[] = {
    GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE,
    GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING};

  for (guint i = 0; i < G_N_ELEMENTS (states); i++)
    {
      prepare_readiness (&states[i], 1);
      gvm_scan_node_manager_response_t *response = NULL;
      assert_that (wait_for_readiness (&response),
                   is_equal_to (SCAN_CLUSTER_READINESS_READY));
      assert_that (attempts, is_equal_to (1));
      assert_that (sleeps, is_equal_to (0));
      assert_that (response->data.instance->state, is_equal_to (states[i]));
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request, readiness_distinguishes_terminal_states)
{
  const struct
  {
    gvm_scan_cluster_instance_state_t state;
    scan_cluster_readiness_result_t result;
  } cases[] = {
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED, SCAN_CLUSTER_READINESS_CANCELED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED, SCAN_CLUSTER_READINESS_ERROR},
    {(gvm_scan_cluster_instance_state_t) 99, SCAN_CLUSTER_READINESS_ERROR},
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      prepare_readiness (&cases[i].state, 1);
      gvm_scan_node_manager_response_t *response = NULL;
      assert_that (wait_for_readiness (&response),
                   is_equal_to (cases[i].result));
      assert_that (attempts, is_equal_to (1));
      assert_that (sleeps, is_equal_to (0));
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request, readiness_deadline_bounds_polling_waits)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  scan_cluster_timings[SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT].value =
    3;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_TIMED_OUT));
  assert_that (attempts, is_equal_to (2));
  assert_that (now_us, is_equal_to (4 * G_TIME_SPAN_SECOND));
  assert_that (g_array_index (request_limits, long, 0), is_equal_to (3000));
  assert_that (g_array_index (request_limits, long, 1), is_equal_to (1000));
  assert_that (response->data.instance->state, is_equal_to (state));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, readiness_deadline_bounds_request_retries)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  scan_cluster_timings[SCAN_CLUSTER_TIMING_INSTANCE_READINESS_TIMEOUT].value =
    2;
  failures = 100;
  server_delay = 10;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_TIMED_OUT));
  assert_that (attempts, is_equal_to (1));
  assert_that (now_us, is_equal_to (3 * G_TIME_SPAN_SECOND));
  assert_that (response->error,
               is_equal_to (GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, readiness_honors_lifecycle_checks)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  abort_in_wait = TRUE;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  assert_that (attempts, is_equal_to (1));
  assert_that (sleeps, is_equal_to (1));
  assert_that (response->data.instance->state, is_equal_to (state));
  gvm_scan_node_manager_response_free (response);

  state = GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;
  prepare_readiness (&state, 1);
  allowed = TRUE;
  abort_in_wait = FALSE;
  abort_after_request = TRUE;
  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  assert_that (response->data.instance->instance_id,
               is_equal_to_string (READINESS_INSTANCE_ID));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, readiness_rejects_invalid_instance_data)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;

  for (guint i = 0; i < 5; i++)
    {
      prepare_readiness (&state, 1);
      readiness_responses = i != 0;
      readiness_response_id =
        i == 1 ? "44444444-4444-4444-8444-444444444444" : READINESS_INSTANCE_ID;
      readiness_instance_type =
        i == 2 ? GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED
               : GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;
      readiness_url = i == 3   ? "http://scanner.test"
                      : i == 4 ? NULL
                               : "https://scanner.test";
      gvm_scan_node_manager_response_t *response = NULL;
      assert_that (wait_for_readiness (&response),
                   is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
      assert_that (attempts, is_equal_to (1));
      assert_that (sleeps, is_equal_to (0));
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request,
        readiness_does_not_replace_missing_instances)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  failures = 100;
  request_error = GVM_SCAN_NODE_MANAGER_NOT_FOUND;
  http_status = 404;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_FAILED));
  assert_that (attempts, is_equal_to (1));
  assert_that (sleeps, is_equal_to (0));
  assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_NOT_FOUND));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, readiness_validates_inputs_before_requests)
{
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (scan_cluster_node_manager_wait_for_readiness (
                 NULL, check_lifecycle, &allowed, &response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (scan_cluster_node_manager_wait_for_readiness (
                 "invalid", check_lifecycle, &allowed, &response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (scan_cluster_node_manager_wait_for_readiness (
                 READINESS_INSTANCE_ID, NULL, &allowed, &response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (scan_cluster_node_manager_wait_for_readiness (
                 READINESS_INSTANCE_ID, check_lifecycle, &allowed, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (response, is_null);
  assert_that (attempts, is_equal_to (0));

  allowed = FALSE;
  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  assert_that (attempts, is_equal_to (0));
  assert_that (connector_frees, is_equal_to (0));

  allowed = TRUE;
  now_us = G_MAXINT64;
  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (attempts, is_equal_to (0));

  now_us = G_TIME_SPAN_SECOND;
  cleanup_scan_cluster_config ();
  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (attempts, is_equal_to (0));
}

Ensure (manage_scan_cluster_request,
        readiness_preserves_responses_on_local_failure)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  wait_fails = TRUE;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (attempts, is_equal_to (1));
  assert_that (response->data.instance->state, is_equal_to (state));
  gvm_scan_node_manager_response_free (response);

  prepare_readiness (&state, 1);
  wait_fails = FALSE;
  null_response_at = 1;
  assert_that (wait_for_readiness (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (attempts, is_equal_to (1));
  assert_that (response, is_null);
}

static scan_cluster_readiness_result_t
create_instance (gvm_scan_node_manager_response_t **response)
{
  expected_creation_key = CREATION_KEY;
  return scan_cluster_node_manager_create_instance (
    CREATION_KEY, check_lifecycle, &allowed, response);
}

static scan_cluster_cancel_result_t
cancel_instance (gvm_scan_node_manager_response_t **response)
{
  expected_instance_id = READINESS_INSTANCE_ID;
  return scan_cluster_node_manager_cancel_instance (
    READINESS_INSTANCE_ID, check_lifecycle, &allowed, response);
}

Ensure (manage_scan_cluster_request,
        creation_classifies_every_initial_state_without_polling)
{
  const struct
  {
    gvm_scan_cluster_instance_state_t state;
    scan_cluster_readiness_result_t result;
  } cases[] = {
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED, SCAN_CLUSTER_READINESS_PENDING},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING, SCAN_CLUSTER_READINESS_PENDING},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE, SCAN_CLUSTER_READINESS_READY},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING, SCAN_CLUSTER_READINESS_READY},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED, SCAN_CLUSTER_READINESS_FAILED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED, SCAN_CLUSTER_READINESS_CANCELED},
    {GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED, SCAN_CLUSTER_READINESS_ERROR},
    {(gvm_scan_cluster_instance_state_t) 99, SCAN_CLUSTER_READINESS_ERROR},
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      prepare_readiness (&cases[i].state, 1);
      readiness_url = cases[i].result == SCAN_CLUSTER_READINESS_PENDING
                        ? NULL
                        : "https://scanner.test/gateway///";
      gvm_scan_node_manager_response_t *response = NULL;
      assert_that (create_instance (&response), is_equal_to (cases[i].result));
      assert_that (create_requests, is_equal_to (1));
      assert_that (get_requests, is_equal_to (0));
      assert_that (cancel_requests, is_equal_to (0));
      assert_that (sleeps, is_equal_to (0));
      assert_that (response->data.instance->instance_id,
                   is_equal_to_string (READINESS_INSTANCE_ID));
      assert_that (response->data.instance->state,
                   is_equal_to (cases[i].state));
      if (cases[i].result == SCAN_CLUSTER_READINESS_READY)
        assert_that (response->data.instance->base_url,
                     is_equal_to_string ("https://scanner.test/gateway"));
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request,
        creation_replays_keep_the_key_and_terminal_outcome)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED;
  prepare_readiness (&state, 1);
  failures = 1;
  request_error = GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS;
  http_status = 409;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (create_instance (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_CANCELED));
  assert_that (create_requests, is_equal_to (2));
  assert_that (get_requests, is_equal_to (0));
  assert_that (cancel_requests, is_equal_to (0));
  assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  assert_that (response->data.instance->state, is_equal_to (state));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, creation_rejects_malformed_responses)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;
  for (guint i = 0; i < 5; i++)
    {
      prepare_readiness (&state, 1);
      readiness_responses = i != 0;
      readiness_response_id = i == 1 ? "invalid" : READINESS_INSTANCE_ID;
      readiness_instance_type =
        i == 2 ? GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED
               : GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;
      readiness_url = i == 3   ? "http://scanner.test"
                      : i == 4 ? NULL
                               : "https://scanner.test";
      gvm_scan_node_manager_response_t *response = NULL;
      assert_that (create_instance (&response),
                   is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
      assert_that (attempts, is_equal_to (1));
      assert_that (response, is_not_null);
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request,
        creation_preserves_identity_on_lifecycle_abort)
{
  gvm_scan_cluster_instance_state_t state =
    GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  prepare_readiness (&state, 1);
  abort_after_request = TRUE;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (create_instance (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  assert_that (response->data.instance->instance_id,
               is_equal_to_string (READINESS_INSTANCE_ID));
  assert_that (response->data.instance->state, is_equal_to (state));
  assert_that (get_requests, is_equal_to (0));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request, creation_preserves_failure_diagnostics)
{
  gvm_scan_node_manager_response_t *response = NULL;
  failures = 100;
  request_error = GVM_SCAN_NODE_MANAGER_ACCESS_DENIED;
  http_status = 403;

  assert_that (create_instance (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_FAILED));
  assert_that (response->error, is_equal_to (request_error));
  assert_that (response->error_message,
               is_equal_to_string ("node-manager diagnostic"));
  assert_that (create_requests, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        cancellation_accepts_success_without_decoding_or_polling)
{
  const int statuses[] = {200, 201, 202, 204, 205};
  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      attempts = sleeps = connector_frees = 0;
      create_requests = get_requests = cancel_requests = 0;
      g_array_set_size (request_limits, 0);
      g_array_set_size (connect_limits, 0);
      failures = 1;
      request_error = GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE;
      http_status = statuses[i];
      gvm_scan_node_manager_response_t *response = NULL;

      assert_that (cancel_instance (&response),
                   is_equal_to (SCAN_CLUSTER_CANCEL_ACCEPTED));
      assert_that (cancel_requests, is_equal_to (1));
      assert_that (get_requests, is_equal_to (0));
      assert_that (create_requests, is_equal_to (0));
      assert_that (sleeps, is_equal_to (0));
      assert_that (response->http_status, is_equal_to (statuses[i]));
      assert_that (response->error_message,
                   is_equal_to_string ("node-manager diagnostic"));
      gvm_scan_node_manager_response_free (response);
    }
}

Ensure (manage_scan_cluster_request,
        cancellation_records_known_acceptance_after_abort)
{
  abort_after_request = TRUE;
  success_http_status = 204;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (cancel_instance (&response),
               is_equal_to (SCAN_CLUSTER_CANCEL_ACCEPTED));
  assert_that (allowed, is_false);
  assert_that (response->http_status, is_equal_to (204));
  assert_that (cancel_requests, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        cancellation_exhaustion_preserves_diagnostics)
{
  failures = 100;
  server_delay = 5;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW].value = 2;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (cancel_instance (&response),
               is_equal_to (SCAN_CLUSTER_CANCEL_FAILED));
  assert_that (cancel_requests, is_equal_to (2));
  assert_that (get_requests, is_equal_to (0));
  assert_that (response->error,
               is_equal_to (GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE));
  assert_that (response->error_message,
               is_equal_to_string ("node-manager diagnostic"));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        cancellation_does_not_accept_failed_transfers)
{
  failures = 100;
  request_error = GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED;
  http_status = 200;
  partial_response = TRUE;
  scan_cluster_timings[SCAN_CLUSTER_TIMING_NODE_MANAGER_RETRY_WINDOW].value = 0;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (cancel_instance (&response),
               is_equal_to (SCAN_CLUSTER_CANCEL_FAILED));
  assert_that (response->data_type,
               is_equal_to (GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE));
  assert_that (response->data.instance, is_null);
  assert_that (cancel_requests, is_equal_to (1));
  gvm_scan_node_manager_response_free (response);
}

Ensure (manage_scan_cluster_request,
        orchestration_rejects_invalid_input_without_requests)
{
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (scan_cluster_node_manager_create_instance (
                 "invalid", check_lifecycle, &allowed, &response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (scan_cluster_node_manager_cancel_instance (
                 "invalid", check_lifecycle, &allowed, &response),
               is_equal_to (SCAN_CLUSTER_CANCEL_ERROR));
  assert_that (scan_cluster_node_manager_create_instance (
                 CREATION_KEY, check_lifecycle, &allowed, NULL),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (scan_cluster_node_manager_cancel_instance (
                 READINESS_INSTANCE_ID, check_lifecycle, &allowed, NULL),
               is_equal_to (SCAN_CLUSTER_CANCEL_ERROR));
  assert_that (attempts, is_equal_to (0));

  allowed = FALSE;
  assert_that (create_instance (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ABORTED));
  assert_that (cancel_instance (&response),
               is_equal_to (SCAN_CLUSTER_CANCEL_ABORTED));
  assert_that (attempts, is_equal_to (0));
  assert_that (response, is_null);
}

Ensure (manage_scan_cluster_request, orchestration_reports_local_failures)
{
  builder_failure = GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS;
  gvm_scan_node_manager_response_t *response = NULL;

  assert_that (create_instance (&response),
               is_equal_to (SCAN_CLUSTER_READINESS_ERROR));
  assert_that (cancel_instance (&response),
               is_equal_to (SCAN_CLUSTER_CANCEL_ERROR));
  assert_that (attempts, is_equal_to (0));
  assert_that (response, is_null);
}

int
main (void)
{
  TestSuite *suite = create_test_suite ();
  add_test_with_context (
    suite, manage_scan_cluster_request,
    retry_classification_keeps_creation_and_nontransient_errors_distinct);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    retry_delay_uses_maximum_and_keeps_body_and_timeouts_stable);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    minimum_window_honors_scheduled_retry_but_schedules_no_more);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    readiness_caps_each_request_and_overrides_retry_window);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    cancellation_is_checked_during_wait_and_after_creation);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    disabled_retries_drop_partial_transfer_bodies_and_bound_connection_time);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    unavailable_configuration_and_builder_failures_send_nothing);
  add_test_with_context (suite, manage_scan_cluster_request,
                         local_failures_after_retry_are_not_complete);
  add_test_with_context (suite, manage_scan_cluster_request,
                         initial_abort_and_local_failures_are_bounded);
  add_test_with_context (suite, manage_scan_cluster_request,
                         request_overrunning_deadline_preserves_known_instance);
  add_test_with_context (suite, manage_scan_cluster_request,
                         timeout_conversion_preserves_maximum_values);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_polls_with_one_deadline);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_accepts_available_and_idling);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_distinguishes_terminal_states);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_deadline_bounds_polling_waits);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_deadline_bounds_request_retries);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_honors_lifecycle_checks);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_rejects_invalid_instance_data);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_does_not_replace_missing_instances);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_validates_inputs_before_requests);
  add_test_with_context (suite, manage_scan_cluster_request,
                         readiness_preserves_responses_on_local_failure);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    creation_classifies_every_initial_state_without_polling);
  add_test_with_context (suite, manage_scan_cluster_request,
                         creation_replays_keep_the_key_and_terminal_outcome);
  add_test_with_context (suite, manage_scan_cluster_request,
                         creation_rejects_malformed_responses);
  add_test_with_context (suite, manage_scan_cluster_request,
                         creation_preserves_identity_on_lifecycle_abort);
  add_test_with_context (suite, manage_scan_cluster_request,
                         creation_preserves_failure_diagnostics);
  add_test_with_context (
    suite, manage_scan_cluster_request,
    cancellation_accepts_success_without_decoding_or_polling);
  add_test_with_context (suite, manage_scan_cluster_request,
                         cancellation_records_known_acceptance_after_abort);
  add_test_with_context (suite, manage_scan_cluster_request,
                         cancellation_exhaustion_preserves_diagnostics);
  add_test_with_context (suite, manage_scan_cluster_request,
                         cancellation_does_not_accept_failed_transfers);
  add_test_with_context (suite, manage_scan_cluster_request,
                         orchestration_rejects_invalid_input_without_requests);
  add_test_with_context (suite, manage_scan_cluster_request,
                         orchestration_reports_local_failures);
  TestReporter *reporter = create_text_reporter ();
  int result = run_test_suite (suite, reporter);
  destroy_reporter (reporter);
  destroy_test_suite (suite);
  return result;
}
