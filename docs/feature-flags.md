# Feature Flags Overview

## Where the Configuration File Is Located

**gvmd** reads runtime feature flags from:

```
/etc/gvm/gvmd.conf
```

(or system defines as `GVM_SYSCONF_DIR`)

Inside this file, feature flags appear under the `[features]` section.

---

## Example Configuration File Section

```
[features]
enable_agents = false
enable_container_scanning = false
enable_credential_store = false
enable_openvasd = false
enable_vt_metadata = false
enable_security_intelligence_export = false
enable_jwt_auth = false
enable_web_application_scanning = false
enable_ad_integration = false
enable_scan_cluster = false
```

Each line is optional.
If a line is missing, gvmd does not apply a value from the config file.

---

## Complete Feature Flag Table

| Feature                             | **Build-Time Flag** (decides if feature exists in binary) | **Runtime Environment Variable**           | **Config File Key** (inside `[features]`) |
| ----------------------------------- | --------------------------------------------------------- | ------------------------------------------ | ----------------------------------------- |
| Agents                              | `ENABLE_AGENTS`                                           | `GVMD_ENABLE_AGENTS`                       | `enable_agents`                           |
| Container Scanning                  | `ENABLE_CONTAINER_SCANNING`                               | `GVMD_ENABLE_CONTAINER_SCANNING`           | `enable_container_scanning`               |
| OpenVASd Integration                | Always exists in binary                                   | `GVMD_ENABLE_OPENVASD`                     | `enable_openvasd`                         |
| Credential Stores                   | `ENABLE_CREDENTIAL_STORES`                                | `GVMD_ENABLE_CREDENTIAL_STORES`            | `enable_credential_store`                 |
| VT Metadata Feed                    | Always exists in binary                                   | `GVMD_ENABLE_VT_METADATA`                  | `enable_vt_metadata`                      |
| Security Intelligence Report Export | `ENABLE_SECURITY_INTELLIGENCE_EXPORT`                     | `GVMD_ENABLE_SECURITY_INTELLIGENCE_EXPORT` | `enable_security_intelligence_export`     |
| JWT authentication and refresh tokens | `ENABLE_JWT_AUTH`                                       | `GVMD_ENABLE_JWT_AUTH`                     | `enable_jwt_auth`                         |
| Web Application Scanning            | `ENABLE_WEB_APPLICATION_SCANNING`                         | `GVMD_ENABLE_WEB_APPLICATION_SCANNING`     | `enable_web_application_scanning`         |
| Active Directory Integration        | `ENABLE_AD_INTEGRATION`                                   | `GVMD_ENABLE_AD_INTEGRATION`               | `enable_ad_integration`                   |
| Scan Cluster Integration            | `ENABLE_SCAN_CLUSTER`                                     | `GVMD_ENABLE_SCAN_CLUSTER`                 | `enable_scan_cluster`                     |

---

OpenVASD support is always compiled in. Its runtime flag controls availability,
not the default scanner type.

The `[scanner] default_scanner_type` setting selects `osp` (the default) or
`openvasd` when gvmd initializes the system for the first time and creates the
default scanner. Changing it later does not change an existing default scanner.
`GVMD_DEFAULT_SCANNER_TYPE` overrides the config file. To use `openvasd`, also
enable its runtime feature with `GVMD_ENABLE_OPENVASD=1` or
`[features] enable_openvasd = true`.

## Accepted Runtime Values

These values work both in environment variables and in the config file:

**Enable:**
`1`, `true`, `yes`, `on`

**Disable:**
`0`, `false`, `no`, `off`

(Case-insensitive, whitespace ignored.)

---

## How gvmd Decides the Final Value

Order of priority:

1. **Build-time flag** if a feature is not compiled in, it can never be enabled.
2. **Environment variable** overrides config file.
3. **Configuration file** used if no environment variable is set.
4. **Default** feature becomes disabled.

**NOTE**: After changing the config file or environment variables, restart **gvmd** to apply the changes.

## Scan Cluster Integration

Build with `-DENABLE_SCAN_CLUSTER=1` to include scan cluster support. Enable it
at runtime in `gvmd.conf`:

```ini
[features]
enable_scan_cluster = true
```

Alternatively, set `GVMD_ENABLE_SCAN_CLUSTER=true`. This overrides the file
setting. The runtime default is disabled, and a compiled-out feature cannot be
enabled through configuration or the environment.

Connection settings are loaded at startup only when the feature is enabled.
Missing or invalid connection settings do not change the feature flag or stop
startup. A missing/empty base URL logs an info message and skips the remaining
connection options; other configuration failures generate warnings. Only
actions requiring a scan cluster connection fail when no usable configuration
is available. Actions that require no connection remain available, subject to
their usual validation and permissions.

Starting a scan with the scan cluster scanner requires valid connection settings.
Missing or invalid settings reject the start before report creation with GMP
status `503`, `Scan cluster is not configured correctly.` Check the startup logs
for configuration diagnostics. This check does not contact the node manager.

See [Scan Cluster Connection Configuration](../INSTALL.md#scan-cluster-connection-configuration)
for the connection options. Restart gvmd after changing flags or settings.

## Disabled Commands

When a feature is disabled, gvmd automatically removes related commands from the protocol.

### Agents disabled - these commands are hidden

```
get_agents
modify_agent
delete_agent
modify_agent_control_scan_config
get_agent_groups
create_agent_group
modify_agent_group
delete_agent_group
get_agent_installer_instruction
get_agent_inventory_token
get_agent_support_bundle
sync_agents
```

### Container scanning disabled - these commands are hidden

```
get_oci_image_targets
create_oci_image_target
modify_oci_image_target
delete_oci_image_target
```

### Credential store disabled - these commands are hidden

```
get_credential_stores
modify_credential_store
verify_credential_store
```

### Security intelligence export disabled - these commands are hidden

```
get_integration_configs
modify_integration_config
```

### JWT authentication disabled - this command is hidden

```
refresh_token
```

The `authenticate` command remains available for username and password login.

### Web Application Scanning disabled - these commands are hidden

```
create_web_application_target
delete_web_application_target
get_web_application_targets
modify_web_application_target
```

## Extended get_features Response

To help clients understand which features are compiled-in and enabled at runtime, the `get_features` command now returns
both fields:

**compiled_in**: whether gvmd binary was built with the feature

**enabled**: final runtime result after applying environment + config

Exact example response:

```
<get_features_response status="200" status_text="OK">
  <feature compiled_in="1" enabled="0">
    <name>ENABLE_OPENVASD</name>
  </feature>
  <feature compiled_in="1" enabled="0">
    <name>ENABLE_CONTAINER_SCANNING</name>
  </feature>
  <feature compiled_in="1" enabled="0">
    <name>ENABLE_AGENTS</name>
  </feature>
  <feature compiled_in="0" enabled="0">
    <name>ENABLE_CREDENTIAL_STORES</name>
  </feature>
  <feature compiled_in="1" enabled="0">
    <name>FEED_VT_METADATA</name>
  </feature>
  <feature compiled_in="1" enabled="0">
    <name>ENABLE_SECURITY_INTELLIGENCE_EXPORT</name>
  </feature>
  <feature compiled_in="1" enabled="0">
    <name>ENABLE_JWT_AUTH</name>
  </feature>
  <feature compiled_in="1" enabled="1">
    <name>ENABLE_WEB_APPLICATION_SCANNING</name>
  </feature>
  <feature compiled_in="1" enabled="1">
    <name>ENABLE_AD_INTEGRATION</name>
  </feature>
  <feature compiled_in="1" enabled="1">
    <name>ENABLE_SCAN_CLUSTER</name>
  </feature>
</get_features_response>
```

---
