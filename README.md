![Greenbone Logo](https://www.greenbone.net/wp-content/uploads/greenbone-logo-2025.png)

# Greenbone Vulnerability Manager <!-- omit in toc -->

[![GitHub releases](https://img.shields.io/github/release/greenbone/gvmd.svg)](https://github.com/greenbone/gvmd/releases)
[![Build and Test](https://github.com/greenbone/gvmd/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/greenbone/gvmd/actions/workflows/build-and-test.yml)

The Greenbone Vulnerability Manager is the central management service between
security scanners and the user clients.

It manages the storage of any vulnerability management configurations and of the
scan results. Access to data, control commands and workflows is offered via the
XML-based Greenbone Management Protocol (GMP). Controlling scanners like
the [OPENVAS Scanner](https://github.com/greenbone/openvas-scanner)* is done via
the Open Scanner Protocol (OSP).

- [Releases](#releases)
- [Installation and Usage](#installation-and-usage)
- [Support](#support)
- [Maintainer](#maintainer)
- [Contributing](#contributing)
    - [Code style and formatting](#code-style-and-formatting)
    - [CMake formatting](#cmake-formatting)
- [License](#license)

## Releases

All [release files](https://github.com/greenbone/gvmd/releases) are signed with
the [Greenbone Community Feed integrity key](https://community.greenbone.net/t/gcf-managing-the-digital-signatures/101).
This gpg key can be downloaded at https://www.greenbone.net/GBCommunitySigningKey.asc
and the fingerprint is `8AE4 BE42 9B60 A59B 311C  2E73 9823 FAA6 0ED1 E580`.

## Installation and Usage

This module can be configured, built and installed with following commands:

```sh
cmake .
make install
```

For detailed installation requirements and instructions, please see the file
[INSTALL.md](INSTALL.md). The file also contains instructions for setting up
`gvmd` and for connecting `gvmd` to vulnerability scanners and to the *[GSA](https://github.com/greenbone/gsa)* web
interface.

In case everything was installed using the defaults, then starting the manager
daemon can be done with this simple command:

```sh
gvmd
```

To see all available command line options of gvmd enter this command:

```sh
gvmd --help
```

If you are not familiar or comfortable building from source code, we recommend
that you use the Greenbone Enterprise TRIAL, a prepared virtual
machine with a readily available setup. Information regarding the virtual machine
is available at <https://www.greenbone.net/en/testnow>.

## Configuration

The configuration of gvmd is handled via the following methods:

* Settings that can be changed globally via the `--modify-setting` command line
  option.
* Command line options given to the main gvmd process when starting it.
* A configuration file (`gvmd.conf`) that is located in `${GVM_SYSCONF_DIR}`
  (`etc/gvm` in the given installation prefix for the default build setup).

#### General configuration notes

Configuration-file values and environment overrides are read at startup; restart
gvmd to apply changes.

Environment overrides take precedence over their
corresponding configuration keys. If neither is provided, the option's default
applies, where defined. Missing sections or keys do not supply a value;
explicitly empty values are distinct. Validation and empty-value behavior are
option-specific.

List values use comma-separated entries with surrounding whitespace trimmed.

#### Default scanner type

This setting selects the default scanner type when gvmd initializes the system
for the first time and creates the default scanner. Changing it later does not
change an existing default scanner.

| Config file key      | Environment variable      | Accepted values   | Default |
|----------------------|---------------------------|-------------------|---------|
| default_scanner_type | GVMD_DEFAULT_SCANNER_TYPE | `osp`, `openvasd` | `osp`   |

Set it in `gvmd.conf`:

```ini
[scanner]
default_scanner_type = osp
```

`GVMD_DEFAULT_SCANNER_TYPE` overrides the config file. To use `openvasd`, also
enable its runtime feature with `GVMD_ENABLE_OPENVASD=1` or
`[features] enable_openvasd = true`.

#### GMP socket timeout

The `[gmp]` section configures the timeout for draining a full GMP client output
buffer.

| Config file key | Environment variable   | Type    | Default value | Description                                                  |
|-----------------|------------------------|---------|---------------|--------------------------------------------------------------|
| write_timeout   | GVMD_GMP_WRITE_TIMEOUT | integer | 30            | Maximum time in seconds to drain a full client output buffer |

The environment variable takes precedence over the config file value. If neither
is set, the default is 30 seconds. Values must be between 1 and 2147483; invalid
values produce a warning and use the default. The client connection is closed if
the timeout expires.

For example, set `GVMD_GMP_WRITE_TIMEOUT=60`, or add this to `gvmd.conf`:

```ini
[gmp]
write_timeout = 60
```

#### OSP connection timeout

The `[osp]` section configures the timeout for OSP scanner UNIX sockets, such as
the ospd-openvas socket used for scans and VT updates.

| Config file key    | Environment variable        | Type    | Default value    | Description                                                         |
|--------------------|-----------------------------|---------|------------------|---------------------------------------------------------------------|
| connection_timeout | GVMD_OSP_CONNECTION_TIMEOUT | integer | gvm-libs default | Maximum time in seconds a single read or write on the socket blocks |

The environment variable takes precedence over the config file value. If neither
is set, the gvm-libs default applies (32 seconds since gvm-libs 23.16.0). Values
must be between 1 and 2147483647; invalid values produce a warning and keep the
default. The timeout limits each read and write, not the whole request, so raise
it if the scanner needs longer than the default before it starts to answer, for
example the `get_vts` request of a VT update on slower hosts. The value is read
at startup.

For example, set `GVMD_OSP_CONNECTION_TIMEOUT=300`, or add this to `gvmd.conf`:

```ini
[osp]
connection_timeout = 300
```

#### Authentication options

Options for the GMP authentication can be found in `[authentication]` section
of the config file. These are:

| Config file key        | Environment variable        | Type      | Default value | Description                                             |
|------------------------|-----------------------------|-----------|---------------|---------------------------------------------------------|
| jwt_access_duration    | GVMD_JWT_ACCESS_DURATION    | integer   | 60            | Lifetime of access tokens issued by gvmd in seconds     |
| refresh_token_duration | GVMD_REFRESH_TOKEN_DURATION | integer   | 900           | Configured refresh token lifetime in seconds            |
| jwt_session_limit      | GVMD_JWT_SESSION_LIMIT      | integer   | 0             | Maximum active JWT sessions per user; 0 means unlimited |
| jwt_decode_secret      | GVMD_JWT_DECODE_SECRET      | string    |               | Secret to decode / verify JWTs                          |
| jwt_decode_secret_path | GVMD_JWT_DECODE_SECRET_PATH | file path |               | Path to the secret to decode / verify JWTs              |
| jwt_encode_secret      | GVMD_JWT_ENCODE_SECRET      | string    |               | Secret to encode / generate JWTs                        |
| jwt_encode_secret_path | GVMD_JWT_ENCODE_SECRET_PATH | file path |               | Path to the secret to encode / generate JWTs            |
| jwt_secret_type        | GVMD_JWT_SECRET_TYPE        | string    |               | Type of secret to use for JWT signatures                |

For gvmd to be able to verify JSON web tokens in the `<authenticate>` GMP
command, both the JWT secret type and a decode secret must be given. For it
to be able to generate JWTs, the secret type and an encode secret must be
given. The supported secret types are `ECDSA`, `RSA` and `shared`.

#### Agent inventory authentication options

Options for signing agent inventory tokens are configured in the
`[agent_inventory_authentication]` section. They apply to agent support
independently of JWT login authentication.

| Config file key              | Environment variable              | Type      | Default value | Description                                       |
|------------------------------|-----------------------------------|-----------|---------------|---------------------------------------------------|
| agent_jwt_access_duration    | GVMD_AGENT_JWT_ACCESS_DURATION    | integer   | 600           | Lifetime of agent inventory tokens in seconds     |
| agent_jwt_encode_secret      | AGENT_CONTROL_USER_TOKEN_SECRET   | string    |               | Shared secret used to sign agent inventory tokens |
| agent_jwt_encode_secret_path | GVMD_AGENT_JWT_ENCODE_SECRET_PATH | file path |               | Path to a file containing the shared secret       |

For example, the configuration template contains:

```ini
[agent_inventory_authentication]
agent_jwt_access_duration = 600
agent_jwt_encode_secret_path = @GVMD_STATE_DIR@/jwt/agent-inventory-secret
# agent_jwt_encode_secret = <shared-secret>
```

The build replaces `@GVMD_STATE_DIR@` with the configured gvmd state directory.
Environment variables take precedence over their corresponding configuration
keys. The secret is selected in this order:

1. `AGENT_CONTROL_USER_TOKEN_SECRET`.
2. `agent_jwt_encode_secret` in the configuration file.
3. File contents from `GVMD_AGENT_JWT_ENCODE_SECRET_PATH`, or from
   `agent_jwt_encode_secret_path` if that environment variable is unset.

#### Active Directory destination allow lists

The `[active_directory]` section restricts the initial server host and effective
port for AD `create_credential`, `modify_credential`, and
`verify_active_directory_credential` (inline or saved credentials).

| Config file key | Environment variable  | Format                                           | Built-in default        |
|-----------------|-----------------------|--------------------------------------------------|-------------------------|
| allowed_hosts   | GVMD_AD_ALLOWED_HOSTS | Comma-separated hostnames, IPv4 or IPv6 literals | Empty (all valid hosts) |
| allowed_ports   | GVMD_AD_ALLOWED_PORTS | Comma-separated decimal ports, 1–65535           | 389,636,3268,3269       |

Overrides replace each list independently.
Missing options use their built-in defaults. Explicitly empty or whitespace-only
lists allow all valid values; both lists must permit the destination. **An unreadable or invalid selected host or port
list denies every destination.**
Such failures warn without using defaults, retaining partial lists, or retrying
a lower-priority source. Unreadable file values overridden by environment values
are ignored. General configuration-file loading failures retain existing behavior.

Duplicates are ignored; empty entries in nonempty lists and quoting are invalid.
Only individual hosts and decimal ports are accepted, not patterns, CIDRs,
ranges, or URLs. Hostnames match without DNS lookups, case-insensitively and
ignoring one trailing dot. IPs match only
within the same family; names, IPs, and DNS aliases are not interchangeable.
Credential input validation and stored values are unchanged.

Example restrictions:

```ini
[active_directory]
allowed_hosts = dc1.example.com,192.0.2.10
allowed_ports = 389,636
```

Set both `allowed_hosts =` and `allowed_ports =` to allow all valid destinations.
The default ports cover LDAP/StartTLS, LDAPS, and Global Catalog (3268/3269).
Omitted credential ports select StartTLS 389 or LDAPS 636; Global Catalog ports
must be explicit. Nonstandard ports require an override or an empty port list.
Denial never retries another port.

Modification checks supplied and retained destination fields, even for unrelated
updates, and rolls back on rejection. Verification checks before connecting.
Ordinary credential use and scans are unaffected. Referrals and referral chains
remain trusted outside the lists; there is no DNS pinning/rebinding protection.
This is not a comprehensive outbound network policy.

The policy is loaded at startup; changes require restart. AD-enabled builds load
the policy even when the runtime feature is disabled;
other builds ignore these options and environment
variables. The policy does not enable AD integration.

#### Active Directory timeouts

The following `[active_directory]` settings are read at startup; changes require
restart. Environment variables take precedence over configuration-file values.

AD-enabled builds read these settings even when the AD runtime feature is
disabled. Other builds ignore these settings and their environment overrides.

| Config file key           | Environment variable              | Accepted range | Default |
|---------------------------|-----------------------------------|----------------|---------|
| network_timeout_seconds   | GVMD_AD_NETWORK_TIMEOUT_SECONDS   | 1–120 seconds  | 10      |
| operation_timeout_seconds | GVMD_AD_OPERATION_TIMEOUT_SECONDS | 1–300 seconds  | 30      |

The network timeout applies to connection establishment. The operation timeout
applies to individual LDAP operations. Each LDAP page search receives a separate
operation timeout, so fetching multiple pages can take longer than the configured
timeout in total. The operation timeout does not limit local result processing or
target/task enrichment and is not a deadline for the whole GMP command.

The timeout ceilings are application policy limits. Zero is invalid and does not
disable timeout protection. Values above the ceilings are invalid and follow the
warning-and-default behavior described below.

Missing settings use the built-in defaults. Invalid or unreadable selected
settings log a warning and use the corresponding built-in default, without
retrying a lower-priority source.

#### Active Directory result limit

`max_results_limit` in `[active_directory]` sets both the maximum permitted GMP
`max_results` and the result limit when that attribute is omitted. Clients can
request fewer objects explicitly. Accepted values range from 1 to 10,000.
`GVMD_AD_MAX_RESULTS_LIMIT` overrides the configuration file. Out-of-range or
otherwise invalid values log a warning and use the built-in default of 1,000.

Like AD timeouts, this setting is loaded at startup in AD-enabled builds,
regardless of the runtime feature flag. Changes require restart. Larger limits
increase potential memory use, response size and target/task enrichment work.

#### Feature flags

The `[features]` section of the configuration file and the corresponding
environment variables are used to enable optional features as long as they
also have been enabled at build time.

For a list of the feature flags and more information see the separate
feature flags documentation.

#### Security Intelligence export

Options for the security intelligence export can be found in `[security_intelligence_export]` section
of the config file. These are:

| Config file key  | Environment variable                | Type    | Default value | Description                                                                                                                          |
|------------------|-------------------------------------|---------|---------------|--------------------------------------------------------------------------------------------------------------------------------------|
| max_retries      | GVMD_REPORT_EXPORT_MAX_RETRIES      | integer | 10            | The maximum retry attemps for exporting reports to security intelligence                                                             |
| retry_base_delay | GVMD_REPORT_EXPORT_RETRY_BASE_DELAY | integer | 10            | The base delay used to compute timestamp for next export retry attempt (min(base_delay * (multiplier ^ retry_count), max_delay)      |
| retry_multiplier | GVMD_REPORT_EXPORT_RETRY_MULTIPLIER | integer | 2             | The multiplier used to compute timestamp for next export retry attempt (see above)                                                   |
| retry_max_delay  | GVMD_REPORT_EXPORT_RETRY_MAX_DELAY  | integer | 600           | The max delay  used to compute timestamp for next export retry attempt (see above)                                                   |
| stale_threshold  | GVMD_REPORT_EXPORT_STALE_THRESHOLD  | integer | 720           | The time, in minutes, after which a started export is considered stale and set to failed (Will then be picked up by scheduler again) |

#### CVE scan

Options for CVE scan matching can be found in the `[cve_scan]` section of the
configuration file.

| Config file key           | Environment variable           | Type    | Default value | Description                                                                                                                                                                                                                                                                     |
|---------------------------|--------------------------------|---------|---------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| cve_scan_matching_version | GVMD_CVE_SCAN_MATCHING_VERSION | integer | 0             | Selects the CPE-to-CVE matching implementation. Version `0` matches detected CPEs against CVE affected-product lists. Version `1` evaluates CVE match criteria from the SCAP data. If version `1` is configured but the required SCAP data is unavailable, version `0` is used. |

## Support

For any question on the usage of `gvmd` please use the [Greenbone Community
Forum](https://forum.greenbone.net/). If you found a problem with the
software, please [create an issue](https://github.com/greenbone/gvmd/issues) on
GitHub. If you are a Greenbone customer you may alternatively or additionally
forward your issue to the Greenbone Support Portal.

## Maintainer

This project is maintained by [Greenbone AG](https://www.greenbone.net/).

## Contributing

Your contributions are highly appreciated. Please [create a pull
request](https://github.com/greenbone/gvmd/pulls) on GitHub. Bigger changes need
to be discussed with the development team via the [issues section at
GitHub](https://github.com/greenbone/gvmd/issues) first.

### Code style and formatting

Before creating a pull request, it is recommended to run the following command:

```sh
make format
```

This reformats the new code to ensure that it follows the code style and
formatting guidelines.

### CMake formatting

All CMake files are formatted using [gersemi](https://github.com/BlankSpruce/gersemi).
To install gersemi on a Debian based system the following commands can be used:

```sh
sudo apt install pipx
pipx install gersemi
```

To format all CMake files run the command:

```sh
gersemi -i cmake .
```

## License

Copyright (C) 2009-2026 [Greenbone AG](https://www.greenbone.net/)

Licensed under the [GNU Affero General Public License v3.0 or later](COPYING).
