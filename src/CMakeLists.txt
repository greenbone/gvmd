# Copyright (C) 2009-2022 Greenbone AG
#
# SPDX-License-Identifier: AGPL-3.0-or-later

## Libraries

find_package(Threads)

## Dependency checks
##
## TODO Also check for headers where needed.
## Improve for workflow: First collect list of missing libs, then print the
## list and throw an error, otherwise long install-cmake-install-cmake cycles
## might occur.

pkg_check_modules(CJSON REQUIRED libcjson>=1.7.14)
pkg_check_modules(LIBGVM_BASE REQUIRED libgvm_base>=23.21)
pkg_check_modules(LIBGVM_UTIL REQUIRED libgvm_util>=23.17)
pkg_check_modules(LIBGVM_OSP REQUIRED libgvm_osp>=23.00)
pkg_check_modules(LIBGVM_GMP REQUIRED libgvm_gmp>=22.30)

pkg_check_modules(CURL REQUIRED libcurl>=7.83.0)
pkg_check_modules(LIBGVM_HTTP REQUIRED libgvm_http>=23.9)
pkg_check_modules(LIBGVM_HTTP_SCANNER REQUIRED libgvm_http_scanner>=22.41)
pkg_check_modules(LIBGVM_OPENVASD REQUIRED libgvm_openvasd>=23.9)
if(ENABLE_AGENTS)
  pkg_check_modules(
    LIBGVM_AGENT_CONTROLLER
    REQUIRED
    libgvm_agent_controller>=23.18
  )
  pkg_check_modules(LIBGVM_AUTH REQUIRED libgvm_auth>=0.4)
else(ENABLE_AGENTS)
  message(STATUS "ENABLE_AGENTS flag is not enabled")
endif(ENABLE_AGENTS)
if(ENABLE_CREDENTIAL_STORES)
  pkg_check_modules(LIBGVM_CYBERARK REQUIRED libgvm_cyberark>=22.30)
else(ENABLE_CREDENTIAL_STORES)
  message(STATUS "ENABLE_CREDENTIAL_STORES flag is not enabled")
endif(ENABLE_CREDENTIAL_STORES)
if(ENABLE_CONTAINER_SCANNING)
  pkg_check_modules(
    LIBGVM_CONTAINER_IMAGE_SCANNER
    REQUIRED
    libgvm_container_image_scanner>=22.35
  )
else(ENABLE_CONTAINER_SCANNING)
  message(STATUS "ENABLE_CONTAINER_SCANNING flag is not enabled")
endif(ENABLE_CONTAINER_SCANNING)

if(ENABLE_JWT_AUTH)
  pkg_check_modules(LIBGVM_AUTH REQUIRED libgvm_auth>=0.5)
else(ENABLE_JWT_AUTH)
  message(STATUS "ENABLE_JWT_AUTH flag is not enabled")
endif(ENABLE_JWT_AUTH)

if(ENABLE_SECURITY_INTELLIGENCE_EXPORT)
  pkg_check_modules(LIBGVM_AUTH REQUIRED libgvm_auth>=0.3)
  pkg_check_modules(LIBGVM_HTTP REQUIRED libgvm_http>=23.9)
  pkg_check_modules(
    LIBGVM_SECURITY_INTELLIGENCE
    REQUIRED
    libgvm_security_intelligence>=23.7
  )
else(ENABLE_SECURITY_INTELLIGENCE_EXPORT)
  message(STATUS "ENABLE_SECURITY_INTELLIGENCE_EXPORT flag is not enabled")
endif(ENABLE_SECURITY_INTELLIGENCE_EXPORT)

if(ENABLE_WEB_APPLICATION_SCANNING)
  pkg_check_modules(
    LIBGVM_WEB_APPLICATION_SCANNER
    REQUIRED
    libgvm_web_application_scanner>=23.8
  )
else(ENABLE_WEB_APPLICATION_SCANNING)
  message(STATUS "ENABLE_WEB_APPLICATION_SCANNING flag is not enabled")
endif(ENABLE_WEB_APPLICATION_SCANNING)

if(ENABLE_AD_INTEGRATION)
  pkg_check_modules(LIBGVM_GVM_LDAP REQUIRED libgvm_ldap>=23.16)
  pkg_check_modules(LIBGVM_AD_CONNECTOR REQUIRED libgvm_ad_connector>=23.16)
else(ENABLE_AD_INTEGRATION)
  message(STATUS "ENABLE_AD_INTEGRATION flag is not enabled")
endif(ENABLE_AD_INTEGRATION)

if(ENABLE_SCAN_CLUSTER)
  pkg_check_modules(LIBGVM_GVM_SCAN_CLUSTER REQUIRED libgvm_scan_cluster>=23.19)
  pkg_check_modules(LIBGVM_HTTP REQUIRED libgvm_http>=23.19)
else(ENABLE_SCAN_CLUSTER)
  message(STATUS "ENABLE_SCAN_CLUSTER flag is not enabled")
endif(ENABLE_SCAN_CLUSTER)

pkg_check_modules(GNUTLS REQUIRED gnutls>=3.2.15)
pkg_check_modules(GLIB REQUIRED glib-2.0>=2.42)
pkg_check_modules(LIBBSD REQUIRED libbsd)
pkg_check_modules(LIBICAL REQUIRED libical>=3.0.11)
pkg_check_modules(GPGME REQUIRED gpgme)

message(STATUS "Looking for PostgreSQL...")
find_program(PG_CONFIG_EXECUTABLE pg_config DOC "pg_config")
execute_process(
  COMMAND ${PG_CONFIG_EXECUTABLE} --includedir-server
  OUTPUT_VARIABLE PostgreSQL_SERVER_INCLUDE_DIRS
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
set(PostgreSQL_ADDITIONAL_SEARCH_PATHS ${PostgreSQL_SERVER_INCLUDE_DIRS})
find_package(PostgreSQL REQUIRED)
if(NOT PostgreSQL_FOUND)
  message(SEND_ERROR "The PostgreSQL library is required.")
endif(NOT PostgreSQL_FOUND)
string(
  REGEX MATCH "^[ \t]*\([0-9]+\)\\.\([0-9]+\)\(.*\)"
  TEMP
  "${PostgreSQL_VERSION_STRING}"
)
if(NOT CMAKE_MATCH_1)
  message(SEND_ERROR "Error matching PostgreSQL version.")
elseif(
  (CMAKE_MATCH_1 EQUAL 9 AND CMAKE_MATCH_2 LESS 6)
  OR (CMAKE_MATCH_1 LESS 9)
)
  message(SEND_ERROR "PostgreSQL version >= 9.6 is required")
  message(
    STATUS
    "PostgreSQL version ${CMAKE_MATCH_1}.${CMAKE_MATCH_2}${CMAKE_MATCH_3}"
  )
endif(NOT CMAKE_MATCH_1)

message(STATUS "Looking for xsltproc...")
find_program(XSLTPROC_EXECUTABLE xsltproc DOC "xsltproc")
if(NOT XSLTPROC_EXECUTABLE)
  message(SEND_ERROR "The xsltproc binary is required.")
else(NOT XSLTPROC_EXECUTABLE)
  message(STATUS "Looking for xsltproc... ${XSLTPROC_EXECUTABLE}")
endif(NOT XSLTPROC_EXECUTABLE)

if(NOT GPGME_FOUND)
  # fallback for older gpgme versions without gpgme.pc file
  message(STATUS "Looking for gpgme...")
  find_library(GPGME gpgme)
  if(NOT GPGME)
    message(SEND_ERROR "The gpgme library is required.")
  else(NOT GPGME)
    message(STATUS "Looking for gpgme... ${GPGME}")
    execute_process(
      COMMAND gpgme-config --cflags
      OUTPUT_VARIABLE GPGME_CFLAGS
      OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    execute_process(
      COMMAND gpgme-config --libs
      OUTPUT_VARIABLE GPGME_LDFLAGS
      OUTPUT_STRIP_TRAILING_WHITESPACE
    )
  endif(NOT GPGME)
endif(NOT GPGME_FOUND)

if(WITH_LIBTHEIA)
  find_package(Theia 1.0.0 REQUIRED)
  message(STATUS "Using libtheia ${Theia_VERSION} in ${Theia_DIR}")
  add_definitions(-DHAS_LIBTHEIA="1")
  set(OPT_THEIA_TGT Theia::Theia)
else(WITH_LIBTHEIA)
  message(STATUS "Not using libtheia - licensing functions disabled")
  set(OPT_THEIA_TGT "")
endif(WITH_LIBTHEIA)

include_directories(
  ${CURL_INCLUDE_DIRS}
  ${LIBGVM_AD_CONNECTOR_INCLUDE_DIRS}
  ${LIBGVM_AGENT_CONTROLLER_INCLUDE_DIRS}
  ${LIBGVM_GMP_INCLUDE_DIRS}
  ${LIBGVM_HTTP_INCLUDE_DIRS}
  ${LIBGVM_OPENVASD_INCLUDE_DIRS}
  ${LIBGVM_BASE_INCLUDE_DIRS}
  ${LIBGVM_UTIL_INCLUDE_DIRS}
  ${LIBGVM_OSP_INCLUDE_DIRS}
  ${LIBBSD_INCLUDE_DIRS}
  ${GLIB_INCLUDE_DIRS}
)

add_library(gvm-pg-server SHARED manage_pg_server.c manage_utils.c)
set_target_properties(
  gvm-pg-server
  PROPERTIES SOVERSION "${CPACK_PACKAGE_VERSION_MAJOR}"
)
set_target_properties(
  gvm-pg-server
  PROPERTIES VERSION "${CPACK_PACKAGE_VERSION}"
)
include_directories(
  ${PostgreSQL_INCLUDE_DIRS}
  ${PostgreSQL_SERVER_INCLUDE_DIRS}
)

# PostgreSQL headers and macros trigger -Wredundant-decls in this file.
set_source_files_properties(
  manage_pg_server.c
  PROPERTIES COMPILE_OPTIONS "-Wno-redundant-decls"
)

# Source lists
set(
  ALL_MANAGE_SRC
  manage.c
  manage_acl.c
  manage_alerts.c
  manage_asset_keys.c
  manage_audit_report.c
  manage_audit_report_exports.c
  manage_audit_report_hosts.c
  manage_configs.c
  manage_credentials.c
  manage_delta_audit_report_exports.c
  manage_delta_scan_report_exports.c
  manage_events.c
  manage_filter_utils.c
  manage_commands.c
  manage_cve_scan.c
  manage_get.c
  manage_groups.c
  manage_http_scanner.c
  manage_integration_configs.c
  manage_license.c
  manage_notes.c
  manage_openvas.c
  manage_openvasd.c
  manage_osp.c
  manage_overrides.c
  manage_permissions.c
  manage_port_lists.c
  manage_preferences.c
  manage_auth_tokens.c
  manage_resources.c
  manage_report_common.c
  manage_scan_report.c
  manage_scan_report_exports.c
  manage_report_applications.c
  manage_report_closed_cves.c
  manage_report_configs.c
  manage_report_cves.c
  manage_report_errors.c
  manage_report_exports.c
  manage_report_formats.c
  manage_report_hosts.c
  manage_report_operating_systems.c
  manage_report_ports.c
  manage_report_tls_certificates.c
  manage_report_vulns.c
  manage_roles.c
  manage_runtime_flags.c
  manage_authentication.c
  manage_settings.c
  manage_tls_certificates.c
  manage_utils.c
  manage_migrators.c
  manage_permissions.c
  manage_pg.c
  manage_scan_handler.c
  manage_scan_queue.c
  manage_scanner_relays.c
  manage_schedules.c
  manage_oci_image_targets.c
  manage_container_image_scanner.c
  manage_tags.c
  manage_targets.c
  manage_users.c
  manage_integration_report_export_scheduler.c
  manage_web_application_scanner.c
  manage_web_application_vts.c
)

if(ENABLE_AGENTS)
  list(
    APPEND ALL_MANAGE_SRC
    manage_agent_common.c
    manage_agent_groups.c
    manage_agents.c
    manage_agent_installer_instructions.c
    manage_agent_inventory_authentication.c
    manage_agent_control_scan_config.c
  )
endif()

if(ENABLE_CREDENTIAL_STORES)
  list(
    APPEND ALL_MANAGE_SRC
    manage_credential_store_cyberark.c
    manage_credential_stores.c
  )
endif()

if(ENABLE_WEB_APPLICATION_SCANNING)
  list(APPEND ALL_MANAGE_SRC manage_web_application_targets.c)
endif()

if(ENABLE_SECURITY_INTELLIGENCE_EXPORT)
  list(APPEND ALL_MANAGE_SRC manage_integration_report_exports.c)
endif()

if(ENABLE_AD_INTEGRATION)
  list(APPEND ALL_MANAGE_SRC manage_active_directory.c)
endif()

if(ENABLE_SCAN_CLUSTER)
  list(
    APPEND ALL_MANAGE_SRC
    manage_scan_cluster.c
    manage_scan_cluster_openvasd.c
  )
endif()

set(
  ALL_MANAGE_SQL_SRC
  manage_sql.c
  manage_sql_copy.c
  manage_sql_alerts.c
  manage_sql_assets.c
  manage_sql_audit_report.c
  manage_sql_audit_report_hosts.c
  manage_sql_credentials.c
  manage_sql_events.c
  manage_sql_filters.c
  manage_sql_groups.c
  manage_sql_integration_configs.c
  manage_sql_notes.c
  manage_sql_nvts.c
  manage_sql_secinfo.c
  manage_sql_overrides.c
  manage_sql_permissions.c
  manage_sql_permissions_cache.c
  manage_sql_port_lists.c
  manage_sql_configs.c
  manage_sql_auth_tokens.c
  manage_sql_scan_report.c
  manage_sql_report_applications.c
  manage_sql_report_closed_cves.c
  manage_sql_report_common.c
  manage_sql_report_configs.c
  manage_sql_report_errors.c
  manage_sql_report_exports.c
  manage_sql_report_formats.c
  manage_sql_resources.c
  manage_sql_report_hosts.c
  manage_sql_report_operating_systems.c
  manage_sql_report_ports.c
  manage_sql_report_tls_certificates.c
  manage_sql_roles.c
  manage_sql_scanner_relays.c
  manage_sql_schedules.c
  manage_sql_settings.c
  manage_sql_tags.c
  manage_sql_targets.c
  manage_sql_tickets.c
  manage_sql_tls_certificates.c
  manage_sql_users.c
  manage_sql_nvts_osp.c
  manage_sql_nvts_openvasd.c
  manage_sql_nvts_common.c
  manage_sql_scan_queue.c
  manage_sql_oci_image_targets.c
  manage_sql_integration_report_exports.c
  manage_sql_vt_tech_info.c
  manage_sql_web_application_vts.c
)

if(ENABLE_AGENTS)
  list(APPEND ALL_MANAGE_SQL_SRC manage_sql_agent_groups.c manage_sql_agents.c)
endif()

if(ENABLE_CREDENTIAL_STORES)
  list(APPEND ALL_MANAGE_SQL_SRC manage_sql_credential_stores.c)
endif()

if(ENABLE_WEB_APPLICATION_SCANNING)
  list(APPEND ALL_MANAGE_SQL_SRC manage_sql_web_application_targets.c)
endif()

set(
  ALL_GMP_SRC
  gmp.c
  gmp_base.c
  gmp_configs.c
  gmp_credentials.c
  gmp_delete.c
  gmp_delta_audit_report_exports.c
  gmp_delta_scan_report_exports.c
  gmp_scan_report_exports.c
  gmp_get.c
  gmp_audit_report.c
  gmp_audit_report_exports.c
  gmp_audit_report_hosts.c
  gmp_integration_configs.c
  gmp_license.c
  gmp_logout.c
  gmp_refresh_tokens.c
  gmp_oci_image_targets.c
  gmp_port_lists.c
  gmp_scan_report.c
  gmp_report_applications.c
  gmp_report_closed_cves.c
  gmp_report_common.c
  gmp_report_configs.c
  gmp_report_cves.c
  gmp_report_errors.c
  gmp_report_exports.c
  gmp_report_formats.c
  gmp_report_hosts.c
  gmp_report_operating_systems.c
  gmp_report_ports.c
  gmp_report_tls_certificates.c
  gmp_report_vulns.c
  gmp_tickets.c
  gmp_tls_certificates.c
)

if(ENABLE_AGENTS)
  list(
    APPEND ALL_GMP_SRC
    gmp_agent_control_scan_agent_config.c
    gmp_agent_groups.c
    gmp_agents.c
    gmp_agent_installer_instructions.c
    gmp_agent_inventory_authentication.c
    gmp_agent_support_bundle.c
  )
endif()

if(ENABLE_WEB_APPLICATION_SCANNING)
  list(APPEND ALL_GMP_SRC gmp_web_application_targets.c)
endif()

if(ENABLE_CREDENTIAL_STORES)
  list(APPEND ALL_GMP_SRC gmp_credential_stores.c)
endif()

if(ENABLE_AD_INTEGRATION)
  list(APPEND ALL_GMP_SRC gmp_active_directory.c)
endif()

set(ALL_SQL_SRC sql.c sql_pg.c)

set(
  ALL_MISC_SRC
  debug_utils.c
  gvmd.c
  gvmd_config.c
  gmpd.c
  ipc.c
  lsc_user.c
  lsc_crypt.c
  utils.c
)

## Object libraries

add_library(all-manage-obj OBJECT ${ALL_MANAGE_SRC})

add_library(all-manage-sql-obj OBJECT ${ALL_MANAGE_SQL_SRC})

add_library(all-gmp-obj OBJECT ${ALL_GMP_SRC})

add_library(all-sql-obj OBJECT ${ALL_SQL_SRC})

add_library(all-misc-obj OBJECT ${ALL_MISC_SRC})

## Precommit-like checks

if(NOT CMAKE_BUILD_TYPE MATCHES "Release")
  add_custom_target(
    check-trailing-space
    ALL
    COMMAND ${CMAKE_SOURCE_DIR}/tools/check-trailing-space
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Checking for trailing space..."
  )

  add_custom_target(
    check-newlines
    ALL
    COMMAND ${CMAKE_SOURCE_DIR}/tools/check-newlines
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Checking that files end in newlines..."
  )
endif(NOT CMAKE_BUILD_TYPE MATCHES "Release")

## Program

if(ENABLE_COVERAGE)
  add_custom_target(
    coverage-html
    COMMAND
      gcovr --html-details ${COVERAGE_DIR}/coverage.html -r ${CMAKE_SOURCE_DIR}
      ${CMAKE_BINARY_DIR}
  )
  add_custom_target(
    coverage-xml
    COMMAND
      gcovr --xml ${COVERAGE_DIR}/coverage.xml -r ${CMAKE_SOURCE_DIR}
      ${CMAKE_BINARY_DIR}
  )
  add_custom_target(coverage DEPENDS coverage-xml coverage-html)
endif(ENABLE_COVERAGE)

add_custom_target(
  clean-coverage
  COMMAND find . -name *.gcda -delete -or -name *.gcno -delete
  COMMAND rm -f ${COVERAGE_DIR}/*
)

add_executable(
  gvmd
  main.c
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)

target_link_libraries(
  gvmd
  m
  ${GNUTLS_LDFLAGS}
  ${GPGME_LDFLAGS}
  ${CMAKE_THREAD_LIBS_INIT}
  ${LINKER_HARDENING_FLAGS}
  ${LINKER_DEBUG_FLAGS}
  ${PostgreSQL_LIBRARIES}
  ${LIBBSD_LDFLAGS}
  ${CJSON_LDFLAGS}
  ${CURL_LDFLAGS}
  ${GLIB_LDFLAGS}
  ${GTHREAD_LDFLAGS}
  ${LIBGVM_AGENT_CONTROLLER_LDFLAGS}
  ${LIBGVM_AUTH_LDFLAGS}
  ${LIBGVM_BASE_LDFLAGS}
  ${LIBGVM_UTIL_LDFLAGS}
  ${LIBGVM_OSP_LDFLAGS}
  ${LIBGVM_OPENVASD_LDFLAGS}
  ${LIBGVM_GMP_LDFLAGS}
  ${LIBGVM_HTTP_LDFLAGS}
  ${LIBGVM_HTTP_SCANNER_LDFLAGS}
  ${LIBGVM_CYBERARK_LDFLAGS}
  ${LIBGVM_CONTAINER_IMAGE_SCANNER_LDFLAGS}
  ${LIBGVM_SECURITY_INTELLIGENCE_LDFLAGS}
  ${LIBGVM_WEB_APPLICATION_SCANNER_LDFLAGS}
  ${LIBGVM_AD_CONNECTOR_LDFLAGS}
  ${LIBICAL_LDFLAGS}
  ${LINKER_HARDENING_FLAGS}
  ${OPT_THEIA_TGT}
)
target_link_libraries(
  gvm-pg-server
  ${LIBBSD_LDFLAGS}
  ${GLIB_LDFLAGS}
  ${GTHREAD_LDFLAGS}
  ${LIBGVM_AGENT_CONTROLLER_LDFLAGS}
  ${LIBGVM_BASE_LDFLAGS}
  ${LIBGVM_OPENVASD_LDFLAGS}
  ${LIBGVM_UTIL_LDFLAGS}
  ${LIBICAL_LDFLAGS}
  ${LINKER_HARDENING_FLAGS}
)

set_target_properties(gvmd PROPERTIES LINKER_LANGUAGE C)

include(${CMAKE_SOURCE_DIR}/cmake/add_unit_test.cmake)

if(ENABLE_CREDENTIAL_STORES)
  set(
    ALL_OBJECTS
    $<TARGET_OBJECTS:all-manage-obj>
    $<TARGET_OBJECTS:all-manage-sql-obj>
    $<TARGET_OBJECTS:all-misc-obj>
  )
  set(EXTRA_SRC ${ALL_GMP_SRC} ${ALL_SQL_SRC})
  list(REMOVE_ITEM EXTRA_SRC gmp_credential_stores.c)
  add_unit_test(gmp-credential-stores "${ALL_OBJECTS}" "${EXTRA_SRC}")
  # Add linker wrap flag for acl_user_may to avoid multiple definition error
  set_target_properties(
    gmp-credential-stores-test
    PROPERTIES
      LINK_FLAGS
        "-Wl,-wrap,acl_user_may,-wrap,find_resource_with_permission,-wrap,sql_begin_immediate,-wrap,sql_rollback,-wrap,find_resource_with_permission,-wrap,sql_string"
  )
endif()

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-manage-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(gmp-tickets "${ALL_OBJECTS}" "${ALL_GMP_SRC}")
add_unit_test(gmp "${ALL_OBJECTS}" "${ALL_GMP_SRC}")
set_target_properties(
  gmp-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,modify_permission -Wl,-wrap,acl_user_may -Wl,-wrap,find_report_export_with_permission -Wl,-wrap,load_report_export_data -Wl,-wrap,report_uuid -Wl,-wrap,report_format_uuid -Wl,-wrap,manage_delete_report_export -Wl,-wrap,init_get -Wl,-wrap,init_report_export_iterator -Wl,-wrap,create_credential -Wl,-wrap,modify_credential -Wl,-wrap,log_event_fail -Wl,-wrap,scanner_iterator_type -Wl,-wrap,openvasd_get_details_from_iterator -Wl,-wrap,osp_get_version_from_iterator -Wl,-wrap,osp_get_details_from_iterator -Wl,-wrap,get_iterator_resource -Wl,-wrap,init_system_report_type_iterator -Wl,-wrap,manage_system_report -Wl,-wrap,start_task -Wl,-wrap,resume_task -Wl,-wrap,stop_task -Wl,-wrap,log_event -Wl,-wrap,request_delete_task_uuid"
)
if(ENABLE_AGENTS)
  set_property(
    TARGET gmp-test
    APPEND_STRING
    PROPERTY LINK_FLAGS " -Wl,-wrap,verify_agent_controller_connection"
  )
endif()
if(ENABLE_AD_INTEGRATION)
  set_property(
    TARGET gmp-test
    APPEND_STRING
    PROPERTY
      LINK_FLAGS
        " -Wl,-wrap,verify_active_directory_credential,-wrap,get_active_directory_objects,-wrap,active_directory_max_results_limit"
  )
endif()

if(ENABLE_JWT_AUTH)
  set_property(
    TARGET gmp-test
    APPEND_STRING
    PROPERTY LINK_FLAGS " -Wl,-wrap,rotate_tokens"
  )
endif()

add_unit_test(gmp-configs "${ALL_OBJECTS}" "${ALL_GMP_SRC}")
set_target_properties(
  gmp-configs-test
  PROPERTIES LINK_FLAGS "-Wl,-wrap,get_nvt_preference_by_id"
)

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-manage-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(gvmd-config "${ALL_OBJECTS}" "${ALL_GMP_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
set_target_properties(
  manage-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,run_osp_scan_get_report,-wrap,find_resource_no_acl,-wrap,scan_queue_add,-wrap,set_task_run_status,-wrap,set_report_scan_run_status,-wrap,task_running_report,-wrap,task_target,-wrap,fork,-wrap,task_scanner,-wrap,scanner_type,-wrap,task_run_status,-wrap,report_uuid,-wrap,set_task_end_time_epoch,-wrap,set_scan_end_time_epoch,-wrap,http_scanner_connect,-wrap,http_scanner_stop_scan,-wrap,delete_http_scanner_scan_with_retry,-wrap,http_scanner_connector_free,-wrap,init_sentry,-wrap,gvm_close_sentry,-wrap,reinit_manage_process,-wrap,manage_session_init,-wrap,exit,-wrap,handle_openvasd_scan_start,-wrap,handle_openvasd_scan,-wrap,handle_openvasd_scan_end,-wrap,make_result,-wrap,report_add_result,-wrap,resource_with_id_exists"
)
if(ENABLE_SCAN_CLUSTER)
  set_property(
    TARGET manage-test
    APPEND_STRING
    PROPERTY
      LINK_FLAGS
        " -Wl,-wrap,handle_scan_cluster_openvasd_scan_start,-wrap,handle_scan_cluster_openvasd_scan,-wrap,handle_scan_cluster_openvasd_scan_end"
  )
endif()
add_unit_test(manage-openvasd "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
target_link_options(
  manage-openvasd-test
  PRIVATE
    "-Wl,--wrap=handle_pending_openvasd_task_deletion"
    "-Wl,--wrap=task_config"
    "-Wl,--wrap=task_scanner"
    "-Wl,--wrap=http_scanner_connect"
    "-Wl,--wrap=http_scanner_connector_free"
    "-Wl,--wrap=prepare_http_scanner_scan_for_resume"
    "-Wl,--wrap=task_run_status"
    "-Wl,--wrap=scan_semaphore_update_start"
    "-Wl,--wrap=scan_semaphore_update_end"
    "-Wl,--wrap=update_http_scanner_scan"
    "-Wl,--wrap=update_report_modification_time"
    "-Wl,--wrap=http_scanner_delete_scan"
    "-Wl,--wrap=set_task_run_status"
    "-Wl,--wrap=set_report_scan_run_status"
    "-Wl,--wrap=set_task_end_time_epoch"
    "-Wl,--wrap=set_scan_end_time_epoch"
    "-Wl,--wrap=make_osp_result"
    "-Wl,--wrap=report_add_result"
    "-Wl,--wrap=hosts_set_identifiers"
    "-Wl,--wrap=hosts_set_max_severity"
    "-Wl,--wrap=hosts_set_details"
    "-Wl,--wrap=asset_snapshots_target"
    "-Wl,--wrap=feature_enabled"
    "-Wl,--wrap=get_max_active_scan_handlers"
    "-Wl,--wrap=scan_queue_length"
)
add_unit_test(manage-scan-handler "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
set_target_properties(
  manage-scan-handler-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,user_uuid,-wrap,user_name,-wrap,manage_session_init,-wrap,task_scanner,-wrap,scanner_type,-wrap,task_run_status,-wrap,task_target,-wrap,get_scan_handler_active_time,-wrap,target_alive_tests,-wrap,handle_osp_scan_start,-wrap,handle_osp_scan,-wrap,handle_openvasd_scan_start,-wrap,handle_openvasd_scan,-wrap,report_set_discovery,-wrap,scan_queue_remove,-wrap,scan_queue_move_to_end,-wrap,task_preference_value,-wrap,report_set_processing_required"
)
if(ENABLE_SCAN_CLUSTER)
  set_property(
    TARGET manage-scan-handler-test
    APPEND_STRING
    PROPERTY
      LINK_FLAGS
        " -Wl,-wrap,handle_scan_cluster_openvasd_scan_start,-wrap,handle_scan_cluster_openvasd_scan"
  )
endif()

add_unit_test(manage-alerts "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage-filter-utils "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage-cve-scan "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
target_link_options(
  manage-cve-scan-test
  PRIVATE
    "-Wl,--wrap=init_host_details_cpe_iterator"
    "-Wl,--wrap=host_details_cpe_iterator_cpe"
    "-Wl,--wrap=init_iterator"
    "-Wl,--wrap=iterator_string"
    "-Wl,--wrap=iterator_int"
    "-Wl,--wrap=iterator_int64"
    "-Wl,--wrap=iterator_null"
    "-Wl,--wrap=next"
    "-Wl,--wrap=cleanup_iterator"
)

if(ENABLE_CONTAINER_SCANNING)
  set(
    ALL_OBJECTS
    $<TARGET_OBJECTS:all-gmp-obj>
    $<TARGET_OBJECTS:all-manage-sql-obj>
    $<TARGET_OBJECTS:all-misc-obj>
    $<TARGET_OBJECTS:all-sql-obj>
  )
  add_unit_test(manage-oci-image-targets "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
endif()

if(ENABLE_WEB_APPLICATION_SCANNING)
  set(
    ALL_OBJECTS
    $<TARGET_OBJECTS:all-gmp-obj>
    $<TARGET_OBJECTS:all-manage-sql-obj>
    $<TARGET_OBJECTS:all-misc-obj>
    $<TARGET_OBJECTS:all-sql-obj>
  )
  add_unit_test(
    manage-web-application-targets
    "${ALL_OBJECTS}"
    "${ALL_MANAGE_SRC}"
  )
endif()

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage-sql "${ALL_OBJECTS}" "${ALL_MANAGE_SQL_SRC}")
set_target_properties(
  manage-sql-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,acl_user_may,-wrap,sql_begin_immediate,-wrap,sql_rollback,-wrap,sql_quote,-wrap,sql_int,-wrap,sql_string,-wrap,sql_int64,-wrap,sql,-wrap,find_resource_no_acl,-wrap,find_resource_with_permission,-wrap,sql_commit,-wrap,sql_table_lock_wait,-wrap,stop_task_internal,-wrap,acl_user_owns_uuid,-wrap,delete_reports,-wrap,event,-wrap,permissions_set_locations,-wrap,tags_set_locations,-wrap,permissions_set_orphans,-wrap,tags_remove_resource,-wrap,tickets_trash_task,-wrap,tickets_remove_task,-wrap,delete_permissions_cache_for_resource"
)
add_unit_test(manage-sql-port-lists "${ALL_OBJECTS}" "${ALL_MANAGE_SQL_SRC}")
set_target_properties(
  manage-sql-port-lists-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,acl_user_may,-wrap,sql_begin_immediate,-wrap,sql_quote,-wrap,sql_int,-wrap,sql_int64_ps,-wrap,sql_rollback"
)
add_unit_test(manage-sql-secinfo "${ALL_OBJECTS}" "${ALL_MANAGE_SQL_SRC}")
set_target_properties(
  manage-sql-secinfo-test
  PROPERTIES LINK_FLAGS "-Wl,-wrap,sql_int64_0,-wrap,sql"
)

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage-utils "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(manage-scanner-relays "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
add_unit_test(utils "${ALL_OBJECTS}" "${ALL_MISC_SRC}")
add_unit_test(gmpd "${ALL_OBJECTS}" "${ALL_MISC_SRC}")
set_tests_properties(gmpd-test PROPERTIES TIMEOUT 20)

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
set(EXTRA_SRC ${ALL_MANAGE_SRC})
add_unit_test(manage-runtime-flags "${ALL_OBJECTS}" "${EXTRA_SRC}")

if(ENABLE_SCAN_CLUSTER)
  add_unit_test(manage-scan-cluster "${ALL_OBJECTS}" "${EXTRA_SRC}")
  add_unit_test(manage-scan-cluster-openvasd "${ALL_OBJECTS}" "${EXTRA_SRC}")
  set_target_properties(
    manage-scan-cluster-openvasd-test
    PROPERTIES
      LINK_FLAGS
        "-Wl,-wrap,resource_with_id_exists,-wrap,task_run_status,-wrap,report_scan_run_status,-wrap,task_running_report,-wrap,set_task_run_status,-wrap,set_report_scan_run_status,-wrap,set_task_start_time_epoch,-wrap,set_scan_start_time_epoch,-wrap,set_task_end_time,-wrap,set_task_end_time_epoch,-wrap,set_scan_end_time_epoch,-wrap,set_report_slave_progress,-wrap,update_report_modification_time,-wrap,report_progress,-wrap,gvm_sleep,-wrap,scan_queue_length,-wrap,get_max_active_scan_handlers,-wrap,handle_openvasd_scan_end,-wrap,sql_begin_immediate,-wrap,sql_commit,-wrap,sql_rollback,-wrap,sql,-wrap,sql_int,-wrap,sql_table_lock_wait,-wrap,report_task,-wrap,delete_task,-wrap,task_scanner,-wrap,scanner_type,-wrap,report_uuid,-wrap,http_scanner_connect,-wrap,http_scanner_stop_scan,-wrap,delete_http_scanner_scan_with_retry,-wrap,http_scanner_connector_free"
  )
endif()

if(ENABLE_AGENTS)
  add_unit_test(
    manage-agent-inventory-authentication
    "${ALL_OBJECTS}"
    "${EXTRA_SRC}"
  )
endif()

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
set(EXTRA_SRC ${ALL_MANAGE_SRC})
add_unit_test(manage-asset-keys "${ALL_OBJECTS}" "${EXTRA_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)
set(EXTRA_SRC ${ALL_MANAGE_SRC})
add_unit_test(manage-preferences "${ALL_OBJECTS}" "${EXTRA_SRC}")

set(
  ALL_OBJECTS
  $<TARGET_OBJECTS:all-gmp-obj>
  $<TARGET_OBJECTS:all-manage-sql-obj>
  $<TARGET_OBJECTS:all-misc-obj>
  $<TARGET_OBJECTS:all-sql-obj>
)

add_unit_test(manage-credentials "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")

set_target_properties(
  manage-credentials-test
  PROPERTIES
    LINK_FLAGS
      "-Wl,-wrap,insert_credential_base,-wrap,set_credential_data,-wrap,update_credential_modification_time,-wrap,init_credential_iterator_one,-wrap,next,-wrap,cleanup_iterator,-wrap,copy_credential_rows,-wrap,sql_begin_immediate,-wrap,sql_commit,-wrap,sql_rollback,-wrap,check_private_key,-wrap,gvm_ssh_public_from_private,-wrap,feature_enabled,-wrap,gpgme_new,-wrap,credential_value,-wrap,acl_user_may,-wrap,find_credential_with_permission,-wrap,credential_type,-wrap,resource_with_name_exists,-wrap,set_credential_name,-wrap,set_credential_comment,-wrap,set_credential_allow_insecure,-wrap,ad_connector_new"
)

if(ENABLE_AD_INTEGRATION)
  set(
    ALL_OBJECTS
    $<TARGET_OBJECTS:all-gmp-obj>
    $<TARGET_OBJECTS:all-manage-sql-obj>
    $<TARGET_OBJECTS:all-misc-obj>
    $<TARGET_OBJECTS:all-sql-obj>
  )
  add_unit_test(manage-active-directory "${ALL_OBJECTS}" "${ALL_MANAGE_SRC}")
  set_target_properties(
    manage-active-directory-test
    PROPERTIES
      LINK_FLAGS
        "-Wl,-wrap,feature_enabled,-wrap,acl_user_may,-wrap,find_credential_with_permission,-wrap,credential_type,-wrap,credential_value,-wrap,credential_encrypted_value,-wrap,ad_connector_new,-wrap,ad_connector_free,-wrap,ad_connector_builder,-wrap,ad_connector_connect,-wrap,ad_connector_search_objects,-wrap,ad_search_config_builder,-wrap,init_target_task_details_iterator,-wrap,next,-wrap,cleanup_iterator,-wrap,target_task_details_iterator_name,-wrap,target_task_details_iterator_uuid,-wrap,target_task_details_iterator_readable,-wrap,target_task_details_iterator_target_in_trash,-wrap,target_task_details_iterator_config_in_trash,-wrap,target_task_details_iterator_config_uuid,-wrap,target_task_details_iterator_config_name,-wrap,find_config_with_permission,-wrap,init_ad_target_candidate_iterator_by_hostname,-wrap,get_iterator_resource,-wrap,get_iterator_uuid,-wrap,get_iterator_name,-wrap,target_iterator_hosts,-wrap,target_iterator_exclude_hosts"
  )
endif()

add_custom_target(tests DEPENDS ${TEST_DEPENDENCIES})

if(DEBUG_FUNCTION_NAMES)
  add_definitions(-DDEBUG_FUNCTION_NAMES)
endif(DEBUG_FUNCTION_NAMES)

if(GVMD_VERSION)
  add_definitions(-DGVMD_VERSION="${GVMD_VERSION}")
endif(GVMD_VERSION)

if(NOT CMAKE_BUILD_TYPE MATCHES "Release")
  target_compile_options(gvmd PUBLIC ${C_FLAGS_DEBUG_GVMD})

  # If we got GIT_REVISION at configure time,
  # assume we can get it at build time as well
  if(GIT_REVISION)
    # Path to generated header
    set(GIT_REVISION_HEADER ${CMAKE_CURRENT_BINARY_DIR}/gitrevision.h)

    # Create gitrevision.h using CMake script
    add_custom_command(
      OUTPUT ${GIT_REVISION_HEADER}
      COMMAND
        ${CMAKE_COMMAND} -DSOURCE_DIR=${CMAKE_SOURCE_DIR} -P
        ${CMAKE_SOURCE_DIR}/cmake/GetGit.cmake
      DEPENDS ${CMAKE_SOURCE_DIR}/cmake/GetGit.cmake
      VERBATIM
    )

    # Custom target that triggers the command
    add_custom_target(revisiontag ALL DEPENDS ${GIT_REVISION_HEADER})

    # Ensure the object files depending on gitrevision.h are built *after* it's created
    add_dependencies(all-misc-obj revisiontag)

    # Include the output directory where gitrevision.h is generated
    include_directories(${CMAKE_CURRENT_BINARY_DIR})
    add_definitions(-DGIT_REV_AVAILABLE)
  endif(GIT_REVISION)
endif(NOT CMAKE_BUILD_TYPE MATCHES "Release")

if(GMP_VERSION)
  add_definitions(-DGMP_VERSION="${GMP_VERSION}")
endif(GMP_VERSION)

add_definitions(-DGVMD_DATABASE_VERSION=${GVMD_DATABASE_VERSION})
add_definitions(-DGVMD_SCAP_DATABASE_VERSION=${GVMD_SCAP_DATABASE_VERSION})
add_definitions(-DGVMD_CERT_DATABASE_VERSION=${GVMD_CERT_DATABASE_VERSION})
add_definitions(-DGVMD_VTS_DATABASE_VERSION=${GVMD_VTS_DATABASE_VERSION})
add_definitions(-DGVM_OS_NAME="${CMAKE_SYSTEM}")
add_definitions(-DPREFIX="${CMAKE_INSTALL_PREFIX}")

add_definitions(-DGVM_SCAP_RES_DIR="${GVM_SCAP_RES_DIR}")
add_definitions(-DGVM_SCAP_DATA_DIR="${GVM_SCAP_DATA_DIR}")
add_definitions(
  -DGVM_SCAP_DATA_CSV_DIR="${GVM_SCAP_DATA_DIR}/${GVMD_SCAP_DATABASE_VERSION}"
)

add_definitions(-DGVM_CERT_RES_DIR="${GVM_CERT_RES_DIR}")
add_definitions(-DGVM_CERT_DATA_DIR="${GVM_CERT_DATA_DIR}")

add_definitions(-DGVM_WEB_APPLICATION_VTS_DIR="${GVM_WEB_APPLICATION_VTS_DIR}")
add_definitions(-DGVM_VT_TECH_INFO_DIR="${GVM_VT_TECH_INFO_DIR}")

if(GVM_SCANNER_CERTIFICATE)
  add_definitions(-DSCANNERCERT="${GVM_SCANNER_CERTIFICATE}")
endif(GVM_SCANNER_CERTIFICATE)

if(GVM_SCANNER_KEY)
  add_definitions(-DSCANNERKEY="${GVM_SCANNER_KEY}")
endif(GVM_SCANNER_KEY)

if(GVM_CLIENT_CERTIFICATE)
  add_definitions(-DCLIENTCERT="${GVM_CLIENT_CERTIFICATE}")
endif(GVM_CLIENT_CERTIFICATE)

if(GVM_CLIENT_KEY)
  add_definitions(-DCLIENTKEY="${GVM_CLIENT_KEY}")
endif(GVM_CLIENT_KEY)

if(GVM_CA_CERTIFICATE)
  add_definitions(-DCACERT="${GVM_CA_CERTIFICATE}")
endif(GVM_CA_CERTIFICATE)

if(GVM_CA_DIR)
  add_definitions(-DCA_DIR="${GVM_CA_DIR}")
endif(GVM_CA_DIR)

if(GVM_LOG_DIR)
  add_definitions(-DGVM_LOG_DIR="${GVM_LOG_DIR}")
endif(GVM_LOG_DIR)

if(GVM_STATE_DIR)
  add_definitions(-DGVM_STATE_DIR="${GVM_STATE_DIR}")
endif(GVM_STATE_DIR)

if(GVMD_STATE_DIR)
  add_definitions(-DGVMD_STATE_DIR="${GVMD_STATE_DIR}")
endif(GVMD_STATE_DIR)

if(GVMD_RUN_DIR)
  add_definitions(-DGVMD_RUN_DIR="${GVMD_RUN_DIR}")
endif(GVMD_RUN_DIR)

if(GVMD_PID_PATH)
  add_definitions(-DGVMD_PID_PATH="${GVMD_PID_PATH}")
endif(GVMD_PID_PATH)

if(GVM_SYSCONF_DIR)
  add_definitions(-DGVM_SYSCONF_DIR="${GVM_SYSCONF_DIR}")
endif(GVM_SYSCONF_DIR)

if(GVM_DATA_DIR)
  add_definitions(-DGVM_DATA_DIR="${GVM_DATA_DIR}")
endif(GVM_DATA_DIR)

if(GVMD_DATA_DIR)
  add_definitions(-DGVMD_DATA_DIR="${GVMD_DATA_DIR}")
endif(GVMD_DATA_DIR)

if(GVM_LIB_INSTALL_DIR)
  add_definitions(-DGVM_LIB_INSTALL_DIR="${GVM_LIB_INSTALL_DIR}")
endif(GVM_LIB_INSTALL_DIR)

if(GVM_NVT_DIR)
  add_definitions(-DGVM_NVT_DIR="${GVM_NVT_DIR}")
endif(GVM_NVT_DIR)

add_definitions(-DGVMD_FEED_DIR="${GVMD_FEED_DIR}")

if(BINDIR)
  add_definitions(-DBINDIR="${BINDIR}")
endif(BINDIR)

## Install

install(
  TARGETS gvmd
  RUNTIME DESTINATION ${SBINDIR}
  LIBRARY DESTINATION ${LIBDIR}
  ARCHIVE DESTINATION ${LIBDIR}/static
)

install(TARGETS gvm-pg-server LIBRARY DESTINATION ${GVM_LIB_INSTALL_DIR})

## Static analysis

add_custom_target(
  cppcheck
  COMMENT "Running cppcheck..."
  COMMAND sh -c \"cppcheck ${CMAKE_CURRENT_SOURCE_DIR}\"
)

add_custom_target(check COMMENT "Checking code...")
add_dependencies(check cppcheck)

## End
