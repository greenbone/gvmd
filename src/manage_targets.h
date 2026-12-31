/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _GVMD_MANAGE_TARGETS_H
#define _GVMD_MANAGE_TARGETS_H

#include "manage_resources.h"
#include "manage_utils.h"

/**
 * @brief Absolute maximum number of IPs per target.
 *
 * The number of 70000 is chosen to cover "192.168.0.0-192.168.255.255".
 */
#define MANAGE_ABSOLUTE_MAX_IPS_PER_TARGET 70000

/**
 * @brief Default maximum number of hosts a target may specify.
 */
#define MANAGE_MAX_HOSTS 4095

/**
 * @brief Default maximum number of hosts a user host access may specify.
 */
#define MANAGE_USER_MAX_HOSTS 16777216

int
manage_max_hosts ();

void
manage_set_max_hosts (int);

manage_host_count_status_t
manage_count_hosts (const char *, const char *, size_t *);

int
trash_target_readable (target_t);

int
target_writable (target_t);

int
trash_target_writable (target_t);

int
target_in_use (target_t);

int
trash_target_in_use (target_t);

gboolean
find_target_with_permission (const char *, target_t *, const char *);

char*
target_uuid (target_t);

char*
trash_target_uuid (target_t);

char*
target_name (target_t);

char*
trash_target_name (target_t);

char*
target_hosts (target_t);

char*
target_exclude_hosts (target_t);

char*
target_port_range (target_t);

char*
target_reverse_lookup_only (target_t);

char*
target_reverse_lookup_unify (target_t);

char*
target_ssh_port (target_t);

int
copy_target (const char *, const char *, const char *, target_t *);

int
delete_target (const char *, int);

int
create_target (const char *, const char *, const char *, const char *,
               const char *, const char *, const char *, credential_t,
               credential_t, const char *, credential_t, credential_t,
               credential_t, credential_t, const char *, const char *,
               GPtrArray *, const char *, const char *, const char *,
               target_t*);

int
modify_target (const char *, const char *, const char *, const char *,
               const char *, const char *, const char *, const char *,
               const char *, const char *, const char *, const char *,
               const char *, const char *, const char *, GPtrArray *,
               const char *, const char *, const char *);

int
target_count (const get_data_t *);

int
init_target_iterator (iterator_t *, get_data_t *);

int
init_ad_target_candidate_iterator_by_hostname (iterator_t *, const get_data_t *,
                                               GHashTable *);

const char *
target_iterator_hosts (iterator_t *);

const char *
target_iterator_source (iterator_t *);

const char *
target_iterator_exclude_hosts (iterator_t *);

const char *
target_iterator_reverse_lookup_only (iterator_t *);

const char *
target_iterator_reverse_lookup_unify (iterator_t *);

const char *
target_iterator_comment (iterator_t *);

int
target_iterator_ssh_credential (iterator_t *);

const char *
target_iterator_ssh_port (iterator_t *);

int
target_iterator_smb_credential (iterator_t *);

int
target_iterator_esxi_credential (iterator_t *);

int
target_iterator_snmp_credential (iterator_t *);

int
target_iterator_ssh_elevate_credential (iterator_t *);

int
target_iterator_krb5_credential (iterator_t *);

/* Only valid on the non-trash iterator - see the note in
 * manage_sql_targets.c. */
const char *
target_iterator_ssh_credential_name (iterator_t *);

const char *
target_iterator_smb_credential_name (iterator_t *);

const char *
target_iterator_esxi_credential_name (iterator_t *);

const char *
target_iterator_snmp_credential_name (iterator_t *);

const char *
target_iterator_ssh_elevate_credential_name (iterator_t *);

const char *
target_iterator_krb5_credential_name (iterator_t *);

const char *
target_iterator_ssh_credential_uuid (iterator_t *);

const char *
target_iterator_smb_credential_uuid (iterator_t *);

const char *
target_iterator_esxi_credential_uuid (iterator_t *);

const char *
target_iterator_snmp_credential_uuid (iterator_t *);

const char *
target_iterator_ssh_elevate_credential_uuid (iterator_t *);

const char *
target_iterator_krb5_credential_uuid (iterator_t *);

int
target_iterator_ssh_trash (iterator_t *);

int
target_iterator_smb_trash (iterator_t *);

int
target_iterator_esxi_trash (iterator_t *);

int
target_iterator_snmp_trash (iterator_t *);

int
target_iterator_ssh_elevate_trash (iterator_t *);

int
target_iterator_krb5_trash (iterator_t *);

const char *
target_iterator_allow_simultaneous_ips (iterator_t *);

const char *
target_iterator_port_list_uuid (iterator_t *);

const char *
target_iterator_port_list_name (iterator_t *);

int
target_iterator_port_list_trash (iterator_t *);

int
target_iterator_alive_tests (iterator_t *);

void
init_target_task_iterator (iterator_t *, target_t);

const char *
target_task_iterator_name (iterator_t *);

const char *
target_task_iterator_uuid (iterator_t *);

int
target_task_iterator_readable (iterator_t *);

void
init_target_task_details_iterator (iterator_t *, target_t);

const char *
target_task_details_iterator_name (iterator_t *);

const char *
target_task_details_iterator_uuid (iterator_t *);

int
target_task_details_iterator_readable (iterator_t *);

int
target_task_details_iterator_target_in_trash (iterator_t *);

int
target_task_details_iterator_config_in_trash (iterator_t *);

const char *
target_task_details_iterator_config_uuid (iterator_t *);

const char *
target_task_details_iterator_config_name (iterator_t *);

#endif /* not _GVMD_MANAGE_TARGETS_H */
