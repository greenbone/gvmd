/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file
 * @brief Headers for GMP refresh token handlers.
 */

#ifndef _GVMD_GMP_REFRESH_TOKENS_H
#define _GVMD_GMP_REFRESH_TOKENS_H

#include "gmp_base.h"

#include <gvm/util/xmlutils.h>

void
refresh_token_start (gmp_parser_t *, const gchar **, const gchar **);

void
refresh_token_element_start (gmp_parser_t *, const gchar *, const gchar **,
                             const gchar **);

int
refresh_token_element_end (gmp_parser_t *, GError **, const gchar *);

void
refresh_token_element_text (const gchar *, gsize);

#endif /* _GVMD_GMP_REFRESH_TOKENS_H */
