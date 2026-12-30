/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Compiled by ci/tests/unit/run.sh, never linked: the build stops when the
 * sizes nginx was configured with are not those of the compiler in use.
 */

#include <ngx_config.h>
#include <ngx_core.h>

_Static_assert(NGX_PTR_SIZE == sizeof(void *), "NGX_PTR_SIZE");
_Static_assert(NGX_TIME_T_SIZE == sizeof(time_t), "NGX_TIME_T_SIZE");
_Static_assert(sizeof(ngx_int_t) == sizeof(void *), "ngx_int_t");
_Static_assert((ngx_int_t) NGX_MAX_INT_T_VALUE == NGX_MAX_INT_T_VALUE,
               "NGX_MAX_INT_T_VALUE");
_Static_assert((ssize_t) NGX_MAX_SIZE_T_VALUE == NGX_MAX_SIZE_T_VALUE,
               "NGX_MAX_SIZE_T_VALUE");
_Static_assert((time_t) NGX_MAX_TIME_T_VALUE == NGX_MAX_TIME_T_VALUE,
               "NGX_MAX_TIME_T_VALUE");
_Static_assert((off_t) NGX_MAX_OFF_T_VALUE == NGX_MAX_OFF_T_VALUE,
               "NGX_MAX_OFF_T_VALUE");
