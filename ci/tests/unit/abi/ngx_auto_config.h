/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The type sizes that nginx's configure measured, corrected for a 32-bit run.
 *
 * The build tree is configured for the native platform. With CC="gcc -m32" its
 * NGX_PTR_SIZE and NGX_MAX_*_VALUE would stay 64-bit, and then ngx_atoi() has a
 * negative cutoff and refuses every number. ci/tests/unit/run.sh puts this
 * directory before objs/, so <ngx_auto_config.h> finds this file first.
 */

#include_next <ngx_auto_config.h>

#if (__SIZEOF_POINTER__ == 4 && NGX_PTR_SIZE != 4)

#undef  NGX_PTR_SIZE
#define NGX_PTR_SIZE  4

#undef  NGX_SIZE_T_LEN
#define NGX_SIZE_T_LEN  (sizeof("-2147483648") - 1)
#undef  NGX_MAX_SIZE_T_VALUE
#define NGX_MAX_SIZE_T_VALUE  2147483647

/* off_t stays 64-bit: nginx compiles with _FILE_OFFSET_BITS=64. */

#if (_TIME_BITS != 64)
#undef  NGX_TIME_T_SIZE
#define NGX_TIME_T_SIZE  4
#undef  NGX_TIME_T_LEN
#define NGX_TIME_T_LEN  (sizeof("-2147483648") - 1)
#undef  NGX_MAX_TIME_T_VALUE
#define NGX_MAX_TIME_T_VALUE  2147483647
#endif

#endif
