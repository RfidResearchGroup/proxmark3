//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// HITAG AES (ID51) protocol core: 10-bit command encoding, reversed-byte
// AES-128 state machine, authentication and read/write.  Reuses the HITAG PRO
// RF exchange layer (same LF modulation and half-bit sample decoder).
//
// Protocol reference: C2Pwn/hitag3 (@C2Pwn).
//-----------------------------------------------------------------------------

#ifndef HITAGAES_CORE_H__
#define HITAGAES_CORE_H__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "hitagpro_core.h"

#define HTAES_KEY_LEN       16
#define HTAES_STATE_LEN     16
#define HTAES_SEGMENTS      8
#define HTAES_GROUPS        15      // 8-word groups per segment, CMD10 selects one

// command biases for htaes_build_command
#define HTAES_BIAS_SELECT_AUTH  0
#define HTAES_BIAS_CMD10        8
#define HTAES_BIAS_WRITE       16
#define HTAES_BIAS_READ        24

// auth return codes (mirror HTPRO_AUTH_*)
#define HTAES_AUTH_OK           0
#define HTAES_AUTH_NOTAG        1
#define HTAES_AUTH_NOSTEP2      2
#define HTAES_AUTH_MISMATCH     3

typedef struct {
    htpro_xfer_fn xfer;
    void *xfer_ctx;
    htpro_rand_fn rnd;
    void *rnd_ctx;

    uint8_t uid[HTPRO_UID_LEN];
    bool have_uid;

    uint8_t key[HTAES_KEY_LEN];
    uint8_t state[HTAES_STATE_LEN];
    bool session;
} htaes_ctx_t;

// reversed-byte AES-128 ECB: block = R(AES(R(key), R(block)))
void htaes_transform(const uint8_t key[HTAES_KEY_LEN], uint8_t block[HTAES_STATE_LEN]);

// frame builders
void htaes_build_uid(htpro_frame_t *f);
void htaes_build_command(htpro_frame_t *f, uint8_t selector, unsigned bias);
void htaes_build_auth_step1(htpro_frame_t *f);
void htaes_build_auth_step2(htpro_frame_t *f, const uint8_t state[HTAES_STATE_LEN]);

// protocol operations
void htaes_init(htaes_ctx_t *ctx, htpro_xfer_fn xfer, void *xfer_ctx,
                htpro_rand_fn rnd, void *rnd_ctx);
void htaes_reset(htaes_ctx_t *ctx);
int htaes_get_uid(htaes_ctx_t *ctx, uint8_t uid[HTPRO_UID_LEN]);
int htaes_auth(htaes_ctx_t *ctx, const uint8_t key[HTAES_KEY_LEN]);
int htaes_select(htaes_ctx_t *ctx, uint8_t selector);
int htaes_command10(htaes_ctx_t *ctx, uint8_t selector);
int htaes_read(htaes_ctx_t *ctx, uint8_t selector, uint8_t data[HTPRO_PAGE_LEN]);
int htaes_write(htaes_ctx_t *ctx, uint8_t selector, const uint8_t data[HTPRO_PAGE_LEN]);

int htaes_selftest(void);

const char *htaes_auth_str(int rc);

#endif
