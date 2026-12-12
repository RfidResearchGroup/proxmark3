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
// HITAG AES (ID51) protocol core.
//
// The command encoding and AES state machine are derived from the C2Pwn/hitag3
// library (@C2Pwn).  Reimplemented here with mbedtls and pm3 conventions.
//-----------------------------------------------------------------------------

#include "hitagaes_core.h"

#include <string.h>

void htaes_transform(const uint8_t key[HTAES_KEY_LEN], uint8_t block[HTAES_STATE_LEN]) {
    uint8_t rkey[16], rin[16], out[16];
    for (unsigned i = 0; i < 16; i++) {
        rkey[i] = key[15 - i];
        rin[i] = block[15 - i];
    }
    htpro_aes_encrypt(rkey, rin, out);
    for (unsigned i = 0; i < 16; i++) {
        block[i] = out[15 - i];
    }
}

// --- frame builders ---

void htaes_build_uid(htpro_frame_t *f) {
    memset(f, 0, sizeof(*f));
    f->data[0] = 0xF0;
    f->nbits = 5;
}

void htaes_build_command(htpro_frame_t *f, uint8_t selector, unsigned bias) {
    memset(f, 0, sizeof(*f));
    unsigned s = (unsigned)selector + bias;
    f->data[0] = (uint8_t)(s * 8u | (~(s >> 2) & 7u));
    f->data[1] = (uint8_t)((~(unsigned)selector) << 6);
    f->nbits = 10;
}

void htaes_build_auth_step1(htpro_frame_t *f) {
    memset(f, 0, sizeof(*f));
    f->nbits = 64;
}

void htaes_build_auth_step2(htpro_frame_t *f, const uint8_t state[HTAES_STATE_LEN]) {
    memset(f, 0, sizeof(*f));
    f->data[0] = state[0];
    f->data[1] = state[1];
    f->nbits = 16;
}

// --- internal helpers ---

static int xchg(htaes_ctx_t *ctx, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t *rx) {
    uint8_t raw[HTPRO_RAW_LEN] = {0};
    if (ctx->xfer(ctx->xfer_ctx, tx, rx_bits, raw) < 0) {
        return HTPRO_ENORESP;
    }
    if (rx_bits == 0) {
        return HTPRO_OK;
    }
    memset(rx, 0, (rx_bits + 7) / 8);
    if (htpro_decode_raw(raw, rx_bits, rx) < 0) {
        return HTPRO_EDECODE;
    }
    return HTPRO_OK;
}

static void advance_and_xor(htaes_ctx_t *ctx, htpro_frame_t *f) {
    htaes_transform(ctx->key, ctx->state);
    f->data[0] ^= ctx->state[0];
    f->data[1] ^= ctx->state[1];
}

// --- protocol operations ---

void htaes_init(htaes_ctx_t *ctx, htpro_xfer_fn xfer, void *xfer_ctx,
                htpro_rand_fn rnd, void *rnd_ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->xfer = xfer;
    ctx->xfer_ctx = xfer_ctx;
    ctx->rnd = rnd;
    ctx->rnd_ctx = rnd_ctx;
}

void htaes_reset(htaes_ctx_t *ctx) {
    ctx->session = false;
}

int htaes_get_uid(htaes_ctx_t *ctx, uint8_t uid[HTPRO_UID_LEN]) {
    htpro_frame_t f;
    uint8_t rx[4];
    ctx->session = false;
    htaes_build_uid(&f);
    int res = xchg(ctx, &f, 32, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    memcpy(ctx->uid, rx, HTPRO_UID_LEN);
    ctx->have_uid = true;
    if (uid) {
        memcpy(uid, rx, HTPRO_UID_LEN);
    }
    return HTPRO_OK;
}

int htaes_auth(htaes_ctx_t *ctx, const uint8_t key[HTAES_KEY_LEN]) {
    if (ctx->have_uid == false) {
        return HTPRO_ESTATE;
    }

    memcpy(ctx->key, key, HTAES_KEY_LEN);
    ctx->session = false;

    // initial state: R(AES(R(key), R([uid || uid || 00...00])))
    uint8_t block[16] = {0};
    memcpy(block, ctx->uid, HTPRO_UID_LEN);
    memcpy(block + 4, ctx->uid, HTPRO_UID_LEN);
    htaes_transform(ctx->key, block);
    memcpy(ctx->state, block, HTAES_STATE_LEN);

    htpro_frame_t f;
    uint8_t rx[6];

    // step 1: 64 zero bits, reply ignored (protocol handshake)
    htaes_build_auth_step1(&f);
    (void)xchg(ctx, &f, 48, rx);

    // step 2: send state[0:2], verify reply == state[2:8]
    htaes_build_auth_step2(&f, ctx->state);
    int res = xchg(ctx, &f, 48, rx);
    if (res != HTPRO_OK) {
        return HTAES_AUTH_NOSTEP2;
    }

    if (memcmp(rx, ctx->state + 2, 6) != 0) {
        return HTAES_AUTH_MISMATCH;
    }

    ctx->session = true;
    return HTAES_AUTH_OK;
}

int htaes_select(htaes_ctx_t *ctx, uint8_t selector) {
    if (selector >= HTAES_SEGMENTS) {
        return HTPRO_EARG;
    }

    htpro_frame_t f;
    uint8_t rx[2];

    if (ctx->session == false) {
        // plain select: 5 bits TX, 16 bits RX
        htaes_build_command(&f, selector, HTAES_BIAS_CMD10);
        f.nbits = 5;
        return xchg(ctx, &f, 16, rx);
    }

    // authenticated select: advance state, 10 bits TX, 16 bits RX
    htaes_build_command(&f, selector, HTAES_BIAS_SELECT_AUTH);
    advance_and_xor(ctx, &f);
    return xchg(ctx, &f, 16, rx);
}

int htaes_command10(htaes_ctx_t *ctx, uint8_t selector) {
    htpro_frame_t f;
    uint8_t rx[2];
    htaes_build_command(&f, selector, HTAES_BIAS_CMD10);
    if (ctx->session) {
        advance_and_xor(ctx, &f);
    }
    return xchg(ctx, &f, 10, rx);
}

int htaes_read(htaes_ctx_t *ctx, uint8_t selector, uint8_t data[HTPRO_PAGE_LEN]) {
    htpro_frame_t f;
    uint8_t rx[4];
    htaes_build_command(&f, selector, HTAES_BIAS_READ);
    if (ctx->session) {
        advance_and_xor(ctx, &f);
    }
    int res = xchg(ctx, &f, 32, rx);
    if (res != HTPRO_OK) {
        return res;
    }
    if (ctx->session) {
        for (unsigned i = 0; i < 4; i++) {
            rx[i] ^= ctx->state[i + 2];
        }
    }
    memcpy(data, rx, HTPRO_PAGE_LEN);
    return HTPRO_OK;
}

int htaes_write(htaes_ctx_t *ctx, uint8_t selector, const uint8_t data[HTPRO_PAGE_LEN]) {
    htpro_frame_t f;
    uint8_t rx[2];

    // command: write address
    htaes_build_command(&f, selector, HTAES_BIAS_WRITE);
    if (ctx->session) {
        advance_and_xor(ctx, &f);
    }
    int res = xchg(ctx, &f, 10, rx);
    if (res != HTPRO_OK) {
        return res;
    }

    // data: 32 bits, XORed with state[4:8] if in session
    memset(&f, 0, sizeof(f));
    memcpy(f.data, data, HTPRO_PAGE_LEN);
    if (ctx->session) {
        for (unsigned i = 0; i < 4; i++) {
            f.data[i] ^= ctx->state[i + 4];
        }
    }
    f.nbits = 32;
    (void)xchg(ctx, &f, 0, NULL);
    return HTPRO_OK;
}

const char *htaes_auth_str(int rc) {
    switch (rc) {
        case HTAES_AUTH_OK:
            return "OK, key correct";
        case HTAES_AUTH_NOTAG:
            return "no answer to identifier probe";
        case HTAES_AUTH_NOSTEP2:
            return "no answer to step 2 (wrong key if the tag stays silent)";
        case HTAES_AUTH_MISMATCH:
            return "step 2 verify mismatch (wrong key)";
        default:
            return htpro_err_str(rc);
    }
}

// --- selftest ---

typedef struct {
    uint8_t nbits;
    uint8_t d[8];
} htaes_test_frame_t;

typedef struct {
    const htaes_test_frame_t *replies;  // one per exchange
    htaes_test_frame_t tx[12];
    int n;
} htaes_test_xfer_t;

static int test_xfer(void *c, const htpro_frame_t *tx, uint8_t rx_bits, uint8_t raw[HTPRO_RAW_LEN]) {
    htaes_test_xfer_t *t = (htaes_test_xfer_t *)c;
    if (t->n >= (int)(sizeof(t->tx) / sizeof(t->tx[0])) || tx->nbits > 64) {
        return -1;
    }
    htaes_test_frame_t *r = &t->tx[t->n];
    memset(r, 0, sizeof(*r));
    r->nbits = tx->nbits;
    memcpy(r->d, tx->data, (tx->nbits + 7) / 8);
    if (tx->nbits % 8) {
        r->d[tx->nbits / 8] &= (uint8_t)(0xFF << (8 - tx->nbits % 8));
    }
    if (rx_bits) {
        htpro_encode_raw(t->replies[t->n].d, t->replies[t->n].nbits, raw);
    }
    t->n++;
    return 0;
}

static void test_rand(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    memset(out, 0x42, n);
}

// GET_UID, AUTH, SELECT(1), CMD10(2), READ(3), WRITE(3), READ(3); returns failed checks
static int htaes_test_flow(const uint8_t key[HTAES_KEY_LEN], int *auth_rc, uint8_t rd[2][HTPRO_PAGE_LEN], htaes_test_xfer_t *mock) {
    static const htaes_test_frame_t replies[] = {
        { 32, { 0x4A, 0x3B, 0x2C, 0x1D } },                 // UID
        { 48, { 0 } },                                      // step 1, ignored
        { 48, { 0x4E, 0x30, 0xC3, 0x1C, 0x10, 0xEE } },     // state0[2:8]
        { 16, { 0xAB, 0xC0 } },
        { 10, { 0x55, 0x40 } },
        { 32, { 0xDE, 0xAD, 0xBE, 0xEF } },
        { 10, { 0x12, 0x00 } },
        {  0, { 0 } },
        { 32, { 0x01, 0x02, 0x03, 0x04 } },
    };
    int fail = 0;
    htaes_ctx_t ctx;
    memset(mock, 0, sizeof(*mock));
    mock->replies = replies;
    htaes_init(&ctx, test_xfer, mock, test_rand, NULL);
    fail += (htaes_get_uid(&ctx, NULL) != HTPRO_OK);
    *auth_rc = htaes_auth(&ctx, key);
    if (*auth_rc != HTAES_AUTH_OK) {
        return fail;
    }
    fail += (htaes_select(&ctx, 1) != HTPRO_OK);
    fail += (htaes_command10(&ctx, 2) != HTPRO_OK);
    fail += (htaes_read(&ctx, 3, rd[0]) != HTPRO_OK);
    fail += (htaes_write(&ctx, 3, (const uint8_t *)"\x11\x22\x33\x44") != HTPRO_OK);
    fail += (htaes_read(&ctx, 3, rd[1]) != HTPRO_OK);
    return fail;
}

int htaes_selftest(void) {
    static const uint8_t tv_key[16]    = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    static const uint8_t tv_uid[4]     = { 0x4A, 0x3B, 0x2C, 0x1D };
    static const uint8_t tv_state0[16] = { 0xF8, 0x94, 0x4E, 0x30, 0xC3, 0x1C, 0x10, 0xEE, 0x4D, 0xA3, 0xD5, 0x6B, 0xB5, 0x5D, 0x9E, 0x61 };
    static const uint8_t tv_state1[16] = { 0x26, 0xB5, 0xCB, 0x8E, 0x4B, 0xEF, 0xE1, 0xC3, 0xA7, 0x15, 0x15, 0xDE, 0xB9, 0x17, 0x2E, 0xD9 };
    static const uint8_t tv_aes_zero[16] = { 0xF5, 0xE2, 0xB7, 0x37, 0x0D, 0xF3, 0x30, 0x51, 0xF8, 0x49, 0x89, 0x79, 0x50, 0x58, 0xC9, 0xEB };
    int fail = 0;

    // 1. AES transform of zero block
    uint8_t block[16] = {0};
    htaes_transform(tv_key, block);
    if (memcmp(block, tv_aes_zero, 16) != 0) {
        fail++;
    }

    // 2. AES transform negative: perturbed key
    uint8_t bad_key[16];
    memcpy(bad_key, tv_key, 16);
    bad_key[0] ^= 1;
    memset(block, 0, 16);
    htaes_transform(bad_key, block);
    if (memcmp(block, tv_aes_zero, 16) == 0) {
        fail++;
    }

    // 3. Auth initial state from uid
    uint8_t auth_block[16] = {0};
    memcpy(auth_block, tv_uid, 4);
    memcpy(auth_block + 4, tv_uid, 4);
    htaes_transform(tv_key, auth_block);
    if (memcmp(auth_block, tv_state0, 16) != 0) {
        fail++;
    }

    // 4. State advance
    uint8_t st[16];
    memcpy(st, tv_state0, 16);
    htaes_transform(tv_key, st);
    if (memcmp(st, tv_state1, 16) != 0) {
        fail++;
    }

    // 5. 10-bit command encoding: read page 0 (sel=0, bias=24)
    htpro_frame_t f;
    htaes_build_command(&f, 0, HTAES_BIAS_READ);
    if (f.data[0] != 0xC1 || f.data[1] != 0xC0 || f.nbits != 10) {
        fail++;
    }

    // 6. Command encoding negative: different selector
    htaes_build_command(&f, 3, HTAES_BIAS_READ);
    if (f.data[0] != 0xD9 || f.data[1] != 0x00) {
        fail++;
    }

    // 7. GET_UID frame
    htaes_build_uid(&f);
    if (f.data[0] != 0xF0 || f.nbits != 5) {
        fail++;
    }

    // 8. Protocol flow, TX frames and decrypted reads from C2Pwn/hitag3
    static const htaes_test_frame_t tv_tx[] = {
        {  5, { 0xF0 } },
        { 64, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
        { 16, { 0xF8, 0x94 } },
        { 10, { 0x29, 0x00 } },
        { 10, { 0x85, 0x80 } },
        { 10, { 0xD5, 0x00 } },
        { 10, { 0xCF, 0xC0 } },
        { 32, { 0x08, 0xED, 0x3F, 0xE0 } },
        { 10, { 0xC2, 0x00 } },
    };
    static const uint8_t tv_rd[2][HTPRO_PAGE_LEN] = { { 0x56, 0x29, 0x3E, 0x62 }, { 0xFF, 0x73, 0x1C, 0x9B } };
    htaes_test_xfer_t mock;
    uint8_t rd[2][HTPRO_PAGE_LEN] = {{0}};
    int rc = -1;
    fail += htaes_test_flow(tv_key, &rc, rd, &mock);
    if (rc != HTAES_AUTH_OK || mock.n != (int)(sizeof(tv_tx) / sizeof(tv_tx[0]))) {
        fail++;
    } else if (memcmp(mock.tx, tv_tx, sizeof(tv_tx)) != 0 || memcmp(rd, tv_rd, sizeof(tv_rd)) != 0) {
        fail++;
    }

    // 9. Protocol negative: wrong key, step 2 verify mismatch
    fail += (htaes_test_flow(bad_key, &rc, rd, &mock) != 0) || (rc != HTAES_AUTH_MISMATCH);

    return fail;
}
