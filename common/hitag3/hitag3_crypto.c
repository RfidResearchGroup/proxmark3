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
// HITAG3 (ID52) stream cipher: 64-bit LFSR, 96-bit key, nonlinear filter.
//
// The nonlinear filter, LFSR feedback, and authentication flow are derived
// from the C2Pwn/hitag3 library (@C2Pwn).  Reimplemented with pm3
// conventions.
//-----------------------------------------------------------------------------

#include "hitag3_crypto.h"

#include <string.h>

// 256-entry bit function table: encodes the nonlinear filter and LFSR feedback
static const uint8_t ht3_bft[256] = {
    0x3f, 0xbb, 0x80, 0x2c, 0xa4, 0x02, 0x01, 0xa0, 0x83, 0x24, 0x01, 0x85, 0x24, 0x87, 0x84, 0x21,
    0xb8, 0x20, 0x18, 0x90, 0x20, 0x80, 0xa0, 0x20, 0x20, 0x80, 0xa0, 0x20, 0x80, 0x00, 0x00, 0x80,
    0x80, 0x08, 0x00, 0x90, 0x02, 0x82, 0x80, 0x00, 0x02, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x10, 0x88, 0x88, 0x10, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
    0x82, 0x15, 0x05, 0x90, 0x05, 0x81, 0x84, 0x05, 0x00, 0x82, 0x85, 0x04, 0x82, 0x05, 0x01, 0x80,
    0x10, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
    0x10, 0x82, 0x90, 0x10, 0x80, 0x02, 0x00, 0x80, 0x82, 0x00, 0x00, 0x80, 0x02, 0x82, 0x80, 0x00,
    0x80, 0x10, 0x10, 0x80, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x80, 0x00, 0x08, 0x88, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x88, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
    0x00, 0x88, 0x88, 0x00, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
    0x88, 0x00, 0x08, 0x88, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x80, 0x80, 0x00, 0x80, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x80, 0x00, 0x80, 0x80, 0x00,
};

// internal register: byte[0] = LSB, byte[7] = MSB (reversed from public API)
typedef struct {
    uint8_t r[8];
} ht3_reg_t;

static void reg_import(ht3_reg_t *reg, const uint8_t state[8]) {
    for (unsigned i = 0; i < 8; i++) {
        reg->r[i] = state[7 - i];
    }
}

static void reg_export(uint8_t state[8], const ht3_reg_t *reg) {
    for (unsigned i = 0; i < 8; i++) {
        state[i] = reg->r[7 - i];
    }
}

static void reg_shift_in(ht3_reg_t *reg, unsigned bit) {
    for (unsigned i = 7; i > 0; i--) {
        reg->r[i] = (uint8_t)((unsigned)reg->r[i] * 2u | (unsigned)reg->r[i - 1] >> 7);
    }
    reg->r[0] = (uint8_t)((unsigned)reg->r[0] * 2u | bit);
}

static unsigned reg_feedback(const ht3_reg_t *reg) {
    unsigned idx = (reg->r[7] & 0xC3u) ^ (reg->r[6] & 0x24u) ^
                   (reg->r[5] & 0xB3u) ^ (reg->r[4] & 0x80u) ^
                   (reg->r[3] & 0x83u) ^ (reg->r[2] & 0x22u) ^
                   (reg->r[0] & 0x73u);
    return ht3_bft[idx] >> 7;
}

static unsigned reg_filter(const ht3_reg_t *reg) {
    unsigned idx =
        (ht3_bft[(reg->r[7] & 0x51u) | (reg->r[6] & 0x22u)] & 0x10u) |
        (ht3_bft[(reg->r[5] & 0x32u) | (reg->r[4] & 0x81u)] & 0x08u) |
        (ht3_bft[(reg->r[4] & 0x0Au) | (reg->r[3] & 0x45u)] & 0x04u) |
        (ht3_bft[(reg->r[2] & 0x2Du) | (reg->r[1] & 0x40u)] & 0x02u) |
        (ht3_bft[(reg->r[1] & 0x04u) | (reg->r[0] & 0x4Bu)] & 0x01u);
    return (ht3_bft[idx] & 0x20u) != 0;
}

static void reg_absorb(ht3_reg_t *reg, const uint8_t *data, uint32_t bit_count) {
    for (uint32_t i = 0; i < bit_count; i++) {
        unsigned bit = (data[i / 8] >> (7u - (i % 8))) & 1u;
        bit ^= (unsigned)reg->r[7] >> 7;
        bit ^= reg_filter(reg);
        reg_shift_in(reg, bit);
    }
}

static void reg_generate(ht3_reg_t *reg, uint8_t *out, uint32_t bit_count) {
    uint64_t bits = 0;
    for (uint32_t i = 0; i < bit_count; i++) {
        bits = (bits << 1) | reg_filter(reg);
        reg_shift_in(reg, reg_feedback(reg));
    }
    if (bit_count == 0) {
        bits = 0;
    } else if (bit_count < 64) {
        bits <<= (64 - bit_count);
    }
    for (unsigned i = 8; i > 0; i--) {
        out[i - 1] = (uint8_t)bits;
        bits >>= 8;
    }
}

// --- public cipher API ---

unsigned ht3_filter(const uint8_t state[HT3_STATE_LEN]) {
    ht3_reg_t reg = {0};
    reg_import(&reg, state);
    return reg_filter(&reg);
}

void ht3_absorb(uint8_t state[HT3_STATE_LEN], const uint8_t *input, uint32_t bit_count) {
    ht3_reg_t reg = {0};
    reg_import(&reg, state);
    reg_absorb(&reg, input, bit_count);
    reg_export(state, &reg);
}

void ht3_generate(uint8_t state[HT3_STATE_LEN], uint8_t output[HT3_STATE_LEN], uint32_t bit_count) {
    ht3_reg_t reg = {0};
    reg_import(&reg, state);
    reg_generate(&reg, output, bit_count);
    reg_export(state, &reg);
}

void ht3_initialize(const uint8_t uid[4], const uint8_t key[HT3_KEY_LEN],
                    const uint8_t challenge[8], uint8_t state[HT3_STATE_LEN]) {
    static const uint8_t ones[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    memcpy(state, key + 4, 8);
    ht3_absorb(state, key, 32);
    ht3_absorb(state, challenge, 64);
    ht3_absorb(state, key, 96);
    ht3_absorb(state, ones, 32);
    ht3_absorb(state, uid, 32);
}

uint8_t ht3_calculate(const uint8_t key[HT3_KEY_LEN], const uint8_t challenge[8],
                      const uint8_t uid[4], uint8_t result[8]) {
    ht3_reg_t reg = {0};
    for (unsigned i = 0; i < 8; i++) {
        reg.r[7 - i] = key[4 + i];
    }
    memset(result, 0, 8);

    reg_absorb(&reg, key, 32);
    reg_absorb(&reg, challenge, 64);
    reg_absorb(&reg, key, 96);

    for (unsigned i = 0; i < 32; i++) {
        unsigned bit = ((unsigned)reg.r[7] >> 7) ^ (reg_filter(&reg) ^ 1u);
        reg_shift_in(&reg, bit);
    }

    uint8_t uid_buf[4];
    memcpy(uid_buf, uid, 4);
    reg_absorb(&reg, uid_buf, 32);
    reg_generate(&reg, result, 16);

    reg_absorb(&reg, key, 64);

    for (unsigned i = 0; i < 64; i++) {
        unsigned bit = ((unsigned)reg.r[7] >> 7) ^ reg_filter(&reg);
        reg_shift_in(&reg, bit);
    }

    uint8_t tail[8] = {0};
    reg_generate(&reg, tail, 48);
    memcpy(result + 2, tail, 6);
    return 6;
}

// --- selftest ---

int ht3_selftest(void) {
    static const uint8_t tv_key[12]    = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };
    static const uint8_t tv_challenge[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    static const uint8_t tv_uid[4]     = { 0x4A, 0x3B, 0x2C, 0x1D };
    static const uint8_t tv_auth_result[8] = { 0xB4, 0xA7, 0x17, 0xE4, 0xF2, 0xF4, 0xE2, 0x5A };
    static const uint8_t tv_state_init[8] = { 0x2F, 0x03, 0xD5, 0x63, 0x2D, 0x88, 0xF6, 0xDA };
    static const uint8_t tv_absorb_result[8] = { 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x11, 0x06 };
    int fail = 0;

    // 1. calculate() full authentication
    uint8_t result[8] = {0};
    ht3_calculate(tv_key, tv_challenge, tv_uid, result);
    if (memcmp(result, tv_auth_result, 8) != 0) {
        fail++;
    }

    // 2. calculate negative: perturbed key
    uint8_t bad_key[12];
    memcpy(bad_key, tv_key, 12);
    bad_key[0] ^= 1;
    memset(result, 0, 8);
    ht3_calculate(bad_key, tv_challenge, tv_uid, result);
    if (memcmp(result, tv_auth_result, 8) == 0) {
        fail++;
    }

    // 3. initialize() state
    uint8_t state[8];
    ht3_initialize(tv_uid, tv_key, tv_challenge, state);
    if (memcmp(state, tv_state_init, 8) != 0) {
        fail++;
    }

    // 4. filter()
    uint8_t fstate[8] = { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };
    if (ht3_filter(fstate) != 1) {
        fail++;
    }

    // 5. absorb()
    uint8_t astate[8] = { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };
    uint8_t input[2] = { 0xDE, 0xAD };
    ht3_absorb(astate, input, 16);
    if (memcmp(astate, tv_absorb_result, 8) != 0) {
        fail++;
    }

    // 6. generate(): from initialized state, first 16 bits = auth token
    uint8_t gen[8] = {0};
    memcpy(state, tv_state_init, 8);
    ht3_generate(state, gen, 16);
    if (gen[0] != 0xB4 || gen[1] != 0xA7) {
        fail++;
    }

    return fail;
}
