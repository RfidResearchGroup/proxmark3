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
// PRINTcipher-48 (Knudsen, Leander, Poschmann, Robshaw, CHES 2010)
// State bit 0 is the MSB of the first byte.
//-----------------------------------------------------------------------------

#include "printcipher.h"

#define PC48_BITS    48
#define PC48_ROUNDS  48

static const uint8_t pc48_sbox[8] = {0, 1, 3, 6, 7, 4, 5, 2};
static const uint8_t pc48_sbox_inv[8] = {0, 1, 7, 2, 5, 6, 3, 4};

// keyed permutation of a 3 bit group, selected by two bits of sk2
static const uint8_t pc48_perm[4][3] = {
    {0, 1, 2}, {1, 0, 2}, {0, 2, 1}, {2, 1, 0}
};

static void pc48_unpack(const uint8_t *in, uint8_t *bits, uint8_t n) {
    for (uint8_t i = 0; i < n; i++) {
        bits[i] = (in[i / 8] >> (7 - (i % 8))) & 1;
    }
}

static void pc48_pack(const uint8_t *bits, uint8_t *out) {
    for (uint8_t i = 0; i < PRINTCIPHER48_BLOCK_SIZE; i++) {
        out[i] = 0;
        for (uint8_t j = 0; j < 8; j++) {
            out[i] |= bits[(i * 8) + j] << (7 - j);
        }
    }
}

// 6 bit round counter LFSR
static void pc48_counter_next(uint8_t *c) {
    uint8_t t = 1 ^ c[5] ^ c[4];
    for (uint8_t i = 5; i > 0; i--) {
        c[i] = c[i - 1];
    }
    c[0] = t;
}

void printcipher48_encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out) {
    uint8_t s[PC48_BITS], t[PC48_BITS], sk1[PC48_BITS], sk2[32];
    uint8_t c[6] = {0};

    pc48_unpack(in, s, PC48_BITS);
    pc48_unpack(key, sk1, PC48_BITS);
    pc48_unpack(key + 6, sk2, 32);

    for (uint8_t r = 0; r < PC48_ROUNDS; r++) {

        for (uint8_t i = 0; i < PC48_BITS; i++) {
            s[i] ^= sk1[i];
        }

        // linear diffusion, bit i to 3i mod 47, bit 47 fixed
        for (uint8_t i = 0; i < PC48_BITS - 1; i++) {
            t[(3 * i) % 47] = s[i];
        }
        t[47] = s[47];

        pc48_counter_next(c);
        for (uint8_t i = 42; i < PC48_BITS; i++) {
            t[i] ^= c[47 - i];
        }

        for (uint8_t g = 0; g < 16; g++) {
            const uint8_t *p = pc48_perm[(sk2[2 * g] << 1) | sk2[(2 * g) + 1]];
            uint8_t *b = t + (3 * g);
            uint8_t v = pc48_sbox[(b[p[0]] << 2) | (b[p[1]] << 1) | b[p[2]]];
            s[3 * g] = (v >> 2) & 1;
            s[(3 * g) + 1] = (v >> 1) & 1;
            s[(3 * g) + 2] = v & 1;
        }
    }
    pc48_pack(s, out);
}

void printcipher48_decrypt(const uint8_t *key, const uint8_t *in, uint8_t *out) {
    uint8_t s[PC48_BITS], t[PC48_BITS], sk1[PC48_BITS], sk2[32];
    uint8_t c[PC48_ROUNDS][6];
    uint8_t cnt[6] = {0};

    pc48_unpack(in, s, PC48_BITS);
    pc48_unpack(key, sk1, PC48_BITS);
    pc48_unpack(key + 6, sk2, 32);

    for (uint8_t r = 0; r < PC48_ROUNDS; r++) {
        pc48_counter_next(cnt);
        for (uint8_t i = 0; i < 6; i++) {
            c[r][i] = cnt[i];
        }
    }

    for (int r = PC48_ROUNDS - 1; r >= 0; r--) {

        for (uint8_t g = 0; g < 16; g++) {
            const uint8_t *p = pc48_perm[(sk2[2 * g] << 1) | sk2[(2 * g) + 1]];
            uint8_t *b = s + (3 * g);
            uint8_t v = pc48_sbox_inv[(b[0] << 2) | (b[1] << 1) | b[2]];
            uint8_t *o = t + (3 * g);
            o[p[0]] = (v >> 2) & 1;
            o[p[1]] = (v >> 1) & 1;
            o[p[2]] = v & 1;
        }

        for (uint8_t i = 42; i < PC48_BITS; i++) {
            t[i] ^= c[r][47 - i];
        }

        for (uint8_t i = 0; i < PC48_BITS - 1; i++) {
            s[i] = t[(3 * i) % 47] ^ sk1[i];
        }
        s[47] = t[47] ^ sk1[47];
    }
    pc48_pack(s, out);
}
