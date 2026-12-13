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
// Cipher reference: C2Pwn/hitag3 (@C2Pwn).
//-----------------------------------------------------------------------------

#ifndef HITAG3_CRYPTO_H__
#define HITAG3_CRYPTO_H__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define HT3_KEY_LEN     12
#define HT3_STATE_LEN   8

void ht3_absorb(uint8_t state[HT3_STATE_LEN], const uint8_t *input, uint32_t bit_count);
void ht3_generate(uint8_t state[HT3_STATE_LEN], uint8_t output[HT3_STATE_LEN], uint32_t bit_count);
unsigned ht3_filter(const uint8_t state[HT3_STATE_LEN]);

// seed state from key + challenge + uid, ready for token generation
void ht3_initialize(const uint8_t uid[4], const uint8_t key[HT3_KEY_LEN],
                    const uint8_t challenge[8], uint8_t state[HT3_STATE_LEN]);

// full auth calculation: returns token[0:2] in result[0:2],
// tag-verify[0:6] in result[2:8]; return value = verify byte count (6)
uint8_t ht3_calculate(const uint8_t key[HT3_KEY_LEN], const uint8_t challenge[8],
                      const uint8_t uid[4], uint8_t result[8]);

int ht3_selftest(void);

#endif
