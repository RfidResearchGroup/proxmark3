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
//-----------------------------------------------------------------------------

#ifndef PRINTCIPHER_H
#define PRINTCIPHER_H

#include <stdint.h>

#define PRINTCIPHER48_BLOCK_SIZE  6
#define PRINTCIPHER48_KEY_SIZE    10

// key = sk1 (6 bytes) || sk2 (4 bytes), all bytes MSB first
void printcipher48_encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out);
void printcipher48_decrypt(const uint8_t *key, const uint8_t *in, uint8_t *out);

#endif
