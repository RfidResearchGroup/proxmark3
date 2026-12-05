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
// iCLASS legrec key-block generator, shared by firmware and client
//-----------------------------------------------------------------------------

#include "iclass_legrec.h"
#include <string.h>
#include "iclass_cmd.h"  // PICOPASS_BLOCK_SIZE

void generate_single_key_block_inverted_opt(const uint8_t *startingKey, uint32_t index, uint8_t *keyBlock) {

    // guard the ending_bits[] read below
    if (index >= ICLASS_LEGREC_KEY_SPACE) {
        memcpy(keyBlock, startingKey, PICOPASS_BLOCK_SIZE);
        return;
    }

    uint8_t bits_index = index / 16384;
    static const uint8_t ending_bits[] = { // all possible 70 combinations of 4x0 and 4x1 as key ending bits
        0x0F, 0x17, 0x1B, 0x1D, 0x1E, 0x27, 0x2B, 0x2D, 0x2E, 0x33,
        0x35, 0x36, 0x39, 0x3A, 0x3C, 0x47, 0x4B, 0x4D, 0x4E, 0x53,
        0x55, 0x56, 0x59, 0x5A, 0x5C, 0x63, 0x65, 0x66, 0x69, 0x6A,
        0x6C, 0x71, 0x72, 0x74, 0x78, 0x87, 0x8B, 0x8D, 0x8E, 0x93,
        0x95, 0x96, 0x99, 0x9A, 0x9C, 0xA3, 0xA5, 0xA6, 0xA9, 0xAA,
        0xAC, 0xB1, 0xB2, 0xB4, 0xB8, 0xC3, 0xC5, 0xC6, 0xC9, 0xCA,
        0xCC, 0xD1, 0xD2, 0xD4, 0xD8, 0xE1, 0xE2, 0xE4, 0xE8, 0xF0
    };

    uint8_t ending = ending_bits[bits_index];
    memcpy(keyBlock, startingKey, PICOPASS_BLOCK_SIZE);

    // Start from the second byte, index 1 as we're never gonna touch the first byte
    for (int i = 1; i < PICOPASS_BLOCK_SIZE; i++) {
        // two mid bits from index, one ending bit, both counted from the top
        uint8_t mid = (index >> (2 * (7 - i))) & 0x03;
        uint8_t end = (ending >> (7 - i)) & 0x01;
        // Clear the last three bits (AND 0xF8), then set bits 1-2 from mid and bit 0 from end
        keyBlock[i] = (keyBlock[i] & 0xF8) | (mid << 1) | end;
    }
}
