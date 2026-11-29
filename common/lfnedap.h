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
#ifndef LFNEDAP_H
#define LFNEDAP_H

#include <stdbool.h>
#include <stdint.h>
#include "parity.h"

#define NEDAP_ID_FIXED_0 0x71
#define NEDAP_ID_FIXED_1 0x40

static inline uint8_t nedap_identity_parity(const uint8_t data[8]) {
    uint8_t ret = data[7] & 0xfe;
    unsigned i;

    for (i = 0; i < 7; i++) {
        ret ^= data[i];
    }
    ret = evenparity8(ret);
    return ret;
}

static inline uint16_t nedap_identity_unpack(const uint8_t data[8], uint8_t payload[5]) {
    uint8_t hi, lo;
    uint16_t ret;

    payload[0] = (data[0] << 7) | (data[1] >> 1);
    payload[1] = (data[1] << 7) | (data[2] >> 1);
    payload[2] = (data[2] << 7) | (data[3] >> 1);
    payload[3] = ((data[4] & 0x1e) << 3) | ((data[5] & 0x1e) >> 1);
    payload[4] = ((data[6] & 0x1e) << 3) | ((data[7] & 0x1e) >> 1);
    hi = (data[3] << 7) | ((data[4] & 0xe0) >> 1) | ((data[4] & 1) << 3) | (data[5] >> 5);
    lo = (data[5] << 7) | ((data[6] & 0xe0) >> 1) | ((data[6] & 1) << 3) | (data[7] >> 5);
    ret = ((uint16_t)hi << 8) | lo;
    return ret;
}

static inline uint16_t nedap_identity_unpack_ext(const uint8_t data[8], uint8_t payload[5]) {
    uint16_t ret;

    payload[0] = (data[0] << 1) | (data[1] >> 7);
    payload[1] = (data[1] << 2) | (data[2] >> 6);
    payload[2] = (data[2] << 3) | (data[3] >> 5);
    payload[3] = (data[3] << 4) | (data[4] >> 4);
    payload[4] = (data[4] << 5) | (data[5] >> 3);
    ret = ((data[5] & 1) << 15) | ((data[6] & 0xfc) << 7) | ((data[6] & 1) << 8) | data[7];
    return ret;
}

static inline bool nedap_identity_ext_zeros(const uint8_t data[8]) {
    bool ret = (((data[0] & 0x80) | (data[1] & 0x40) | (data[2] & 0x20) | (data[3] & 0x10) | (data[4] & 0x08) | (data[5] & 0x06) | (data[6] & 0x02)) == 0);

    return ret;
}

#endif
