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

#include <stdint.h>
#include "parity.h"

static inline uint8_t nedap_identity_parity(const uint8_t data[8]) {
    uint8_t ret = data[7] & 0xfe;
    unsigned i;

    for (i = 0; i < 7; i++) {
        ret ^= data[i];
    }
    ret = evenparity8(ret);
    return ret;
}

#endif
