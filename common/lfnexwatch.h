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
// NexWatch id scrambling, parity and checksum, shared by client and standalone
//-----------------------------------------------------------------------------

#ifndef __LFNEXWATCH_H
#define __LFNEXWATCH_H

#include "common.h"

typedef enum {
    SCRAMBLE,
    DESCRAMBLE
} NexWatchScramble_t;

uint8_t nexwatch_parity(const uint8_t hexid[5]);
uint8_t nexwatch_checksum(uint8_t magic, uint32_t id, uint8_t parity);
int nexwatch_scamble(NexWatchScramble_t action, uint32_t *id, uint32_t *scambled);

#endif
