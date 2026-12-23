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
// HI! card parser for MIFARE Classic dumps
//
// Keys from the Flipper Zero hi plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEHI_H__
#define PARSEHI_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 5 key A and sector 0 key B, identifying for info commands
extern const transit_mfc_keyset_t hi_keyset;

bool is_valid_hi_card(const uint8_t *dump, size_t dumplen);
int hi_parser_parse(const uint8_t *dump, size_t dumplen);
int hi_selftest(void);

#endif
