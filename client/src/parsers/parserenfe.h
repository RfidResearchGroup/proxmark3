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
// RENFE Cercanias Suma 10 and RENFE Regular parsers for MIFARE Classic dumps
//
// Layouts from the Metroflip renfe_sum10 and renfe_regular plugins, GPLv3.
// Only the parts they state plainly are decoded, the event timestamp format
// is not known. The Regular layout is unconfirmed, no real dump was seen.
//-----------------------------------------------------------------------------

#ifndef PARSERENFE_H__
#define PARSERENFE_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 0 and 1 key A, identifying for info commands too
extern const transit_mfc_keyset_t renfe_keyset;

// True when the sector 0 and 1 key A are the RENFE ones
bool is_valid_renfe_card(const uint8_t *dump, size_t dumplen);

// Remaining trips, zone code and history events
int renfe_parser_parse(const uint8_t *dump, size_t dumplen);

// Decode a synthetic card built from the layout
int renfe_selftest(void);

// Sector 0 or 1 key A of RENFE Regular
extern const transit_mfc_keyset_t renfe_regular_keyset;

bool is_valid_renfe_regular_card(const uint8_t *dump, size_t dumplen);

// Card dates, price, last sale and top up
int renfe_regular_parser_parse(const uint8_t *dump, size_t dumplen);

int renfe_regular_selftest(void);

#endif
