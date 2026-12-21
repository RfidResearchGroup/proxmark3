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
// Hotel key vendor parser for MIFARE Classic dumps: Saflok, Onity, VingCard
//
// Keys from the Flipper Zero hotels plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEHOTEL_H__
#define PARSEHOTEL_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Identifying keys for info commands
extern const transit_mfc_keyset_t hotel_keyset;

// A Saflok or Onity sector 1 key A, or the VingCard sector 2 key B
bool is_valid_hotel_card(const uint8_t *dump, size_t dumplen);
int hotel_parser_parse(const uint8_t *dump, size_t dumplen);
int hotel_selftest(void);

#endif
