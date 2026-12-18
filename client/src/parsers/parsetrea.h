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
// TREA / Washtec car wash card parser for MIFARE Classic dumps
//
// Layout and key derivation from the RogueMaster Flipper Zero trea plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSETREA_H__
#define PARSETREA_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 6 key A derived from the UID and a vendor byte
bool is_valid_trea_card(const uint8_t *dump, size_t dumplen);
int trea_parser_parse(const uint8_t *dump, size_t dumplen);
int trea_selftest(void);

#endif
