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
// Skylanders figure parser for MIFARE Classic dumps
//
// Block 1 layout from hf_mf_tnp3_dump.lua and the Flipper Zero skylanders plugin (GPLv3),
// names from default_toys.lua and the Flipper skylanders.nfc asset
//-----------------------------------------------------------------------------

#ifndef PARSESKYLANDERS_H__
#define PARSESKYLANDERS_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

extern const transit_mfc_keyset_t skylanders_keyset;

bool is_valid_skylanders_card(const uint8_t *dump, size_t dumplen);
int skylanders_parser_parse(const uint8_t *dump, size_t dumplen);
int skylanders_selftest(void);

#endif
