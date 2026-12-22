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
// H World hotel key parser for MIFARE Classic dumps
//
// Layout and keys from the Flipper Zero hworld plugin by @zinongli (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEHWORLD_H__
#define PARSEHWORLD_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Identifying keys for info commands
extern const transit_mfc_keyset_t hworld_keyset;

// Sector 1 keys, 1K
bool is_valid_hworld_card(const uint8_t *dump, size_t dumplen);
int hworld_parser_parse(const uint8_t *dump, size_t dumplen);
int hworld_selftest(void);

#endif
