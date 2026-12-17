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
// WashCity (MarkItaly) car wash card parser for MIFARE Classic dumps
//
// Layout and key from the Flipper Zero washcity plugin by Filipe Polido (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEWASHCITY_H__
#define PARSEWASHCITY_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Identifying keys for info commands
extern const transit_mfc_keyset_t washcity_keyset;

// Sector 1 key A
bool is_valid_washcity_card(const uint8_t *dump, size_t dumplen);
int washcity_parser_parse(const uint8_t *dump, size_t dumplen);
int washcity_selftest(void);

#endif
