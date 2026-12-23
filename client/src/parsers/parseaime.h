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
// SEGA Aime card parser for MIFARE Classic dumps
//
// Layout and key from the Flipper Zero aime plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEAIME_H__
#define PARSEAIME_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

extern const transit_mfc_keyset_t aime_keyset;

bool is_valid_aime_card(const uint8_t *dump, size_t dumplen);
int aime_parser_parse(const uint8_t *dump, size_t dumplen);
int aime_selftest(void);

#endif
