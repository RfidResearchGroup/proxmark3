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
// Nextfare Ultralight parser: Compass (Vancouver) and unknown issuers
//
// Layout from Metrodroid (GPLv3) transit/nextfareul and yvr_compass.
// Ventra uses the same layout and has its own parser.
//-----------------------------------------------------------------------------

#ifndef PARSENEXTFAREUL_H__
#define PARSENEXTFAREUL_H__

#include "common.h"

bool is_valid_compass_card(const uint8_t *data, size_t datalen);
int compass_parser_parse(const uint8_t *data, size_t datalen);
int compass_selftest(void);

// Nextfare header that neither Compass nor Ventra claims
bool is_valid_nextfare_ul_card(const uint8_t *data, size_t datalen);
int nextfare_ul_parser_parse(const uint8_t *data, size_t datalen);
int nextfare_ul_selftest(void);

#endif
