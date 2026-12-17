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
// Venezia Unica (Venice, Italy) parser, Calypso card and Ultralight ticket
//
// Layouts from Metrodroid transit/venezia (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEVENEZIA_H__
#define PARSEVENEZIA_H__

#include "common.h"
#include "parsetransit.h"

// first four environment bytes
#define VENEZIA_ENV_MAGIC       0x000007D0

bool is_valid_venezia_card(const transit_calypso_card_t *card);
int venezia_parser_parse(const transit_calypso_card_t *card);
int venezia_selftest(void);

// Ultralight, data is the dump from page 0
bool is_valid_venezia_ul_card(const uint8_t *data, size_t datalen);
int venezia_ul_parser_parse(const uint8_t *data, size_t datalen);
int venezia_ul_selftest(void);

#endif
