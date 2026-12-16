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
// Pisa Carta Mobile (Italy) parser, Calypso card and Ultralight ticket
//
// Layouts from Metrodroid transit/pisa (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEPISA_H__
#define PARSEPISA_H__

#include "common.h"
#include "parsetransit.h"

// EnvNetworkId, environment bits 5..28 and Ultralight page 4 bytes 0..2
#define PISA_NETWORK_ID         0x380100

bool is_valid_pisa_card(const transit_calypso_card_t *card);
int pisa_parser_parse(const transit_calypso_card_t *card);
int pisa_selftest(void);

// Ultralight, data is the dump from page 0
bool is_valid_pisa_ul_card(const uint8_t *data, size_t datalen);
int pisa_ul_parser_parse(const uint8_t *data, size_t datalen);
int pisa_ul_selftest(void);

#endif
