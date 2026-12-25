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
// University CO-OP (daigaku seikyo) e-money parser for FeliCa dumps
//
// Layout from a Tohoku University card,
// https://gist.github.com/oboenikui/ee9fb0cb07a6690c410b872f64345120
//-----------------------------------------------------------------------------

#ifndef PARSEUNIVCOOP_H__
#define PARSEUNIVCOOP_H__

#include "common.h"
#include "parsetransit.h"

// FeliCa common area, area 50C0
#define UNIVCOOP_SYSTEM_CODE        0xFE00
#define UNIVCOOP_SERVICE_MEMBER     0x50CB
#define UNIVCOOP_SERVICE_HISTORY    0x50CF
#define UNIVCOOP_SERVICE_BALANCE    0x50D7

// True when the member or balance service was read and holds data
bool is_valid_univcoop_card(const transit_felica_card_t *card);

// Never from system codes alone, the common area is on most FeliCa cards
transit_id_t univcoop_identify(const uint16_t *system_codes, size_t count);

int univcoop_parser_parse(const transit_felica_card_t *card);
int univcoop_selftest(void);

#endif
