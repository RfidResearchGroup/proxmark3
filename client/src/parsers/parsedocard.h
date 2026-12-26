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
// DO! card / Asaca (Asahikawa, Japan) bus card parser for FeliCa dumps
//
// Layout from TransitICScanner (AGPL-3.0) jpDoCard and
// https://www.mimoex.net/260308-docard-balance-androidapp/
// History records carry month and day only.
//-----------------------------------------------------------------------------

#ifndef PARSEDOCARD_H__
#define PARSEDOCARD_H__

#include "common.h"
#include "parsetransit.h"

#define DOCARD_SYSTEM_CODE      0x8DB6
#define DOCARD_SERVICE_INFO     0x004B
#define DOCARD_SERVICE_HISTORY  0x010F

// True when system 8DB6 carries a readable history service
bool is_valid_docard_card(const transit_felica_card_t *card);
transit_id_t docard_identify(const uint16_t *system_codes, size_t count);
int docard_parser_parse(const transit_felica_card_t *card);
int docard_selftest(void);

#endif
