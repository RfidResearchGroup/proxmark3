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
// Japan regional bus IC card parser for FeliCa dumps
//
// History layout from TRETJapanNFCReader (MIT) Ryuto, types 0x7A/0x7B
// from the balance direction on RYUTO, NorucA, NicoPa, emica and CI-CA dumps.
// ayuca shares the service codes with a different record layout, not decoded.
//-----------------------------------------------------------------------------

#ifndef PARSEJPBUS_H__
#define PARSEJPBUS_H__

#include "common.h"
#include "parsetransit.h"

#define JPBUS_SERVICE_INFO      0x804B
#define JPBUS_SERVICE_PURSE     0x884B
#define JPBUS_SERVICE_HISTORY   0x898F

// True when a known system carries a readable history service
bool is_valid_jpbus_card(const transit_felica_card_t *card);
transit_id_t jpbus_identify(const uint16_t *system_codes, size_t count);
int jpbus_parser_parse(const transit_felica_card_t *card);
int jpbus_selftest(void);

#endif
