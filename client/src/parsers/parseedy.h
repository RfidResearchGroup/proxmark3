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
// Edy (Rakuten Edy, Japan) parser for FeliCa dumps
//
// Layout from Metrodroid (GPLv3) transit/edy, after nfc-felica by Kazzz.
//-----------------------------------------------------------------------------

#ifndef PARSEEDY_H__
#define PARSEEDY_H__

#include "common.h"
#include "parsetransit.h"

// FeliCa common area, shared with other e-money such as nanaco and WAON
#define EDY_SYSTEM_CODE         0xFE00
#define EDY_SERVICE_ID          0x110B
#define EDY_SERVICE_BALANCE     0x1317
#define EDY_SERVICE_HISTORY     0x170F

// True when the Edy id or balance service was read
bool is_valid_edy_card(const transit_felica_card_t *card);

// Possible when the common area is the only system
transit_id_t edy_identify(const uint16_t *system_codes, size_t count);

int edy_parser_parse(const transit_felica_card_t *card);
int edy_selftest(void);

#endif
