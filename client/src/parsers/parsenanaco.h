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
// nanaco (Seven & i, Japan) e-money parser for FeliCa dumps
//
// Layout from TRETJapanNFCReader (MIT) Nanaco. Services sit in the common area.
//-----------------------------------------------------------------------------

#ifndef PARSENANACO_H__
#define PARSENANACO_H__

#include "common.h"
#include "parsetransit.h"

#define NANACO_SYSTEM_CODE      0x04C7
#define NANACO_AREA_CODE        0xFE00
#define NANACO_SERVICE_NUMBER   0x558B
#define NANACO_SERVICE_BALANCE  0x5597
#define NANACO_SERVICE_POINTS   0x560B
#define NANACO_SERVICE_HISTORY  0x564F

// True when the nanaco number service was read and holds data
bool is_valid_nanaco_card(const transit_felica_card_t *card);
transit_id_t nanaco_identify(const uint16_t *system_codes, size_t count);
int nanaco_parser_parse(const transit_felica_card_t *card);
int nanaco_selftest(void);

#endif
