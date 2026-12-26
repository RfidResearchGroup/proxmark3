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
// WAON (AEON, Japan) e-money parser for FeliCa dumps
//
// Layout from TRETJapanNFCReader (MIT) Waon. Services sit in the common area.
//-----------------------------------------------------------------------------

#ifndef PARSEWAON_H__
#define PARSEWAON_H__

#include "common.h"
#include "parsetransit.h"

#define WAON_AREA_CODE          0xFE00
#define WAON_SERVICE_HISTORY    0x680B
#define WAON_SERVICE_BALANCE    0x6817
#define WAON_SERVICE_POINTS     0x684B
#define WAON_SERVICE_NUMBER     0x684F

// True when the WAON number service was read and holds data
bool is_valid_waon_card(const transit_felica_card_t *card);

// Never from system codes alone, WAON has no system of its own
transit_id_t waon_identify(const uint16_t *system_codes, size_t count);
int waon_parser_parse(const transit_felica_card_t *card);
int waon_selftest(void);

#endif
