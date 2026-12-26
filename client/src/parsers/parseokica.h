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
// OKICA (Okinawa, Japan) transit card parser for FeliCa dumps
//
// Layout and usage codes from TRETJapanNFCReader (MIT) Okica.
// Stations from resources/stations/okica.json.
//-----------------------------------------------------------------------------

#ifndef PARSEOKICA_H__
#define PARSEOKICA_H__

#include "common.h"
#include "parsetransit.h"

#define OKICA_SYSTEM_CODE       0x8FC1
#define OKICA_SERVICE_HISTORY   0x028F

// True when system 8FC1 carries a readable history service
bool is_valid_okica_card(const transit_felica_card_t *card);
transit_id_t okica_identify(const uint16_t *system_codes, size_t count);
int okica_parser_parse(const transit_felica_card_t *card);
int okica_selftest(void);

#endif
