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
// Rapica / Iwasaki IC card (Kagoshima, Japan) parser for FeliCa dumps
//
// Layout from TransitICScanner (AGPL-3.0) jpRapica and
// jennychan.web.fc2.com/format/rapica.html. History records carry no year.
//-----------------------------------------------------------------------------

#ifndef PARSERAPICA_H__
#define PARSERAPICA_H__

#include "common.h"
#include "parsetransit.h"

#define RAPICA_SYSTEM_CODE      0x8194
#define RAPICA_SERVICE_ISSUE    0x000B
#define RAPICA_SERVICE_ATTR     0x004B
#define RAPICA_SERVICE_HISTORY  0x008F

// True when system 8194 carries a readable attribute or history service
bool is_valid_rapica_card(const transit_felica_card_t *card);
transit_id_t rapica_identify(const uint16_t *system_codes, size_t count);
int rapica_parser_parse(const transit_felica_card_t *card);
int rapica_selftest(void);

#endif
