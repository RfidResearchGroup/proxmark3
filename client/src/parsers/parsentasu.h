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
// N+ Card (Nagasaki, Japan) transit card parser for FeliCa dumps
//
// Service codes from TRETJapanNFCReader (MIT) NTasu, layout from
// TransitICScanner doc/cards/jpNplus.md (AGPL-3.0).
//-----------------------------------------------------------------------------

#ifndef PARSENTASU_H__
#define PARSENTASU_H__

#include "common.h"
#include "parsetransit.h"

#define NTASU_SYSTEM_CODE       0x93EC
#define NTASU_SERVICE_BALANCE   0x408B
#define NTASU_SERVICE_HISTORY   0x80CF

// True when system 93EC carries a readable history or balance service
bool is_valid_ntasu_card(const transit_felica_card_t *card);
transit_id_t ntasu_identify(const uint16_t *system_codes, size_t count);
int ntasu_parser_parse(const transit_felica_card_t *card);
int ntasu_selftest(void);

#endif
