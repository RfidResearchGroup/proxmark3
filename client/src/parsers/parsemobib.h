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
// MOBIB (Brussels, Belgium) Calypso parser
//
// Layouts from Metrodroid transit/mobib (GPLv3), after MOBIB Extractor.
// Most fields are reverse engineered, not specified.
//-----------------------------------------------------------------------------

#ifndef PARSEMOBIB_H__
#define PARSEMOBIB_H__

#include "common.h"
#include "parsetransit.h"

// Country 056 (Belgium), network 001, at bit 13 of the environment
#define MOBIB_NETWORK_ID    0x056001

bool is_valid_mobib_card(const transit_calypso_card_t *card);
int mobib_parser_parse(const transit_calypso_card_t *card);
int mobib_selftest(void);

#endif
