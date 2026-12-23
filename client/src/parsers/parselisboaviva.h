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
// Lisboa Viva (Lisbon, Portugal) Calypso parser
//
// Layouts from Metrodroid transit/lisboaviva (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSELISBOAVIVA_H__
#define PARSELISBOAVIVA_H__

#include "common.h"
#include "parsetransit.h"

// 12 bit country at bit 13 of the environment, as Metrodroid has it
#define LISBOAVIVA_COUNTRY_PORTUGAL     0x131

bool is_valid_lisboaviva_card(const transit_calypso_card_t *card);
int lisboaviva_parser_parse(const transit_calypso_card_t *card);
int lisboaviva_selftest(void);

#endif
