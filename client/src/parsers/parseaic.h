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
// Amusement IC (FeliCa Lite arcade card) parser for FeliCa dumps
//
// S_PAD0 decryption from the Flipper Zero aic plugin (GPLv3), access code
// layout from https://sega.bsnk.me/allnet/access_codes/aicc/
//-----------------------------------------------------------------------------

#ifndef PARSEAIC_H__
#define PARSEAIC_H__

#include "common.h"
#include "parsetransit.h"

// True for a Lite ID block with an arcade data format code and a decimal access code
bool is_valid_aic_card(const transit_felica_card_t *card);

// Never from system codes alone, every Lite card answers 88B4
transit_id_t aic_identify(const uint16_t *system_codes, size_t count);

int aic_parser_parse(const transit_felica_card_t *card);
int aic_selftest(void);

#endif
