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
// FCF campus card (university student ID, Japan) parser for FeliCa dumps
//
// Service 1A8B layout from a Kyoto University card,
// https://blog.kmc.gr.jp/entry/2014/12/24/234409
// Other cards decode as the FCF forum basic ID layout (FCF-M03), per
// JIPDEC report 21-H006, https://www.jipdec.or.jp/archives/publications/J0004461.pdf
// pp. B-9..B-12.
//-----------------------------------------------------------------------------

#ifndef PARSEFCF_H__
#define PARSEFCF_H__

#include "common.h"
#include "parsetransit.h"

// FeliCa common area, area 1A80
#define FCF_SYSTEM_CODE         0xFE00
#define FCF_SERVICE_ID          0x1A8B

// True when service 1A8B was read and block 0 holds data
bool is_valid_fcf_card(const transit_felica_card_t *card);

// Never from system codes alone, the common area is on most FeliCa cards
transit_id_t fcf_identify(const uint16_t *system_codes, size_t count);

int fcf_parser_parse(const transit_felica_card_t *card);
int fcf_selftest(void);

#endif
