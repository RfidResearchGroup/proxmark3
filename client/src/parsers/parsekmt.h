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
// Kartu Multi Trip (KRL Commuterline, Jakarta) parser for FeliCa dumps
//
// Layout and stations from Metrodroid (GPLv3) transit/kmt.
//-----------------------------------------------------------------------------

#ifndef PARSEKMT_H__
#define PARSEKMT_H__

#include "common.h"
#include "parsetransit.h"

#define KMT_SYSTEM_CODE         0x90B7
#define KMT_SERVICE_ID          0x300B
#define KMT_SERVICE_BALANCE     0x1017
#define KMT_SERVICE_HISTORY     0x200F

// True when the KMT id or balance service was read
bool is_valid_kmt_card(const transit_felica_card_t *card);
transit_id_t kmt_identify(const uint16_t *system_codes, size_t count);
int kmt_parser_parse(const transit_felica_card_t *card);
int kmt_selftest(void);

#endif
