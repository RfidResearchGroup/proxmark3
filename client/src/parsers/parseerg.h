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
// ERG parser for MIFARE Classic dumps: Christchurch Metrocard, Manly Fast Ferry, others
//
// Layout from Metrodroid transit/erg, chc_metrocard and manly_fast_ferry (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEERG_H__
#define PARSEERG_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_erg_card(const uint8_t *dump, size_t dumplen);
int erg_parser_parse(const uint8_t *dump, size_t dumplen);
int erg_selftest(void);
transit_id_t erg_identify(const transit_mfc_info_t *info);

#endif
