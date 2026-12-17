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
// Touch 'n Go and KomuterLink (Malaysia) parsers for MIFARE Classic dumps
//
// Layout from Metrodroid (GPLv3) transit/touchngo and transit/komuterlink.
//-----------------------------------------------------------------------------

#ifndef PARSETOUCHNGO_H__
#define PARSETOUCHNGO_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_touchngo_card(const uint8_t *dump, size_t dumplen);
int touchngo_parser_parse(const uint8_t *dump, size_t dumplen);
int touchngo_selftest(void);
transit_id_t touchngo_identify(const transit_mfc_info_t *info);

bool is_valid_komuterlink_card(const uint8_t *dump, size_t dumplen);
int komuterlink_parser_parse(const uint8_t *dump, size_t dumplen);
int komuterlink_selftest(void);
transit_id_t komuterlink_identify(const transit_mfc_info_t *info);

#endif
