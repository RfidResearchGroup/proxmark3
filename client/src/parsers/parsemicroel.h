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
// Microel vending card parser for MIFARE Classic dumps
//
// Layout and UID key derivation from the Flipper Zero microel plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEMICROEL_H__
#define PARSEMICROEL_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 1 key A derived from a 4 byte UID
bool is_valid_microel_card(const uint8_t *dump, size_t dumplen);
int microel_parser_parse(const uint8_t *dump, size_t dumplen);
int microel_selftest(void);
// sector 0 or 1 key A found is the UID key
transit_id_t microel_identify(const transit_mfc_info_t *info);

#endif
