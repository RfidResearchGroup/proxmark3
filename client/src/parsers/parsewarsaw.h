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
// Warszawska Karta Miejska (Warsaw, Poland) parser for MIFARE Classic dumps
//
// Layout from Metrodroid transit/warsaw (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEWARSAW_H__
#define PARSEWARSAW_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_warsaw_card(const uint8_t *dump, size_t dumplen);
int warsaw_parser_parse(const uint8_t *dump, size_t dumplen);
int warsaw_selftest(void);
transit_id_t warsaw_identify(const transit_mfc_info_t *info);

#endif
