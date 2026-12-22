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
// Otago GoCard, Waikato BUSIT and Rotorua SmartRide (New Zealand) parsers for
// MIFARE Classic dumps, one vendor format
//
// Layouts from Metrodroid transit/otago and transit/waikato (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEOTAGO_H__
#define PARSEOTAGO_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_otago_card(const uint8_t *dump, size_t dumplen);
int otago_parser_parse(const uint8_t *dump, size_t dumplen);
int otago_selftest(void);
transit_id_t otago_identify(const transit_mfc_info_t *info);

bool is_valid_waikato_card(const uint8_t *dump, size_t dumplen);
int waikato_parser_parse(const uint8_t *dump, size_t dumplen);
int waikato_selftest(void);
transit_id_t waikato_identify(const transit_mfc_info_t *info);

#endif
