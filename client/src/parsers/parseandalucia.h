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
// Consorcio de Transportes de Andalucia parser for MIFARE Classic dumps
//
// Layout and key from the RogueMaster Flipper Zero andalucia plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEANDALUCIA_H__
#define PARSEANDALUCIA_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 9 key A, identifying for info commands
extern const transit_mfc_keyset_t andalucia_keyset;

bool is_valid_andalucia_card(const uint8_t *dump, size_t dumplen);
int andalucia_parser_parse(const uint8_t *dump, size_t dumplen);
int andalucia_selftest(void);

#endif
