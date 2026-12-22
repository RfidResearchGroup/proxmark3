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
// Bambu Lab filament spool tag parser for MIFARE Classic dumps
//
// Layout from the Bambu Research Group RFID-Tag-Guide and the Flipper Zero bambu
// plugin by U-Zyn Chua (GPLv3), filament names from Bambu-Lab-RFID-Library.
//-----------------------------------------------------------------------------

#ifndef PARSEBAMBU_H__
#define PARSEBAMBU_H__

#include "common.h"

// Sector 0 key A derived from the 4 byte UID, material ID "GF..." in block 1
bool is_valid_bambu_card(const uint8_t *dump, size_t dumplen);
int bambu_parser_parse(const uint8_t *dump, size_t dumplen);
int bambu_selftest(void);

#endif
