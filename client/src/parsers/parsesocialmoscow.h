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
// Moscow Social card (Sotsialnaya karta) parser for MIFARE Classic dumps
//
// Layout and keys from the Flipper Zero social_moscow plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSESOCIALMOSCOW_H__
#define PARSESOCIALMOSCOW_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 1 and 15 keys, identifying for info commands
extern const transit_mfc_keyset_t socialmoscow_keyset;

// Sector 15 keys and a Luhn checked card number in block 60
bool is_valid_socialmoscow_card(const uint8_t *dump, size_t dumplen);
int socialmoscow_parser_parse(const uint8_t *dump, size_t dumplen);
int socialmoscow_selftest(void);

#endif
