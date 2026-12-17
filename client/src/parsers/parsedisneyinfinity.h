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
// Disney Infinity figure parser for MIFARE Classic Mini dumps
//
// Keys and block 1 layout from hf_mf_mini_dumpdecrypt.lua, names from default_toys_di.lua
//-----------------------------------------------------------------------------

#ifndef PARSEDISNEYINFINITY_H__
#define PARSEDISNEYINFINITY_H__

#include "common.h"

// Sector 0 key A derived from the 7 byte UID
bool is_valid_disneyinfinity_card(const uint8_t *dump, size_t dumplen);
int disneyinfinity_parser_parse(const uint8_t *dump, size_t dumplen);
int disneyinfinity_selftest(void);

#endif
