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
// Bilhete Unico (Sao Paulo) parser for MIFARE Classic dumps
//
// Layout from Metrodroid (GPLv3) transit/bilhete_unico.
//-----------------------------------------------------------------------------

#ifndef PARSEBILHETEUNICO_H__
#define PARSEBILHETEUNICO_H__

#include "common.h"

// Trip sector 3 or 4 CRC, value blocks in sectors 5..8
bool is_valid_bilhete_card(const uint8_t *dump, size_t dumplen);
int bilhete_parser_parse(const uint8_t *dump, size_t dumplen);
int bilhete_selftest(void);

#endif
