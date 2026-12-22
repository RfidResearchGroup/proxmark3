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
// CSC Service Works laundry card parser for MIFARE Classic dumps
//
// Layout from the Flipper Zero csc plugin by @zinongli (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSECSC_H__
#define PARSECSC_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// No keys: balance mirrored in blocks 4 and 8, refill block checksum
bool is_valid_csc_card(const uint8_t *dump, size_t dumplen);
int csc_parser_parse(const uint8_t *dump, size_t dumplen);
int csc_selftest(void);

#endif
