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
// SALTO access card parser for MIFARE Classic dumps, names the vendor only
//
// Not from a public spec, seen in a vendor app. Not confirmed on a real card.
//-----------------------------------------------------------------------------

#ifndef PARSESALTO_H__
#define PARSESALTO_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Identifying key for info commands
extern const transit_mfc_keyset_t salto_keyset;

bool is_valid_salto_card(const uint8_t *dump, size_t dumplen);
int salto_parser_parse(const uint8_t *dump, size_t dumplen);
int salto_selftest(void);

#endif
