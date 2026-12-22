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
// Cifial hotel key parser for MIFARE Classic dumps
//
// Layout from Metrodroid transit/cifial (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSECIFIAL_H__
#define PARSECIFIAL_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_cifial_card(const uint8_t *dump, size_t dumplen);
int cifial_parser_parse(const uint8_t *dump, size_t dumplen);
int cifial_selftest(void);

#endif
