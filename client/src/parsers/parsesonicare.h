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
// Philips Sonicare brush head parser for NTAG dumps
//
// Layout from the Flipper Zero sonicare plugin (GPLv3), after https://kuenzi.dev/toothbrush/
//-----------------------------------------------------------------------------

#ifndef PARSESONICARE_H__
#define PARSESONICARE_H__

#include "common.h"

// NDEF link to philips.com/nfcbrushheadtap
bool is_valid_sonicare_card(const uint8_t *data, size_t datalen);
int sonicare_parser_parse(const uint8_t *data, size_t datalen);
int sonicare_selftest(void);

#endif
