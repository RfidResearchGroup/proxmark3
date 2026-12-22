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
// MRT Ultralight serial-only parser
//
// Check and serial from Metrodroid (GPLv3) serialonly/MRTUltralight.
//-----------------------------------------------------------------------------

#ifndef PARSEMRTUL_H__
#define PARSEMRTUL_H__

#include "common.h"

// OTP page reads 20 4F 24 00
bool is_valid_mrt_ul_card(const uint8_t *data, size_t datalen);
int mrt_ul_parser_parse(const uint8_t *data, size_t datalen);
int mrt_ul_selftest(void);

#endif
