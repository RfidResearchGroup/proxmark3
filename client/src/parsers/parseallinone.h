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
// All-In-One ride pass parser for Ultralight dumps
//
// Layout from the Flipper Zero all_in_one plugin (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEALLINONE_H__
#define PARSEALLINONE_H__

#include "common.h"

// Page 4 starts 45 D9
bool is_valid_allinone_card(const uint8_t *data, size_t datalen);
int allinone_parser_parse(const uint8_t *data, size_t datalen);
int allinone_selftest(void);

#endif
