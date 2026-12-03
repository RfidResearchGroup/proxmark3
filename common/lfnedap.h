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

#ifndef __LFNEDAP_H
#define __LFNEDAP_H

#include "common.h"

// Writes 8 or 16 bytes; invalid parameters leave data unchanged.
bool nedap_generate(uint8_t subtype, uint16_t customer_code, uint32_t card_number, bool long_format, uint8_t *data);

#endif
