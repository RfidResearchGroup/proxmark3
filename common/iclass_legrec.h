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
// iCLASS legrec key-block generator, shared by firmware and client
//-----------------------------------------------------------------------------

#ifndef __ICLASS_LEGREC_H
#define __ICLASS_LEGREC_H

#include "common.h"

// 70 ending combinations x 16384 mid values
#define ICLASS_LEGREC_KEY_SPACE (70 * 16384)

// an index past the key space gives startingKey unchanged
void generate_single_key_block_inverted_opt(const uint8_t *startingKey, uint32_t index, uint8_t *keyBlock);

#endif
