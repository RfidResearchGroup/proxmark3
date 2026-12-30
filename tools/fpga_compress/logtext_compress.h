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
// Compressed firmware log text: encoder (blob layout in common/logtext.h)
//-----------------------------------------------------------------------------

#ifndef __LOGTEXT_COMPRESS_H
#define __LOGTEXT_COMPRESS_H

#include <stdint.h>
#include <stddef.h>

// Compresses a .logtext section into independent LZ4 blocks with a shared dictionary.
// Checks every string against the firmware decoder.
// Returns the blob size (caller frees *blob), or 0 on failure.
size_t logtext_compress(const uint8_t *text, size_t textsz, uint8_t **blob);

#endif
