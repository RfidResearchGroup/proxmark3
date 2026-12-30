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
// Compressed firmware log text: blob layout and decoder, shared by the
// firmware and fpga_compress, which builds the blob
//-----------------------------------------------------------------------------

#ifndef __LOGTEXT_H
#define __LOGTEXT_H

#include <stdint.h>
#include <stddef.h>

// L4D1, little endian. Offsets in each column are relative to its own stream.
//   header: 4-byte magic, u16 dictionary size, u16 block count
//   index: u16 text offset, u16 compressed offset per block, plus end offsets
//   shared dictionary, followed by independent LZ4 blocks of whole NUL-terminated strings
#define LOGTEXT_MAGIC       "L4D1"
#define LOGTEXT_HDR_SIZE    8
#define LOGTEXT_IDX_SIZE    4
#define LOGTEXT_BLOCK_SIZE  512

// Text of the .logtext string at text_off, NUL terminated and truncated to outsz.
// Returns its full length, or -1 when the blob has no string starting there.
int logtext_get(const uint8_t *blob, size_t blobsz, uint32_t text_off, char *out, size_t outsz);

#endif
