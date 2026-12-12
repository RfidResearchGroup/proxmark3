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

// Blob, little endian:
//   u32 magic, u16 token count, u16 index count
//   index: per LOGTEXT_IDX_STRIDE strings, u32 offset in .logtext, u32 offset in the stream
//   tokens: two bytes each, the pair a token stands for
//   stream: one entry per .logtext string, in order, each ended by 0x00 unless a reference
#define LOGTEXT_MAGIC       0x315A474CU // "LGZ1"
#define LOGTEXT_ESC         0x80        // next byte is a literal
#define LOGTEXT_REF         0x81        // whole entry: copy of the string at a 24 bit stream offset
#define LOGTEXT_TOK_FIRST   0x82        // byte pair tokens 0x82..0xFF
#define LOGTEXT_MAX_TOKENS  (0x100 - LOGTEXT_TOK_FIRST)
#define LOGTEXT_MAX_DEPTH   16          // token nesting, sizes the decoder stack
#define LOGTEXT_IDX_STRIDE  32
#define LOGTEXT_HDR_SIZE    8

// Text of the .logtext string at text_off, NUL terminated and truncated to outsz.
// Returns its full length, or -1 when the blob has no string starting there.
int logtext_get(const uint8_t *blob, size_t blobsz, uint32_t text_off, char *out, size_t outsz);

#endif
