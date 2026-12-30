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
// Compressed firmware log text: decoder
//-----------------------------------------------------------------------------

#include "logtext.h"
#include "lz4.h"
#include "string.h"

static uint16_t read16(const uint8_t *p) {
    return p[0] | ((uint16_t)p[1] << 8);
}

int logtext_get(const uint8_t *blob, size_t blobsz, uint32_t text_off, char *out, size_t outsz) {
    if (out && outsz) {
        out[0] = 0;
    }
    if (!blob || blobsz < LOGTEXT_HDR_SIZE || memcmp(blob, LOGTEXT_MAGIC, 4)) {
        return -1;
    }

    unsigned dictlen = read16(blob + 4);
    unsigned count = read16(blob + 6);
    unsigned start = LOGTEXT_HDR_SIZE + (count + 1) * LOGTEXT_IDX_SIZE + dictlen;
    if (!count || start > blobsz) {
        return -1;
    }

    // Last block at or before text_off. The sentinel supplies its upper bounds.
    const uint8_t *index = blob + LOGTEXT_HDR_SIZE;
    unsigned lo = 0, hi = count;
    while (lo + 1 < hi) {
        unsigned mid = (lo + hi) / 2;
        if (read16(index + mid * LOGTEXT_IDX_SIZE) <= text_off) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    const uint8_t *entry = index + lo * LOGTEXT_IDX_SIZE;
    unsigned raw = read16(entry), end = read16(entry + LOGTEXT_IDX_SIZE);
    unsigned pos = read16(entry + 2), next = read16(entry + LOGTEXT_IDX_SIZE + 2);
    if (text_off < raw || text_off >= end || end - raw > LOGTEXT_BLOCK_SIZE ||
            next <= pos || next > blobsz - start) {
        return -1;
    }

    // Keep the FPGA loader's stream independent, even when printing from it.
    LZ4_streamDecode_t stream;
    char block[LOGTEXT_BLOCK_SIZE];
    const char *data = (const char *)blob + start;
    LZ4_setStreamDecode(&stream, data - dictlen, dictlen);
    int decoded = LZ4_decompress_safe_continue(&stream, data + pos, block, next - pos, sizeof(block));
    unsigned offset = text_off - raw;
    if (decoded != (int)(end - raw) || block[decoded - 1] || (offset && block[offset - 1])) {
        return -1;
    }

    const char *text = block + offset;
    size_t len = strlen(text);
    if (out && outsz) {
        size_t n = len < outsz ? len : outsz - 1;
        memcpy(out, text, n);
        out[n] = 0;
    }
    return len;
}
