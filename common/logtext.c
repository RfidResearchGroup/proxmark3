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

static uint32_t logtext_rd(const uint8_t *p, int n) {
    uint32_t v = 0;
    while (n--) {
        v = (v << 8) | p[n];
    }
    return v;
}

typedef struct {
    const uint8_t *tok;
    const uint8_t *stream;
    uint32_t streamsz;
} logtext_ctx_t;

// Expands the entry at pos into out (NULL only measures), sets *next past it.
// Returns the expanded length, or -1 on a malformed entry.
static int logtext_expand(const logtext_ctx_t *c, uint32_t pos, char *out, size_t outsz, uint32_t *next) {
    if (pos >= c->streamsz) {
        return -1;
    }
    if (c->stream[pos] == LOGTEXT_REF) {
        if (pos + 4 > c->streamsz) {
            return -1;
        }
        *next = pos + 4;
        uint32_t ref = logtext_rd(c->stream + pos + 1, 3);
        // fpga_compress never points a reference at another one
        if (ref >= pos || c->stream[ref] == LOGTEXT_REF) {
            return -1;
        }
        uint32_t unused;
        return logtext_expand(c, ref, out, outsz, &unused);
    }

    int len = 0;
    uint8_t stack[LOGTEXT_MAX_DEPTH + 1];
    while (pos < c->streamsz) {
        uint8_t b = c->stream[pos++];
        if (b == 0) {
            *next = pos;
            return len;
        }
        int sp = 0;
        if (b == LOGTEXT_ESC) {
            if (pos >= c->streamsz) {
                break;
            }
            stack[sp++] = c->stream[pos++];
        } else {
            stack[sp++] = b;
        }
        while (sp) {
            uint8_t s = stack[--sp];
            // tokens nest at most LOGTEXT_MAX_DEPTH deep, so the stack holds
            if (s >= LOGTEXT_TOK_FIRST && b != LOGTEXT_ESC) {
                if (sp + 2 > (int)sizeof(stack)) {
                    return -1;
                }
                const uint8_t *pair = c->tok + 2 * (s - LOGTEXT_TOK_FIRST);
                stack[sp++] = pair[1];
                stack[sp++] = pair[0];
                continue;
            }
            if (out && (size_t)len + 1 < outsz) {
                out[len] = (char)s;
            }
            len++;
        }
    }
    return -1;
}

int logtext_get(const uint8_t *blob, size_t blobsz, uint32_t text_off, char *out, size_t outsz) {
    if (out && outsz) {
        out[0] = 0;
    }
    if (blob == NULL || blobsz < LOGTEXT_HDR_SIZE || logtext_rd(blob, 4) != LOGTEXT_MAGIC) {
        return -1;
    }
    uint32_t ntok = logtext_rd(blob + 4, 2);
    uint32_t nidx = logtext_rd(blob + 6, 2);
    size_t hdrsz = LOGTEXT_HDR_SIZE + 8 * nidx + 2 * ntok;
    if (nidx == 0 || ntok > LOGTEXT_MAX_TOKENS || hdrsz > blobsz) {
        return -1;
    }
    const uint8_t *idx = blob + LOGTEXT_HDR_SIZE;
    logtext_ctx_t c = {
        .tok = idx + 8 * nidx,
        .stream = blob + hdrsz,
        .streamsz = blobsz - hdrsz,
    };

    // last index entry at or before text_off
    uint32_t lo = 0, hi = nidx;
    while (hi - lo > 1) {
        uint32_t mid = (lo + hi) / 2;
        if (logtext_rd(idx + 8 * mid, 4) <= text_off) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    uint32_t text = logtext_rd(idx + 8 * lo, 4);
    uint32_t pos = logtext_rd(idx + 8 * lo + 4, 4);

    for (int i = 0; i < LOGTEXT_IDX_STRIDE && text <= text_off; i++) {
        uint32_t next;
        if (text == text_off) {
            int len = logtext_expand(&c, pos, out, outsz, &next);
            if (len >= 0 && out && outsz) {
                out[((size_t)len < outsz) ? (size_t)len : outsz - 1] = 0;
            }
            return len;
        }
        int len = logtext_expand(&c, pos, NULL, 0, &next);
        if (len < 0) {
            return -1;
        }
        text += (uint32_t)len + 1;
        pos = next;
    }
    return -1;
}
