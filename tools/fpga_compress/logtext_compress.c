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
// Compressed firmware log text: encoder, byte pair encoding plus references
// to repeated strings (blob layout in common/logtext.h)
//-----------------------------------------------------------------------------

#include "logtext_compress.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "logtext.h"

// a byte of 0x80 and up is stored escaped and never joins a pair
#define LT_ESCAPED 0x100

typedef struct {
    uint32_t text_off;
    uint32_t len;
    int32_t ref;        // earlier identical string, or -1
    uint16_t *sym;
    uint32_t nsym;
    uint32_t stream_off;
} lt_str_t;

static void lt_free(lt_str_t *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        free(s[i].sym);
    }
    free(s);
}

// replaces every (a, b) pair in s, left to right, with tok
static void lt_replace(lt_str_t *s, uint16_t a, uint16_t b, uint16_t tok) {
    uint32_t w = 0;
    for (uint32_t r = 0; r < s->nsym; r++) {
        if (r + 1 < s->nsym && s->sym[r] == a && s->sym[r + 1] == b) {
            s->sym[w++] = tok;
            r++;
        } else {
            s->sym[w++] = s->sym[r];
        }
    }
    s->nsym = w;
}

static void lt_put(uint8_t *p, uint32_t v, int n) {
    for (int i = 0; i < n; i++) {
        p[i] = (v >> (8 * i)) & 0xFF;
    }
}

size_t logtext_compress(const uint8_t *text, size_t textsz, uint8_t **blob) {
    *blob = NULL;

    // the section is a run of NUL terminated strings
    size_t n = 0;
    for (size_t i = 0; i < textsz; i++) {
        if (text[i] == 0) {
            n++;
        }
    }
    if (n == 0 || text[textsz - 1] != 0) {
        fprintf(stderr, "Error. Log text section does not end with a NUL\n");
        return 0;
    }

    lt_str_t *s = calloc(n, sizeof(lt_str_t));
    if (s == NULL) {
        return 0;
    }
    size_t dups = 0, longest = 0;
    for (size_t i = 0, off = 0; i < n; i++) {
        s[i].text_off = (uint32_t)off;
        s[i].len = (uint32_t)strlen((const char *)text + off);
        s[i].ref = -1;
        if (s[i].len > longest) {
            longest = s[i].len;
        }
        // a reference costs 4 bytes
        for (size_t j = 0; j < i && s[i].len >= 4; j++) {
            if (s[j].ref < 0 && s[j].len == s[i].len && memcmp(text + s[j].text_off, text + off, s[i].len) == 0) {
                s[i].ref = (int32_t)j;
                dups++;
                break;
            }
        }
        if (s[i].ref < 0) {
            s[i].sym = calloc(s[i].len + 1, sizeof(uint16_t));
            if (s[i].sym == NULL) {
                lt_free(s, n);
                return 0;
            }
            for (uint32_t k = 0; k < s[i].len; k++) {
                uint8_t c = text[off + k];
                s[i].sym[k] = (c < 0x80) ? c : (LT_ESCAPED | c);
            }
            s[i].nsym = s[i].len;
        }
        off += s[i].len + 1;
    }

    // byte pair encoding: each round turns the most frequent pair into a token
    uint32_t *count = calloc(0x10000, sizeof(uint32_t));
    uint8_t depth[0x100] = {0};
    uint8_t pairs[LOGTEXT_MAX_TOKENS][2];
    int ntok = 0;
    if (count == NULL) {
        lt_free(s, n);
        return 0;
    }
    for (; ntok < LOGTEXT_MAX_TOKENS; ntok++) {
        memset(count, 0, 0x10000 * sizeof(uint32_t));
        for (size_t i = 0; i < n; i++) {
            for (uint32_t k = 0; k + 1 < s[i].nsym; k++) {
                uint16_t a = s[i].sym[k], b = s[i].sym[k + 1];
                if (a < 0x100 && b < 0x100) {
                    count[(a << 8) | b]++;
                }
            }
        }
        uint32_t best = 0, best_count = 0;
        for (uint32_t p = 0; p < 0x10000; p++) {
            uint8_t d = 1 + ((depth[p >> 8] > depth[p & 0xFF]) ? depth[p >> 8] : depth[p & 0xFF]);
            if (count[p] > best_count && d <= LOGTEXT_MAX_DEPTH) {
                best = p;
                best_count = count[p];
            }
        }
        // a token costs its 2 byte table entry
        if (best_count < 3) {
            break;
        }
        uint16_t tok = LOGTEXT_TOK_FIRST + ntok;
        pairs[ntok][0] = best >> 8;
        pairs[ntok][1] = best & 0xFF;
        depth[tok] = 1 + ((depth[best >> 8] > depth[best & 0xFF]) ? depth[best >> 8] : depth[best & 0xFF]);
        for (size_t i = 0; i < n; i++) {
            lt_replace(&s[i], best >> 8, best & 0xFF, tok);
        }
    }
    free(count);

    // stream, then the index over it
    size_t streamsz = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i].ref >= 0) {
            streamsz += 4;
            continue;
        }
        for (uint32_t k = 0; k < s[i].nsym; k++) {
            streamsz += (s[i].sym[k] & LT_ESCAPED) ? 2 : 1;
        }
        streamsz++;
    }
    size_t nidx = (n + LOGTEXT_IDX_STRIDE - 1) / LOGTEXT_IDX_STRIDE;
    size_t hdrsz = LOGTEXT_HDR_SIZE + 8 * nidx + 2 * (size_t)ntok;
    if (streamsz >= (1U << 24) || nidx > 0xFFFF) {
        fprintf(stderr, "Error. Log text too large for the blob format\n");
        lt_free(s, n);
        return 0;
    }
    uint8_t *out = calloc(hdrsz + streamsz, 1);
    if (out == NULL) {
        lt_free(s, n);
        return 0;
    }
    lt_put(out, LOGTEXT_MAGIC, 4);
    lt_put(out + 4, (uint32_t)ntok, 2);
    lt_put(out + 6, (uint32_t)nidx, 2);
    memcpy(out + LOGTEXT_HDR_SIZE + 8 * nidx, pairs, 2 * (size_t)ntok);

    uint8_t *stream = out + hdrsz;
    uint32_t pos = 0;
    for (size_t i = 0; i < n; i++) {
        s[i].stream_off = pos;
        if (i % LOGTEXT_IDX_STRIDE == 0) {
            uint8_t *e = out + LOGTEXT_HDR_SIZE + 8 * (i / LOGTEXT_IDX_STRIDE);
            lt_put(e, s[i].text_off, 4);
            lt_put(e + 4, pos, 4);
        }
        if (s[i].ref >= 0) {
            stream[pos] = LOGTEXT_REF;
            lt_put(stream + pos + 1, s[s[i].ref].stream_off, 3);
            pos += 4;
            continue;
        }
        for (uint32_t k = 0; k < s[i].nsym; k++) {
            if (s[i].sym[k] & LT_ESCAPED) {
                stream[pos++] = LOGTEXT_ESC;
            }
            stream[pos++] = s[i].sym[k] & 0xFF;
        }
        stream[pos++] = 0;
    }

    // every string must come back unchanged through the firmware's decoder
    char *check = malloc(longest + 1);
    int bad = (check == NULL);
    for (size_t i = 0; i < n && bad == 0; i++) {
        int len = logtext_get(out, hdrsz + streamsz, s[i].text_off, check, longest + 1);
        if (len != (int)s[i].len || memcmp(check, text + s[i].text_off, s[i].len) != 0) {
            fprintf(stderr, "Error. Log text string at offset %u does not decode back\n", s[i].text_off);
            bad = 1;
        }
    }
    free(check);
    if (bad) {
        free(out);
        lt_free(s, n);
        return 0;
    }

    fprintf(stdout, "Log text: %zu strings (%zu repeated), %zu -> %zu bytes, %d tokens, longest %zu\n",
            n, dups, textsz, hdrsz + streamsz, ntok, longest);
    lt_free(s, n);
    *blob = out;
    return hdrsz + streamsz;
}
