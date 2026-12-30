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
// Compressed firmware log text: LZ4 HC encoder (blob layout in common/logtext.h)
//-----------------------------------------------------------------------------

#include "logtext_compress.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "logtext.h"
#define LZ4_HC_STATIC_LINKING_ONLY  // LZ4_attach_HC_dictionary, bundled LZ4
#include "lz4hc.h"

#define LT_DICT_MIN_PCT 7
#define LT_DICT_MAX_PCT 11

typedef struct {
    uint32_t key;
    uint16_t last;  // position + 1, zero for an unused slot
    uint8_t weight;
    uint8_t in_window;
} lt_gram_t;

// Select a raw dictionary from repeated four-byte sequences in .logtext.
static int lt_train(const uint8_t *text, int len, uint8_t *dict, int budget) {
    enum { SLOTS = 1 << 17, WINDOW = 112, GAP = 128, MAX_WEIGHT = 4 };
    if (len < GAP + 4 || budget < 4) {
        return 0;
    }

    int count = len - 3;
    lt_gram_t *table = calloc(SLOTS, sizeof(*table));
    lt_gram_t **grams = malloc((size_t)count * sizeof(*grams));
    if (table == NULL || grams == NULL) {
        free(grams);
        free(table);
        return -1;
    }

    // Nearby repeats are often cheap to encode within a single block.
    for (int i = 0; i < count; i++) {
        uint32_t key;
        memcpy(&key, text + i, sizeof(key));
        uint32_t h = (key * UINT32_C(2654435761)) >> 15;
        while (table[h].last && table[h].key != key) {
            h = (h + 1) % SLOTS;
        }
        lt_gram_t *g = &table[h];
        grams[i] = g;
        uint16_t pos = (uint16_t)(i + 1);
        if (g->last == 0) {
            g->key = key;
            g->last = pos;
        } else if (pos - g->last >= GAP && g->weight < MAX_WEIGHT) {
            g->last = pos;
            g->weight++;
        }
    }

    int used = 0;
    while (budget - used >= 4) {
        int width = budget - used < WINDOW ? budget - used : WINDOW;
        int span = width - 3;
        int best = 0, peak = 0, score = 0;

        // Count each sequence once per window and once per dictionary.
        for (int i = 0; i < count; i++) {
            if (grams[i]->in_window++ == 0) {
                score += grams[i]->weight;
            }
            if (i >= span && --grams[i - span]->in_window == 0) {
                score -= grams[i - span]->weight;
            }
            if (i + 1 >= span && score > peak) {
                best = i + 1 - span;
                peak = score;
            }
        }
        if (peak == 0) {
            break;
        }
        for (int i = count - span; i < count; i++) {
            grams[i]->in_window--;
        }

        // Trim unused ends, retaining intervening bytes for longer matches.
        int end = best + span;
        while (grams[best]->weight == 0) {
            best++;
        }
        while (grams[end - 1]->weight == 0) {
            end--;
        }
        width = end - best + 3;
        memcpy(dict + used, text + best, (size_t)width);
        used += width;
        for (int i = best; i < end; i++) {
            grams[i]->weight = 0;
        }
    }
    free(grams);
    free(table);
    return used;
}

typedef struct {
    int pos;   // just past a NUL
    int cost;  // compressed bytes and index entries up to pos
    int prev;
} lt_boundary_t;

typedef struct {
    LZ4_streamHC_t *hc;
    LZ4_streamHC_t *prepared;
    int dictsz;
    uint8_t dict[UINT16_MAX * LT_DICT_MAX_PCT / 100];
    char compressed[LZ4_COMPRESSBOUND(LOGTEXT_BLOCK_SIZE)];
} lt_encoder_t;

static int lt_encode(lt_encoder_t *enc, const uint8_t *text, int len) {
    LZ4_resetStreamHC_fast(enc->hc, LZ4HC_CLEVEL_MAX);
    if (enc->dictsz) {
        LZ4_attach_HC_dictionary(enc->hc, enc->prepared);
    }
    return LZ4_compress_HC_continue(enc->hc, (const char *)text, enc->compressed, len, sizeof(enc->compressed));
}

static void lt_put16(uint8_t *p, int value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

// Minimize compressed size plus one index entry per block for this dictionary.
static int lt_partition(lt_encoder_t *enc, const uint8_t *text, lt_boundary_t *b, int count) {
    for (int j = 1; j <= count; j++) {
        b[j].cost = INT32_MAX;
        for (int i = j - 1; i >= 0 && b[j].pos - b[i].pos <= LOGTEXT_BLOCK_SIZE; i--) {
            int z = lt_encode(enc, text + b[i].pos, b[j].pos - b[i].pos);
            if (z == 0) {
                fprintf(stderr, "Error. Cannot compress log text at offset %d\n", b[i].pos);
                return 0;
            }
            int cost = b[i].cost + z + LOGTEXT_IDX_SIZE;
            if (cost < b[j].cost) {
                b[j].cost = cost;
                b[j].prev = i;
            }
        }
    }

    int blocks = 0;
    for (int j = count; j > 0; j = b[j].prev) {
        blocks++;
    }
    return blocks;
}

static bool lt_write(lt_encoder_t *enc, const uint8_t *text, const lt_boundary_t *b, int count,
                     int blocks, int payload, uint8_t *out) {
    int index_end = LOGTEXT_HDR_SIZE + (blocks + 1) * LOGTEXT_IDX_SIZE;
    memcpy(out, LOGTEXT_MAGIC, 4);
    lt_put16(out + 4, enc->dictsz);
    lt_put16(out + 6, blocks);
    memset(out + LOGTEXT_HDR_SIZE, 0, LOGTEXT_IDX_SIZE);
    memcpy(out + index_end, enc->dict, (size_t)enc->dictsz);

    // Walk backwards to avoid a second table of block boundaries.
    int block = blocks;
    for (int j = count; j > 0; j = b[j].prev) {
        int i = b[j].prev;
        int z = lt_encode(enc, text + b[i].pos, b[j].pos - b[i].pos);
        if (z == 0 || z != b[j].cost - b[i].cost - LOGTEXT_IDX_SIZE) {
            fprintf(stderr, "Error. Cannot reproduce compressed log text at offset %d\n", b[i].pos);
            return false;
        }
        uint8_t *entry = out + LOGTEXT_HDR_SIZE + block * LOGTEXT_IDX_SIZE;
        lt_put16(entry, b[j].pos);
        lt_put16(entry + 2, payload);
        block--;
        payload -= z;
        memcpy(out + index_end + enc->dictsz + payload, enc->compressed, (size_t)z);
    }
    return true;
}

size_t logtext_compress(const uint8_t *text, size_t textsz, uint8_t **blob) {
    if (blob == NULL) {
        return 0;
    }
    *blob = NULL;
    if (text == NULL || textsz == 0 || textsz > UINT16_MAX || text[textsz - 1] != 0) {
        fprintf(stderr, "Error. Expected 1..65535 bytes of NUL-terminated log text\n");
        return 0;
    }

    int count = 0, longest = 0;
    for (int i = 0, start = 0; i < (int)textsz; i++) {
        if (text[i] != 0) {
            continue;
        }
        if (i - start >= LOGTEXT_BLOCK_SIZE) {
            fprintf(stderr, "Error. Log text at offset %d exceeds %d bytes including NUL\n", start, LOGTEXT_BLOCK_SIZE);
            return 0;
        }
        if (i - start > longest) {
            longest = i - start;
        }
        count++;
        start = i + 1;
    }

    size_t result = 0, size = 0;
    uint8_t *out = NULL;
    lt_boundary_t *b = calloc((size_t)count + 1, sizeof(*b));
    lt_encoder_t enc;
    enc.hc = LZ4_createStreamHC();
    enc.prepared = LZ4_createStreamHC();
    if (b == NULL || enc.hc == NULL || enc.prepared == NULL) {
        fprintf(stderr, "Error. Cannot allocate log text encoder\n");
        goto done;
    }
    for (int j = 1; j <= count; j++) {
        int start = b[j - 1].pos;
        b[j].pos = start + (int)strlen((const char *)text + start) + 1;
    }

    // Compare complete blobs. On ties prefer a smaller dictionary, then a lower budget.
    int best_pct = 0, best_dict = 0, best_blocks = 0;
    for (int pct = LT_DICT_MIN_PCT; pct <= LT_DICT_MAX_PCT; pct++) {
        enc.dictsz = lt_train(text, (int)textsz, enc.dict, (int)textsz * pct / 100);
        if (enc.dictsz < 0) {
            fprintf(stderr, "Error. Cannot allocate log text dictionary\n");
            goto done;
        }
        // Build the dictionary's match tables once for all candidate blocks.
        if (enc.dictsz && LZ4_loadDictHC(enc.prepared, (const char *)enc.dict, enc.dictsz) != enc.dictsz) {
            fprintf(stderr, "Error. Cannot load log text dictionary\n");
            goto done;
        }
        int blocks = lt_partition(&enc, text, b, count);
        if (blocks == 0) {
            goto done;
        }
        int payload = b[count].cost - blocks * LOGTEXT_IDX_SIZE;
        if (payload > UINT16_MAX) {
            continue;
        }
        size_t candidate = (size_t)(LOGTEXT_HDR_SIZE + LOGTEXT_IDX_SIZE + enc.dictsz + b[count].cost);
        if (size && (candidate > size || (candidate == size && enc.dictsz >= best_dict))) {
            continue;
        }
        // The first valid result has enough room for every subsequent improvement.
        if (out == NULL) {
            out = malloc(candidate);
            if (out == NULL) {
                fprintf(stderr, "Error. Cannot allocate log text blob\n");
                goto done;
            }
        }
        if (!lt_write(&enc, text, b, count, blocks, payload, out)) {
            goto done;
        }
        size = candidate;
        best_pct = pct;
        best_dict = enc.dictsz;
        best_blocks = blocks;
        if (enc.dictsz == 0) {
            break;  // No repeated sequences to select at any budget.
        }
    }
    if (out == NULL) {
        fprintf(stderr, "Error. Compressed log text exceeds 16-bit offsets\n");
        goto done;
    }

    // every string must come back unchanged through the firmware's decoder
    char check[LOGTEXT_BLOCK_SIZE];
    for (int i = 0; i < count; i++) {
        int len = logtext_get(out, size, (uint32_t)b[i].pos, check, sizeof(check));
        int expected = b[i + 1].pos - b[i].pos;
        if (len != expected - 1 || memcmp(check, text + b[i].pos, (size_t)expected) != 0) {
            fprintf(stderr, "Error. Log text string at offset %d does not decode back\n", b[i].pos);
            goto done;
        }
    }

    fprintf(stdout, "Log text: %d strings, %zu -> %zu bytes, %d LZ4 blocks, %d dictionary bytes ( %d%% budget ), longest %d\n",
            count, textsz, size, best_blocks, best_dict, best_pct, longest);
    *blob = out;
    result = size;
done:
    if (result == 0) {
        free(out);
    }
    LZ4_freeStreamHC(enc.hc);
    LZ4_freeStreamHC(enc.prepared);
    free(b);
    return result;
}
