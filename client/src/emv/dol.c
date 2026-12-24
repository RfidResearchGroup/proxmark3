//-----------------------------------------------------------------------------
// Borrowed initially from https://github.com/lumag/emv-tools/
// Copyright (C) 2012, 2015 Dmitry Eremin-Solenikov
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
// libopenemv - a library to work with EMV family of smart cards
//-----------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "emv/dol.h"
#include "emv/emv_tags.h"
#include "emv/tlv.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Book 3 v4.4, section 5.4: one- or two-byte tag and one byte of length.
// https://www.emvco.com/specifications/book-3-application-specification-2/
bool dol_read_entry(const unsigned char **buf, size_t *len, struct tlv *entry) {
    tlv_tag_t tag = tlv_parse_tag(buf, len);
    if (!tag || tag > UINT16_MAX || !*len)
        return false;

    *entry = (struct tlv) {
        .tag = tag,
        .len = *(*buf)++,
    };
    --*len;
    return true;
}

bool dol_get_length(const struct tlv *dol, size_t *length) {
    *length = 0;
    if (!dol || !dol->len)
        return true;
    if (!dol->value)
        return false;

    const unsigned char *buf = dol->value;
    size_t left = dol->len;
    while (left) {
        struct tlv entry;
        if (!dol_read_entry(&buf, &left, &entry) || entry.len > SIZE_MAX - *length)
            return false;
        *length += entry.len;
    }
    return true;
}

struct tlv *dol_process(const struct tlv *dol, const struct tlvdb *tlvdb, tlv_tag_t tag) {
    size_t res_len;
    if (!dol_get_length(dol, &res_len) || res_len > SIZE_MAX - sizeof(struct tlv))
        return NULL;

    struct tlv *result = calloc(1, sizeof(*result) + res_len);
    if (!result)
        return NULL;

    result->tag = tag;
    result->len = res_len;
    if (!res_len)
        return result;

    const unsigned char *buf = dol->value;
    size_t left = dol->len;
    unsigned char *dest = (unsigned char *)(result + 1);
    result->value = dest;

    while (left) {
        struct tlv entry;
        if (!dol_read_entry(&buf, &left, &entry)) {
            free(result);
            return NULL;
        }

        const struct tlv *source = tlv_is_constructed(&entry) ? NULL : tlvdb_get(tlvdb, entry.tag, NULL);
        if (source && source->len && entry.len) {
            size_t copied = source->len < entry.len ? source->len : entry.len;
            emv_data_format_t format = emv_get_data_format(&entry);
            // Book 3 v4.4, section 5.4: right-align numeric values only.
            if (format == EMV_DATA_NUMERIC) {
                memcpy(dest + entry.len - copied, source->value + source->len - copied, copied);
            } else {
                memcpy(dest, source->value, copied);
                if (format == EMV_DATA_COMPRESSED_NUMERIC)
                    memset(dest + copied, 0xff, entry.len - copied);
            }
        }
        dest += entry.len;
    }

    return result;
}

struct tlvdb *dol_parse_ex(const struct tlv *dol, const unsigned char *data, size_t data_len, bool exact_len) {
    size_t expected;
    if (!dol || (data_len && !data) || !dol_get_length(dol, &expected) || expected > data_len)
        return NULL;

    /* Last tag can be of variable length */
    bool variable_tail = dol->len && dol->value[dol->len - 1] == 0;
    if (exact_len && !variable_tail && expected != data_len)
        return NULL;

    const unsigned char *buf = dol->value;
    size_t left = dol->len;
    size_t pos = 0;
    struct tlvdb *db = NULL;
    struct tlvdb **next = &db;
    while (left) {
        struct tlv entry;
        if (!dol_read_entry(&buf, &left, &entry)) {
            tlvdb_free(db);
            return NULL;
        }
        if (variable_tail && !left)
            entry.len = data_len - pos;
        *next = tlvdb_fixed(entry.tag, entry.len, entry.len ? data + pos : NULL);
        if (!*next) {
            tlvdb_free(db);
            return NULL;
        }
        next = &(*next)->next;
        pos += entry.len;
    }
    return db;
}

struct tlvdb *dol_parse(const struct tlv *dol, const unsigned char *data, size_t data_len) {
    return dol_parse_ex(dol, data, data_len, true);
}
