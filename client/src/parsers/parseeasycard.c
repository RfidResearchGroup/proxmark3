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
// EasyCard (Taipei, Taiwan) parser for MIFARE Classic dumps
// Metro station names from resources/stations/easycard.json, Metrodroid
// data/easycard (GPLv3).
//-----------------------------------------------------------------------------

#include "parseeasycard.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // ARRAYLEN
#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define EASYCARD_LOC_POS        1
#define EASYCARD_LOC_BUS        5
#define EASYCARD_END_TAP        0x11
// Taipei, no daylight saving
#define EASYCARD_UTC_OFFSET     (8 * 3600)

// sector 0 block 1
static const uint8_t easycard_magic[] = {
    0x0E, 0x14, 0x00, 0x01, 0x07, 0x02, 0x08, 0x03, 0x09, 0x04, 0x08, 0x10, 0x00, 0x00, 0x00, 0x00
};

// sector 3 blocks 1..2, sectors 4 and 5 blocks 0..2
static const uint8_t easycard_txn_blocks[][2] = {
    {3, 1}, {3, 2}, {4, 0}, {4, 1}, {4, 2}, {5, 0}, {5, 1}, {5, 2}
};

typedef struct {
    uint32_t time;              // seconds since 1970, UTC
    uint16_t amount;
    uint8_t location;
    bool end_tap;
    uint32_t machine;
} easycard_rec_t;

static void easycard_parse_rec(const uint8_t *b, easycard_rec_t *r) {
    r->time = (uint32_t)transit_bits_le(b + 1, 4, 0, 32);
    r->amount = (uint16_t)transit_bits_le(b + 6, 2, 0, 16);
    r->location = b[11];
    r->end_tap = (b[5] == EASYCARD_END_TAP);
    r->machine = (uint32_t)transit_bits_le(b + 12, 4, 0, 32);
}

static void easycard_time_str(char *out, size_t outlen, uint32_t t) {
    transit_datetime_str(out, outlen, (int64_t)t + EASYCARD_UTC_OFFSET);
}

bool is_valid_easycard_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 5, 2) != NULL && memcmp(b1, easycard_magic, sizeof(easycard_magic)) == 0;
}

transit_id_t easycard_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, easycard_magic, sizeof(easycard_magic)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *easycard_station_name(uint8_t location) {
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", location);
    return transit_station_field("easycard", sid, "name");
}

int easycard_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_easycard_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[32];
    transit_print_header("EasyCard (Taipei)");
    transit_print_kv("Balance", _GREEN_("%d TWD"), (int32_t)transit_bits_le(transit_mfc_block(dump, dumplen, 2, 0), 4, 0, 32));

    easycard_rec_t r;
    easycard_parse_rec(transit_mfc_block(dump, dumplen, 2, 2), &r);
    if (r.time != 0) {
        easycard_time_str(buf, sizeof(buf), r.time);
        const char *st = easycard_station_name(r.location);
        transit_print_kv("Top up", _YELLOW_("%s") "  %u TWD, station %u%s%s%s, machine %08X", buf, r.amount, r.location,
                         st ? " ( " : "", st ? st : "", st ? " )" : "", r.machine);
    }

    // a tap is often logged twice, same time
    uint32_t seen[ARRAYLEN(easycard_txn_blocks)];
    uint8_t nseen = 0;
    uint8_t n = 1;
    for (uint8_t i = 0; i < ARRAYLEN(easycard_txn_blocks); i++) {
        const uint8_t *b = transit_mfc_block(dump, dumplen, easycard_txn_blocks[i][0], easycard_txn_blocks[i][1]);
        if (transit_is_zero(b, TRANSIT_MFC_BLOCK_SIZE)) {
            continue;
        }
        easycard_parse_rec(b, &r);
        bool dup = false;
        for (uint8_t j = 0; j < nseen; j++) {
            dup |= (seen[j] == r.time);
        }
        if (dup) {
            continue;
        }
        seen[nseen++] = r.time;

        char label[16];
        char where[80];
        snprintf(label, sizeof(label), "Txn %u", n++);
        easycard_time_str(buf, sizeof(buf), r.time);
        if (r.location == EASYCARD_LOC_BUS) {
            snprintf(where, sizeof(where), "bus");
        } else if (r.location == EASYCARD_LOC_POS) {
            snprintf(where, sizeof(where), "shop");
        } else {
            const char *st = easycard_station_name(r.location);
            snprintf(where, sizeof(where), "metro station %u%s%s%s", r.location, st ? " ( " : "", st ? st : "", st ? " )" : "");
        }
        transit_print_kv(label, _YELLOW_("%s") "  %s %s, %u TWD, machine %08X", buf, where,
                         r.end_tap ? "exit" : "entry", r.amount, r.machine);
    }
    return PM3_SUCCESS;
}

int easycard_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing EasyCard decode");

    static uint8_t dump[6 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    memcpy(dump + TRANSIT_MFC_BLOCK_SIZE, easycard_magic, sizeof(easycard_magic));

    // balance 245 TWD
    uint8_t *bal = dump + (8 * TRANSIT_MFC_BLOCK_SIZE);
    bal[0] = 245;

    // metro exit 2024-01-02 09:30:00 Taipei = 01:30:00 UTC, 20 TWD, station 51, twice
    uint32_t t = (uint32_t)(((int64_t)transit_days_from_civil(2024, 1, 2) * 86400) + 5400);
    uint8_t *b = dump + (13 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(b + 1, 4, 0, 32, ((t & 0xFF) << 24) | (((t >> 8) & 0xFF) << 16) | (((t >> 16) & 0xFF) << 8) | (t >> 24));
    b[5] = EASYCARD_END_TAP;
    b[6] = 20;
    b[11] = 51;
    memcpy(b + TRANSIT_MFC_BLOCK_SIZE, b, TRANSIT_MFC_BLOCK_SIZE);

    bool ok = true;
    ok &= transit_check("detect", is_valid_easycard_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "EasyCard", TRANSIT_ID_MATCH);
    easycard_rec_t r;
    easycard_parse_rec(b, &r);
    char buf[32];
    easycard_time_str(buf, sizeof(buf), r.time);
    ok &= transit_check_str("txn time", buf, "2024-01-02 09:30:00");
    ok &= transit_check("end tap", r.end_tap, true);
    ok &= transit_check("amount", r.amount, 20);
    ok &= transit_check_str("station name", easycard_station_name(7), "Songshan Airport");

    if (ok) {
        ok &= (easycard_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("EasyCard", ok);
}
