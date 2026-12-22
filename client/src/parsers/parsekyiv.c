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
// Kyiv Metro ticket parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parsekyiv.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // ARRAYLEN
#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define KYIV_S1_KEY             0x8FE644038790
#define KYIV_TRIPS              6

static const transit_mfc_key_t kyiv_keys[] = {
    {1, TRANSIT_MFC_KEY_AB, KYIV_S1_KEY},
};

const transit_mfc_keyset_t kyiv_keyset = { kyiv_keys, ARRAYLEN(kyiv_keys), false };

typedef struct {
    uint16_t year;
    uint8_t month, day, hour, min, sec;
    uint8_t b0, b6, b8;
    uint16_t mode;
    uint8_t validator;
    uint16_t counter1, counter2;
} kyiv_trip_t;

static void kyiv_parse_trip(const uint8_t *b, kyiv_trip_t *t) {
    t->day = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 8, 5);
    t->month = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 13, 4);
    t->year = (uint16_t)(transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 17, 5) + 2000);
    t->sec = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 22, 5);
    t->min = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 27, 6);
    t->hour = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 33, 5);
    t->b0 = b[0];
    t->b6 = b[6];
    t->validator = b[7];
    t->b8 = b[8];
    t->counter1 = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 72, 16);
    t->mode = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 88, 10);
    t->counter2 = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 98, 16);
}

// metro trips are always 84/04/40/53
static bool kyiv_is_metro(const kyiv_trip_t *t) {
    return t->b0 == 0x84 && t->b6 == 0x04 && t->b8 == 0x40 && t->mode == 0x53;
}

bool is_valid_kyiv_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, 4, 3) == NULL) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&kyiv_keyset, dump, dumplen);
}

int kyiv_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_kyiv_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    // bytes 6..13 of sector 1 block 0, reversed
    const uint8_t *s1 = transit_mfc_block(dump, dumplen, 1, 0);
    char serial[24];
    snprintf(serial, sizeof(serial), "%02X%02X %02X%02X %02X%02X %02X%02X",
             s1[13], s1[12], s1[11], s1[10], s1[9], s1[8], s1[7], s1[6]);

    transit_print_header("Kyiv Metro");
    transit_print_kv("Serial", _YELLOW_("%s"), serial);

    uint8_t n = 0;
    for (uint8_t i = 0; i < KYIV_TRIPS; i++) {
        const uint8_t *b = transit_mfc_block(dump, dumplen, 3 + (i / 3), i % 3);
        if (transit_is_zero(b, 4)) {
            continue;
        }
        kyiv_trip_t t;
        kyiv_parse_trip(b, &t);

        char label[16];
        char what[32];
        snprintf(label, sizeof(label), "Trip %u", ++n);
        if (kyiv_is_metro(&t)) {
            snprintf(what, sizeof(what), "metro");
        } else {
            snprintf(what, sizeof(what), "type %02X/%02X/%02X/%X", t.b0, t.b6, t.b8, t.mode);
        }
        transit_print_kv(label, _YELLOW_("%04u-%02u-%02u %02u:%02u:%02u") "  %s, validator %u, counters %u / %u",
                         t.year, t.month, t.day, t.hour, t.min, t.sec, what, t.validator, t.counter1, t.counter2);
    }
    if (n == 0) {
        transit_print_kv("Trips", "none");
    }
    return PM3_SUCCESS;
}

// Synthetic card built from the layout
int kyiv_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Kyiv Metro decode");

    uint8_t dump[1024] = {0};
    transit_mfc_set_key(dump, sizeof(dump), 1, false, KYIV_S1_KEY);
    uint8_t *s1 = dump + (4 * TRANSIT_MFC_BLOCK_SIZE);
    for (uint8_t i = 0; i < 8; i++) {
        s1[6 + i] = (uint8_t)(0x10 + i);
    }

    // metro trip 2019-03-17 08:45:12
    uint8_t *b = dump + (12 * TRANSIT_MFC_BLOCK_SIZE);
    b[0] = 0x84;
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 8, 5, 17);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 13, 4, 3);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 17, 5, 19);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 22, 5, 12);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 27, 6, 45);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 33, 5, 8);
    b[6] = 0x04;
    b[7] = 0x2A;
    b[8] = 0x40;
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 72, 16, 1234);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 88, 10, 0x53);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 98, 16, 4321);

    kyiv_trip_t t;
    kyiv_parse_trip(b, &t);
    bool ok = transit_check("detected", is_valid_kyiv_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Kyiv Metro", TRANSIT_ID_MATCH);
    ok &= transit_check("year", t.year, 2019);
    ok &= transit_check("month", t.month, 3);
    ok &= transit_check("day", t.day, 17);
    ok &= transit_check("hour", t.hour, 8);
    ok &= transit_check("minute", t.min, 45);
    ok &= transit_check("second", t.sec, 12);
    ok &= transit_check("metro", kyiv_is_metro(&t), 1);
    ok &= transit_check("validator", t.validator, 0x2A);
    ok &= transit_check("counter 1", t.counter1, 1234);
    ok &= transit_check("counter 2", t.counter2, 4321);

    if (ok) {
        ok &= (kyiv_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }

    transit_mfc_set_key(dump, sizeof(dump), 1, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("sector 1 key required", is_valid_kyiv_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "Kyiv Metro", TRANSIT_ID_NONE);

    return transit_selftest_result("Kyiv Metro", ok);
}
