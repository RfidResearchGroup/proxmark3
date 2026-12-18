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
// Bonobus (Cadiz) parser for MIFARE Classic dumps
// Stop names from resources/stations/cadiz.json, Metrodroid data/cadiz (GPLv3).
//-----------------------------------------------------------------------------

#include "parsebonobus.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // MemLeToUint4byte
#include "ui.h"                     // PrintAndLogEx
#include "util.h"                   // sprint_hex_inrow
#include "parsetransitmfc.h"

// also used by Transportes Insular La Palma
#define BONOBUS_S0_KEY_A        0x0172066B2F03
#define BONOBUS_MODE_BUS        8
#define BONOBUS_MODE_REFILL     12
#define BONOBUS_FIRST_SECTOR    7
#define BONOBUS_LAST_SECTOR     15
#define BONOBUS_MAX_TRIPS       (((BONOBUS_LAST_SECTOR - BONOBUS_FIRST_SECTOR) + 1) * 3)

static const transit_mfc_key_t bonobus_keys[] = {
    {0, TRANSIT_MFC_KEY_A, BONOBUS_S0_KEY_A},
};

const transit_mfc_keyset_t bonobus_keyset = { bonobus_keys, ARRAYLEN(bonobus_keys), false };

typedef struct {
    uint32_t time;
    uint16_t fare;
    uint8_t mode;
    uint16_t a;
    uint16_t station;
    uint16_t t;
    uint16_t line;
    uint16_t vehicle;
} bonobus_trip_t;

static void bonobus_parse_trip(const uint8_t *b, bonobus_trip_t *t) {
    t->time = (uint32_t)transit_bits_be(b, 4, 0, 32);
    t->mode = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 32, 4);
    t->a = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 36, 12);
    t->fare = (uint16_t)transit_bits_be(b + 6, 2, 0, 16);
    t->station = (uint16_t)transit_bits_be(b + 8, 2, 0, 16);
    t->t = (uint16_t)transit_bits_be(b + 10, 2, 0, 16);
    t->line = (uint16_t)transit_bits_be(b + 12, 2, 0, 16);
    t->vehicle = (uint16_t)transit_bits_be(b + 14, 2, 0, 16);
}

// year 7 + 2000, month 4, day 5, hour 5, minute 6, seconds / 2 in 5 bits
static void bonobus_time_str(char *out, size_t outlen, uint32_t v) {
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u:%02u", (v >> 25) + 2000, (v >> 21) & 0xF, (v >> 16) & 0x1F,
             (v >> 11) & 0x1F, (v >> 5) & 0x3F, (v << 1) & 0x3F);
}

// year 7 + 2000, month 4, day 5
static void bonobus_date_str(char *out, size_t outlen, uint16_t v) {
    if (v == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%04u-%02u-%02u", (unsigned)(v >> 9) + 2000, (unsigned)(v >> 5) & 0xF, (unsigned)v & 0x1F);
}

bool is_valid_bonobus_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, BONOBUS_LAST_SECTOR, 3) == NULL) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&bonobus_keyset, dump, dumplen);
}

int bonobus_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_bonobus_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *s0b2 = transit_mfc_block(dump, dumplen, 0, 2);
    char buf[64], buf2[24];

    transit_print_header("Bonobus (Cadiz)");
    transit_print_kv("Serial", _YELLOW_("%u"), MemLeToUint4byte(dump));
    transit_money_str(buf, sizeof(buf), (int32_t)MemLeToUint4byte(transit_mfc_block(dump, dumplen, 4, 0)), 2, "EUR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    bonobus_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(s0b2 + 10, 2, 0, 16));
    bonobus_date_str(buf2, sizeof(buf2), (uint16_t)transit_bits_be(s0b2 + 12, 2, 0, 16));
    transit_print_kv("Valid", "%s to %s", buf, buf2);
    transit_print_kv("Header", "%s", sprint_hex_inrow(s0b2, 10));
    transit_print_kv("J", "%04X", (unsigned)transit_bits_be(s0b2 + 14, 2, 0, 16));

    // newest first
    bonobus_trip_t trips[BONOBUS_MAX_TRIPS];
    uint8_t n = 0;
    for (uint8_t s = BONOBUS_FIRST_SECTOR; s <= BONOBUS_LAST_SECTOR; s++) {
        for (uint8_t b = 0; b < 3; b++) {
            const uint8_t *blk = transit_mfc_block(dump, dumplen, s, b);
            if (transit_is_zero(blk, TRANSIT_MFC_BLOCK_SIZE)) {
                continue;
            }
            bonobus_trip_t t;
            bonobus_parse_trip(blk, &t);
            uint8_t i = n++;
            while (i > 0 && trips[i - 1].time < t.time) {
                trips[i] = trips[i - 1];
                i--;
            }
            trips[i] = t;
        }
    }

    for (uint8_t i = 0; i < n; i++) {
        const bonobus_trip_t *t = &trips[i];
        char label[16], when[24], fare[24], what[48];
        snprintf(label, sizeof(label), "Trip %u", i + 1);
        bonobus_time_str(when, sizeof(when), t->time);
        bool refill = (t->mode == BONOBUS_MODE_REFILL);
        transit_money_str(fare, sizeof(fare), refill ? t->fare : -(int32_t)t->fare, 2, "EUR");
        if (refill) {
            snprintf(what, sizeof(what), "top up");
        } else if (t->mode == BONOBUS_MODE_BUS) {
            snprintf(what, sizeof(what), "bus line %d", (int)t->line - 10);
        } else {
            snprintf(what, sizeof(what), "mode %u, line %u", t->mode, t->line);
        }
        // stations 0 and 1 are no stop
        char sid[12];
        snprintf(sid, sizeof(sid), "%08X", t->station);
        const char *st = (t->station > 1) ? transit_station_field("cadiz", sid, "name") : NULL;
        transit_print_kv(label, _YELLOW_("%s") "  %s, station %u%s%s%s, vehicle %04u, %s, A %03X T %u", when, what,
                         t->station, st ? " ( " : "", st ? st : "", st ? " )" : "", t->vehicle, fare, t->a, t->t);
    }
    if (n == 0) {
        transit_print_kv("Trips", "none");
    }
    return PM3_SUCCESS;
}

// Synthetic card built from the layout
int bonobus_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Bonobus decode");

    uint8_t dump[1024] = {0};
    const uint8_t uid[] = { 0xD2, 0x02, 0x96, 0x49 };
    memcpy(dump, uid, sizeof(uid));
    transit_mfc_set_key(dump, sizeof(dump), 0, false, BONOBUS_S0_KEY_A);

    // valid 2021-06-01 to 2026-06-01
    uint8_t *s0b2 = dump + (2 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s0b2 + 10, 2, 0, 16, (21 << 9) | (6 << 5) | 1);
    transit_set_bits_be(s0b2 + 12, 2, 0, 16, (26 << 9) | (6 << 5) | 1);

    // bus line 2, 2023-02-14 07:42:30, 1.10 EUR, older top up of 10.00 EUR
    uint8_t *trip = dump + (28 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(trip, 4, 0, 32, (23U << 25) | (2U << 21) | (14U << 16) | (7U << 11) | (42U << 5) | 15U);
    transit_set_bits_be(trip, TRANSIT_MFC_BLOCK_SIZE, 32, 4, BONOBUS_MODE_BUS);
    transit_set_bits_be(trip + 6, 2, 0, 16, 110);
    transit_set_bits_be(trip + 12, 2, 0, 16, 12);
    transit_set_bits_be(trip + 14, 2, 0, 16, 512);
    uint8_t *refill = trip + TRANSIT_MFC_BLOCK_SIZE;
    transit_set_bits_be(refill, 4, 0, 32, (23U << 25) | (1U << 21) | (3U << 16) | (10U << 11));
    transit_set_bits_be(refill, TRANSIT_MFC_BLOCK_SIZE, 32, 4, BONOBUS_MODE_REFILL);
    transit_set_bits_be(refill + 6, 2, 0, 16, 1000);

    bool ok = transit_check("detected", is_valid_bonobus_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Bonobus", TRANSIT_ID_MATCH);
    bonobus_trip_t t;
    bonobus_parse_trip(trip, &t);
    char buf[32];
    bonobus_time_str(buf, sizeof(buf), t.time);
    ok &= transit_check_str("trip time", buf, "2023-02-14 07:42:30");
    ok &= transit_check("mode", t.mode, BONOBUS_MODE_BUS);
    ok &= transit_check("vehicle", t.vehicle, 512);
    ok &= transit_check_str("stop name", transit_station_field("cadiz", "0000044E", "name"), "Avda. del Puerto");
    bonobus_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(s0b2 + 12, 2, 0, 16));
    ok &= transit_check_str("expiry", buf, "2026-06-01");

    if (ok) {
        ok &= (bonobus_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }

    transit_mfc_set_key(dump, sizeof(dump), 0, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("sector 0 key required", is_valid_bonobus_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "Bonobus", TRANSIT_ID_NONE);

    return transit_selftest_result("Bonobus", ok);
}
