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
// RENFE Cercanias Suma 10 and RENFE Regular parsers for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parserenfe.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemBeToUint2byte, MemLeToUint2byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransit.h"

#define RENFE_DUMP_MIN          1024
#define RENFE_BLK(b)            ((b) * 16)
#define RENFE_BLOCK_SIZE        16

static const transit_mfc_key_t renfe_keys[2] = {
    {0, TRANSIT_MFC_KEY_A, 0xA8844B0BCA06}, {1, TRANSIT_MFC_KEY_A, 0xCB5ED0E57B08},
};

const transit_mfc_keyset_t renfe_keyset = { renfe_keys, ARRAYLEN(renfe_keys), false };

// Blocks Metroflip found the event log in
static const uint8_t renfe_history_blocks[] = { 18, 22, 28, 29, 30, 44, 45, 46 };

bool is_valid_renfe_card(const uint8_t *dump, size_t dumplen) {
    if (dump == NULL || dumplen < RENFE_DUMP_MIN) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&renfe_keyset, dump, dumplen);
}

static const char *renfe_event_name(uint8_t type) {
    switch (type) {
        case 0x13:
            return "entry";
        case 0x16:
            return "validation";
        case 0x17:
            return "inspection";
        case 0x18:
            return "check";
        case 0x1A:
            return "exit";
        case 0x1E:
            return "transfer";
        case 0x23:
            return "discount";
        case 0x2A:
            return "penalty";
        case 0x2B:
            return "special";
        case 0x33:
            return "top up";
        case 0x3A:
            return "charge";
        default:
            return "unknown";
    }
}

// Metroflip's test for a used event slot
static bool renfe_is_event(const uint8_t *b) {
    uint16_t station = MemBeToUint2byte(b + 9);
    if (station == 0x0000 || station == 0x2000 || station == 0xFFFF) {
        return false;
    }
    uint32_t ts = MemBeToUint3byte(b + 2);
    if (ts == 0 || ts == 0xFFFFFF) {
        return false;
    }
    if (b[1] == 0x98 && b[0] != 0x00) {
        return true;
    }
    switch (b[0]) {
        case 0x13:
        case 0x16:
        case 0x1A:
        case 0x1E:
        case 0x33:
        case 0x3A:
            return b[1] != 0xFF;
        default:
            return false;
    }
}

static uint8_t renfe_collect(const uint8_t *dump, const uint8_t **ev, uint8_t max) {
    uint8_t n = 0;
    for (size_t i = 0; i < ARRAYLEN(renfe_history_blocks) && n < max; i++) {
        const uint8_t *b = dump + RENFE_BLK(renfe_history_blocks[i]);
        if (renfe_is_event(b)) {
            ev[n++] = b;
        }
    }
    // newest first by the raw time field
    for (uint8_t i = 1; i < n; i++) {
        for (uint8_t j = i; j > 0 && MemBeToUint3byte(ev[j] + 2) > MemBeToUint3byte(ev[j - 1] + 2); j--) {
            const uint8_t *tmp = ev[j];
            ev[j] = ev[j - 1];
            ev[j - 1] = tmp;
        }
    }
    return n;
}

int renfe_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_renfe_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("RENFE Cercanias - Suma 10");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));

    const uint8_t *b5 = dump + RENFE_BLK(5);
    if (b5[0] == 0x01 && b5[1] == 0x00 && b5[2] == 0x00 && b5[3] == 0x00) {
        transit_print_kv("Trips left", _GREEN_("%u"), b5[4]);
    }
    transit_print_kv("Zone code", "%04X", MemBeToUint2byte(b5 + 5));

    const uint8_t *ev[ARRAYLEN(renfe_history_blocks)];
    uint8_t n = renfe_collect(dump, ev, ARRAYLEN(renfe_history_blocks));

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "History, newest first ( time field undecoded )");
    for (uint8_t i = 0; i < n; i++) {
        PrintAndLogEx(INFO, "  %-10s  station %04X  time %06X", renfe_event_name(ev[i][0]),
                      MemBeToUint2byte(ev[i] + 9), MemBeToUint3byte(ev[i] + 2));
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, synthetic card built from the layout above
//-----------------------------------------------------------------------------

int renfe_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing RENFE Suma 10 decode");

    static uint8_t d[RENFE_DUMP_MIN];
    memset(d, 0, sizeof(d));
    memcpy(d + RENFE_BLK(3), "\xA8\x84\x4B\x0B\xCA\x06", 6);
    memcpy(d + RENFE_BLK(7), "\xCB\x5E\xD0\xE5\x7B\x08", 6);
    memcpy(d + RENFE_BLK(5), "\x01\x00\x00\x00\x07\x6C\x00", 7);

    // an exit newer than an entry, a top up at the default station is dropped
    memcpy(d + RENFE_BLK(18), "\x13\x00\x01\x02\x03\x00\x00\x00\x00\x12\x34", 11);
    memcpy(d + RENFE_BLK(22), "\x1A\x00\x01\x02\x09\x00\x00\x00\x00\x12\x35", 11);
    memcpy(d + RENFE_BLK(28), "\x33\x00\x01\x02\x0A\x00\x00\x00\x00\x20\x00", 11);

    const uint8_t *ev[ARRAYLEN(renfe_history_blocks)];
    uint8_t n = renfe_collect(d, ev, ARRAYLEN(renfe_history_blocks));

    bool ok = true;
    ok &= transit_check("detected", is_valid_renfe_card(d, sizeof(d)), true);
    ok &= transit_mfc_check_identify("identify", d, sizeof(d), "RENFE Suma 10", TRANSIT_ID_MATCH);
    ok &= transit_check("events", n, 2);
    ok &= transit_check("newest is exit", (n > 0) ? ev[0][0] : 0, 0x1A);
    ok &= transit_check("parse", renfe_parser_parse(d, sizeof(d)), PM3_SUCCESS);

    d[RENFE_BLK(7)] ^= 0xFF;
    ok &= transit_check("wrong sector 1 key", is_valid_renfe_card(d, sizeof(d)), false);
    ok &= transit_mfc_check_identify("not identified", d, sizeof(d), "RENFE Suma 10", TRANSIT_ID_NONE);

    return transit_selftest_result("RENFE Suma 10", ok);
}

//-----------------------------------------------------------------------------
// RENFE Regular, fields LSB first. Metroflip's region and trip guesses are left out
//-----------------------------------------------------------------------------

static const transit_mfc_key_t renfe_regular_keys[2] = {
    {0, TRANSIT_MFC_KEY_A, 0x37E0DB717D08}, {1, TRANSIT_MFC_KEY_A, 0x421BFA445657},
};

// Metroflip accepts either key
const transit_mfc_keyset_t renfe_regular_keyset = { renfe_regular_keys, ARRAYLEN(renfe_regular_keys), true };

bool is_valid_renfe_regular_card(const uint8_t *dump, size_t dumplen) {
    if (dump == NULL || dumplen < RENFE_DUMP_MIN) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&renfe_regular_keyset, dump, dumplen);
}

// 15 bit date, year 6 + 2000, month 4, day 5
static bool renfe_regular_date(const uint8_t *b, size_t off, char *out, size_t outlen) {
    uint32_t v = (uint32_t)transit_bits_le(b, RENFE_BLOCK_SIZE, off, 15);
    unsigned y = 2000 + (v & 0x3F);
    unsigned m = (v >> 6) & 0x0F;
    unsigned d = (v >> 10) & 0x1F;
    if (m < 1 || m > 12 || d < 1 || d > 31) {
        snprintf(out, outlen, TRANSIT_NA);
        return false;
    }
    snprintf(out, outlen, "%04u-%02u-%02u", y, m, d);
    return true;
}

// Sale and top up records, date at bit 86, minutes of day at bit 101
static void renfe_regular_sale_str(const uint8_t *b, char *when, size_t whenlen, char *term, size_t termlen) {
    if (renfe_regular_date(b, 86, when, whenlen)) {
        uint32_t t = (uint32_t)transit_bits_le(b, RENFE_BLOCK_SIZE, 101, 11);
        if (t < 1440) {
            size_t n = strlen(when);
            snprintf(when + n, whenlen - n, " %02u:%02u", t / 60, t % 60);
        }
    }

    // terminal letter, then a 13 bit number
    if (b[0] >= 0x20 && b[0] <= 0x7E) {
        snprintf(term, termlen, "%c-%u", b[0], (unsigned)transit_bits_le(b, RENFE_BLOCK_SIZE, 8, 13));
    } else {
        snprintf(term, termlen, TRANSIT_NA);
    }
}

static bool renfe_regular_empty(const uint8_t *b) {
    for (uint8_t i = 0; i < 8; i++) {
        if (b[i] != 0x00 && b[i] != 0xFF) {
            return false;
        }
    }
    return true;
}

int renfe_regular_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_renfe_regular_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("RENFE Regular");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));

    char s[64];
    const uint8_t *b8 = dump + RENFE_BLK(8);
    renfe_regular_date(b8, 14, s, sizeof(s));
    transit_print_kv("Start", "%s", s);
    renfe_regular_date(b8, 29, s, sizeof(s));
    transit_print_kv("Expiry", "%s", s);
    transit_print_kv("Tariff", "%u", (unsigned)transit_bits_le(b8, RENFE_BLOCK_SIZE, 56, 10));

    uint16_t price = MemLeToUint2byte(dump + RENFE_BLK(12));
    if (price > 0 && price < 50000) {
        transit_money_str(s, sizeof(s), price, 2, "EUR");
        transit_print_kv("Price", _GREEN_("%s"), s);
    } else {
        transit_print_kv("Price", TRANSIT_NA);
    }

    renfe_regular_date(dump + RENFE_BLK(13), 0, s, sizeof(s));
    transit_print_kv("Title start", "%s", s);

    char term[16];
    const uint8_t *b57 = dump + RENFE_BLK(57);
    if (renfe_regular_empty(b57) == false) {
        renfe_regular_sale_str(b57, s, sizeof(s), term, sizeof(term));
        transit_print_kv("Sale", "%s", s);
        transit_print_kv("Sale terminal", "%s", term);
        transit_print_kv("Sale tariff", "%u", (unsigned)transit_bits_le(b57, RENFE_BLOCK_SIZE, 76, 10));
    }

    const uint8_t *b61 = dump + RENFE_BLK(61);
    if (renfe_regular_empty(b61) == false) {
        renfe_regular_sale_str(b61, s, sizeof(s), term, sizeof(term));
        transit_print_kv("Last charge", "%s", s);
        transit_print_kv("Charge terminal", "%s", term);
    }

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, _RED_("Send copy to iceman of this command output!"));
    return PM3_SUCCESS;
}

static void renfe_regular_set_date(uint8_t *b, size_t off, unsigned y, unsigned m, unsigned d) {
    transit_set_bits_le(b, RENFE_BLOCK_SIZE, off, 15, (y - 2000) | (m << 6) | (d << 10));
}

int renfe_regular_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing RENFE Regular decode");

    static uint8_t d[RENFE_DUMP_MIN];
    memset(d, 0, sizeof(d));
    memcpy(d + RENFE_BLK(3), "\x37\xE0\xDB\x71\x7D\x08", 6);

    uint8_t *b8 = d + RENFE_BLK(8);
    renfe_regular_set_date(b8, 14, 2024, 3, 15);
    renfe_regular_set_date(b8, 29, 2025, 3, 14);
    memcpy(d + RENFE_BLK(12), "\xE8\x03", 2);

    uint8_t *b57 = d + RENFE_BLK(57);
    b57[0] = 'T';
    transit_set_bits_le(b57, RENFE_BLOCK_SIZE, 8, 13, 1234);
    renfe_regular_set_date(b57, 86, 2024, 3, 15);
    transit_set_bits_le(b57, RENFE_BLOCK_SIZE, 101, 11, 8 * 60 + 5);

    char date[64], term[16];
    bool ok = true;
    ok &= transit_check("detected", is_valid_renfe_regular_card(d, sizeof(d)), true);
    ok &= transit_mfc_check_identify("identify", d, sizeof(d), "RENFE Regular", TRANSIT_ID_MATCH);
    ok &= transit_check("start", renfe_regular_date(b8, 14, date, sizeof(date)), true);
    ok &= transit_check_str("start date", date, "2024-03-15");
    renfe_regular_date(b8, 29, date, sizeof(date));
    ok &= transit_check_str("expiry", date, "2025-03-14");
    ok &= transit_check("price", MemLeToUint2byte(d + RENFE_BLK(12)), 1000);
    renfe_regular_sale_str(b57, date, sizeof(date), term, sizeof(term));
    ok &= transit_check_str("sale", date, "2024-03-15 08:05");
    ok &= transit_check_str("terminal", term, "T-1234");
    ok &= transit_check("no title start", renfe_regular_date(d + RENFE_BLK(13), 0, date, sizeof(date)), false);
    ok &= transit_check("parse", renfe_regular_parser_parse(d, sizeof(d)), PM3_SUCCESS);
    ok &= transit_check("not Suma 10", is_valid_renfe_card(d, sizeof(d)), false);

    d[RENFE_BLK(3)] ^= 0xFF;
    ok &= transit_check("wrong key", is_valid_renfe_regular_card(d, sizeof(d)), false);
    ok &= transit_mfc_check_identify("not identified", d, sizeof(d), "RENFE Regular", TRANSIT_ID_NONE);

    return transit_selftest_result("RENFE Regular", ok);
}
