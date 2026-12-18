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
// Touch 'n Go and KomuterLink (Malaysia) parsers for MIFARE Classic dumps
// Station and operator names from resources/stations/touchngo*.json, Metrodroid
// data/touchngo (GPLv3).
//-----------------------------------------------------------------------------

#include "parsetouchngo.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // MemLeToUint4byte
#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define TNG_YEAR_BASE           1990
#define KOMUTER_YEAR_BASE       2000
#define TNG_TXN_COUNTER_BASE    0xF9FF
#define TNG_CARD_PREFIX         "6014640"
// prefix may be wrong, the card number is not printed on KomuterLink cards
#define KOMUTER_CARD_PREFIX     "1"

// sector 0 block 1
static const uint8_t tng_magic[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
};
static const uint8_t komuter_magic[] = {
    0x0F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
};

static bool tng_block_empty(const uint8_t *b) {
    bool ff = true;
    for (uint8_t i = 0; i < TRANSIT_MFC_BLOCK_SIZE; i++) {
        ff &= (b[i] == 0xFF);
    }
    return ff || transit_is_zero(b, TRANSIT_MFC_BLOCK_SIZE);
}

// hour 5, minute 6, second 6, year 6, month 4, day 5 bits; KomuterLink keeps no seconds
static void tng_time_str(char *out, size_t outlen, const uint8_t *b, uint16_t year_base, bool secs) {
    if (transit_is_zero(b, 4)) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    unsigned hour = (unsigned)transit_bits_be(b, 4, 0, 5);
    unsigned min = (unsigned)transit_bits_be(b, 4, 5, 6);
    unsigned sec = (unsigned)transit_bits_be(b, 4, 11, 6);
    unsigned year = (unsigned)transit_bits_be(b, 4, 17, 6) + year_base;
    unsigned month = (unsigned)transit_bits_be(b, 4, 23, 4);
    unsigned day = (unsigned)transit_bits_be(b, 4, 27, 5);
    if (secs) {
        snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u:%02u", year, month, day, hour, min, sec);
    } else {
        snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u", year, month, day, hour, min);
    }
}

// 1 unused, year 6, month 4, day 5 bits
static void tng_date_str(char *out, size_t outlen, const uint8_t *b) {
    if (transit_is_zero(b, 2)) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%04u-%02u-%02u", (unsigned)transit_bits_be(b, 2, 1, 6) + TNG_YEAR_BASE,
             (unsigned)transit_bits_be(b, 2, 7, 4), (unsigned)transit_bits_be(b, 2, 11, 5));
}

static void tng_card_number_str(char *out, size_t outlen, const char *prefix, uint32_t number, uint8_t stored) {
    char digits[24];
    snprintf(digits, sizeof(digits), "%s%010u", prefix, number);
    int luhn = transit_luhn(digits);
    if (stored == luhn) {
        snprintf(out, outlen, "%s%d", digits, luhn);
    } else {
        snprintf(out, outlen, "%s%d  ( stored check digit %u )", digits, luhn, stored);
    }
}

//-----------------------------------------------------------------------------
// Touch 'n Go
//-----------------------------------------------------------------------------

// Operator code, often 4 ASCII letters
static void tng_agency_str(char *out, size_t outlen, const uint8_t *a, uint8_t n) {
    bool ascii = true;
    for (uint8_t i = 0; i < n; i++) {
        ascii &= (isprint(a[i]) != 0);
    }
    if (ascii) {
        snprintf(out, outlen, "%.*s", n, (const char *)a);
    } else {
        static const char hexd[] = "0123456789ABCDEF";
        size_t o = 0;
        for (uint8_t i = 0; i < n && o + 2 < outlen; i++) {
            out[o++] = hexd[a[i] >> 4];
            out[o++] = hexd[a[i] & 0x0F];
        }
        out[o] = '\0';
    }
}

// Header block: txn id, agency, balance after, amount, time
static void tng_print_header_txn(const char *label, const uint8_t *h, bool topup, const char *extra) {
    char when[32], agency[12], amount[24], bal[24];
    tng_time_str(when, sizeof(when), h + 12, TNG_YEAR_BASE, true);
    tng_agency_str(agency, sizeof(agency), h + 2, 4);
    int32_t amt = (int32_t)transit_bits_be(h + 10, 2, 0, 16);
    transit_money_str(amount, sizeof(amount), topup ? amt : -amt, 2, "MYR");
    transit_money_str(bal, sizeof(bal), (int32_t)MemLeToUint4byte(h + 6), 2, "MYR");
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", (unsigned)transit_bits_be(h + 2, 4, 0, 32));
    const char *op = transit_station_field("touchngo_operators", sid, "name");
    transit_print_kv(label, _YELLOW_("%s") "  %s%s%s%s, %s, balance %s, txn %u%s", when, agency, op ? " ( " : "", op ? op : "", op ? " )" : "",
                     amount, bal, (unsigned)transit_bits_be(h, 2, 0, 16), extra);
}

// trip in progress when sector 6 block 1 holds an entry time
static bool tng_in_progress(const uint8_t *b1) {
    return transit_is_zero(b1 + 2, 4) == false;
}

static void tng_station_str(char *out, size_t outlen, const uint8_t *b) {
    uint16_t station = (uint16_t)transit_bits_be(b, 2, 0, 16);
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", station);
    const char *st = transit_station_field("touchngo", sid, "name");
    snprintf(out, outlen, "station %u%s%s%s machine %u", station, st ? " ( " : "", st ? st : "", st ? " )" : "",
             (unsigned)transit_bits_be(b + 2, 2, 0, 16));
}

bool is_valid_touchngo_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 8, 2) != NULL && memcmp(b1, tng_magic, sizeof(tng_magic)) == 0;
}

// counting pattern, not unique to Touch 'n Go
transit_id_t touchngo_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, tng_magic, sizeof(tng_magic)) == 0) ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_NONE;
}

int touchngo_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_touchngo_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *s0b2 = transit_mfc_block(dump, dumplen, 0, 2);
    const uint8_t *s1b0 = transit_mfc_block(dump, dumplen, 1, 0);
    char buf[64], buf2[24];

    transit_print_header("Touch 'n Go");
    transit_print_kv("Serial", _YELLOW_("%010u"), MemLeToUint4byte(dump));
    tng_card_number_str(buf, sizeof(buf), TNG_CARD_PREFIX, (uint32_t)transit_bits_be(s0b2 + 7, 4, 0, 32), s0b2[11]);
    transit_print_kv("Card number", _YELLOW_("%s"), buf);
    transit_money_str(buf, sizeof(buf), (int32_t)MemLeToUint4byte(transit_mfc_block(dump, dumplen, 2, 0)), 2, "MYR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    tng_date_str(buf, sizeof(buf), s1b0 + 14);
    tng_date_str(buf2, sizeof(buf2), s0b2 + 14);
    transit_print_kv("Valid", "%s to %s", buf, buf2);
    transit_print_kv("Issue counter", "%u", (unsigned)transit_bits_be(s1b0 + 12, 2, 0, 16));
    transit_print_kv("Transactions", "%d", TNG_TXN_COUNTER_BASE - (int32_t)MemLeToUint4byte(transit_mfc_block(dump, dumplen, 3, 0)));
    if (transit_bits_be(s1b0, 2, 0, 16) == 0x3233 && transit_bits_be(s1b0 + 4, 2, 0, 16) == 0x5230 && transit_bits_be(s1b0 + 10, 2, 0, 16) == 0x4602) {
        tng_date_str(buf, sizeof(buf), s1b0 + 14);
        transit_print_kv("Travel pass", "1 day from %s", buf);
    }

    const uint8_t *s5 = transit_mfc_block(dump, dumplen, 5, 0);
    if (tng_block_empty(s5) == false || tng_block_empty(s5 + 16) == false || tng_block_empty(s5 + 32) == false) {
        tng_print_header_txn("Toll road", s5, false, "");
    }

    const uint8_t *s6 = transit_mfc_block(dump, dumplen, 6, 0);
    bool in_progress = tng_in_progress(s6 + 16);
    if (tng_block_empty(s6) == false) {
        char from[80], to[80], extra[192];
        tng_station_str(to, sizeof(to), s6 + 32 + 6);
        if (in_progress) {
            snprintf(extra, sizeof(extra), ", exit %s", to);
        } else {
            tng_station_str(from, sizeof(from), s6 + 16 + 6);
            snprintf(extra, sizeof(extra), ", from %s to %s", from, to);
        }
        tng_print_header_txn("Last trip", s6, false, extra);
    }
    if (in_progress) {
        char when[32], agency[8], from[80];
        tng_time_str(when, sizeof(when), s6 + 16 + 2, TNG_YEAR_BASE, true);
        tng_agency_str(agency, sizeof(agency), s6 + 16, 2);
        tng_station_str(from, sizeof(from), s6 + 16 + 6);
        transit_print_kv("In progress", _YELLOW_("%s") "  %s, entry %s", when, agency, from);
    }

    const uint8_t *s7 = transit_mfc_block(dump, dumplen, 7, 0);
    if (tng_block_empty(s7) == false) {
        tng_print_header_txn("Top up", s7, true, "");
    }

    const uint8_t *s8 = transit_mfc_block(dump, dumplen, 8, 0);
    if (tng_block_empty(s8) == false || tng_block_empty(s8 + 16) == false || tng_block_empty(s8 + 32) == false) {
        tng_print_header_txn("Shop", s8, false, "");
    }
    return PM3_SUCCESS;
}

int touchngo_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Touch 'n Go decode");

    static uint8_t dump[9 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    const uint8_t uid[] = { 0x15, 0xCD, 0x5B, 0x07 };
    memcpy(dump, uid, sizeof(uid));
    memcpy(dump + TRANSIT_MFC_BLOCK_SIZE, tng_magic, sizeof(tng_magic));

    // card number 1234567890 with its check digit
    uint8_t *s0b2 = dump + (2 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s0b2 + 7, 4, 0, 32, 1234567890);
    s0b2[11] = 7;
    // expiry 2030-01-15, issue 2020-01-15
    transit_set_bits_be(s0b2 + 14, 2, 1, 6, 2030 - TNG_YEAR_BASE);
    transit_set_bits_be(s0b2 + 14, 2, 7, 4, 1);
    transit_set_bits_be(s0b2 + 14, 2, 11, 5, 15);
    uint8_t *s1b0 = dump + (4 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s1b0 + 14, 2, 1, 6, 2020 - TNG_YEAR_BASE);
    transit_set_bits_be(s1b0 + 14, 2, 7, 4, 1);
    transit_set_bits_be(s1b0 + 14, 2, 11, 5, 15);

    // balance 15.50 MYR
    dump[8 * TRANSIT_MFC_BLOCK_SIZE] = 0x0E;
    dump[(8 * TRANSIT_MFC_BLOCK_SIZE) + 1] = 0x06;

    // trip 2023-05-06 14:30:15, RPKL, 2.10 MYR
    uint8_t *s6 = dump + (24 * TRANSIT_MFC_BLOCK_SIZE);
    memcpy(s6 + 2, "RPKL", 4);
    s6[11] = 210;
    transit_set_bits_be(s6 + 12, 4, 0, 5, 14);
    transit_set_bits_be(s6 + 12, 4, 5, 6, 30);
    transit_set_bits_be(s6 + 12, 4, 11, 6, 15);
    transit_set_bits_be(s6 + 12, 4, 17, 6, 2023 - TNG_YEAR_BASE);
    transit_set_bits_be(s6 + 12, 4, 23, 4, 5);
    transit_set_bits_be(s6 + 12, 4, 27, 5, 6);

    bool ok = transit_check("detected", is_valid_touchngo_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Touch 'n Go", TRANSIT_ID_POSSIBLE);
    char buf[64];
    tng_card_number_str(buf, sizeof(buf), TNG_CARD_PREFIX, (uint32_t)transit_bits_be(s0b2 + 7, 4, 0, 32), s0b2[11]);
    ok &= transit_check_str("card number", buf, "601464012345678907");
    tng_time_str(buf, sizeof(buf), s6 + 12, TNG_YEAR_BASE, true);
    ok &= transit_check_str("trip time", buf, "2023-05-06 14:30:15");
    tng_date_str(buf, sizeof(buf), s0b2 + 14);
    ok &= transit_check_str("expiry", buf, "2030-01-15");
    static const uint8_t st[4] = {0x00, 0x65, 0x00, 0x07};
    tng_station_str(buf, sizeof(buf), st);
    ok &= transit_check_str("station", buf, "station 101 ( KJ1 Gombak ) machine 7");
    ok &= transit_check_str("operator", transit_station_field("touchngo_operators", "32303031", "name"), "RapidKL");
    ok &= transit_check("not in progress", tng_in_progress(s6 + 16), 0);

    if (ok) {
        ok &= (touchngo_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Touch 'n Go", ok);
}

//-----------------------------------------------------------------------------
// KomuterLink
//-----------------------------------------------------------------------------

static void komuter_print_trip(const char *label, const uint8_t *b, bool topup) {
    if (tng_block_empty(b)) {
        return;
    }
    char when[32], amount[24];
    tng_time_str(when, sizeof(when), b, KOMUTER_YEAR_BASE, false);
    int32_t amt = (int32_t)transit_bits_be(b + 10, 2, 0, 16);
    transit_money_str(amount, sizeof(amount), topup ? amt : -amt, 2, "MYR");
    transit_print_kv(label, _YELLOW_("%s") "  %s, txn %u", when, amount, (unsigned)transit_bits_be(b + 4, 2, 0, 16));
}

bool is_valid_komuterlink_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 7, 0) != NULL && memcmp(b1, komuter_magic, sizeof(komuter_magic)) == 0;
}

transit_id_t komuterlink_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, komuter_magic, sizeof(komuter_magic)) == 0) ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_NONE;
}

int komuterlink_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_komuterlink_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *s0b2 = transit_mfc_block(dump, dumplen, 0, 2);
    char buf[64];

    transit_print_header("KomuterLink");
    transit_print_kv("Serial", _YELLOW_("%010u"), MemLeToUint4byte(dump));
    tng_card_number_str(buf, sizeof(buf), KOMUTER_CARD_PREFIX, (uint32_t)transit_bits_be(s0b2 + 4, 4, 0, 32), s0b2[8]);
    transit_print_kv("Card number", _YELLOW_("%s"), buf);
    transit_money_str(buf, sizeof(buf), (int32_t)MemLeToUint4byte(transit_mfc_block(dump, dumplen, 2, 0)), 2, "MYR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    tng_time_str(buf, sizeof(buf), transit_mfc_block(dump, dumplen, 1, 0) + 5, KOMUTER_YEAR_BASE, false);
    transit_print_kv("Issued", "%s", buf);
    komuter_print_trip("Top up", transit_mfc_block(dump, dumplen, 4, 0), true);
    komuter_print_trip("Last trip", transit_mfc_block(dump, dumplen, 7, 0), false);
    return PM3_SUCCESS;
}

int komuterlink_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing KomuterLink decode");

    static uint8_t dump[8 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    memcpy(dump + TRANSIT_MFC_BLOCK_SIZE, komuter_magic, sizeof(komuter_magic));

    // card number 0000123456 with its check digit
    uint8_t *s0b2 = dump + (2 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s0b2 + 4, 4, 0, 32, 123456);
    s0b2[8] = 4;

    // train trip 2019-11-02 07:15, 3.40 MYR
    uint8_t *s7 = dump + (28 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s7, 4, 0, 5, 7);
    transit_set_bits_be(s7, 4, 5, 6, 15);
    transit_set_bits_be(s7, 4, 17, 6, 2019 - KOMUTER_YEAR_BASE);
    transit_set_bits_be(s7, 4, 23, 4, 11);
    transit_set_bits_be(s7, 4, 27, 5, 2);
    s7[5] = 42;
    transit_set_bits_be(s7 + 10, 2, 0, 16, 340);

    bool ok = transit_check("detected", is_valid_komuterlink_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "KomuterLink", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("not Touch 'n Go", is_valid_touchngo_card(dump, sizeof(dump)), 0);
    char buf[64];
    tng_card_number_str(buf, sizeof(buf), KOMUTER_CARD_PREFIX, (uint32_t)transit_bits_be(s0b2 + 4, 4, 0, 32), s0b2[8]);
    ok &= transit_check_str("card number", buf, "100001234564");
    tng_time_str(buf, sizeof(buf), s7, KOMUTER_YEAR_BASE, false);
    ok &= transit_check_str("trip time", buf, "2019-11-02 07:15");

    if (ok) {
        ok &= (komuterlink_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("KomuterLink", ok);
}
