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
// Otago GoCard, Waikato BUSIT and Rotorua SmartRide parsers for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parseotago.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define OTAGO_DUMP_LEN          (16 * 4 * TRANSIT_MFC_BLOCK_SIZE)
#define OTAGO_TRIPS             4
#define OTAGO_TRIP_LEN          17
#define OTAGO_MAGIC             0x4321
#define WAIKATO_MAGIC           0x4850
#define WAIKATO_REC_LEN         7

// sector 0 block 1
static const uint8_t otago_valid[] = {'V', 'a', 'l', 'i', 'd'};
static const uint8_t waikato_panda[] = {'P', 'a', 'n', 'd', 'a'};

static uint32_t otago_be(const uint8_t *p, uint8_t n) {
    uint32_t v = 0;
    for (uint8_t i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint32_t otago_le(const uint8_t *p, uint8_t n) {
    uint32_t v = 0;
    for (uint8_t i = n; i > 0; i--) {
        v = (v << 8) | p[i - 1];
    }
    return v;
}

// 5 bit day, 4 bit month, 4 bit year from 2007, 11 bit minute of day
static void otago_time_str(char *out, size_t outlen, const uint8_t *p) {
    uint32_t d = (uint32_t)transit_bits_be(p, 3, 0, 5);
    uint32_t m = (uint32_t)transit_bits_be(p, 3, 5, 4);
    uint32_t y = (uint32_t)transit_bits_be(p, 3, 9, 4) + 2007;
    uint32_t hm = (uint32_t)transit_bits_be(p, 3, 13, 11);
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u", y, m, d, hm / 60, hm % 60);
}

// balance sector 1 or 5, flagged in sector 0
static uint8_t otago_balance_sector(const uint8_t *dump, size_t dumplen) {
    return (transit_mfc_block(dump, dumplen, 0, 1)[5] & 0x10) ? 5 : 1;
}

bool is_valid_otago_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *s1 = transit_mfc_block(dump, dumplen, 1, 0);
    if (b1 == NULL || s1 == NULL || dumplen < OTAGO_DUMP_LEN) {
        return false;
    }
    return memcmp(b1, otago_valid, sizeof(otago_valid)) == 0 && otago_be(s1 + 2, 2) == OTAGO_MAGIC;
}

// the sector 1 magic is not in the info probe
transit_id_t otago_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, otago_valid, sizeof(otago_valid)) == 0) ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_NONE;
}

int otago_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_otago_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    uint8_t bs = otago_balance_sector(dump, dumplen);
    char buf[32];

    transit_print_header("GoCard (Otago)");
    transit_print_kv("Card number", _YELLOW_("%x"), otago_be(transit_mfc_block(dump, dumplen, 1, 0) + 4, 4));
    transit_money_str(buf, sizeof(buf), otago_le(transit_mfc_block(dump, dumplen, bs, 2) + 8, 3), 2, "NZD");
    transit_print_kv("Balance", _GREEN_("%s") " ( sector %u )", buf, bs);

    // last top up
    const uint8_t *r0 = transit_mfc_block(dump, dumplen, bs + 3, 0);
    const uint8_t *r1 = transit_mfc_block(dump, dumplen, bs + 3, 1);
    char when[32];
    if (transit_is_zero(r0 + 8, 3) == false) {
        otago_time_str(when, sizeof(when), r0 + 8);
        transit_money_str(buf, sizeof(buf), otago_le(r0 + 12, 2), 2, "NZD");
        transit_print_kv("Top up", _YELLOW_("%s") "  %s, machine %02X%02X", when, buf, r1[0], r1[1]);
    }

    // sector +1 blocks 1..2 and sector +2 blocks 0..2, four trips of 17 bytes
    uint8_t trips[5 * TRANSIT_MFC_BLOCK_SIZE];
    memcpy(trips, transit_mfc_block(dump, dumplen, bs + 1, 1), 2 * TRANSIT_MFC_BLOCK_SIZE);
    memcpy(trips + (2 * TRANSIT_MFC_BLOCK_SIZE), transit_mfc_block(dump, dumplen, bs + 2, 0), 3 * TRANSIT_MFC_BLOCK_SIZE);
    for (uint8_t i = 0; i < OTAGO_TRIPS; i++) {
        const uint8_t *t = trips + (i * OTAGO_TRIP_LEN);
        uint32_t stamp = otago_be(t + 3, 3);
        if (stamp == 0 || stamp == 0xFFFFFF) {
            continue;
        }
        char label[16];
        snprintf(label, sizeof(label), "Trip %u", i + 1);
        otago_time_str(when, sizeof(when), t + 3);
        transit_money_str(buf, sizeof(buf), otago_le(t + 7, 2), 2, "NZD");
        transit_print_kv(label, _YELLOW_("%s") "  bus, %s, machine %02X%02X", when, buf, t[11], t[12]);
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static uint8_t *otago_blk(uint8_t *dump, uint8_t sector, uint8_t blk) {
    return dump + ((transit_mfc_first_block(sector) + blk) * TRANSIT_MFC_BLOCK_SIZE);
}

static void otago_put_time(uint8_t *p, uint32_t y, uint32_t m, uint32_t d, uint32_t hm) {
    transit_set_bits_be(p, 3, 0, 5, d);
    transit_set_bits_be(p, 3, 5, 4, m);
    transit_set_bits_be(p, 3, 9, 4, y - 2007);
    transit_set_bits_be(p, 3, 13, 11, hm);
}

int otago_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Otago GoCard decode");

    static uint8_t dump[OTAGO_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    memcpy(otago_blk(dump, 0, 1), otago_valid, sizeof(otago_valid));
    uint8_t *s1 = otago_blk(dump, 1, 0);
    s1[2] = 0x43;
    s1[3] = 0x21;
    s1[4] = 0x00;
    s1[5] = 0x12;
    s1[6] = 0xAB;
    s1[7] = 0xCD;

    // balance in sector 1: 12.34 NZD
    uint8_t *bal = otago_blk(dump, 1, 2);
    bal[8] = 0xD2;
    bal[9] = 0x04;

    // top up 20.00 on 2015-03-14 10:30 at machine 0A0B
    uint8_t *r0 = otago_blk(dump, 4, 0);
    otago_put_time(r0 + 8, 2015, 3, 14, (10 * 60) + 30);
    r0[12] = 0xD0;
    r0[13] = 0x07;
    otago_blk(dump, 4, 1)[0] = 0x0A;
    otago_blk(dump, 4, 1)[1] = 0x0B;

    // trip 1: 2015-03-15 07:05, 2.10 NZD, machine 0102
    uint8_t *t = otago_blk(dump, 2, 1);
    otago_put_time(t + 3, 2015, 3, 15, (7 * 60) + 5);
    t[7] = 0xD2;
    t[11] = 0x01;
    t[12] = 0x02;
    // trip 2 erased
    memset(t + OTAGO_TRIP_LEN + 3, 0xFF, 3);

    bool ok = true;
    ok &= transit_check("detect", is_valid_otago_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Otago GoCard", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("balance sector", otago_balance_sector(dump, sizeof(dump)), 1);
    ok &= transit_check("balance", otago_le(bal + 8, 3), 1234);
    char buf[32];
    otago_time_str(buf, sizeof(buf), t + 3);
    ok &= transit_check_str("trip time", buf, "2015-03-15 07:05");
    ok &= transit_check("trip fare", otago_le(t + 7, 2), 210);
    otago_time_str(buf, sizeof(buf), r0 + 8);
    ok &= transit_check_str("top up time", buf, "2015-03-14 10:30");

    s1[3] = 0x22;
    ok &= transit_check("rejects other magic", is_valid_otago_card(dump, sizeof(dump)), false);
    s1[3] = 0x21;

    if (ok) {
        ok &= (otago_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Otago GoCard", ok);
}

//-----------------------------------------------------------------------------
// Waikato BUSIT ("Panda") and Rotorua SmartRide ("Valid")
//-----------------------------------------------------------------------------

static bool waikato_is_busit(const uint8_t *b1) {
    return memcmp(b1, waikato_panda, sizeof(waikato_panda)) == 0;
}

bool is_valid_waikato_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *s1 = transit_mfc_block(dump, dumplen, 1, 0);
    if (b1 == NULL || s1 == NULL || dumplen < OTAGO_DUMP_LEN) {
        return false;
    }
    return (waikato_is_busit(b1) || memcmp(b1, otago_valid, sizeof(otago_valid)) == 0) && otago_be(s1 + 2, 2) == WAIKATO_MAGIC;
}

// "Valid" is shared with Otago, the sector 1 magic is not in the info probe
transit_id_t waikato_identify(const transit_mfc_info_t *info) {
    if (info->block1 == NULL) {
        return TRANSIT_ID_NONE;
    }
    return (waikato_is_busit(info->block1) || memcmp(info->block1, otago_valid, sizeof(otago_valid)) == 0) ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_NONE;
}

// 7 bytes: A, time, B, cost little endian
static void waikato_print_rec(const char *label, const uint8_t *r, const char *what) {
    uint8_t ff[WAIKATO_REC_LEN];
    memset(ff, 0xFF, sizeof(ff));
    if (transit_is_zero(r, WAIKATO_REC_LEN) || memcmp(r, ff, sizeof(ff)) == 0) {
        return;
    }
    char when[32];
    char buf[32];
    otago_time_str(when, sizeof(when), r + 1);
    transit_money_str(buf, sizeof(buf), otago_le(r + 5, 2), 2, "NZD");
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s ( %02X/%02X )", when, what, buf, r[0], r[4]);
}

int waikato_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_waikato_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    uint8_t bs = otago_balance_sector(dump, dumplen);
    const uint8_t *bal = transit_mfc_block(dump, dumplen, bs + 1, 1);
    const uint8_t *last = transit_mfc_block(dump, dumplen, bs + 2, 0);
    char buf[32];

    transit_print_header(waikato_is_busit(transit_mfc_block(dump, dumplen, 0, 1)) ? "BUSIT (Waikato)" : "SmartRide (Rotorua)");
    transit_print_kv("Card number", _YELLOW_("%x"), otago_be(transit_mfc_block(dump, dumplen, 1, 0) + 4, 4));
    transit_money_str(buf, sizeof(buf), otago_le(bal + 9, 2), 2, "NZD");
    transit_print_kv("Balance", _GREEN_("%s") " ( sector %u )", buf, bs);

    // 5 bit day, 4 bit month, 7 bit year from 1991
    uint32_t d = (uint32_t)transit_bits_be(bal + 7, 2, 0, 5);
    uint32_t m = (uint32_t)transit_bits_be(bal + 7, 2, 5, 4);
    uint32_t y = (uint32_t)transit_bits_be(bal + 7, 2, 9, 7) + 1991;
    transit_print_kv("Last used", "%04u-%02u-%02u", y, m, d);

    waikato_print_rec("Top up", last + WAIKATO_REC_LEN, "ticket machine");
    waikato_print_rec("Trip", last, "bus");
    return PM3_SUCCESS;
}

int waikato_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Waikato BUSIT decode");

    static uint8_t dump[OTAGO_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    memcpy(otago_blk(dump, 0, 1), waikato_panda, sizeof(waikato_panda));
    uint8_t *s1 = otago_blk(dump, 1, 0);
    s1[2] = 0x48;
    s1[3] = 0x50;
    s1[7] = 0x42;

    // balance sector 1: 5.60 NZD, last used 2016-08-20
    uint8_t *bal = otago_blk(dump, 2, 1);
    bal[9] = 0x30;
    bal[10] = 0x02;
    transit_set_bits_be(bal + 7, 2, 0, 5, 20);
    transit_set_bits_be(bal + 7, 2, 5, 4, 8);
    transit_set_bits_be(bal + 7, 2, 9, 7, 2016 - 1991);

    // trip 2016-08-20 17:10, 2.50 NZD
    uint8_t *last = otago_blk(dump, 3, 0);
    otago_put_time(last + 1, 2016, 8, 20, (17 * 60) + 10);
    last[5] = 0xFA;

    bool ok = true;
    ok &= transit_check("detect", is_valid_waikato_card(dump, sizeof(dump)), true);
    ok &= transit_check("not Otago", is_valid_otago_card(dump, sizeof(dump)), false);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "BUSIT", TRANSIT_ID_POSSIBLE);
    char buf[32];
    otago_time_str(buf, sizeof(buf), last + 1);
    ok &= transit_check_str("trip time", buf, "2016-08-20 17:10");
    ok &= transit_check("balance", otago_le(bal + 9, 2), 560);

    if (ok) {
        ok &= (waikato_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("BUSIT", ok);
}
