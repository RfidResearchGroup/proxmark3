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
// Oyster (London) parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parseoyster.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // ARRAYLEN
#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

// days since 1980-01-01
#define OYSTER_DAYS_TO_1980     3652
#define OYSTER_REFILL_SECTOR    5
#define OYSTER_PASS_SECTOR      7
#define OYSTER_TXN_FIRST        9
#define OYSTER_TXN_LAST         13
#define OYSTER_MAX_TXN          (((OYSTER_TXN_LAST - OYSTER_TXN_FIRST) + 1) * 3)

// sector 0 block 1, block 2 is all FF
static const uint8_t oyster_magic[] = {
    0x96, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x01, 0x01
};

// day 15, minute 11 bits, LSB first, London local time
static uint32_t oyster_time(const uint8_t *b, size_t off) {
    uint32_t day = (uint32_t)transit_bits_le(b, TRANSIT_MFC_BLOCK_SIZE, off, 15);
    uint32_t min = (uint32_t)transit_bits_le(b, TRANSIT_MFC_BLOCK_SIZE, off + 15, 11);
    return (day * 1440) + min;
}

static void oyster_time_str(char *out, size_t outlen, uint32_t t) {
    if (t == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, ((int64_t)OYSTER_DAYS_TO_1980 * 86400) + ((int64_t)t * 60));
}

typedef struct {
    int32_t value;
    uint8_t sequence;
    uint8_t subsequence;
} oyster_purse_t;

static void oyster_parse_purse(const uint8_t *b, oyster_purse_t *p) {
    p->subsequence = (uint8_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 4, 4);
    p->sequence = b[1];
    p->value = (int32_t)transit_sign_extend(transit_bits_le(b, TRANSIT_MFC_BLOCK_SIZE, 25, 15), 15);
}

// newer of the two purse copies
static void oyster_read_purse(const uint8_t *dump, size_t dumplen, oyster_purse_t *p, uint8_t *blk) {
    oyster_purse_t a, b;
    oyster_parse_purse(transit_mfc_block(dump, dumplen, 1, 1), &a);
    oyster_parse_purse(transit_mfc_block(dump, dumplen, 1, 2), &b);
    bool use_b = (b.sequence > a.sequence) || (b.sequence == a.sequence && b.subsequence > a.subsequence);
    *p = use_b ? b : a;
    *blk = use_b ? 2 : 1;
}

bool is_valid_oyster_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    if (b1 == NULL || transit_mfc_block(dump, dumplen, OYSTER_TXN_LAST, 2) == NULL || memcmp(b1, oyster_magic, sizeof(oyster_magic)) != 0) {
        return false;
    }
    const uint8_t *b2 = b1 + TRANSIT_MFC_BLOCK_SIZE;
    for (uint8_t i = 0; i < TRANSIT_MFC_BLOCK_SIZE; i++) {
        if (b2[i] != 0xFF) {
            return false;
        }
    }
    return true;
}

transit_id_t oyster_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, oyster_magic, sizeof(oyster_magic)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int oyster_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_oyster_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[64], buf2[32];
    const uint8_t *s1b0 = transit_mfc_block(dump, dumplen, 1, 0);

    transit_print_header("Oyster (London)");
    transit_print_kv("Serial", _YELLOW_("%010u"), (unsigned)transit_bits_le(s1b0 + 1, 4, 0, 32));
    oyster_purse_t p;
    uint8_t pblk;
    oyster_read_purse(dump, dumplen, &p, &pblk);
    transit_money_str(buf, sizeof(buf), p.value, 2, "GBP");
    transit_print_kv("Balance", _GREEN_("%s") "  ( block %u, sequence %u.%u )", buf, pblk, p.sequence, p.subsequence);

    for (uint8_t b = 0; b < 3; b++) {
        const uint8_t *s7 = transit_mfc_block(dump, dumplen, OYSTER_PASS_SECTOR, b);
        // bytes 9..12 mark a pass
        if (transit_is_zero(s7 + 9, 4)) {
            continue;
        }
        const uint8_t *s8 = transit_mfc_block(dump, dumplen, OYSTER_PASS_SECTOR + 1, b);
        char cost[24];
        oyster_time_str(buf, sizeof(buf), oyster_time(s8, 78));
        oyster_time_str(buf2, sizeof(buf2), oyster_time(s7, 33));
        transit_money_str(cost, sizeof(cost), s8[0] | (s8[1] << 8), 2, "GBP");
        transit_print_kv("Travelcard", _YELLOW_("%s") " to " _YELLOW_("%s") "  %s", buf, buf2, cost);
    }

    for (uint8_t b = 0; b < 3; b++) {
        const uint8_t *r = transit_mfc_block(dump, dumplen, OYSTER_REFILL_SECTOR, b);
        uint32_t t = oyster_time(r, 0);
        if (t == 0) {
            continue;
        }
        oyster_time_str(buf, sizeof(buf), t);
        transit_money_str(buf2, sizeof(buf2), (int32_t)transit_bits_le(r, TRANSIT_MFC_BLOCK_SIZE, 74, 14), 2, "GBP");
        transit_print_kv("Top up", _YELLOW_("%s") "  %s", buf, buf2);
    }

    // tap times, newest first; s9b0 holds no tap
    uint32_t taps[OYSTER_MAX_TXN];
    uint8_t n = 0;
    for (uint8_t s = OYSTER_TXN_FIRST; s <= OYSTER_TXN_LAST; s++) {
        for (uint8_t b = (s == OYSTER_TXN_FIRST) ? 1 : 0; b < 3; b++) {
            uint32_t t = oyster_time(transit_mfc_block(dump, dumplen, s, b), 6);
            if (t == 0) {
                continue;
            }
            uint8_t i = n++;
            while (i > 0 && taps[i - 1] < t) {
                taps[i] = taps[i - 1];
                i--;
            }
            taps[i] = t;
        }
    }
    for (uint8_t i = 0; i < n; i++) {
        char label[16];
        snprintf(label, sizeof(label), "Tap %u", i + 1);
        oyster_time_str(buf, sizeof(buf), taps[i]);
        transit_print_kv(label, _YELLOW_("%s"), buf);
    }
    if (n == 0) {
        transit_print_kv("Taps", "none");
    }
    return PM3_SUCCESS;
}

static void oyster_set_time(uint8_t *b, size_t off, int year, unsigned month, unsigned day, unsigned hour, unsigned min) {
    uint32_t d = (uint32_t)(transit_days_from_civil(year, month, day) - OYSTER_DAYS_TO_1980);
    transit_set_bits_le(b, TRANSIT_MFC_BLOCK_SIZE, off, 15, d);
    transit_set_bits_le(b, TRANSIT_MFC_BLOCK_SIZE, off + 15, 11, (hour * 60) + min);
}

// Synthetic card built from the layout
int oyster_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Oyster decode");

    uint8_t dump[1024] = {0};
    memcpy(dump + TRANSIT_MFC_BLOCK_SIZE, oyster_magic, sizeof(oyster_magic));
    memset(dump + (2 * TRANSIT_MFC_BLOCK_SIZE), 0xFF, TRANSIT_MFC_BLOCK_SIZE);

    // serial 0123456789
    uint8_t *s1 = dump + (4 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_le(s1 + 1, 4, 0, 32, 123456789);

    // purse: block 1 sequence 7 has 5.00, block 2 sequence 8 has -1.20
    uint8_t *pa = s1 + TRANSIT_MFC_BLOCK_SIZE;
    uint8_t *pb = pa + TRANSIT_MFC_BLOCK_SIZE;
    pa[1] = 7;
    transit_set_bits_le(pa, TRANSIT_MFC_BLOCK_SIZE, 25, 15, 500);
    pb[1] = 8;
    transit_set_bits_le(pb, TRANSIT_MFC_BLOCK_SIZE, 25, 15, (uint64_t)(-120) & 0x7FFF);

    // top up 20.00 on 2015-06-01 08:10, taps 2015-06-02 09:05 and 17:40
    uint8_t *r = dump + (20 * TRANSIT_MFC_BLOCK_SIZE);
    oyster_set_time(r, 0, 2015, 6, 1, 8, 10);
    transit_set_bits_le(r, TRANSIT_MFC_BLOCK_SIZE, 74, 14, 2000);
    uint8_t *t1 = dump + (37 * TRANSIT_MFC_BLOCK_SIZE);
    uint8_t *t2 = dump + (40 * TRANSIT_MFC_BLOCK_SIZE);
    oyster_set_time(t1, 6, 2015, 6, 2, 9, 5);
    oyster_set_time(t2, 6, 2015, 6, 2, 17, 40);

    // 7 day travelcard 2015-06-01 00:00 to 2015-06-08 04:30, 32.10
    uint8_t *s7 = dump + (28 * TRANSIT_MFC_BLOCK_SIZE);
    uint8_t *s8 = dump + (32 * TRANSIT_MFC_BLOCK_SIZE);
    oyster_set_time(s7, 33, 2015, 6, 8, 4, 30);
    oyster_set_time(s8, 78, 2015, 6, 1, 0, 0);
    s7[9] = 0x01;
    s8[0] = 0x8A;
    s8[1] = 0x0C;

    bool ok = transit_check("detected", is_valid_oyster_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Oyster", TRANSIT_ID_MATCH);
    oyster_purse_t p;
    uint8_t pblk;
    oyster_read_purse(dump, sizeof(dump), &p, &pblk);
    ok &= transit_check("newer purse", pblk, 2);
    char buf[32];
    transit_money_str(buf, sizeof(buf), p.value, 2, "GBP");
    ok &= transit_check_str("negative balance", buf, "-1.20 GBP");
    oyster_time_str(buf, sizeof(buf), oyster_time(t2, 6));
    ok &= transit_check_str("tap time", buf, "2015-06-02 17:40:00");
    oyster_time_str(buf, sizeof(buf), oyster_time(s7, 33));
    ok &= transit_check_str("travelcard end", buf, "2015-06-08 04:30:00");
    ok &= transit_check("top up", transit_bits_le(r, TRANSIT_MFC_BLOCK_SIZE, 74, 14), 2000);

    if (ok) {
        ok &= (oyster_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }

    dump[(2 * TRANSIT_MFC_BLOCK_SIZE) + 3] = 0x00;
    ok &= transit_check("block 2 not FF rejected", is_valid_oyster_card(dump, sizeof(dump)), 0);

    return transit_selftest_result("Oyster", ok);
}
