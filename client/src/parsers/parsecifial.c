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
// Cifial hotel key parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parsecifial.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define CIFIAL_MARKER           0x47

static bool cifial_bcd_in(uint8_t v, uint8_t lo, uint8_t hi) {
    return (v >> 4) <= 9 && (v & 0x0F) <= 9 && v >= lo && v <= hi;
}

// BCD minute, hour, day, month, year
static bool cifial_valid_date(const uint8_t *p) {
    return cifial_bcd_in(p[0], 0x00, 0x59) && cifial_bcd_in(p[1], 0x00, 0x23) && cifial_bcd_in(p[2], 0x01, 0x31) &&
           cifial_bcd_in(p[3], 0x01, 0x12) && cifial_bcd_in(p[4], 0x00, 0x99);
}

static void cifial_date_str(char *out, size_t outlen, const uint8_t *p) {
    snprintf(out, outlen, "20%02X-%02X-%02X %02X:%02X", p[4], p[3], p[2], p[1], p[0]);
}

bool is_valid_cifial_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, 0, 2);
    return b1 != NULL && b2 != NULL && b1[0] == CIFIAL_MARKER && cifial_valid_date(b2 + 5) && cifial_valid_date(b2 + 10);
}

int cifial_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_cifial_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, 0, 2);

    // room number in BCD, leading zeros dropped
    char room[8];
    snprintf(room, sizeof(room), "%02X%02X", b1[12], b1[13]);
    const char *r = room;
    while (*r == '0' && r[1] != '\0') {
        r++;
    }

    char buf[32];
    transit_print_header("Cifial hotel key");
    transit_print_kv("Room", _YELLOW_("%s"), r);
    cifial_date_str(buf, sizeof(buf), b2 + 5);
    transit_print_kv("Check in", "%s", buf);
    cifial_date_str(buf, sizeof(buf), b2 + 10);
    transit_print_kv("Check out", _YELLOW_("%s"), buf);
    return PM3_SUCCESS;
}

int cifial_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Cifial decode");

    uint8_t dump[4 * TRANSIT_MFC_BLOCK_SIZE] = {0};
    uint8_t *b1 = dump + TRANSIT_MFC_BLOCK_SIZE;
    uint8_t *b2 = b1 + TRANSIT_MFC_BLOCK_SIZE;
    b1[0] = CIFIAL_MARKER;
    b1[12] = 0x01;
    b1[13] = 0x23;
    // in 2024-07-01 15:00, out 2024-07-04 11:30
    static const uint8_t in[] = {0x00, 0x15, 0x01, 0x07, 0x24};
    static const uint8_t out[] = {0x30, 0x11, 0x04, 0x07, 0x24};
    memcpy(b2 + 5, in, sizeof(in));
    memcpy(b2 + 10, out, sizeof(out));

    bool ok = true;
    ok &= transit_check("detect", is_valid_cifial_card(dump, sizeof(dump)), true);
    char buf[32];
    cifial_date_str(buf, sizeof(buf), b2 + 10);
    ok &= transit_check_str("check out", buf, "2024-07-04 11:30");
    b2[13] = 0x13;
    ok &= transit_check("bad month rejected", is_valid_cifial_card(dump, sizeof(dump)), false);
    b2[13] = 0x07;

    if (ok) {
        ok &= (cifial_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Cifial", ok);
}
