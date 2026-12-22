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
// MiZIP vending / laundry card parser for MIFARE Classic dumps
//
// Layout and sector 0 key from the Flipper Zero mizip plugin (GPLv3). Keys
// of sectors 1..4 come from the UID, see mfc_algo_mizip_one().
//-----------------------------------------------------------------------------

#include "parsemizip.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define MIZIP_S0_KEY_B          0xB4C132439EEF
#define MIZIP_POINTER_BLOCK     10      // 0x55 selects block 9 as current
#define MIZIP_MINI_LEN          320

bool is_valid_mizip_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != MIZIP_MINI_LEN && dumplen != 1024) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, 0, true) == MIZIP_S0_KEY_B;
}

// blocks 8 and 9 hold the current and previous credit, block 10 says which is which
static void mizip_credit(const uint8_t *dump, uint16_t *current, uint16_t *previous) {
    uint8_t cur = 8, prev = 9;
    if (dump[MIZIP_POINTER_BLOCK * 16] == 0x55) {
        cur = 9;
        prev = 8;
    }
    *current = (uint16_t)((dump[(cur * 16) + 2] << 8) | dump[(cur * 16) + 1]);
    *previous = (uint16_t)((dump[(prev * 16) + 2] << 8) | dump[(prev * 16) + 1]);
}

int mizip_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_mizip_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    uint16_t cur = 0, prev = 0;
    char buf[24];
    mizip_credit(dump, &cur, &prev);
    transit_print_header("MiZIP");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));
    transit_money_str(buf, sizeof(buf), cur, 2, "EUR");
    transit_print_kv("Credit", _GREEN_("%s"), buf);
    transit_money_str(buf, sizeof(buf), prev, 2, "EUR");
    transit_print_kv("Previous credit", "%s", buf);
    return PM3_SUCCESS;
}

int mizip_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing MiZIP decode");

    uint8_t dump[MIZIP_MINI_LEN] = {0};
    transit_mfc_set_key(dump, sizeof(dump), 0, true, MIZIP_S0_KEY_B);
    dump[(8 * 16) + 1] = 0x2C;      // 3.00
    dump[(8 * 16) + 2] = 0x01;
    dump[(9 * 16) + 1] = 0xF4;      // 5.00
    dump[(9 * 16) + 2] = 0x01;

    uint16_t cur = 0, prev = 0;
    bool ok = transit_check("detected", is_valid_mizip_card(dump, sizeof(dump)), 1);
    mizip_credit(dump, &cur, &prev);
    ok &= transit_check("credit", cur, 300);
    ok &= transit_check("previous", prev, 500);
    dump[MIZIP_POINTER_BLOCK * 16] = 0x55;
    mizip_credit(dump, &cur, &prev);
    ok &= transit_check("credit swapped", cur, 500);
    ok &= transit_check("previous swapped", prev, 300);

    transit_mfc_set_key(dump, sizeof(dump), 0, true, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_mizip_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("MiZIP", ok);
}
