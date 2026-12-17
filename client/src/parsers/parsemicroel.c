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
// Microel vending card parser for MIFARE Classic dumps
//
// Layout and UID key derivation from the Flipper Zero microel plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parsemicroel.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define MICROEL_KEY_SECTOR      1

// key A of every sector, from the byte sum of a 4 byte UID
static uint64_t microel_key_a(const uint8_t *uid) {
    static const uint8_t xor_key[] = {0x01, 0x92, 0xA7, 0x75, 0x2B, 0xF9};
    uint8_t sum = (uint8_t)(uid[0] + uid[1] + uid[2] + uid[3]);
    if (sum & 1) {
        sum += 2;
    }

    uint8_t first = (uint8_t)((sum ^ xor_key[0]) >> 4);
    uint8_t mask = 0;
    if (first == 0x2 || first == 0x3 || first == 0xA || first == 0xB) {
        mask = 0x40;
    } else if (first == 0x6 || first == 0x7 || first == 0xE || first == 0xF) {
        mask = 0xC0;
    }

    uint64_t key = 0;
    for (uint8_t i = 0; i < sizeof(xor_key); i++) {
        key = (key << 8) | (uint8_t)(sum ^ xor_key[i] ^ mask);
    }
    return key;
}

bool is_valid_microel_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024 || transit_mfc_uid_len(dump, dumplen) != 4) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, MICROEL_KEY_SECTOR, false) == microel_key_a(dump);
}

static uint16_t microel_credit(const uint8_t *block) {
    return (uint16_t)((block[6] << 8) | block[5]);
}

int microel_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_microel_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[24];
    uint64_t key_a = microel_key_a(dump);
    transit_print_header("Microel");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));
    transit_money_str(buf, sizeof(buf), microel_credit(dump + (4 * 16)), 2, "EUR");
    transit_print_kv("Credit", _GREEN_("%s"), buf);
    transit_money_str(buf, sizeof(buf), microel_credit(dump + (5 * 16)), 2, "EUR");
    transit_print_kv("Previous credit", "%s", buf);
    transit_print_kv("Key A", "%012" PRIX64, key_a);
    transit_print_kv("Key B", "%012" PRIX64, (uint64_t)(key_a ^ 0xFFFFFFFFFFFFULL));
    return PM3_SUCCESS;
}

int microel_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Microel decode");

    uint8_t dump[1024] = {0};
    // UID 11 22 33 44, BCC 44; sum 0xAA, first nibble of 0xAB is A, so xor 0x40
    const uint8_t b0[] = {0x11, 0x22, 0x33, 0x44, 0x44};
    memcpy(dump, b0, sizeof(b0));
    transit_mfc_set_key(dump, sizeof(dump), MICROEL_KEY_SECTOR, false, 0xEB784D9FC113);
    dump[(4 * 16) + 5] = 0xE8;      // 10.00
    dump[(4 * 16) + 6] = 0x03;

    bool ok = transit_check("key A", microel_key_a(dump), 0xEB784D9FC113);
    ok &= transit_check("detected", is_valid_microel_card(dump, sizeof(dump)), 1);
    ok &= transit_check("credit", microel_credit(dump + (4 * 16)), 1000);

    dump[4] = 0x00;
    ok &= transit_check("7 byte UID rejected", is_valid_microel_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Microel", ok);
}
