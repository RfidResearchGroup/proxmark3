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
// TREA / Washtec car wash card parser for MIFARE Classic dumps
//
// Layout and key derivation from the RogueMaster Flipper Zero trea plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parsetrea.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define TREA_KEY_SECTOR         6
#define TREA_CREDIT_BLOCK       24

// key A from a 4 byte UID and the operator (vendor) byte, which is key A's first byte
static uint64_t trea_key_a(const uint8_t *uid, uint8_t vendor) {
    uint8_t k[6];
    uint8_t base = (uint8_t)((0xFF ^ vendor) + 0x09);
    k[0] = vendor;
    k[1] = (uint8_t)(vendor + 0x02);
    for (uint8_t i = 0; i < 4; i++) {
        k[2 + i] = (uint8_t)(uid[i] - base + (i * 2));
    }

    uint64_t key = 0;
    for (uint8_t i = 0; i < 6; i++) {
        key = (key << 8) | k[i];
    }
    return key;
}

// key B is key A rotated left by two bytes
static uint64_t trea_key_b(uint64_t key_a) {
    return ((key_a << 16) | (key_a >> 32)) & 0xFFFFFFFFFFFFULL;
}

bool is_valid_trea_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024 || transit_mfc_uid_len(dump, dumplen) != 4) {
        return false;
    }
    uint64_t key = transit_mfc_key(dump, dumplen, TREA_KEY_SECTOR, false);
    return key == trea_key_a(dump, (uint8_t)(key >> 40));
}

int trea_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_trea_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b = dump + (TREA_CREDIT_BLOCK * 16);
    uint64_t key_a = transit_mfc_key(dump, dumplen, TREA_KEY_SECTOR, false);
    transit_print_header("TREA / Washtec");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));
    transit_print_kv("Credit", _GREEN_("%u.00"), (unsigned)((b[0] << 8) | b[1]));
    transit_print_kv("Vendor", "0x%02X", (uint8_t)(key_a >> 40));
    if (b[7] == 0x04) {
        transit_print_kv("Service", "car wash ( 0x04 )");
    } else {
        transit_print_kv("Service", "generic ( 0x%02X )", b[7]);
    }
    transit_print_kv("Key A", "%012" PRIX64, key_a);
    transit_print_kv("Key B", "%012" PRIX64, trea_key_b(key_a));
    return PM3_SUCCESS;
}

int trea_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing TREA decode");

    uint8_t dump[1024] = {0};
    const uint8_t b0[] = {0x11, 0x22, 0x33, 0x44, 0x44};
    memcpy(dump, b0, sizeof(b0));
    transit_mfc_set_key(dump, sizeof(dump), TREA_KEY_SECTOR, false, 0x1012192C3F52);
    dump[TREA_CREDIT_BLOCK * 16] = 0x00;
    dump[(TREA_CREDIT_BLOCK * 16) + 1] = 0x0F;

    bool ok = transit_check("key A", trea_key_a(dump, 0x10), 0x1012192C3F52);
    ok &= transit_check("key B", trea_key_b(0x1012192C3F52), 0x192C3F521012);
    ok &= transit_check("detected", is_valid_trea_card(dump, sizeof(dump)), 1);

    transit_mfc_set_key(dump, sizeof(dump), TREA_KEY_SECTOR, false, 0x1012192C3F53);
    ok &= transit_check("wrong key rejected", is_valid_trea_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("TREA", ok);
}
