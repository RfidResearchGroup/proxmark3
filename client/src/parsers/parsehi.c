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
// HI! card parser for MIFARE Classic dumps
//
// Keys from the Flipper Zero hi plugin (GPLv3). Sectors 1..4 use per card
// keys derived from the UID, mfc_algo_hi_one in generator.c.
//-----------------------------------------------------------------------------

#include "parsehi.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "generator.h"          // mfc_algo_hi_one
#include "parsetransitmfc.h"

#define HI_S0_KEY_B             0x30871CF60CF1
#define HI_UID_LEN              7
#define HI_KDF_SECTORS          4

// sector 5 key A first, sector 0 key A is the common MAD key
static const transit_mfc_key_t hi_keys[] = {
    {5, TRANSIT_MFC_KEY_A, 0x42FFE4C76209},
    {0, TRANSIT_MFC_KEY_B, HI_S0_KEY_B},
};

const transit_mfc_keyset_t hi_keyset = { hi_keys, ARRAYLEN(hi_keys), false };

// 1K with the sector 0 key B
bool is_valid_hi_card(const uint8_t *dump, size_t dumplen) {
    return (dumplen == 1024) && transit_mfc_key(dump, dumplen, 0, true) == HI_S0_KEY_B;
}

// sector 1..4 keys in the dump are the ones derived from the UID
static bool hi_kdf_match(const uint8_t *dump, size_t dumplen) {
    for (uint8_t sector = 1; sector <= HI_KDF_SECTORS; sector++) {
        uint64_t a = 0, b = 0;
        mfc_algo_hi_one(dump, sector, 0, &a);
        mfc_algo_hi_one(dump, sector, 1, &b);
        if (transit_mfc_key(dump, dumplen, sector, false) != a || transit_mfc_key(dump, dumplen, sector, true) != b) {
            return false;
        }
    }
    return true;
}

int hi_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_hi_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("HI! card");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, HI_UID_LEN));
    transit_print_kv("UID keys", "%s", hi_kdf_match(dump, dumplen) ? _GREEN_("match") : _RED_("differ"));

    for (uint8_t sector = 1; sector <= HI_KDF_SECTORS; sector++) {
        uint64_t a = 0, b = 0;
        mfc_algo_hi_one(dump, sector, 0, &a);
        mfc_algo_hi_one(dump, sector, 1, &b);
        char label[24];
        snprintf(label, sizeof(label), "Sector %u key A", sector);
        transit_print_kv(label, "%012" PRIX64, a);
        snprintf(label, sizeof(label), "Sector %u key B", sector);
        transit_print_kv(label, "%012" PRIX64, b);
    }
    return PM3_SUCCESS;
}

int hi_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing HI! card decode");

    uint8_t dump[1024] = {0};
    const uint8_t uid[] = { 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    memcpy(dump, uid, sizeof(uid));
    transit_mfc_set_key(dump, sizeof(dump), 0, true, HI_S0_KEY_B);
    transit_mfc_set_key(dump, sizeof(dump), 5, false, 0x42FFE4C76209);
    for (uint8_t sector = 1; sector <= HI_KDF_SECTORS; sector++) {
        uint64_t key = 0;
        mfc_algo_hi_one(dump, sector, 0, &key);
        transit_mfc_set_key(dump, sizeof(dump), sector, false, key);
        mfc_algo_hi_one(dump, sector, 1, &key);
        transit_mfc_set_key(dump, sizeof(dump), sector, true, key);
    }

    bool ok = transit_check("detected", is_valid_hi_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "HI! card", TRANSIT_ID_MATCH);
    ok &= transit_check_str("uid", sprint_hex_inrow(dump, HI_UID_LEN), "04112233445566");
    ok &= transit_check("sector 1 key A", transit_mfc_key(dump, sizeof(dump), 1, false), 0xB2F78C41952F);
    ok &= transit_check("UID keys match", hi_kdf_match(dump, sizeof(dump)), 1);
    ok &= transit_check("parse", hi_parser_parse(dump, sizeof(dump)), PM3_SUCCESS);

    transit_mfc_set_key(dump, sizeof(dump), 4, true, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong sector 4 key B", hi_kdf_match(dump, sizeof(dump)), 0);

    transit_mfc_set_key(dump, sizeof(dump), 0, true, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_hi_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "HI! card", TRANSIT_ID_NONE);
    return transit_selftest_result("HI! card", ok);
}
