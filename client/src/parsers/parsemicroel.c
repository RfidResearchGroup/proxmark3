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
#include "generator.h"          // mfc_algo_microel_one
#include "parsetransitmfc.h"

#define MICROEL_KEY_SECTOR      1

// key A or B of sectors 0 and 1, from the byte sum of a 4 byte UID
static uint64_t microel_key(const uint8_t *uid, uint8_t keytype) {
    uint64_t key = 0;
    mfc_algo_microel_one(uid, MICROEL_KEY_SECTOR, keytype, &key);
    return key;
}

bool is_valid_microel_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024 || transit_mfc_uid_len(dump, dumplen) != 4) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, MICROEL_KEY_SECTOR, false) == microel_key(dump, 0);
}

transit_id_t microel_identify(const transit_mfc_info_t *info) {
    if (info->uid == NULL || info->uidlen != 4) {
        return TRANSIT_ID_NONE;
    }
    uint64_t key = microel_key(info->uid, 0);
    for (uint8_t s = 0; s <= MICROEL_KEY_SECTOR; s++) {
        if (info->found[s][TRANSIT_MFC_KEY_A] && info->key[s][TRANSIT_MFC_KEY_A] == key) {
            return TRANSIT_ID_MATCH;
        }
    }
    return TRANSIT_ID_NONE;
}

static uint16_t microel_credit(const uint8_t *block) {
    return (uint16_t)((block[6] << 8) | block[5]);
}

int microel_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_microel_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[24];
    transit_print_header("Microel");
    transit_print_kv("UID", _YELLOW_("%s"), sprint_hex_inrow(dump, 4));
    transit_money_str(buf, sizeof(buf), microel_credit(dump + (4 * 16)), 2, "EUR");
    transit_print_kv("Credit", _GREEN_("%s"), buf);
    transit_money_str(buf, sizeof(buf), microel_credit(dump + (5 * 16)), 2, "EUR");
    transit_print_kv("Previous credit", "%s", buf);
    transit_print_kv("Key A", "%012" PRIX64, microel_key(dump, 0));
    transit_print_kv("Key B", "%012" PRIX64, microel_key(dump, 1));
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

    bool ok = transit_check("key A", microel_key(dump, 0), 0xEB784D9FC113);
    ok &= transit_check("key B", microel_key(dump, 1), 0x1487B2603EEC);
    ok &= transit_check("detected", is_valid_microel_card(dump, sizeof(dump)), 1);
    ok &= transit_check("credit", microel_credit(dump + (4 * 16)), 1000);

    // as hf mf info sees it, sector 0 key A found
    transit_mfc_info_t info;
    memset(&info, 0, sizeof(info));
    info.uid = dump;
    info.uidlen = 4;
    info.found[0][TRANSIT_MFC_KEY_A] = true;
    info.key[0][TRANSIT_MFC_KEY_A] = 0xEB784D9FC113;
    transit_idents_t ids;
    transit_mfc_identify(&info, &ids);
    ok &= transit_check_ident("identify", &ids, "Microel", TRANSIT_ID_MATCH);
    info.key[0][TRANSIT_MFC_KEY_A] = 0xFFFFFFFFFFFF;
    transit_mfc_identify(&info, &ids);
    ok &= transit_check_ident("other key", &ids, "Microel", TRANSIT_ID_NONE);

    dump[4] = 0x00;
    ok &= transit_check("7 byte UID rejected", is_valid_microel_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Microel", ok);
}
