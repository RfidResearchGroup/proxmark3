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
// WashCity (MarkItaly) car wash card parser for MIFARE Classic dumps
//
// Layout and key from the Flipper Zero washcity plugin by Filipe Polido (GPLv3).
//-----------------------------------------------------------------------------

#include "parsewashcity.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define WASHCITY_SECTOR         1
#define WASHCITY_KEY_A          0xC78A3D0E1BCD

static const transit_mfc_key_t washcity_keys[] = {
    {WASHCITY_SECTOR, TRANSIT_MFC_KEY_A, WASHCITY_KEY_A},
};

const transit_mfc_keyset_t washcity_keyset = { washcity_keys, ARRAYLEN(washcity_keys), false };

bool is_valid_washcity_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, WASHCITY_SECTOR, 3) == NULL) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&washcity_keyset, dump, dumplen);
}

// sector 1 block 0, big endian cents
static uint16_t washcity_balance(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b = transit_mfc_block(dump, dumplen, WASHCITY_SECTOR, 0);
    return (uint16_t)((b[2] << 8) | b[3]);
}

int washcity_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_washcity_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[24];
    transit_money_str(buf, sizeof(buf), washcity_balance(dump, dumplen), 2, "EUR");
    transit_print_header("WashCity");
    transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(dump, transit_mfc_uid_len(dump, dumplen)));
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    return PM3_SUCCESS;
}

int washcity_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing WashCity decode");

    uint8_t dump[1024] = {0};
    const uint8_t b0[] = {0x11, 0x22, 0x33, 0x44, 0x44};
    memcpy(dump, b0, sizeof(b0));
    transit_mfc_set_key(dump, sizeof(dump), WASHCITY_SECTOR, false, WASHCITY_KEY_A);
    dump[(4 * 16) + 2] = 0x04;      // 12.34
    dump[(4 * 16) + 3] = 0xD2;

    bool ok = transit_check("detected", is_valid_washcity_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "WashCity", TRANSIT_ID_MATCH);
    ok &= transit_check("balance", washcity_balance(dump, sizeof(dump)), 1234);
    ok &= transit_check_str("card number", sprint_hex_inrow(dump, transit_mfc_uid_len(dump, sizeof(dump))), "11223344");

    transit_mfc_set_key(dump, sizeof(dump), WASHCITY_SECTOR, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_washcity_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "WashCity", TRANSIT_ID_NONE);
    return transit_selftest_result("WashCity", ok);
}
