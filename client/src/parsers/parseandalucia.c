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
// Consorcio de Transportes de Andalucia parser for MIFARE Classic dumps
//
// Layout and key from the RogueMaster Flipper Zero andalucia plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parseandalucia.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemLeToUint4byte
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define ANDALUCIA_SECTOR        9
#define ANDALUCIA_KEY           0x99100225D83B

static const transit_mfc_key_t andalucia_keys[] = {
    {ANDALUCIA_SECTOR, TRANSIT_MFC_KEY_A, ANDALUCIA_KEY},
};

const transit_mfc_keyset_t andalucia_keyset = { andalucia_keys, ARRAYLEN(andalucia_keys), false };

// 1K only
bool is_valid_andalucia_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024 || transit_mfc_block(dump, dumplen, ANDALUCIA_SECTOR, 1) == NULL) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&andalucia_keyset, dump, dumplen);
}

// sector 9 block 1, little endian, in half cents
static int64_t andalucia_balance(const uint8_t *dump, size_t dumplen) {
    return MemLeToUint4byte(transit_mfc_block(dump, dumplen, ANDALUCIA_SECTOR, 1)) / 2;
}

int andalucia_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_andalucia_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[24];
    transit_money_str(buf, sizeof(buf), andalucia_balance(dump, dumplen), 2, "EUR");
    transit_print_header("Andalucia");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    return PM3_SUCCESS;
}

int andalucia_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Andalucia decode");

    uint8_t dump[1024] = {0};
    transit_mfc_set_key(dump, sizeof(dump), ANDALUCIA_SECTOR, false, ANDALUCIA_KEY);
    // 38 18 00 00 is 6200, 31.00 EUR
    const uint8_t value[] = { 0x38, 0x18, 0x00, 0x00 };
    memcpy(dump + (37 * 16), value, sizeof(value));

    char buf[24];
    bool ok = transit_check("detected", is_valid_andalucia_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Andalucia", TRANSIT_ID_MATCH);
    transit_money_str(buf, sizeof(buf), andalucia_balance(dump, sizeof(dump)), 2, "EUR");
    ok &= transit_check_str("balance", buf, "31.00 EUR");
    ok &= transit_check("4K rejected", is_valid_andalucia_card(dump, 512), 0);

    transit_mfc_set_key(dump, sizeof(dump), ANDALUCIA_SECTOR, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_andalucia_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "Andalucia", TRANSIT_ID_NONE);
    return transit_selftest_result("Andalucia", ok);
}
