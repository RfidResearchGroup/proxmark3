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
// Bangkok MRT stored value parser for MIFARE Classic dumps
//
// Not from a public spec, seen in a vendor app. Not confirmed on a real card.
//-----------------------------------------------------------------------------

#include "parsebangkokmrt.h"

#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemLeToUint4byte
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define BANGKOKMRT_S2_KEY_A     0x97F5DA640B18

static const transit_mfc_key_t bangkokmrt_keys[] = {
    {2, TRANSIT_MFC_KEY_A, BANGKOKMRT_S2_KEY_A},
};

const transit_mfc_keyset_t bangkokmrt_keyset = { bangkokmrt_keys, ARRAYLEN(bangkokmrt_keys), false };

bool is_valid_bangkokmrt_card(const uint8_t *dump, size_t dumplen) {
    return transit_mfc_keyset_match_dump(&bangkokmrt_keyset, dump, dumplen);
}

// Block 8 is a value block, false when it is not intact
static bool bangkokmrt_balance(const uint8_t *dump, size_t dumplen, int32_t *value) {
    const uint8_t *b = transit_mfc_block(dump, dumplen, 2, 0);
    if (b == NULL) {
        return false;
    }
    uint32_t v = MemLeToUint4byte(b);
    if (v != ~MemLeToUint4byte(b + 4) || v != MemLeToUint4byte(b + 8)) {
        return false;
    }
    *value = (int32_t)v;
    return true;
}

int bangkokmrt_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_bangkokmrt_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Bangkok MRT");
    int32_t value = 0;
    if (bangkokmrt_balance(dump, dumplen, &value)) {
        char s[32];
        transit_money_str(s, sizeof(s), value, 1, "THB");
        transit_print_kv("Balance", _GREEN_("%s"), s);
    } else {
        transit_print_kv("Balance", TRANSIT_NA);
    }
    return PM3_SUCCESS;
}

// Synthetic dump, not from a real card
int bangkokmrt_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Bangkok MRT decode");

    uint8_t dump[1024] = {0};
    bool ok = transit_check("blank not detected", is_valid_bangkokmrt_card(dump, sizeof(dump)), 0);

    transit_mfc_set_key(dump, sizeof(dump), 2, false, BANGKOKMRT_S2_KEY_A);
    static const uint8_t block[16] = {0xE1, 0x04, 0x00, 0x00, 0x1E, 0xFB, 0xFF, 0xFF, 0xE1, 0x04, 0x00, 0x00, 0x08, 0xF7, 0x08, 0xF7};
    memcpy(dump + (8 * 16), block, sizeof(block));

    ok &= transit_check("detected", is_valid_bangkokmrt_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Bangkok MRT", TRANSIT_ID_MATCH);

    int32_t value = 0;
    ok &= transit_check("value block", bangkokmrt_balance(dump, sizeof(dump), &value), 1);
    char s[32];
    transit_money_str(s, sizeof(s), value, 1, "THB");
    ok &= transit_check_str("balance", s, "124.9 THB");
    ok &= transit_check("parse", bangkokmrt_parser_parse(dump, sizeof(dump)), PM3_SUCCESS);

    dump[8 * 16] ^= 1;
    ok &= transit_check("broken value block", bangkokmrt_balance(dump, sizeof(dump), &value), 0);
    ok &= transit_check("short dump", is_valid_bangkokmrt_card(dump, 64), 0);
    return transit_selftest_result("Bangkok MRT", ok);
}
