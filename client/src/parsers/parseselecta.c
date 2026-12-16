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
// Selecta France (vending) parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parseselecta.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

// first MAD entry
#define SELECTA_MAD_AID         0x0938

static bool selecta_mad_match(const uint8_t *blk) {
    return ((blk[2] << 8) | blk[3]) == SELECTA_MAD_AID;
}

bool is_valid_selecta_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 1, 2) != NULL && selecta_mad_match(b1);
}

// one MAD entry only
transit_id_t selecta_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && selecta_mad_match(info->block1)) ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_NONE;
}

int selecta_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_selecta_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }
    char buf[32];
    transit_print_header("Selecta France");
    transit_print_kv("Card number", _YELLOW_("%u"), (uint32_t)transit_bits_be(transit_mfc_block(dump, dumplen, 1, 0) + 13, 3, 0, 24));
    transit_money_str(buf, sizeof(buf), (int64_t)transit_bits_be(transit_mfc_block(dump, dumplen, 1, 2), 3, 0, 24), 2, "EUR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    return PM3_SUCCESS;
}

int selecta_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Selecta France decode");

    static uint8_t dump[2 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    dump[TRANSIT_MFC_BLOCK_SIZE + 2] = 0x09;
    dump[TRANSIT_MFC_BLOCK_SIZE + 3] = 0x38;
    // card 654321, 4.20 EUR
    transit_set_bits_be(dump + (4 * TRANSIT_MFC_BLOCK_SIZE) + 13, 3, 0, 24, 654321);
    transit_set_bits_be(dump + (6 * TRANSIT_MFC_BLOCK_SIZE), 3, 0, 24, 420);

    bool ok = true;
    ok &= transit_check("detect", is_valid_selecta_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Selecta France", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("card number", transit_bits_be(dump + (4 * TRANSIT_MFC_BLOCK_SIZE) + 13, 3, 0, 24), 654321);
    dump[TRANSIT_MFC_BLOCK_SIZE + 3] = 0x39;
    ok &= transit_check("other MAD rejected", is_valid_selecta_card(dump, sizeof(dump)), false);
    dump[TRANSIT_MFC_BLOCK_SIZE + 3] = 0x38;

    if (ok) {
        ok &= (selecta_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Selecta France", ok);
}
