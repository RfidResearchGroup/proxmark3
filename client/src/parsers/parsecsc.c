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
// CSC Service Works laundry card parser for MIFARE Classic dumps
//
// Layout from the Flipper Zero csc plugin by @zinongli (GPLv3).
//-----------------------------------------------------------------------------

#include "parsecsc.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemLeToUint2byte, MemLeToUint4byte
#include "ui.h"                 // PrintAndLogEx

#define CSC_REFILL_BLOCK        2
#define CSC_BALANCE_BLOCK       4
#define CSC_BALANCE_COPY_BLOCK  8
#define CSC_LIVES_BLOCK         9
#define CSC_SIGN_BLOCK          13

static const uint8_t *csc_block(const uint8_t *dump, uint8_t blk) {
    return dump + (blk * 16);
}

// a new card has no refill signature and one refill, and skips the checksum
static bool csc_is_new(const uint8_t *dump) {
    return transit_is_zero(csc_block(dump, CSC_SIGN_BLOCK), 8) && MemLeToUint2byte(csc_block(dump, CSC_REFILL_BLOCK) + 5) == 1;
}

static bool csc_checksum_ok(const uint8_t *dump) {
    uint8_t x = 0;
    for (uint8_t i = 0; i < 16; i++) {
        x ^= csc_block(dump, CSC_REFILL_BLOCK)[i];
    }
    return x == 0;
}

// no keys to go by; an all zero refill block is not a CSC card
bool is_valid_csc_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024) {
        return false;
    }
    uint32_t bal = MemLeToUint4byte(csc_block(dump, CSC_BALANCE_BLOCK));
    if (bal == 0 || bal != MemLeToUint4byte(csc_block(dump, CSC_BALANCE_COPY_BLOCK))) {
        return false;
    }
    if (MemLeToUint2byte(csc_block(dump, CSC_REFILL_BLOCK) + 5) == 0) {
        return false;
    }
    return csc_is_new(dump) || csc_checksum_ok(dump);
}

int csc_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_csc_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[24];
    const uint8_t *refill = csc_block(dump, CSC_REFILL_BLOCK);
    transit_print_header("CSC Service Works");
    transit_print_kv("UID", _YELLOW_("%u"), MemLeToUint4byte(dump));
    if (csc_is_new(dump)) {
        transit_print_kv("State", "new card");
        transit_money_str(buf, sizeof(buf), MemLeToUint2byte(refill + 9), 2, "USD");
        transit_print_kv("Card value", _GREEN_("%s"), buf);
    } else {
        transit_money_str(buf, sizeof(buf), MemLeToUint2byte(csc_block(dump, CSC_BALANCE_BLOCK)), 2, "USD");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
        transit_money_str(buf, sizeof(buf), MemLeToUint2byte(refill + 9), 2, "USD");
        transit_print_kv("Last top-up", "%s", buf);
        transit_print_kv("Top-ups", "%u", MemLeToUint2byte(refill + 5));
    }
    transit_print_kv("Uses left", "%u", MemLeToUint2byte(csc_block(dump, CSC_LIVES_BLOCK)));
    return PM3_SUCCESS;
}

int csc_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing CSC Service Works decode");

    uint8_t dump[1024] = {0};
    uint8_t *refill = dump + (CSC_REFILL_BLOCK * 16);
    refill[5] = 3;                  // top-ups
    refill[9] = 0xD0;               // 20.00
    refill[10] = 0x07;
    refill[15] = 3 ^ 0xD0 ^ 0x07;   // checksum
    const uint8_t bal[] = {0x5E, 0x01, 0x03, 0x00};     // 3.50
    memcpy(dump + (CSC_BALANCE_BLOCK * 16), bal, sizeof(bal));
    memcpy(dump + (CSC_BALANCE_COPY_BLOCK * 16), bal, sizeof(bal));
    dump[CSC_SIGN_BLOCK * 16] = 0x42;

    bool ok = transit_check("detected", is_valid_csc_card(dump, sizeof(dump)), 1);
    ok &= transit_check("not new", csc_is_new(dump), 0);
    ok &= transit_check("balance", MemLeToUint2byte(dump + (CSC_BALANCE_BLOCK * 16)), 350);

    refill[15] ^= 1;
    ok &= transit_check("bad checksum rejected", is_valid_csc_card(dump, sizeof(dump)), 0);
    refill[15] ^= 1;
    dump[CSC_BALANCE_COPY_BLOCK * 16] = 0;
    ok &= transit_check("copy mismatch rejected", is_valid_csc_card(dump, sizeof(dump)), 0);

    uint8_t blank[1024] = {0};
    ok &= transit_check("blank card rejected", is_valid_csc_card(blank, sizeof(blank)), 0);
    return transit_selftest_result("CSC Service Works", ok);
}
