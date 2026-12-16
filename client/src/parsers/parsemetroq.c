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
// Metro Q (Houston, USA) parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parsemetroq.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define METROQ_MAD_AID          0x5420
#define METROQ_FARE_CARD        501
#define METROQ_DAY_PASS         401

// MAD entries of sector 0, block 2 entry 6 excepted
static bool metroq_mad_match(const uint8_t *blk, uint8_t first, int8_t skip) {
    for (uint8_t j = first; j < 8; j++) {
        if (j != skip && ((blk[j * 2] << 8) | blk[(j * 2) + 1]) != METROQ_MAD_AID) {
            return false;
        }
    }
    return true;
}

// 8 bit year from 2000, 4 bit month, 5 bit day
static void metroq_date_str(char *out, size_t outlen, const uint8_t *b, uint8_t off) {
    if (transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, off, 17) == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%04u-%02u-%02u", (unsigned)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, off, 8) + 2000,
             (unsigned)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, off + 8, 4), (unsigned)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, off + 12, 5));
}

// the block with the higher sequence at bit 93
static const uint8_t *metroq_balance_block(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b0 = transit_mfc_block(dump, dumplen, 8, 0);
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 8, 1);
    return (transit_bits_be(b0, TRANSIT_MFC_BLOCK_SIZE, 93, 8) > transit_bits_be(b1, TRANSIT_MFC_BLOCK_SIZE, 93, 8)) ? b0 : b1;
}

bool is_valid_metroq_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, 0, 2);
    return b1 != NULL && b2 != NULL && transit_mfc_block(dump, dumplen, 8, 1) != NULL &&
           metroq_mad_match(b1, 1, -1) && metroq_mad_match(b2, 0, 6);
}

transit_id_t metroq_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && metroq_mad_match(info->block1, 1, -1)) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int metroq_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_metroq_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *bal = metroq_balance_block(dump, dumplen);
    const uint8_t *s1 = transit_mfc_block(dump, dumplen, 1, 0);
    uint16_t product = (uint16_t)transit_bits_be(bal, TRANSIT_MFC_BLOCK_SIZE, 8, 12);
    const char *pname = (product == METROQ_FARE_CARD) ? "Fare card" : (product == METROQ_DAY_PASS) ? "Day pass" : "unknown";

    char buf[32];
    transit_print_header("Metro Q");
    transit_print_kv("Card number", _YELLOW_("%08u"), (uint32_t)transit_bits_be(transit_mfc_block(dump, dumplen, 1, 2), 4, 0, 32));
    transit_print_kv("Product", "%s ( %u )", pname, product);
    transit_money_str(buf, sizeof(buf), (int64_t)transit_bits_be(bal, TRANSIT_MFC_BLOCK_SIZE, 77, 16), 2, "USD");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    metroq_date_str(buf, sizeof(buf), s1, 0);
    transit_print_kv("Expires", "%s", buf);
    metroq_date_str(buf, sizeof(buf), s1, 24);
    transit_print_kv("Date 1", "%s", buf);
    return PM3_SUCCESS;
}

int metroq_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Metro Q decode");

    static uint8_t dump[16 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    uint8_t *b1 = dump + TRANSIT_MFC_BLOCK_SIZE;
    uint8_t *b2 = b1 + TRANSIT_MFC_BLOCK_SIZE;
    for (uint8_t j = 0; j < 8; j++) {
        if (j > 0) {
            b1[j * 2] = 0x54;
            b1[(j * 2) + 1] = 0x20;
        }
        if (j != 6) {
            b2[j * 2] = 0x54;
            b2[(j * 2) + 1] = 0x20;
        }
    }

    // sector 1: expires 2025-12-31, card 12345678
    uint8_t *s1 = dump + (4 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s1, TRANSIT_MFC_BLOCK_SIZE, 0, 8, 25);
    transit_set_bits_be(s1, TRANSIT_MFC_BLOCK_SIZE, 8, 4, 12);
    transit_set_bits_be(s1, TRANSIT_MFC_BLOCK_SIZE, 12, 5, 31);
    transit_set_bits_be(s1 + (2 * TRANSIT_MFC_BLOCK_SIZE), 4, 0, 32, 12345678);

    // sector 8: block 0 newer, fare card, 7.25 USD; block 1 older 1.00
    uint8_t *s8 = dump + (32 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(s8, TRANSIT_MFC_BLOCK_SIZE, 8, 12, METROQ_FARE_CARD);
    transit_set_bits_be(s8, TRANSIT_MFC_BLOCK_SIZE, 77, 16, 725);
    transit_set_bits_be(s8, TRANSIT_MFC_BLOCK_SIZE, 93, 8, 9);
    transit_set_bits_be(s8 + TRANSIT_MFC_BLOCK_SIZE, TRANSIT_MFC_BLOCK_SIZE, 77, 16, 100);
    transit_set_bits_be(s8 + TRANSIT_MFC_BLOCK_SIZE, TRANSIT_MFC_BLOCK_SIZE, 93, 8, 8);

    bool ok = true;
    ok &= transit_check("detect", is_valid_metroq_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Metro Q", TRANSIT_ID_MATCH);
    ok &= transit_check("newer block", metroq_balance_block(dump, sizeof(dump)) == s8, true);
    ok &= transit_check("balance", transit_bits_be(s8, TRANSIT_MFC_BLOCK_SIZE, 77, 16), 725);
    char buf[32];
    metroq_date_str(buf, sizeof(buf), s1, 0);
    ok &= transit_check_str("expiry", buf, "2025-12-31");
    b2[11] = 0x21;
    ok &= transit_check("other MAD rejected", is_valid_metroq_card(dump, sizeof(dump)), false);
    b2[11] = 0x20;

    if (ok) {
        ok &= (metroq_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Metro Q", ok);
}
