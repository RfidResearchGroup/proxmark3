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
// SEGA Aime card parser for MIFARE Classic dumps
//
// Layout and key from the Flipper Zero aime plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parseaime.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define AIME_KEY_A              0x574343467632

static const transit_mfc_key_t aime_keys[] = {
    {0, TRANSIT_MFC_KEY_A, AIME_KEY_A},
};

const transit_mfc_keyset_t aime_keyset = { aime_keys, ARRAYLEN(aime_keys), false };

// access code, block 2 bytes 6..15 as 20 decimal digits in groups of four
static bool aime_access_code(const uint8_t *b2, char *out, size_t outlen) {
    size_t n = 0;
    for (uint8_t i = 0; i < 10; i++) {
        if ((b2[6 + i] >> 4) > 9 || (b2[6 + i] & 0x0F) > 9) {
            return false;
        }
        n += snprintf(out + n, outlen - n, "%02X%s", b2[6 + i], ((i & 1) && i < 9) ? " " : "");
        if (n >= outlen) {
            return false;
        }
    }
    return true;
}

bool is_valid_aime_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    if (b1 == NULL || transit_mfc_keyset_match_dump(&aime_keyset, dump, dumplen) == false) {
        return false;
    }

    char code[32];
    return (memcmp(b1, "SBSD", 4) == 0) && aime_access_code(b1 + 16, code, sizeof(code));
}

int aime_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_aime_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    char code[32];
    aime_access_code(b1 + 16, code, sizeof(code));
    transit_print_header("Aime");
    transit_print_kv("UID", "%s", sprint_hex_inrow(dump, transit_mfc_uid_len(dump, dumplen)));
    transit_print_kv("Access code", _YELLOW_("%s"), code);
    transit_print_kv("Checksum", "%s", sprint_hex_inrow(b1 + 13, 3));
    return PM3_SUCCESS;
}

int aime_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Aime decode");

    uint8_t dump[1024] = {0};
    const uint8_t b0[] = {0x11, 0x22, 0x33, 0x44, 0x44};
    const uint8_t b1[] = {'S', 'B', 'S', 'D', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAB, 0xCD, 0xEF};
    const uint8_t b2[] = {0, 0, 0, 0, 0, 0, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89};
    memcpy(dump, b0, sizeof(b0));
    memcpy(dump + 16, b1, sizeof(b1));
    memcpy(dump + 32, b2, sizeof(b2));
    transit_mfc_set_key(dump, sizeof(dump), 0, false, AIME_KEY_A);

    char code[32] = {0};
    bool ok = transit_check("detected", is_valid_aime_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Aime", TRANSIT_ID_MATCH);
    aime_access_code(dump + 32, code, sizeof(code));
    ok &= transit_check_str("access code", code, "0123 4567 8901 2345 6789");

    dump[32 + 15] = 0x8A;
    ok &= transit_check("non decimal code rejected", is_valid_aime_card(dump, sizeof(dump)), 0);
    dump[32 + 15] = 0x89;
    dump[16] = 'X';
    ok &= transit_check("no SBSD rejected", is_valid_aime_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Aime", ok);
}
