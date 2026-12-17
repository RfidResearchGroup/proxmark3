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
// Bandai Namco Banapass parser for MIFARE Classic dumps
//
// Layout and keys from the Flipper Zero banapass plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parsebanapass.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "cmdhfmf.h"            // mfc_value
#include "parsetransitmfc.h"

#define BANAPASS_KEY_A          0x6090D00632F5
#define BANAPASS_KEY_B_VALUE    0x019761AA8082  // block 2 is a value block
#define BANAPASS_KEY_B_CODE     0x574343467632  // block 2 holds the access code

static const transit_mfc_key_t banapass_keys[] = {
    {0, TRANSIT_MFC_KEY_A, BANAPASS_KEY_A},
};

const transit_mfc_keyset_t banapass_keyset = { banapass_keys, ARRAYLEN(banapass_keys), false };

bool is_valid_banapass_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    if (b1 == NULL || transit_mfc_keyset_match_dump(&banapass_keyset, dump, dumplen) == false) {
        return false;
    }
    return memcmp(b1 + 2, "NBGIC", 5) == 0;
}

// block 2 bytes 6..15 in groups of four, false when not all decimal
static bool banapass_access_code(const uint8_t *b2, char *out, size_t outlen) {
    bool bcd = true;
    size_t n = 0;
    for (uint8_t i = 0; i < 10 && n < outlen; i++) {
        if ((b2[6 + i] >> 4) > 9 || (b2[6 + i] & 0x0F) > 9) {
            bcd = false;
        }
        n += snprintf(out + n, outlen - n, "%02X%s", b2[6 + i], ((i & 1) && i < 9) ? " " : "");
    }
    return bcd;
}

int banapass_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_banapass_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, 0, 2);
    uint64_t key_b = transit_mfc_key(dump, dumplen, 0, true);

    transit_print_header("Banapass");
    transit_print_kv("UID", "%s", sprint_hex_inrow(dump, transit_mfc_uid_len(dump, dumplen)));
    transit_print_kv("Magic", "%.6s", (const char *)(b1 + 2));
    transit_print_kv("Checksum", "%s", sprint_hex_inrow(b1 + 8, 8));

    if (transit_is_zero(b2, 16)) {
        transit_print_kv("Access code", "none yet, scan the card at a cabinet");
    } else if (key_b == BANAPASS_KEY_B_VALUE) {
        int32_t value = 0;
        if (mfc_value(b2, &value)) {
            transit_print_kv("Value", "%08X", (uint32_t)value);
        } else {
            transit_print_kv("Value", _RED_("invalid value block"));
        }
        transit_print_kv("Access code", "printed on the card back");
    } else if (key_b == BANAPASS_KEY_B_CODE) {
        char code[32];
        bool bcd = banapass_access_code(b2, code, sizeof(code));
        transit_print_kv("Access code", _YELLOW_("%s"), code);
        if (bcd == false) {
            transit_print_kv("Code check", _RED_("not decimal"));
        } else if ((b2[6] >> 4) != 3) {
            transit_print_kv("Code check", _RED_("preamble %u, expected 3"), b2[6] >> 4);
        }
    } else {
        transit_print_kv("Block 2", "%s", sprint_hex_inrow(b2, 16));
    }
    return PM3_SUCCESS;
}

int banapass_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Banapass decode");

    uint8_t dump[1024] = {0};
    const uint8_t b0[] = {0x11, 0x22, 0x33, 0x44, 0x44};
    const uint8_t b1[] = {0, 0, 'N', 'B', 'G', 'I', 'C', '0', 1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t b2[] = {0, 0, 0, 0, 0, 0, 0x30, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67};
    memcpy(dump, b0, sizeof(b0));
    memcpy(dump + 16, b1, sizeof(b1));
    memcpy(dump + 32, b2, sizeof(b2));
    transit_mfc_set_key(dump, sizeof(dump), 0, false, BANAPASS_KEY_A);
    transit_mfc_set_key(dump, sizeof(dump), 0, true, BANAPASS_KEY_B_CODE);

    char code[32] = {0};
    bool ok = transit_check("detected", is_valid_banapass_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Banapass", TRANSIT_ID_MATCH);
    ok &= transit_check("access code decimal", banapass_access_code(dump + 32, code, sizeof(code)), 1);
    ok &= transit_check_str("access code", code, "3001 2345 6789 0123 4567");

    dump[16 + 2] = 'X';
    ok &= transit_check("no NBGIC rejected", is_valid_banapass_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Banapass", ok);
}
