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
// Dutch public library pass parser for MIFARE Classic dumps
//
// Not from a public spec, seen in a vendor app. Not confirmed on a real card.
//-----------------------------------------------------------------------------

#include "parsenatbieb.h"

#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define NATBIEB_S1_KEY_A        0xD2ECE8B9395E
#define NATBIEB_FORMAT          0x01
#define NATBIEB_LIB_LEN         13

static const transit_mfc_key_t natbieb_keys[] = {
    {1, TRANSIT_MFC_KEY_A, NATBIEB_S1_KEY_A},
};

const transit_mfc_keyset_t natbieb_keyset = { natbieb_keys, ARRAYLEN(natbieb_keys), false };

bool is_valid_natbieb_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b = transit_mfc_block(dump, dumplen, 1, 0);
    return (b != NULL) && (b[0] == NATBIEB_FORMAT) && transit_mfc_keyset_match_dump(&natbieb_keyset, dump, dumplen);
}

// ASCII field up to the first NUL, without trailing spaces, out needs len + 1 bytes
static void natbieb_text(char *out, const uint8_t *in, size_t len) {
    size_t n = 0;
    while (n < len && in[n] != 0x00) {
        out[n] = (in[n] >= 0x20 && in[n] < 0x7F) ? (char)in[n] : '.';
        n++;
    }
    while (n > 0 && out[n - 1] == ' ') {
        n--;
    }
    out[n] = 0;
}

int natbieb_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_natbieb_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b4 = transit_mfc_block(dump, dumplen, 1, 0);
    const uint8_t *b5 = transit_mfc_block(dump, dumplen, 1, 1);
    const uint8_t *b6 = transit_mfc_block(dump, dumplen, 1, 2);

    char year[3], month[3], lib[NATBIEB_LIB_LEN + 1], pass[17];
    natbieb_text(year, b4 + 1, 2);
    natbieb_text(month, b4 + 3, 2);
    natbieb_text(lib, b5, NATBIEB_LIB_LEN);
    natbieb_text(pass, b6, 16);

    transit_print_header("Dutch public library pass");
    transit_print_kv("Pass number", _YELLOW_("%s"), pass);
    transit_print_kv("Library code", "%s", lib);
    // not known if the month counts from 0 or 1
    transit_print_kv("Issued", "year %s, month %s ( raw )", year, month);
    return PM3_SUCCESS;
}

// Synthetic dump, not from a real card
int natbieb_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Dutch library pass decode");

    uint8_t dump[1024] = {0};
    bool ok = transit_check("blank not detected", is_valid_natbieb_card(dump, sizeof(dump)), 0);

    transit_mfc_set_key(dump, sizeof(dump), 1, false, NATBIEB_S1_KEY_A);
    ok &= transit_check("no format byte", is_valid_natbieb_card(dump, sizeof(dump)), 0);

    memcpy(dump + (4 * 16), "\x01" "1207", 5);
    memcpy(dump + (5 * 16), "NL-0000000001", NATBIEB_LIB_LEN);
    memcpy(dump + (6 * 16), "1234567890      ", 16);
    ok &= transit_check("detected", is_valid_natbieb_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Dutch library pass", TRANSIT_ID_MATCH);

    char s[17];
    natbieb_text(s, dump + (6 * 16), 16);
    ok &= transit_check_str("pass number", s, "1234567890");
    natbieb_text(s, (const uint8_t *)"1234\x00\x00\x00\x00", 8);
    ok &= transit_check_str("NUL padded", s, "1234");
    natbieb_text(s, (const uint8_t *)"\x01\x1B\x7F\xFF", 4);
    ok &= transit_check_str("not printable", s, "....");
    ok &= transit_check("parse", natbieb_parser_parse(dump, sizeof(dump)), PM3_SUCCESS);
    ok &= transit_check("short dump", is_valid_natbieb_card(dump, 80), 0);
    return transit_selftest_result("Dutch library pass", ok);
}
