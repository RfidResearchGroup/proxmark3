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
// SALTO access card parser for MIFARE Classic dumps, names the vendor only
//
// Not from a public spec, seen in a vendor app. Not confirmed on a real card.
//-----------------------------------------------------------------------------

#include "parsesalto.h"

#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

static const transit_mfc_key_t salto_keys[] = {
    {5, TRANSIT_MFC_KEY_A, 0x6A1987C40A21},
    {5, TRANSIT_MFC_KEY_B, 0x7F33625BC129},
};

const transit_mfc_keyset_t salto_keyset = { salto_keys, ARRAYLEN(salto_keys), false };

bool is_valid_salto_card(const uint8_t *dump, size_t dumplen) {
    return transit_mfc_keyset_match_dump(&salto_keyset, dump, dumplen);
}

int salto_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_salto_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }
    transit_print_header("SALTO");
    transit_print_kv("Vendor", _YELLOW_("SALTO Systems"));
    return PM3_SUCCESS;
}

// Synthetic dump, not from a real card
int salto_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing SALTO decode");

    uint8_t dump[1024] = {0};
    bool ok = transit_check("blank not detected", is_valid_salto_card(dump, sizeof(dump)), 0);
    for (size_t i = 0; i < ARRAYLEN(salto_keys); i++) {
        memset(dump, 0, sizeof(dump));
        transit_mfc_set_key(dump, sizeof(dump), 5, (salto_keys[i].keytype == TRANSIT_MFC_KEY_B), salto_keys[i].key);
        ok &= transit_check("detected", is_valid_salto_card(dump, sizeof(dump)), 1);
        // info commands only try key A
        transit_id_t want = (salto_keys[i].keytype == TRANSIT_MFC_KEY_A) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
        ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "SALTO", want);
    }
    ok &= transit_check("parse", salto_parser_parse(dump, sizeof(dump)), PM3_SUCCESS);
    ok &= transit_check("short dump", is_valid_salto_card(dump, 320), 0);
    return transit_selftest_result("SALTO", ok);
}
