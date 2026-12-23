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
// Intercard (Germany / Switzerland) parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------

#include "parseintercard.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx

transit_id_t intercard_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, INTERCARD_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_intercard_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return intercard_identify(&info) == TRANSIT_ID_MATCH;
}

// UID read little endian
static uint64_t intercard_serial(const iso14a_card_select_t *card) {
    uint64_t v = 0;
    for (uint8_t i = card->uidlen; i > 0 && i <= 8; i--) {
        v = (v << 8) | card->uid[i - 1];
    }
    return v;
}

int intercard_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_intercard_card(dump) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Intercard");
    if (dump->card_info.uidlen != 0) {
        transit_print_kv("Serial", _YELLOW_("%" PRIu64), intercard_serial(&dump->card_info));
    }
    const desfire_dump_file_t *f = transit_mfdes_file(transit_mfdes_app(dump, INTERCARD_AID), INTERCARD_FID_BALANCE);
    if (f == NULL || f->read_ok == false) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
        return PM3_SUCCESS;
    }
    // tenths of a cent; Swiss cards also say EUR in file 0
    char buf[24];
    transit_money_str(buf, sizeof(buf), (int32_t)f->value / 10, 2, "CHF");
    transit_print_kv("Balance", _GREEN_("%s") "  ( raw %d )", buf, (int32_t)f->value);
    return PM3_SUCCESS;
}

int intercard_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Intercard decode");

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    const uint8_t uid[] = { 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    memcpy(dump->card_info.uid, uid, sizeof(uid));
    dump->card_info.uidlen = sizeof(uid);
    dump->appcount = 1;
    dump->app[0].aid = INTERCARD_AID;
    dump->app[0].filecount = 1;
    dump->app[0].files[0].num = INTERCARD_FID_BALANCE;
    dump->app[0].files[0].read_ok = true;
    dump->app[0].files[0].value = 25500;

    bool ok = transit_check("detected", is_valid_intercard_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "Intercard", TRANSIT_ID_MATCH);
    ok &= transit_check("serial", intercard_serial(&dump->card_info), 0x66554433221104ULL);
    if (ok) {
        ok &= (intercard_parser_parse(dump) == PM3_SUCCESS);
    }
    dump->app[0].aid = 0x5F8415;
    ok &= transit_check("reversed AID rejected", is_valid_intercard_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "Intercard", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("Intercard", ok);
}
