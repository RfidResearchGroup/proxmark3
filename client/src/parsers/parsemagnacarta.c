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
// MagnaCarta (Germany) parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------

#include "parsemagnacarta.h"

#include <stdlib.h>
#include <string.h>

#include "ui.h"                 // PrintAndLogEx

transit_id_t magnacarta_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, MAGNACARTA_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_magnacarta_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return magnacarta_identify(&info) == TRANSIT_ID_MATCH;
}

int magnacarta_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_magnacarta_card(dump) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("MagnaCarta");
    const uint8_t *d = transit_mfdes_file_data(dump, MAGNACARTA_AID, MAGNACARTA_FID_BALANCE, 8, NULL);
    if (d == NULL) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
        return PM3_SUCCESS;
    }
    char buf[24];
    transit_money_str(buf, sizeof(buf), (int32_t)transit_bits_be(d + 6, 2, 0, 16), 2, "EUR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    return PM3_SUCCESS;
}

int magnacarta_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing MagnaCarta decode");

    // 12.34 EUR
    static uint8_t file[16] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2 };

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    dump->appcount = 1;
    dump->app[0].aid = MAGNACARTA_AID;
    dump->app[0].filecount = 1;
    dump->app[0].files[0].num = MAGNACARTA_FID_BALANCE;
    dump->app[0].files[0].read_ok = true;
    dump->app[0].files[0].data = file;
    dump->app[0].files[0].datalen = sizeof(file);

    bool ok = transit_check("detected", is_valid_magnacarta_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "MagnaCarta", TRANSIT_ID_MATCH);
    const uint8_t *d = transit_mfdes_file_data(dump, MAGNACARTA_AID, MAGNACARTA_FID_BALANCE, 8, NULL);
    ok &= transit_check("balance", (d != NULL) ? transit_bits_be(d + 6, 2, 0, 16) : 0, 1234);
    if (ok) {
        ok &= (magnacarta_parser_parse(dump) == PM3_SUCCESS);
    }
    dump->app[0].aid = 0xF080F3;
    ok &= transit_check("reversed AID rejected", is_valid_magnacarta_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "MagnaCarta", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("MagnaCarta", ok);
}
