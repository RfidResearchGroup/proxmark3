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
// H World hotel key parser for MIFARE Classic dumps
//
// Layout and keys from the Flipper Zero hworld plugin by @zinongli (GPLv3).
// H World runs about 10,000 hotels, most of them in mainland China.
//-----------------------------------------------------------------------------

#include "parsehworld.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define HWORLD_ROOM_SECTOR      1
#define HWORLD_VIP_SECTOR       5
#define HWORLD_ROOM_KEY_A       0x543071543071
#define HWORLD_ROOM_KEY_B       0x5F01015F0101
#define HWORLD_VIP_KEY_B        0x200510241234

static const transit_mfc_key_t hworld_keys[] = {
    {HWORLD_ROOM_SECTOR, TRANSIT_MFC_KEY_A, HWORLD_ROOM_KEY_A},
};

const transit_mfc_keyset_t hworld_keyset = { hworld_keys, ARRAYLEN(hworld_keys), false };

// 1K with both sector 1 keys
bool is_valid_hworld_card(const uint8_t *dump, size_t dumplen) {
    if (dumplen != 1024) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, HWORLD_ROOM_SECTOR, false) == HWORLD_ROOM_KEY_A &&
           transit_mfc_key(dump, dumplen, HWORLD_ROOM_SECTOR, true) == HWORLD_ROOM_KEY_B;
}

// YY MM DD hh mm, years since 2000
static void hworld_time_str(const uint8_t *p, char *out, size_t outlen) {
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u", 2000U + p[0], p[1], p[2], p[3], p[4]);
}

int hworld_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_hworld_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b = transit_mfc_block(dump, dumplen, HWORLD_ROOM_SECTOR, 1);
    bool vip = transit_mfc_key(dump, dumplen, HWORLD_VIP_SECTOR, true) == HWORLD_VIP_KEY_B;
    char buf[24];
    transit_print_header("H World hotel key");
    transit_print_kv("Card", "%s", vip ? "VIP card" : "standard room key");
    transit_print_kv("Room", _YELLOW_("%u%02u"), b[13], b[14]);
    hworld_time_str(b + 2, buf, sizeof(buf));
    transit_print_kv("Check-in", "%s", buf);
    hworld_time_str(b + 7, buf, sizeof(buf));
    transit_print_kv("Expires", "%s", buf);
    return PM3_SUCCESS;
}

int hworld_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing H World decode");

    uint8_t dump[1024] = {0};
    transit_mfc_set_key(dump, sizeof(dump), HWORLD_ROOM_SECTOR, false, HWORLD_ROOM_KEY_A);
    transit_mfc_set_key(dump, sizeof(dump), HWORLD_ROOM_SECTOR, true, HWORLD_ROOM_KEY_B);
    uint8_t *b = dump + (5 * 16);
    const uint8_t access[] = {0, 0, 24, 3, 15, 14, 5, 24, 3, 17, 12, 0, 0, 8, 12};
    memcpy(b, access, sizeof(access));

    char buf[24];
    bool ok = transit_check("detected", is_valid_hworld_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "H World", TRANSIT_ID_MATCH);
    hworld_time_str(b + 2, buf, sizeof(buf));
    ok &= transit_check_str("check-in", buf, "2024-03-15 14:05");
    hworld_time_str(b + 7, buf, sizeof(buf));
    ok &= transit_check_str("expires", buf, "2024-03-17 12:00");

    transit_mfc_set_key(dump, sizeof(dump), HWORLD_ROOM_SECTOR, true, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_hworld_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("H World", ok);
}
