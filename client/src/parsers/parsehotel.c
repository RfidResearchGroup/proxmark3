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
// Hotel key vendor parser for MIFARE Classic dumps: Saflok, Onity, VingCard
//
// Keys from the Flipper Zero hotels plugin (GPLv3). Only names the vendor,
// `hf saflok` decodes Saflok cards.
//-----------------------------------------------------------------------------

#include "parsehotel.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define HOTEL_SAFLOK_S1_KEY_A   0x2A2C13CC242A
#define HOTEL_ONITY_S1_KEY_A    0x8A19D40CF2B5
#define HOTEL_VINGCARD_S2_KEY_B 0x0000014B5C31

// Onity only: hf mf info names Saflok itself, the VingCard key is a key B
static const transit_mfc_key_t hotel_keys[] = {
    {1, TRANSIT_MFC_KEY_A, HOTEL_ONITY_S1_KEY_A},
};

const transit_mfc_keyset_t hotel_keyset = { hotel_keys, ARRAYLEN(hotel_keys), false };

static const char *hotel_vendor(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, 2, 3) == NULL) {
        return NULL;
    }
    if (transit_mfc_key(dump, dumplen, 2, true) == HOTEL_VINGCARD_S2_KEY_B) {
        return "VingCard";
    }
    uint64_t key = transit_mfc_key(dump, dumplen, 1, false);
    if (key == HOTEL_SAFLOK_S1_KEY_A) {
        return "dormakaba Saflok";
    }
    if (key == HOTEL_ONITY_S1_KEY_A) {
        return "Onity";
    }
    return NULL;
}

bool is_valid_hotel_card(const uint8_t *dump, size_t dumplen) {
    return hotel_vendor(dump, dumplen) != NULL;
}

int hotel_parser_parse(const uint8_t *dump, size_t dumplen) {
    const char *vendor = hotel_vendor(dump, dumplen);
    if (vendor == NULL) {
        return PM3_EINVARG;
    }

    transit_print_header("Hotel key");
    transit_print_kv("Vendor", _YELLOW_("%s"), vendor);
    return PM3_SUCCESS;
}

int hotel_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Hotel key decode");

    uint8_t dump[1024] = {0};
    bool ok = transit_check("blank not detected", is_valid_hotel_card(dump, sizeof(dump)), 0);

    transit_mfc_set_key(dump, sizeof(dump), 1, false, HOTEL_ONITY_S1_KEY_A);
    ok &= transit_check_str("onity", hotel_vendor(dump, sizeof(dump)), "Onity");
    ok &= transit_mfc_check_identify("identify onity", dump, sizeof(dump), "Hotel key", TRANSIT_ID_MATCH);

    transit_mfc_set_key(dump, sizeof(dump), 1, false, HOTEL_SAFLOK_S1_KEY_A);
    ok &= transit_check_str("saflok", hotel_vendor(dump, sizeof(dump)), "dormakaba Saflok");

    transit_mfc_set_key(dump, sizeof(dump), 2, true, HOTEL_VINGCARD_S2_KEY_B);
    ok &= transit_check_str("vingcard", hotel_vendor(dump, sizeof(dump)), "VingCard");
    return transit_selftest_result("Hotel key", ok);
}
