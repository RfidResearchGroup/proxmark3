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
// All-In-One ride pass parser for Ultralight dumps
//
// Layout from the Flipper Zero all_in_one plugin (GPLv3).
//-----------------------------------------------------------------------------

#include "parseallinone.h"

#include <stdio.h>

#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx

#define ALLINONE_PAGE_SIZE      4
#define ALLINONE_MIN_LEN        (10 * ALLINONE_PAGE_SIZE)

bool is_valid_allinone_card(const uint8_t *data, size_t datalen) {
    return data != NULL && datalen >= ALLINONE_MIN_LEN && data[16] == 0x45 && data[17] == 0xD9;
}

// 32 bits from the low nibble of page 4 byte 2 to the high nibble of page 5 byte 2
static uint32_t allinone_serial(const uint8_t *data) {
    const uint8_t *p4 = data + (4 * ALLINONE_PAGE_SIZE);
    const uint8_t *p5 = data + (5 * ALLINONE_PAGE_SIZE);
    return ((uint32_t)(p4[2] & 0x0F) << 28) | ((uint32_t)p4[3] << 20) | ((uint32_t)p5[0] << 12) | ((uint32_t)p5[1] << 4) | (p5[2] >> 4);
}

// layout A keeps the count in page 8 byte 0, layout D in page 9 byte 1, -1 for other layouts
static int allinone_rides(const uint8_t *data) {
    switch (data[(5 * ALLINONE_PAGE_SIZE) + 2] & 0x0F) {
        case 0x0A:
            return data[8 * ALLINONE_PAGE_SIZE];
        case 0x0D:
            return data[(9 * ALLINONE_PAGE_SIZE) + 1];
        default:
            return -1;
    }
}

int allinone_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_allinone_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    int rides = allinone_rides(data);
    transit_print_header("All-In-One");
    transit_print_kv("Number", _YELLOW_("%u"), allinone_serial(data));
    transit_print_kv("Layout", "%X", data[(5 * ALLINONE_PAGE_SIZE) + 2] & 0x0F);
    if (rides < 0) {
        transit_print_kv("Rides left", TRANSIT_NA);
    } else {
        transit_print_kv("Rides left", _GREEN_("%d"), rides);
    }
    return PM3_SUCCESS;
}

int allinone_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing All-In-One decode");

    // serial bytes B8 17 A2 A4 BD give 817A2A4B, layout D
    uint8_t data[16 * ALLINONE_PAGE_SIZE] = {0};
    const uint8_t p4[] = {0x45, 0xD9, 0xB8, 0x17, 0xA2, 0xA4, 0xBD};
    for (size_t i = 0; i < sizeof(p4); i++) {
        data[16 + i] = p4[i];
    }
    data[(9 * ALLINONE_PAGE_SIZE) + 1] = 7;

    bool ok = transit_check("detected", is_valid_allinone_card(data, sizeof(data)), 1);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "All-In-One", TRANSIT_ID_POSSIBLE);
    ok &= transit_check("serial", allinone_serial(data), 0x817A2A4B);
    ok &= transit_check("rides, layout D", allinone_rides(data), 7);

    data[(5 * ALLINONE_PAGE_SIZE) + 2] = 0xB2;
    ok &= transit_check("other layout unknown", allinone_rides(data) < 0, 1);
    data[16] = 0x46;
    ok &= transit_check("other magic rejected", is_valid_allinone_card(data, sizeof(data)), 0);
    return transit_selftest_result("All-In-One", ok);
}
