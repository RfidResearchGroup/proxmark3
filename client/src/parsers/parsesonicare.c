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
// Philips Sonicare brush head parser for NTAG dumps
//
// Layout from the Flipper Zero sonicare plugin (GPLv3), after https://kuenzi.dev/toothbrush/
//-----------------------------------------------------------------------------

#include "parsesonicare.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemLeToUint2byte
#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define SONICARE_PAGE_SIZE      4
#define SONICARE_URL_OFFSET     ((5 * SONICARE_PAGE_SIZE) + 3)
#define SONICARE_MFG_OFFSET     ((0x21 * SONICARE_PAGE_SIZE) + 2)
#define SONICARE_MFG_LEN        10
#define SONICARE_TIME_PAGE      36

static const char sonicare_url[] = "philips.com/nfcbrushheadtap";

bool is_valid_sonicare_card(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < SONICARE_URL_OFFSET + sizeof(sonicare_url) - 1) {
        return false;
    }
    return memcmp(data + SONICARE_URL_OFFSET, sonicare_url, sizeof(sonicare_url) - 1) == 0;
}

// pages from 0x21 on sit behind the head's password, short dumps lack them
static const uint8_t *sonicare_page(const uint8_t *data, size_t datalen, uint8_t page) {
    return (datalen >= (size_t)(page + 1) * SONICARE_PAGE_SIZE) ? data + (page * SONICARE_PAGE_SIZE) : NULL;
}

// MFG string, pages 0x21..0x23 bytes 2..11, input of hf mfu pwdgen --mfg
static bool sonicare_mfg(const uint8_t *data, size_t datalen, char *out) {
    if (datalen < SONICARE_MFG_OFFSET + SONICARE_MFG_LEN) {
        return false;
    }
    for (uint8_t i = 0; i < SONICARE_MFG_LEN; i++) {
        uint8_t c = data[SONICARE_MFG_OFFSET + i];
        out[i] = (c >= 0x20 && c <= 0x7E) ? (char)c : '.';
    }
    out[SONICARE_MFG_LEN] = '\0';
    return true;
}

int sonicare_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_sonicare_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    char mfg[SONICARE_MFG_LEN + 1];
    const uint8_t *time = sonicare_page(data, datalen, SONICARE_TIME_PAGE);

    // page 0 byte 3 is BCC0
    uint8_t uid[7] = {data[0], data[1], data[2], data[4], data[5], data[6], data[7]};
    transit_print_header("Philips Sonicare head");
    transit_print_kv("UID", "%s", sprint_hex_inrow(uid, sizeof(uid)));
    if (sonicare_mfg(data, datalen, mfg)) {
        transit_print_kv("MFG string", "%s ( %s )", mfg, sprint_hex_inrow(data + SONICARE_MFG_OFFSET, SONICARE_MFG_LEN));
    } else {
        transit_print_kv("MFG string", TRANSIT_NA);
    }

    if (time != NULL) {
        uint16_t secs = MemLeToUint2byte(time);
        transit_print_kv("Time brushed", _YELLOW_("%u:%02u:%02u"), secs / 3600, (secs / 60) % 60, secs % 60);
    } else {
        transit_print_kv("Time brushed", TRANSIT_NA);
    }
    return PM3_SUCCESS;
}

int sonicare_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Philips Sonicare decode");

    uint8_t data[45 * SONICARE_PAGE_SIZE] = {0};
    memcpy(data + SONICARE_URL_OFFSET, sonicare_url, sizeof(sonicare_url) - 1);
    memcpy(data + SONICARE_MFG_OFFSET, "210628 52M", SONICARE_MFG_LEN);
    // 1:02:03
    data[SONICARE_TIME_PAGE * SONICARE_PAGE_SIZE] = 0x8B;
    data[(SONICARE_TIME_PAGE * SONICARE_PAGE_SIZE) + 1] = 0x0E;

    bool ok = transit_check("detected", is_valid_sonicare_card(data, sizeof(data)), 1);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Philips Sonicare", TRANSIT_ID_MATCH);
    char mfg[SONICARE_MFG_LEN + 1] = {0};
    sonicare_mfg(data, sizeof(data), mfg);
    ok &= transit_check_str("MFG string", mfg, "210628 52M");
    ok &= transit_check("seconds", MemLeToUint2byte(sonicare_page(data, sizeof(data), SONICARE_TIME_PAGE)), 3723);
    ok &= transit_check("short dump has no time", sonicare_page(data, 36 * SONICARE_PAGE_SIZE, SONICARE_TIME_PAGE) == NULL, 1);

    data[SONICARE_URL_OFFSET] = 'P';
    ok &= transit_check("other link rejected", is_valid_sonicare_card(data, sizeof(data)), 0);
    return transit_selftest_result("Philips Sonicare", ok);
}
