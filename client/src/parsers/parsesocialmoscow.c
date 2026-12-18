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
// Moscow Social card (Sotsialnaya karta) parser for MIFARE Classic dumps
//
// Layout and keys from the Flipper Zero social_moscow plugin (GPLv3). The
// metro and ground sections are Troika blocks.
//-----------------------------------------------------------------------------

#include "parsesocialmoscow.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"
#include "parsetroika.h"

#define SOCIAL_INFO_SECTOR      15
#define SOCIAL_OMC_SECTOR       5
#define SOCIAL_METRO_SECTOR     1
#define SOCIAL_GROUND_SECTOR    4

#define SOCIAL_S15_KEY_A        0xA0A1A2A3A4A5
#define SOCIAL_S15_KEY_B        0x7DE02A7F6025

// sector 1 key A first, it is the signature
static const transit_mfc_key_t socialmoscow_keys[] = {
    {SOCIAL_METRO_SECTOR, TRANSIT_MFC_KEY_A, 0x2735FC181807},
    {SOCIAL_INFO_SECTOR, TRANSIT_MFC_KEY_B, SOCIAL_S15_KEY_B},
};

const transit_mfc_keyset_t socialmoscow_keyset = { socialmoscow_keys, ARRAYLEN(socialmoscow_keys), false };

// 18 digits from bytes 1..9 then the check digit, false unless BCD
static bool socialmoscow_digits(const uint8_t *b, char *out, size_t outlen) {
    if (outlen < 20) {
        return false;
    }
    for (uint8_t i = 0; i < 9; i++) {
        if (transit_bcd(b[1 + i]) < 0) {
            return false;
        }
        snprintf(out + (i * 2), 3, "%02X", b[1 + i]);
    }
    uint8_t check = b[10] >> 4;
    if (check > 9) {
        return false;
    }
    out[18] = (char)('0' + check);
    out[19] = '\0';
    return true;
}

static bool socialmoscow_number_ok(const uint8_t *b) {
    char digits[20];
    if (socialmoscow_digits(b, digits, sizeof(digits)) == false) {
        return false;
    }
    if (transit_is_zero(b + 1, 9) && (b[10] >> 4) == 0) {
        return false;
    }
    char check = digits[18];
    digits[18] = '\0';
    return (transit_luhn(digits) == check - '0');
}

bool is_valid_socialmoscow_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b = transit_mfc_block(dump, dumplen, SOCIAL_INFO_SECTOR, 0);
    if (b == NULL) {
        return false;
    }
    if (transit_mfc_key(dump, dumplen, SOCIAL_INFO_SECTOR, false) != SOCIAL_S15_KEY_A ||
            transit_mfc_key(dump, dumplen, SOCIAL_INFO_SECTOR, true) != SOCIAL_S15_KEY_B) {
        return false;
    }
    return socialmoscow_number_ok(b);
}

// code, region, number, check digit
static void socialmoscow_number_str(const uint8_t *b, char *out, size_t outlen) {
    char d[20];
    if (socialmoscow_digits(b, d, sizeof(d)) == false) {
        snprintf(out, outlen, "%s", TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%.6s %.2s %.10s %c", d, d + 6, d + 8, d[18]);
}

static void socialmoscow_print_section(const uint8_t *dump, size_t dumplen, uint8_t sector, const char *where) {
    const uint8_t *b0 = transit_mfc_block(dump, dumplen, sector, 0);
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, sector, 1);
    if (b0 == NULL || b1 == NULL) {
        return;
    }
    uint8_t b[32];
    memcpy(b, b0, 16);
    memcpy(b + 16, b1, 16);
    (void)troika_print_transport_block(b, where);
}

int socialmoscow_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_socialmoscow_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b = transit_mfc_block(dump, dumplen, SOCIAL_INFO_SECTOR, 0);
    char buf[40];
    socialmoscow_number_str(b, buf, sizeof(buf));
    transit_print_header("Moscow Social card");
    transit_print_kv("Card number", _YELLOW_("%s"), buf);
    transit_print_kv("Region", "%02X", b[4]);
    transit_print_kv("Valid", "%02X/%02X %02X%02X", b[12], b[11], b[13], b[14]);

    const uint8_t *omc = transit_mfc_block(dump, dumplen, SOCIAL_OMC_SECTOR, 1);
    transit_print_kv("OMC", "%s", (omc != NULL) ? sprint_hex_inrow(omc + 1, 8) : TRANSIT_NA);

    socialmoscow_print_section(dump, dumplen, SOCIAL_METRO_SECTOR, "Metro");
    socialmoscow_print_section(dump, dumplen, SOCIAL_GROUND_SECTOR, "Ground");
    return PM3_SUCCESS;
}

int socialmoscow_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Moscow Social card decode");

    uint8_t dump[1024] = {0};
    transit_mfc_set_key(dump, sizeof(dump), SOCIAL_METRO_SECTOR, false, 0x2735FC181807);
    transit_mfc_set_key(dump, sizeof(dump), SOCIAL_INFO_SECTOR, false, SOCIAL_S15_KEY_A);
    transit_mfc_set_key(dump, sizeof(dump), SOCIAL_INFO_SECTOR, true, SOCIAL_S15_KEY_B);

    // 960000 77 0012345678, Luhn check digit 8
    uint8_t *b = dump + (60 * 16);
    const uint8_t info[] = { 0x00, 0x96, 0x00, 0x00, 0x77, 0x00, 0x12, 0x34, 0x56, 0x78, 0x80, 0x25, 0x12, 0x20, 0x30 };
    memcpy(b, info, sizeof(info));

    char buf[40];
    bool ok = transit_check("detected", is_valid_socialmoscow_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Moscow Social card", TRANSIT_ID_MATCH);
    socialmoscow_number_str(b, buf, sizeof(buf));
    ok &= transit_check_str("card number", buf, "960000 77 0012345678 8");

    b[10] = 0x70;
    ok &= transit_check("bad check digit rejected", is_valid_socialmoscow_card(dump, sizeof(dump)), 0);
    b[10] = 0x80;

    transit_mfc_set_key(dump, sizeof(dump), SOCIAL_INFO_SECTOR, true, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_socialmoscow_card(dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), "Moscow Social card", TRANSIT_ID_NONE);
    return transit_selftest_result("Moscow Social card", ok);
}
