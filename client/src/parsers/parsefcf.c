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
// FCF campus card (university student ID, Japan) parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsefcf.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define FCF_BLOCK               16
#define FCF_LEN                 (4 * FCF_BLOCK)

// byte offsets over blocks 0..3
#define FCF_OFF_CLASS           0
#define FCF_OFF_NUMBER          2
#define FCF_OFF_REISSUE         14
#define FCF_OFF_SEX             15
#define FCF_OFF_NAME            16
#define FCF_OFF_SCHOOL          32
#define FCF_OFF_ISSUED          40
#define FCF_OFF_EXPIRES         48
#define FCF_OFF_VENDOR          56

static const transit_felica_service_t *fcf_service(const transit_felica_card_t *card) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, FCF_SYSTEM_CODE), FCF_SERVICE_ID);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

static bool fcf_is_digits(const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (d[i] < '0' || d[i] > '9') {
            return false;
        }
    }
    return true;
}

// printable ASCII up to the first NUL, trailing spaces dropped, false on other bytes
static bool fcf_ascii(char *out, size_t outlen, const uint8_t *d, size_t n) {
    size_t len = 0;
    for (size_t i = 0; i < n && d[i] != 0x00; i++) {
        if (d[i] < 0x20 || d[i] > 0x7E || len + 1 >= outlen) {
            out[0] = '\0';
            return false;
        }
        out[len++] = (char)d[i];
    }
    while (len > 0 && out[len - 1] == ' ') {
        len--;
    }
    out[len] = '\0';
    return true;
}

// Shift_JIS half width katakana A1..DF and ASCII to UTF-8, false on other bytes
static bool fcf_kana(char *out, size_t outlen, const uint8_t *d, size_t n) {
    size_t len = 0;
    for (size_t i = 0; i < n && d[i] != 0x00; i++) {
        if (len + 4 > outlen) {
            break;
        }
        if (d[i] >= 0x20 && d[i] <= 0x7E) {
            out[len++] = (char)d[i];
        } else if (d[i] >= 0xA1 && d[i] <= 0xDF) {
            // U+FF61..U+FF9F
            uint16_t cp = 0xFEC0 + d[i];
            out[len++] = (char)(0xE0 | (cp >> 12));
            out[len++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[len++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[0] = '\0';
            return false;
        }
    }
    while (len > 0 && out[len - 1] == ' ') {
        len--;
    }
    out[len] = '\0';
    return true;
}

// ASCII YYYYMMDD -> YYYY-MM-DD
static bool fcf_date(char *out, size_t outlen, const uint8_t *d) {
    if (fcf_is_digits(d, 8) == false) {
        return false;
    }
    unsigned month = ((d[4] - '0') * 10U) + (d[5] - '0');
    unsigned day = ((d[6] - '0') * 10U) + (d[7] - '0');
    if (month < 1 || month > 12 || day < 1 || day > 31) {
        return false;
    }
    snprintf(out, outlen, "%.4s-%.2s-%.2s", (const char *)d, (const char *)d + 4, (const char *)d + 6);
    return true;
}

// Kyoto layout: ASCII class digits and both card dates
static bool fcf_is_known_layout(const transit_felica_service_t *s) {
    if (s->block_count < 4) {
        return false;
    }
    char tmp[16];
    return fcf_is_digits(s->blocks + FCF_OFF_CLASS, 2) &&
           fcf_date(tmp, sizeof(tmp), s->blocks + FCF_OFF_ISSUED) &&
           fcf_date(tmp, sizeof(tmp), s->blocks + FCF_OFF_EXPIRES);
}

bool is_valid_fcf_card(const transit_felica_card_t *card) {
    const transit_felica_service_t *s = fcf_service(card);
    if (s == NULL || transit_is_zero(s->blocks, FCF_BLOCK)) {
        return false;
    }
    for (size_t i = 0; i < FCF_BLOCK; i++) {
        if (s->blocks[i] != 0xFF) {
            return true;
        }
    }
    return false;
}

transit_id_t fcf_identify(const uint16_t *system_codes, size_t count) {
    (void)system_codes;
    (void)count;
    return TRANSIT_ID_NONE;
}

// text when printable, else hex
static void fcf_print_text(const char *label, const uint8_t *d, size_t n) {
    char s[FCF_BLOCK + 1];
    if (transit_is_zero(d, n)) {
        transit_print_kv(label, TRANSIT_NA);
    } else if (fcf_ascii(s, sizeof(s), d, n)) {
        transit_print_kv(label, _YELLOW_("%s"), s);
    } else {
        transit_print_kv(label, "%s", sprint_hex_inrow(d, n));
    }
}

static void fcf_print_date(const char *label, const uint8_t *d) {
    char s[16];
    if (fcf_date(s, sizeof(s), d)) {
        transit_print_kv(label, _YELLOW_("%s"), s);
    } else {
        fcf_print_text(label, d, 8);
    }
}

static void fcf_print_kana(const char *label, const uint8_t *d) {
    char s[(FCF_BLOCK * 3) + 1];
    if (transit_is_zero(d, FCF_BLOCK)) {
        transit_print_kv(label, TRANSIT_NA);
    } else if (fcf_kana(s, sizeof(s), d, FCF_BLOCK)) {
        transit_print_kv(label, _YELLOW_("%s"), s);
    } else {
        transit_print_kv(label, "%s", sprint_hex_inrow(d, FCF_BLOCK));
    }
}

int fcf_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_fcf_card(card) == false) {
        return PM3_EINVARG;
    }

    const transit_felica_service_t *s = fcf_service(card);
    const uint8_t *d = s->blocks;

    transit_print_header("FCF Campus Card");
    if (s->block_count < 4) {
        for (uint16_t i = 0; i < s->block_count; i++) {
            char label[16];
            snprintf(label, sizeof(label), "Block %u", (unsigned)i);
            fcf_print_text(label, d + ((size_t)i * FCF_BLOCK), FCF_BLOCK);
        }
        PrintAndLogEx(INFO, "Short read, block text printed as is");
        return PM3_SUCCESS;
    }

    if (fcf_is_known_layout(s) == false) {
        // FCF forum basic ID layout
        fcf_print_text("ID number", d, FCF_BLOCK);
        fcf_print_kana("Name", d + FCF_OFF_NAME);
        fcf_print_kana("Affiliation", d + FCF_OFF_SCHOOL);
        fcf_print_date("Expires", d + FCF_OFF_EXPIRES);
        fcf_print_text("Issuer data", d + FCF_OFF_VENDOR, 8);
        return PM3_SUCCESS;
    }

    fcf_print_text("Student number", d + FCF_OFF_NUMBER, FCF_OFF_REISSUE - FCF_OFF_NUMBER);
    fcf_print_kana("Name", d + FCF_OFF_NAME);
    transit_print_kv("Holder class", _YELLOW_("%c%c"), d[FCF_OFF_CLASS], d[FCF_OFF_CLASS + 1]);
    fcf_print_text("Reissue count", d + FCF_OFF_REISSUE, 1);
    fcf_print_text("Sex code", d + FCF_OFF_SEX, 1);
    fcf_print_text("School code", d + FCF_OFF_SCHOOL, 8);
    fcf_print_date("Issued", d + FCF_OFF_ISSUED);
    fcf_print_date("Expires", d + FCF_OFF_EXPIRES);
    fcf_print_text("Issuer data", d + FCF_OFF_VENDOR, 8);
    return PM3_SUCCESS;
}

int fcf_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing FCF campus card decode");

    // sample from the KMC blog post, vendor code masked by its author
    static const uint8_t id[FCF_LEN] = {
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x38, 0x32, 0x00, 0x00, 0x30, 0x32,
        0xB8, 0xC1, 0xB8, 0xB6, 0xDD, 0x20, 0xD5, 0xB3, 0xC0, 0xDE, 0xC1, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x32, 0x36, 0x30, 0x31, 0x30, 0x30, 0x34, 0x38, 0x31, 0x39, 0x33, 0x34, 0x31, 0x30, 0x31, 0x36,
        0x31, 0x39, 0x34, 0x32, 0x31, 0x32, 0x31, 0x35, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58,
    };

    const transit_felica_service_t svc[] = { { FCF_SERVICE_ID, 4, id } };
    transit_felica_system_t sys = { .system_code = FCF_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_fcf_card(&card), 1);
    ok &= transit_check("layout", fcf_is_known_layout(&svc[0]), 1);
    char buf[64];
    fcf_ascii(buf, sizeof(buf), id + FCF_OFF_NUMBER, FCF_OFF_REISSUE - FCF_OFF_NUMBER);
    ok &= transit_check_str("student number", buf, "0000000082");
    fcf_kana(buf, sizeof(buf), id + FCF_OFF_NAME, FCF_BLOCK);
    ok &= transit_check_str("name", buf, "\xEF\xBD\xB8\xEF\xBE\x81\xEF\xBD\xB8\xEF\xBD\xB6\xEF\xBE\x9D \xEF\xBE\x95\xEF\xBD\xB3\xEF\xBE\x80\xEF\xBE\x9E\xEF\xBE\x81");
    fcf_date(buf, sizeof(buf), id + FCF_OFF_ISSUED);
    ok &= transit_check_str("issued", buf, "1934-10-16");
    fcf_date(buf, sizeof(buf), id + FCF_OFF_EXPIRES);
    ok &= transit_check_str("expires", buf, "1942-12-15");
    if (ok) {
        ok &= (fcf_parser_parse(&card) == PM3_SUCCESS);
    }

    // FCF forum basic ID layout, made up values
    static const uint8_t std[FCF_LEN] = {
        'E', '0', '0', '1', '2', '3', '4', '5', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        'T', 'A', 'R', 'O', ' ', 'F', 'E', 'L', 'I', 'C', 'A', 0x00, 0x00, 0x00, 0x00, 0x00,
        0xBC, 0xAD, 0xB3, 0xBC, 0xDE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        '2', '0', '3', '0', '0', '3', '3', '1', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    const transit_felica_service_t std_svc[] = { { FCF_SERVICE_ID, 4, std } };
    sys.services = std_svc;
    ok &= transit_check("std detected", is_valid_fcf_card(&card), 1);
    ok &= transit_check("std not kyoto layout", fcf_is_known_layout(&std_svc[0]), 0);
    fcf_kana(buf, sizeof(buf), std + FCF_OFF_SCHOOL, FCF_BLOCK);
    ok &= transit_check_str("affiliation", buf, "\xEF\xBD\xBC\xEF\xBD\xAD\xEF\xBD\xB3\xEF\xBD\xBC\xEF\xBE\x9E");
    if (ok) {
        ok &= (fcf_parser_parse(&card) == PM3_SUCCESS);
    }

    // area present but blank, as on the Kumamon IC card
    static const uint8_t blank[FCF_LEN] = {0};
    const transit_felica_service_t empty[] = { { FCF_SERVICE_ID, 4, blank } };
    sys.services = empty;
    ok &= transit_check("blank not detected", is_valid_fcf_card(&card), 0);

    sys.services = svc;
    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_fcf_card(&card), 0);

    return transit_selftest_result("FCF Campus Card", ok);
}
