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
// Rapica / Iwasaki IC card (Kagoshima, Japan) parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parserapica.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define RAPICA_BLOCK            16

static const transit_felica_service_t *rapica_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, RAPICA_SYSTEM_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_rapica_card(const transit_felica_card_t *card) {
    return rapica_service(card, RAPICA_SERVICE_ATTR) != NULL || rapica_service(card, RAPICA_SERVICE_HISTORY) != NULL;
}

transit_id_t rapica_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, RAPICA_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *rapica_issuer_str(uint16_t code) {
    switch (code) {
        case 0x232F:
            return "Rapica, Kagoshima City";
        case 0x2330:
            return "Rapica, Nangoku Kotsu";
        case 0x2332:
            return "Iwasaki IC card";
        default:
            return "unknown";
    }
}

static const char *rapica_type_str(uint8_t type) {
    if (type <= 0x0F) {
        return "New issue";
    }
    if (type <= 0x1F) {
        return "Register";
    }
    if (type == 0x20 || type == 0x40) {
        return "Charge";
    }
    if (type >= 0x30 && type <= 0x3F) {
        return "Board";
    }
    if (type == 0x22 || (type >= 0x41 && type <= 0x4F)) {
        return "Alight";
    }
    return "?";
}

// history byte 3; the Iwasaki group keeps only the high nibble
static const char *rapica_operator_str(uint8_t op) {
    switch (op) {
        case 0x10:
            return "Kagoshima City";
        case 0x20:
            return "Nangoku Kotsu";
        case 0x30:
            return "JR Kyushu Bus";
        default:
            break;
    }
    switch (op >> 4) {
        case 0x4:
            return "Iwasaki group";
        case 0x5:
            return "Hayashida Bus";
        default:
            return NULL;
    }
}

// member operators: stop bytes 4-6, route 7-8; Iwasaki group: stop 5-6, route 7-9
static void rapica_place_str(char *out, size_t outlen, const uint8_t *b) {
    const char *op = rapica_operator_str(b[3]);
    out[0] = '\0';
    if (op == NULL) {
        return;
    }
    if (b[3] >= 0x40) {
        snprintf(out, outlen, ", %s stop %04X route %06X", op, MemBeToUint2byte(b + 5), MemBeToUint3byte(b + 7));
    } else {
        snprintf(out, outlen, ", %s stop %06X route %04X", op, MemBeToUint3byte(b + 4), MemBeToUint2byte(b + 7));
    }
}

// decimal MMDD and HHMM in 12 bits each, false when out of range
static bool rapica_time_str(char *out, size_t outlen, const uint8_t *b) {
    uint16_t md = (uint16_t)transit_bits_be(b, 3, 0, 12);
    uint16_t hm = (uint16_t)transit_bits_be(b, 3, 12, 12);
    unsigned month = md / 100, day = md % 100, hour = hm / 100, minute = hm % 100;
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59) {
        return false;
    }
    snprintf(out, outlen, "%02u-%02u %02u:%02u", month, day, hour, minute);
    return true;
}

static bool rapica_empty(const uint8_t *b) {
    for (size_t i = 0; i < RAPICA_BLOCK; i++) {
        if (b[i] != 0x00 && b[i] != 0xFF) {
            return false;
        }
    }
    return true;
}

int rapica_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_rapica_card(card) == false) {
        return PM3_EINVARG;
    }

    const transit_felica_system_t *sys = transit_felica_find_system(card, RAPICA_SYSTEM_CODE);
    transit_print_header("Rapica");
    transit_print_kv("IDm", "%s", sprint_hex_inrow(sys->idm, sizeof(sys->idm)));

    const transit_felica_service_t *issue = rapica_service(card, RAPICA_SERVICE_ISSUE);
    if (issue != NULL) {
        const uint8_t *b = issue->blocks;
        uint16_t code = MemBeToUint2byte(b);
        transit_print_kv("Issuer", _YELLOW_("%s") " ( %04X )", rapica_issuer_str(code), code);
        transit_print_kv("Issued", "%04u-%02u-%02u", 2000 + b[5], b[6], b[7]);
        transit_print_kv("Deposit", "%u JPY", MemBeToUint2byte(b + 12));
    }

    // balance plus premium matches the history balance
    const transit_felica_service_t *attr = rapica_service(card, RAPICA_SERVICE_ATTR);
    if (attr != NULL && attr->block_count > 1) {
        const uint8_t *b0 = attr->blocks, *b1 = attr->blocks + RAPICA_BLOCK;
        uint16_t bal = MemBeToUint2byte(b1 + 4), premium = MemBeToUint2byte(b1 + 6);
        transit_print_kv("Balance", _GREEN_("%u JPY") " ( %u + %u premium )", bal + premium, bal, premium);
        transit_print_kv("Last use", "%04u-%02u-%02u %02u:%02u", 2000 + b0[0], b0[1], b0[2], b0[3], b0[4]);
        if (attr->block_count > 2) {
            transit_print_kv("Last fare", "%u JPY", MemBeToUint2byte(attr->blocks + (2 * RAPICA_BLOCK) + 1));
        }
    }

    const transit_felica_service_t *h = rapica_service(card, RAPICA_SERVICE_HISTORY);
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * RAPICA_BLOCK);
        char label[16], when[16], place[64];
        if (rapica_empty(b) || rapica_time_str(when, sizeof(when), b) == false) {
            continue;
        }
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        rapica_place_str(place, sizeof(place), b);
        transit_print_kv(label, _YELLOW_("%s") "  %s ( %02X ), balance %u JPY%s", when,
                         rapica_type_str(b[12]), b[12], MemBeToUint2byte(b + 14), place);
    }
    return PM3_SUCCESS;
}

int rapica_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Rapica decode");

    // real blocks from jennychan.web.fc2.com: Kagoshima City, issued 2005-06-09, deposit 500
    static const uint8_t issue[RAPICA_BLOCK] = {
        0x23, 0x2F, 0x0A, 0x00, 0x00, 0x05, 0x06, 0x09, 0xB0, 0x00, 0x00, 0x00, 0x01, 0xF4, 0x02, 0x58,
    };
    // last use 2006-06-26 09:10, 1570 + 0 premium, last fare 180
    static const uint8_t attr[3 * RAPICA_BLOCK] = {
        0x05, 0x06, 0x1A, 0x09, 0x0A, 0x23, 0x2F, 0x05, 0x1A, 0xF0, 0x70, 0x00, 0x0A, 0x00, 0x01, 0x1D,
        0x40, 0x10, 0x00, 0x00, 0x06, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x12, 0x16,
        0x84, 0x00, 0xB4, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    // tram alight 06-26 13:19, balance 1750; Hayashida Bus board; empty record
    static const uint8_t hist[3 * RAPICA_BLOCK] = {
        0x27, 0x25, 0x27, 0x10, 0x1E, 0x86, 0x10, 0x00, 0x02, 0x00, 0x4E, 0x90, 0x41, 0x00, 0x06, 0xD6,
        0x27, 0x23, 0x47, 0x55, 0x50, 0x01, 0xD6, 0x00, 0x4E, 0x46, 0x00, 0x1B, 0x30, 0x00, 0x07, 0x8A,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    };

    const transit_felica_service_t svc[] = {
        { RAPICA_SERVICE_ISSUE, 1, issue }, { RAPICA_SERVICE_ATTR, 3, attr }, { RAPICA_SERVICE_HISTORY, 3, hist },
    };
    transit_felica_system_t sys = { .system_code = RAPICA_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_rapica_card(&card), 1);
    char buf[64];
    ok &= transit_check("txn time valid", rapica_time_str(buf, sizeof(buf), hist), 1);
    ok &= transit_check_str("txn time", buf, "06-26 13:19");
    rapica_place_str(buf, sizeof(buf), hist);
    ok &= transit_check_str("txn place", buf, ", Kagoshima City stop 1E8610 route 0002");
    rapica_place_str(buf, sizeof(buf), hist + RAPICA_BLOCK);
    ok &= transit_check_str("group txn place", buf, ", Hayashida Bus stop 01D6 route 004E46");
    ok &= transit_check_str("txn type", rapica_type_str(hist[12]), "Alight");
    ok &= transit_check_str("charge type", rapica_type_str(0x40), "Charge");
    ok &= transit_check("txn balance", MemBeToUint2byte(hist + 14), 1750);
    ok &= transit_check_str("board type", rapica_type_str(hist[RAPICA_BLOCK + 12]), "Board");
    ok &= transit_check("empty record", rapica_empty(hist + (2 * RAPICA_BLOCK)), 1);
    ok &= transit_check_str("issuer", rapica_issuer_str(MemBeToUint2byte(issue)), "Rapica, Kagoshima City");
    if (ok) {
        ok &= (rapica_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_rapica_card(&card), 0);
    ok &= transit_felica_check_identify("identify", RAPICA_SYSTEM_CODE, "Rapica", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "Rapica", TRANSIT_ID_NONE);

    return transit_selftest_result("Rapica", ok);
}
