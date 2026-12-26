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
// DO! card / Asaca (Asahikawa, Japan) bus card parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsedocard.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define DOCARD_BLOCK            16

static const transit_felica_service_t *docard_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, DOCARD_SYSTEM_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_docard_card(const transit_felica_card_t *card) {
    return docard_service(card, DOCARD_SERVICE_HISTORY) != NULL;
}

transit_id_t docard_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, DOCARD_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *docard_name(uint16_t code) {
    switch (code) {
        case 0x0102:
            return "Asaca, Asahikawa Denki Kido";
        case 0x0103:
            return "DO! card, Dohoku Bus";
        default:
            return "unknown";
    }
}

static const char *docard_type_str(uint8_t type) {
    switch (type) {
        case 0x02:
        case 0x03:
        case 0x07:
        case 0x12:
            return "Fare";
        case 0x08:
        case 0x15:
        case 0x1F:
        case 0x20:
            return "Charge";
        case 0x14:
        case 0x1E:
        case 0x2D:
            return "New issue";
        default:
            return "?";
    }
}

// type 02 keeps the amount one byte later
static uint16_t docard_amount(const uint8_t *b) {
    return (b[12] == 0x02) ? MemBeToUint2byte(b + 9) : MemBeToUint2byte(b + 8);
}

int docard_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_docard_card(card) == false) {
        return PM3_EINVARG;
    }

    const transit_felica_system_t *sys = transit_felica_find_system(card, DOCARD_SYSTEM_CODE);
    const transit_felica_service_t *h = docard_service(card, DOCARD_SERVICE_HISTORY);

    transit_print_header("DO! card / Asaca");
    transit_print_kv("IDm", "%s", sprint_hex_inrow(sys->idm, sizeof(sys->idm)));

    const transit_felica_service_t *info = docard_service(card, DOCARD_SERVICE_INFO);
    if (info != NULL) {
        uint16_t code = MemBeToUint2byte(info->blocks);
        uint16_t d = MemBeToUint2byte(info->blocks + 8);
        transit_print_kv("Card", _YELLOW_("%s") " ( %04X )", docard_name(code), code);
        if (d != 0) {
            transit_print_kv("Issued", "%04u-%02u-%02u", 2000 + (d >> 9), (d >> 5) & 0x0F, d & 0x1F);
        }
    }

    transit_print_kv("Balance", _GREEN_("%u JPY"), MemBeToUint2byte(h->blocks + 14));

    for (uint16_t i = 0; i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * DOCARD_BLOCK);
        if (transit_is_zero(b, DOCARD_BLOCK) || b[0] < 1 || b[0] > 12 || b[1] < 1 || b[1] > 31) {
            continue;
        }
        char label[16];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        transit_print_kv(label, _YELLOW_("%02u-%02u") "  %s ( %02X ), %u JPY, balance %u JPY, seq %u, stops %02X%02X -> %02X%02X",
                         b[0], b[1], docard_type_str(b[12]), b[12], docard_amount(b), MemBeToUint2byte(b + 14), b[11],
                         b[2], b[3], b[6], b[7]);
    }
    return PM3_SUCCESS;
}

int docard_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing DO! card decode");

    // block from the mimoex blog: fare 260 JPY on 02-17, balance 550, seq 0x45
    // block from the TransitICScanner doc: new issue 1650 JPY on 02-21
    static const uint8_t hist[2 * DOCARD_BLOCK] = {
        0x02, 0x11, 0x0E, 0x01, 0x09, 0x27, 0x1A, 0x2E, 0x22, 0x01, 0x04, 0x45, 0x02, 0x00, 0x02, 0x26,
        0x02, 0x15, 0x0A, 0x30, 0x02, 0x03, 0x06, 0xA6, 0x06, 0x72, 0x00, 0x01, 0x1E, 0x00, 0x06, 0x72,
    };
    // DO! card issued 2024-02-21
    static uint8_t info[DOCARD_BLOCK];
    memset(info, 0, sizeof(info));
    info[1] = 0x03;
    info[0] = 0x01;
    transit_set_bits_be(info + 8, 2, 0, 7, 24);
    transit_set_bits_be(info + 8, 2, 7, 4, 2);
    transit_set_bits_be(info + 8, 2, 11, 5, 21);

    const transit_felica_service_t svc[] = { { DOCARD_SERVICE_INFO, 1, info }, { DOCARD_SERVICE_HISTORY, 2, hist } };
    transit_felica_system_t sys = { .system_code = DOCARD_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_docard_card(&card), 1);
    ok &= transit_check("fare amount", docard_amount(hist), 260);
    ok &= transit_check("fare balance", MemBeToUint2byte(hist + 14), 550);
    ok &= transit_check_str("fare type", docard_type_str(hist[12]), "Fare");
    ok &= transit_check("issue amount", docard_amount(hist + DOCARD_BLOCK), 1650);
    ok &= transit_check_str("issue type", docard_type_str(hist[DOCARD_BLOCK + 12]), "New issue");
    ok &= transit_check_str("card", docard_name(MemBeToUint2byte(info)), "DO! card, Dohoku Bus");
    if (ok) {
        ok &= (docard_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_docard_card(&card), 0);
    ok &= transit_felica_check_identify("identify", DOCARD_SYSTEM_CODE, "DO! card", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "DO! card", TRANSIT_ID_NONE);

    return transit_selftest_result("DO! card", ok);
}
