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
// OKICA (Okinawa, Japan) transit card parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parseokica.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define OKICA_BLOCK             16

static const transit_felica_service_t *okica_history(const transit_felica_card_t *card) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, OKICA_SYSTEM_CODE), OKICA_SERVICE_HISTORY);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_okica_card(const transit_felica_card_t *card) {
    return okica_history(card) != NULL;
}

transit_id_t okica_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, OKICA_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *okica_usage_str(uint32_t usage) {
    switch (usage) {
        case 0x16010002:
            return "Yui Rail ride";
        case 0x08020000:
            return "Yui Rail charge";
        case 0x08480000:
        case 0x08480400:
            return "Point charge";
        case 0x051F0000:
            return "Bus charge";
        case 0x050F000F:
            return "Bus ride";
        case 0x08070000:
            return "New issue";
        case 0x1F1F0000:
            return "Charge machine";
        default:
            return "?";
    }
}

// Yui Rail station or bus operator
static void okica_station_str(char *out, size_t outlen, uint16_t code) {
    char id[8];
    snprintf(id, sizeof(id), "%04X", code);
    const char *name = transit_station_field("okica", id, "name");
    if (name != NULL) {
        snprintf(out, outlen, "%s ( %s )", id, name);
    } else {
        snprintf(out, outlen, "%s", id);
    }
}

static bool okica_used(const uint8_t *b) {
    return MemBeToUint2byte(b + 4) != 0;
}

int okica_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_okica_card(card) == false) {
        return PM3_EINVARG;
    }

    const transit_felica_system_t *sys = transit_felica_find_system(card, OKICA_SYSTEM_CODE);
    const transit_felica_service_t *h = okica_history(card);

    transit_print_header("OKICA");
    transit_print_kv("IDm", "%s", sprint_hex_inrow(sys->idm, sizeof(sys->idm)));
    if (okica_used(h->blocks)) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), MemLeToUint2byte(h->blocks + 10));
    } else {
        transit_print_kv("Balance", "no history yet");
    }

    for (uint16_t i = 0; i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * OKICA_BLOCK);
        if (okica_used(b) == false) {
            continue;
        }
        uint16_t date = MemBeToUint2byte(b + 4);
        uint16_t bal = MemLeToUint2byte(b + 10);
        char label[16], amount[24], from[48], to[48], stops[112];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        amount[0] = '\0';
        if (i + 1 < h->block_count && okica_used(b + OKICA_BLOCK)) {
            snprintf(amount, sizeof(amount), ", %+d JPY", (int)bal - (int)MemLeToUint2byte(b + OKICA_BLOCK + 10));
        }
        stops[0] = '\0';
        if (MemBeToUint4byte(b + 6) != 0) {
            okica_station_str(from, sizeof(from), MemBeToUint2byte(b + 6));
            okica_station_str(to, sizeof(to), MemBeToUint2byte(b + 8));
            snprintf(stops, sizeof(stops), ", %s -> %s", from, to);
        }
        transit_print_kv(label, _YELLOW_("%04u-%02u-%02u") "  %s ( %08X )%s, balance %u JPY, seq %u%s",
                         2000 + (date >> 9), (date >> 5) & 0x0F, date & 0x1F, okica_usage_str(MemBeToUint4byte(b)),
                         MemBeToUint4byte(b), amount, bal, MemBeToUint2byte(b + 13), stops);
    }
    return PM3_SUCCESS;
}

int okica_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing OKICA decode");

    // block 0: Yui Rail Naha Kuko -> Shuri on 2024-09-27, 340 JPY, seq 2
    // block 1: OKICA dump, new issue on 2024-09-26 with 500 JPY, seq 1
    static const uint8_t hist[2 * OKICA_BLOCK] = {
        0x16, 0x01, 0x00, 0x02, 0x31, 0x3B, 0xDC, 0x01, 0xDC, 0x1F, 0xA0, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x08, 0x07, 0x00, 0x00, 0x31, 0x3A, 0x00, 0x00, 0x00, 0x00, 0xF4, 0x01, 0x00, 0x00, 0x01, 0x00,
    };

    const transit_felica_service_t svc[] = { { OKICA_SERVICE_HISTORY, 2, hist } };
    transit_felica_system_t sys = { .system_code = OKICA_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_okica_card(&card), 1);
    ok &= transit_check_str("ride", okica_usage_str(MemBeToUint4byte(hist)), "Yui Rail ride");
    ok &= transit_check_str("new issue", okica_usage_str(MemBeToUint4byte(hist + OKICA_BLOCK)), "New issue");
    ok &= transit_check("issue balance", MemLeToUint2byte(hist + OKICA_BLOCK + 10), 500);
    char buf[48];
    okica_station_str(buf, sizeof(buf), 0xDC1F);
    ok &= transit_check_str("station", buf, "DC1F ( Shuri )");
    if (ok) {
        ok &= (okica_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_okica_card(&card), 0);
    ok &= transit_felica_check_identify("identify", OKICA_SYSTEM_CODE, "OKICA", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "OKICA", TRANSIT_ID_NONE);

    return transit_selftest_result("OKICA", ok);
}
