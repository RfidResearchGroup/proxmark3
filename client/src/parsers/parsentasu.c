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
// N+ Card (Nagasaki, Japan) transit card parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsentasu.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define NTASU_BLOCK             16

static const transit_felica_service_t *ntasu_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, NTASU_SYSTEM_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_ntasu_card(const transit_felica_card_t *card) {
    return ntasu_service(card, NTASU_SERVICE_HISTORY) != NULL || ntasu_service(card, NTASU_SERVICE_BALANCE) != NULL;
}

transit_id_t ntasu_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, NTASU_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *ntasu_type_str(uint8_t type) {
    switch (type) {
        case 0x10:
            return "New issue";
        case 0x40:
            return "Bus";
        case 0x50:
            return "Charge";
        case 0xC0:
            return "Shopping";
        default:
            return "?";
    }
}

// date word as Suica, then hour, minute, second bytes
static void ntasu_time_str(char *out, size_t outlen, const uint8_t *b) {
    uint16_t d = MemBeToUint2byte(b);
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u:%02u", 2000 + (d >> 9), (d >> 5) & 0x0F, d & 0x1F, b[2], b[3], b[4]);
}

int ntasu_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_ntasu_card(card) == false) {
        return PM3_EINVARG;
    }

    const transit_felica_system_t *sys = transit_felica_find_system(card, NTASU_SYSTEM_CODE);
    transit_print_header("N+ Card");
    transit_print_kv("IDm", "%s", sprint_hex_inrow(sys->idm, sizeof(sys->idm)));

    // balance little endian in block 1
    const transit_felica_service_t *bal = ntasu_service(card, NTASU_SERVICE_BALANCE);
    if (bal != NULL && bal->block_count > 1) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), MemLeToUint2byte(bal->blocks + NTASU_BLOCK + 5));
    }

    const transit_felica_service_t *h = ntasu_service(card, NTASU_SERVICE_HISTORY);
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * NTASU_BLOCK);
        if (transit_is_zero(b, NTASU_BLOCK)) {
            continue;
        }
        char label[16], when[32], amount[24];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        ntasu_time_str(when, sizeof(when), b);
        uint16_t balance = MemBeToUint2byte(b + 14);
        amount[0] = '\0';
        if (i + 1 < h->block_count && transit_is_zero(b + NTASU_BLOCK, NTASU_BLOCK) == false) {
            snprintf(amount, sizeof(amount), ", %+d JPY", (int)balance - (int)MemBeToUint2byte(b + NTASU_BLOCK + 14));
        }
        transit_print_kv(label, _YELLOW_("%s") "  %s ( %02X )%s, balance %u JPY", when, ntasu_type_str(b[13]), b[13], amount, balance);
    }
    return PM3_SUCCESS;
}

int ntasu_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing N+ Card decode");

    // 850 JPY
    static uint8_t bal[2 * NTASU_BLOCK];
    memset(bal, 0, sizeof(bal));
    bal[NTASU_BLOCK + 5] = 0x52;
    bal[NTASU_BLOCK + 6] = 0x03;
    // bus ride 2025-03-14 07:45:30 leaving 850 JPY, after a 1000 JPY charge
    static uint8_t hist[2 * NTASU_BLOCK];
    memset(hist, 0, sizeof(hist));
    transit_set_bits_be(hist, 2, 0, 7, 25);
    transit_set_bits_be(hist, 2, 7, 4, 3);
    transit_set_bits_be(hist, 2, 11, 5, 14);
    hist[2] = 7;
    hist[3] = 45;
    hist[4] = 30;
    hist[13] = 0x40;
    hist[15] = 0x52;
    hist[14] = 0x03;
    memcpy(hist + NTASU_BLOCK, hist, 5);
    hist[NTASU_BLOCK + 13] = 0x50;
    hist[NTASU_BLOCK + 14] = 0x03;
    hist[NTASU_BLOCK + 15] = 0xE8;

    const transit_felica_service_t svc[] = { { NTASU_SERVICE_BALANCE, 2, bal }, { NTASU_SERVICE_HISTORY, 2, hist } };
    transit_felica_system_t sys = { .system_code = NTASU_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_ntasu_card(&card), 1);
    ok &= transit_check("balance", MemLeToUint2byte(bal + NTASU_BLOCK + 5), 850);
    char buf[32];
    ntasu_time_str(buf, sizeof(buf), hist);
    ok &= transit_check_str("txn time", buf, "2025-03-14 07:45:30");
    ok &= transit_check_str("txn type", ntasu_type_str(hist[13]), "Bus");
    ok &= transit_check("txn balance", MemBeToUint2byte(hist + 14), 850);
    if (ok) {
        ok &= (ntasu_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_ntasu_card(&card), 0);
    ok &= transit_felica_check_identify("identify", NTASU_SYSTEM_CODE, "N+ Card", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "N+ Card", TRANSIT_ID_NONE);

    return transit_selftest_result("N+ Card", ok);
}
