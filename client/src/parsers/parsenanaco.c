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
// nanaco (Seven & i, Japan) e-money parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsenanaco.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

#define NANACO_BLOCK            16

static const transit_felica_service_t *nanaco_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, NANACO_AREA_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_nanaco_card(const transit_felica_card_t *card) {
    const transit_felica_service_t *s = nanaco_service(card, NANACO_SERVICE_NUMBER);
    return (s != NULL && transit_is_zero(s->blocks, 8) == false);
}

transit_id_t nanaco_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, NANACO_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *nanaco_type_str(uint8_t type) {
    switch (type) {
        case 0x47:
            return "Purchase";
        case 0x5C:
        case 0x6F:
        case 0x70:
            return "Charge";
        case 0x35:
            return "Transfer";
        case 0x83:
            return "Point exchange";
        default:
            return "?";
    }
}

// year 11 bits from 2000, month 4, day 5, hour 6, minute 6
static void nanaco_time_str(char *out, size_t outlen, const uint8_t *d) {
    uint32_t v = MemBeToUint4byte(d);
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u", 2000 + (v >> 21), (v >> 17) & 0x0F, (v >> 12) & 0x1F,
             (v >> 6) & 0x3F, v & 0x3F);
}

int nanaco_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_nanaco_card(card) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("nanaco");
    const uint8_t *n = nanaco_service(card, NANACO_SERVICE_NUMBER)->blocks;
    transit_print_kv("Card number", _YELLOW_("%02X%02X-%02X%02X-%02X%02X-%02X%02X"), n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]);

    const transit_felica_service_t *bal = nanaco_service(card, NANACO_SERVICE_BALANCE);
    if (bal != NULL) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), (unsigned)MemLeToUint4byte(bal->blocks));
    }

    // two point counters in the last block
    const transit_felica_service_t *pts = nanaco_service(card, NANACO_SERVICE_POINTS);
    if (pts != NULL) {
        const uint8_t *p = pts->blocks + ((size_t)(pts->block_count - 1) * NANACO_BLOCK);
        transit_print_kv("Points", "%u", (unsigned)(transit_bits_be(p, 3, 0, 24) + transit_bits_be(p + 5, 3, 0, 24)));
    }

    const transit_felica_service_t *h = nanaco_service(card, NANACO_SERVICE_HISTORY);
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * NANACO_BLOCK);
        if (transit_is_zero(b, NANACO_BLOCK)) {
            continue;
        }
        char label[16], when[32];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        nanaco_time_str(when, sizeof(when), b + 9);
        transit_print_kv(label, _YELLOW_("%s") "  %s ( %02X ), %u JPY, balance %u JPY", when, nanaco_type_str(b[0]), b[0],
                         (unsigned)MemBeToUint4byte(b + 1), (unsigned)MemBeToUint4byte(b + 5));
    }
    return PM3_SUCCESS;
}

int nanaco_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing nanaco decode");

    static const uint8_t num[NANACO_BLOCK] = { 0x76, 0x00, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12 };
    // 1234 JPY
    static const uint8_t bal[NANACO_BLOCK] = { 0xD2, 0x04 };
    // 10 + 5 points
    static const uint8_t pts[2 * NANACO_BLOCK] = { [16] = 0x00, [17] = 0x00, [18] = 0x0A, [21] = 0x00, [22] = 0x00, [23] = 0x05 };
    // purchase of 300 JPY on 2021-07-15 18:42, balance 1234
    static uint8_t hist[NANACO_BLOCK];
    memset(hist, 0, sizeof(hist));
    hist[0] = 0x47;
    transit_set_bits_be(hist + 1, 4, 0, 32, 300);
    transit_set_bits_be(hist + 5, 4, 0, 32, 1234);
    transit_set_bits_be(hist + 9, 4, 0, 11, 21);
    transit_set_bits_be(hist + 9, 4, 11, 4, 7);
    transit_set_bits_be(hist + 9, 4, 15, 5, 15);
    transit_set_bits_be(hist + 9, 4, 20, 6, 18);
    transit_set_bits_be(hist + 9, 4, 26, 6, 42);

    const transit_felica_service_t svc[] = {
        { NANACO_SERVICE_NUMBER, 1, num }, { NANACO_SERVICE_BALANCE, 1, bal },
        { NANACO_SERVICE_POINTS, 2, pts }, { NANACO_SERVICE_HISTORY, 1, hist },
    };
    transit_felica_system_t sys = { .system_code = NANACO_AREA_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_nanaco_card(&card), 1);
    ok &= transit_check("balance", MemLeToUint4byte(bal), 1234);
    char buf[32];
    nanaco_time_str(buf, sizeof(buf), hist + 9);
    ok &= transit_check_str("txn time", buf, "2021-07-15 18:42");
    ok &= transit_check_str("txn type", nanaco_type_str(hist[0]), "Purchase");
    if (ok) {
        ok &= (nanaco_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_nanaco_card(&card), 0);
    ok &= transit_felica_check_identify("identify", NANACO_SYSTEM_CODE, "nanaco", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "nanaco", TRANSIT_ID_NONE);

    return transit_selftest_result("nanaco", ok);
}
