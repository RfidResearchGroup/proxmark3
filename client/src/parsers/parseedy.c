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
// Edy (Rakuten Edy, Japan) parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parseedy.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

#define EDY_BLOCK               16
#define EDY_MODE_DEBIT          0x20
#define EDY_MODE_CHARGE         0x02
#define EDY_MODE_GIFT           0x04

static const transit_felica_service_t *edy_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, EDY_SYSTEM_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_edy_card(const transit_felica_card_t *card) {
    return edy_service(card, EDY_SERVICE_ID) != NULL || edy_service(card, EDY_SERVICE_BALANCE) != NULL;
}

// cards with other systems (Suica, ...) carry a common area too
transit_id_t edy_identify(const uint16_t *system_codes, size_t count) {
    if (system_codes == NULL || count == 0) {
        return TRANSIT_ID_NONE;
    }
    for (size_t i = 0; i < count; i++) {
        if (system_codes[i] != EDY_SYSTEM_CODE) {
            return TRANSIT_ID_NONE;
        }
    }
    return TRANSIT_ID_POSSIBLE;
}

// days since 2000 in the top 15 bits, seconds of the day below, Tokyo local time
static void edy_time_str(char *out, size_t outlen, uint32_t v) {
    if (v == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, ((int64_t)((v >> 17) + TRANSIT_DAYS_TO_2000) * 86400) + (v & 0x1FFFF));
}

static const char *edy_mode_str(uint8_t mode) {
    switch (mode) {
        case EDY_MODE_DEBIT:
            return "payment";
        case EDY_MODE_CHARGE:
            return "charge";
        case EDY_MODE_GIFT:
            return "gift";
        default:
            return "other";
    }
}

int edy_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_edy_card(card) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Edy");
    const transit_felica_service_t *id = edy_service(card, EDY_SERVICE_ID);
    if (id != NULL) {
        const uint8_t *d = id->blocks + 2;
        transit_print_kv("Card number", _YELLOW_("%02X%02X %02X%02X %02X%02X %02X%02X"), d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
    }
    const transit_felica_service_t *bal = edy_service(card, EDY_SERVICE_BALANCE);
    if (bal != NULL) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), (unsigned)transit_bits_le(bal->blocks, EDY_BLOCK, 0, 24));
    }

    const transit_felica_service_t *h = edy_service(card, EDY_SERVICE_HISTORY);
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * EDY_BLOCK);
        if (transit_is_zero(b, EDY_BLOCK)) {
            continue;
        }
        char label[16], when[32];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        edy_time_str(when, sizeof(when), (uint32_t)transit_bits_be(b + 4, 4, 0, 32));
        uint32_t amount = (uint32_t)transit_bits_be(b + 8, 4, 0, 32);
        transit_print_kv(label, _YELLOW_("%s") "  %s, %s%u JPY, balance %u JPY, seq %u", when, edy_mode_str(b[0]),
                         (b[0] == EDY_MODE_DEBIT) ? "-" : "+", amount, (unsigned)transit_bits_be(b + 12, 4, 0, 32),
                         (unsigned)transit_bits_be(b + 1, 3, 0, 24));
    }
    return PM3_SUCCESS;
}

int edy_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Edy decode");

    static const uint8_t id[16] = { 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
    // 1234 JPY
    static const uint8_t bal[16] = { 0xD2, 0x04, 0x00 };
    // payment of 320 JPY on 2015-04-01 12:30:15, sequence 7, balance 1234
    static uint8_t hist[2 * 16];
    memset(hist, 0, sizeof(hist));
    uint32_t v = ((uint32_t)(transit_days_from_civil(2015, 4, 1) - TRANSIT_DAYS_TO_2000) << 17) | ((12 * 3600) + (30 * 60) + 15);
    hist[0] = EDY_MODE_DEBIT;
    hist[3] = 7;
    transit_set_bits_be(hist + 4, 4, 0, 32, v);
    transit_set_bits_be(hist + 8, 4, 0, 32, 320);
    transit_set_bits_be(hist + 12, 4, 0, 32, 1234);

    const transit_felica_service_t svc[] = {
        { EDY_SERVICE_ID, 1, id }, { EDY_SERVICE_BALANCE, 1, bal }, { EDY_SERVICE_HISTORY, 2, hist },
    };
    transit_felica_system_t sys = { .system_code = EDY_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_edy_card(&card), 1);
    ok &= transit_check("balance", transit_bits_le(bal, sizeof(bal), 0, 24), 1234);
    char buf[32];
    edy_time_str(buf, sizeof(buf), (uint32_t)transit_bits_be(hist + 4, 4, 0, 32));
    ok &= transit_check_str("txn time", buf, "2015-04-01 12:30:15");
    if (ok) {
        ok &= (edy_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_edy_card(&card), 0);
    ok &= transit_felica_check_identify("identify", EDY_SYSTEM_CODE, "Edy", TRANSIT_ID_POSSIBLE);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "Edy", TRANSIT_ID_NONE);

    return transit_selftest_result("Edy", ok);
}
