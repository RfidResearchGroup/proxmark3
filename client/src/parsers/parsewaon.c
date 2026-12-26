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
// WAON (AEON, Japan) e-money parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsewaon.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

#define WAON_BLOCK              16

typedef struct {
    uint8_t type;
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint32_t balance;
    uint32_t amount;
} waon_txn_t;

static const transit_felica_service_t *waon_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, WAON_AREA_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_waon_card(const transit_felica_card_t *card) {
    const transit_felica_service_t *s = waon_service(card, WAON_SERVICE_NUMBER);
    return (s != NULL && transit_is_zero(s->blocks, 8) == false);
}

transit_id_t waon_identify(const uint16_t *system_codes, size_t count) {
    (void)system_codes;
    (void)count;
    return TRANSIT_ID_NONE;
}

static const char *waon_type_str(uint8_t type) {
    switch (type) {
        case 0x04:
            return "Purchase";
        case 0x0C:
        case 0x10:
            return "Charge";
        case 0x08:
            return "Return";
        case 0x18:
            return "Point download";
        case 0x28:
            return "Refund";
        case 0x1C:
        case 0x20:
        case 0x30:
            return "Auto charge";
        case 0x3C:
            return "Moved to new card";
        case 0x7C:
            return "Point exchange";
        default:
            return "?";
    }
}

// bit offsets in the record block
static void waon_read_txn(const uint8_t *b, waon_txn_t *t) {
    t->type = b[1];
    t->year = 2005 + (uint16_t)transit_bits_be(b, WAON_BLOCK, 16, 5);
    t->month = (uint8_t)transit_bits_be(b, WAON_BLOCK, 21, 4);
    t->day = (uint8_t)transit_bits_be(b, WAON_BLOCK, 25, 5);
    t->hour = (uint8_t)transit_bits_be(b, WAON_BLOCK, 30, 5);
    t->minute = (uint8_t)transit_bits_be(b, WAON_BLOCK, 35, 6);
    t->balance = (uint32_t)transit_bits_be(b, WAON_BLOCK, 41, 18);
    // payments and charges use separate fields
    t->amount = (uint32_t)transit_bits_be(b, WAON_BLOCK, 59, 18);
    if (t->amount == 0) {
        t->amount = (uint32_t)transit_bits_be(b, WAON_BLOCK, 77, 17);
    }
}

int waon_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_waon_card(card) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("WAON");
    const uint8_t *n = waon_service(card, WAON_SERVICE_NUMBER)->blocks;
    transit_print_kv("Card number", _YELLOW_("%02X%02X %02X%02X %02X%02X %02X%02X"), n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]);

    const transit_felica_service_t *bal = waon_service(card, WAON_SERVICE_BALANCE);
    if (bal != NULL) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), (unsigned)MemLeToUint4byte(bal->blocks));
    }
    const transit_felica_service_t *pts = waon_service(card, WAON_SERVICE_POINTS);
    if (pts != NULL) {
        transit_print_kv("Points", "%u", (unsigned)transit_bits_be(pts->blocks, 3, 0, 24));
    }

    // records in the odd blocks 1, 3 and 5
    const transit_felica_service_t *h = waon_service(card, WAON_SERVICE_HISTORY);
    for (uint16_t i = 1; h != NULL && i < h->block_count && i <= 5; i += 2) {
        const uint8_t *b = h->blocks + ((size_t)i * WAON_BLOCK);
        if (transit_is_zero(b, WAON_BLOCK)) {
            continue;
        }
        waon_txn_t t;
        waon_read_txn(b, &t);
        char label[16];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)(i / 2) + 1U);
        transit_print_kv(label, _YELLOW_("%04u-%02u-%02u %02u:%02u") "  %s ( %02X ), %u JPY, balance %u JPY",
                         t.year, t.month, t.day, t.hour, t.minute, waon_type_str(t.type), t.type, (unsigned)t.amount, (unsigned)t.balance);
    }
    return PM3_SUCCESS;
}

int waon_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing WAON decode");

    static const uint8_t num[WAON_BLOCK] = { 0x69, 0x00, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12 };
    // 777 JPY, 42 points
    static const uint8_t bal[WAON_BLOCK] = { 0x09, 0x03 };
    static const uint8_t pts[WAON_BLOCK] = { 0x00, 0x00, 0x2A };
    // block 1: purchase of 223 JPY on 2023-11-05 09:07, balance 777
    // block 3: charge of 1000 JPY
    static uint8_t hist[4 * WAON_BLOCK];
    memset(hist, 0, sizeof(hist));
    uint8_t *p = hist + WAON_BLOCK, *c = hist + (3 * WAON_BLOCK);
    p[1] = 0x04;
    transit_set_bits_be(p, WAON_BLOCK, 16, 5, 18);
    transit_set_bits_be(p, WAON_BLOCK, 21, 4, 11);
    transit_set_bits_be(p, WAON_BLOCK, 25, 5, 5);
    transit_set_bits_be(p, WAON_BLOCK, 30, 5, 9);
    transit_set_bits_be(p, WAON_BLOCK, 35, 6, 7);
    transit_set_bits_be(p, WAON_BLOCK, 41, 18, 777);
    transit_set_bits_be(p, WAON_BLOCK, 59, 18, 223);
    c[1] = 0x0C;
    transit_set_bits_be(c, WAON_BLOCK, 16, 5, 18);
    transit_set_bits_be(c, WAON_BLOCK, 21, 4, 11);
    transit_set_bits_be(c, WAON_BLOCK, 25, 5, 4);
    transit_set_bits_be(c, WAON_BLOCK, 41, 18, 1000);
    transit_set_bits_be(c, WAON_BLOCK, 77, 17, 1000);

    const transit_felica_service_t svc[] = {
        { WAON_SERVICE_NUMBER, 1, num }, { WAON_SERVICE_BALANCE, 1, bal },
        { WAON_SERVICE_POINTS, 1, pts }, { WAON_SERVICE_HISTORY, 4, hist },
    };
    transit_felica_system_t sys = { .system_code = WAON_AREA_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    waon_txn_t t;
    waon_read_txn(p, &t);
    bool ok = transit_check("detected", is_valid_waon_card(&card), 1);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u", t.year, t.month, t.day, t.hour, t.minute);
    ok &= transit_check_str("purchase time", buf, "2023-11-05 09:07");
    ok &= transit_check("purchase amount", t.amount, 223);
    ok &= transit_check("purchase balance", t.balance, 777);
    waon_read_txn(c, &t);
    ok &= transit_check("charge amount", t.amount, 1000);
    ok &= transit_check_str("charge type", waon_type_str(t.type), "Charge");
    if (ok) {
        ok &= (waon_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_waon_card(&card), 0);

    return transit_selftest_result("WAON", ok);
}
