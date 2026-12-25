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
// University CO-OP (daigaku seikyo) e-money parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parseunivcoop.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

#define UNIVCOOP_BLOCK          16
#define UNIVCOOP_CLASS_MEMBER   0x04
#define UNIVCOOP_TXN_PAYMENT    0x01
#define UNIVCOOP_TXN_CHARGE     0x05

static const transit_felica_service_t *univcoop_service(const transit_felica_card_t *card, uint16_t code, uint16_t min_blocks) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, UNIVCOOP_SYSTEM_CODE), code);
    return (s != NULL && s->block_count >= min_blocks && s->blocks != NULL) ? s : NULL;
}

// BCD digits as a number, -1 on a non digit nibble
static int64_t univcoop_bcd(const uint8_t *d, size_t n) {
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        int b = transit_bcd(d[i]);
        if (b < 0) {
            return -1;
        }
        v = (v * 100) + b;
    }
    return v;
}

bool is_valid_univcoop_card(const transit_felica_card_t *card) {
    const transit_felica_service_t *m = univcoop_service(card, UNIVCOOP_SERVICE_MEMBER, 1);
    const transit_felica_service_t *b = univcoop_service(card, UNIVCOOP_SERVICE_BALANCE, 1);
    return (m != NULL && transit_is_zero(m->blocks, UNIVCOOP_BLOCK) == false) ||
           (b != NULL && transit_is_zero(b->blocks, UNIVCOOP_BLOCK) == false);
}

transit_id_t univcoop_identify(const uint16_t *system_codes, size_t count) {
    (void)system_codes;
    (void)count;
    return TRANSIT_ID_NONE;
}

// BCD YYYYMMDDhhmmss, false when a field is out of range
static bool univcoop_time_str(char *out, size_t outlen, const uint8_t *d) {
    int64_t year = univcoop_bcd(d, 2);
    int month = transit_bcd(d[2]), day = transit_bcd(d[3]);
    int hour = transit_bcd(d[4]), min = transit_bcd(d[5]), sec = transit_bcd(d[6]);
    if (year < 0 || month < 1 || month > 12 || day < 1 || day > 31 ||
            hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return false;
    }
    snprintf(out, outlen, "%04d-%02d-%02d %02d:%02d:%02d", (int)year, month, day, hour, min, sec);
    return true;
}

static void univcoop_print_member(const transit_felica_service_t *m) {
    const uint8_t *d = m->blocks;
    int64_t number = univcoop_bcd(d, 6);
    if (number >= 0) {
        transit_print_kv("Member number", _YELLOW_("%012lld"), (long long)number);
    } else {
        transit_print_kv("Member number", "%02X%02X%02X%02X%02X%02X", d[0], d[1], d[2], d[3], d[4], d[5]);
    }
    transit_print_kv("Number class", "%02X%s", d[6], (d[6] == UNIVCOOP_CLASS_MEMBER) ? " ( member )" : "");

    if (m->block_count > 1) {
        const uint8_t *b1 = d + UNIVCOOP_BLOCK;
        transit_print_kv("Meal card", "%s", (b1[0] != 0) ? _GREEN_("used") : "not used");
        int yy = transit_bcd(b1[2]), mm = transit_bcd(b1[3]), dd = transit_bcd(b1[4]);
        int64_t amount = univcoop_bcd(b1 + 5, 3);
        // without the meal card this looks like the registration date
        if (yy >= 0 && mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31) {
            if (b1[0] != 0 && amount >= 0) {
                transit_print_kv("Meal last use", _YELLOW_("20%02d-%02d-%02d") ", %lld JPY that day", yy, mm, dd, (long long)amount);
            } else {
                transit_print_kv("Meal date", _YELLOW_("20%02d-%02d-%02d"), yy, mm, dd);
            }
        }
    }

    if (m->block_count > 2) {
        // stored as points * 10
        uint32_t points = (uint32_t)transit_bits_be(d + (2 * UNIVCOOP_BLOCK), 4, 0, 32);
        transit_print_kv("Points", _YELLOW_("%u.%u"), points / 10U, points % 10U);
    }
}

int univcoop_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_univcoop_card(card) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("University CO-OP");
    const transit_felica_service_t *m = univcoop_service(card, UNIVCOOP_SERVICE_MEMBER, 1);
    if (m != NULL) {
        univcoop_print_member(m);
    }

    const transit_felica_service_t *bal = univcoop_service(card, UNIVCOOP_SERVICE_BALANCE, 1);
    if (bal != NULL) {
        transit_print_kv("Balance", _GREEN_("%u JPY"), (unsigned)transit_bits_le(bal->blocks, UNIVCOOP_BLOCK, 0, 32));
        int64_t uses = univcoop_bcd(bal->blocks + 13, 3);
        if (uses >= 0) {
            transit_print_kv("Usage count", "%lld", (long long)uses);
        }
    }

    // newest first
    const transit_felica_service_t *h = univcoop_service(card, UNIVCOOP_SERVICE_HISTORY, 1);
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * UNIVCOOP_BLOCK);
        if (transit_is_zero(b, UNIVCOOP_BLOCK)) {
            continue;
        }
        char label[16], when[32];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)i + 1U);
        if (univcoop_time_str(when, sizeof(when), b) == false) {
            snprintf(when, sizeof(when), "%s", TRANSIT_NA);
        }
        int64_t amount = univcoop_bcd(b + 8, 3);
        int64_t balance = univcoop_bcd(b + 11, 3);
        const char *type = (b[7] == UNIVCOOP_TXN_PAYMENT) ? "payment" : (b[7] == UNIVCOOP_TXN_CHARGE) ? "charge" : "other";
        transit_print_kv(label, _YELLOW_("%s") "  %s ( %02X ), %s%lld JPY, balance %lld JPY", when, type, b[7],
                         (b[7] == UNIVCOOP_TXN_PAYMENT) ? "-" : "+", (long long)amount, (long long)balance);
    }
    return PM3_SUCCESS;
}

int univcoop_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing University CO-OP decode");

    // member 001234567890, meal card used 2016-11-22 for 520 JPY, 123.4 points
    static const uint8_t member[3 * UNIVCOOP_BLOCK] = {
        0x00, 0x12, 0x34, 0x56, 0x78, 0x90, UNIVCOOP_CLASS_MEMBER, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x01, 0x00, 0x16, 0x11, 0x22, 0x00, 0x05, 0x20, 0, 0, 0, 0, 0, 0, 0, 0,
        0x00, 0x00, 0x04, 0xD2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    // 1480 JPY, 37 uses
    static const uint8_t bal[UNIVCOOP_BLOCK] = { 0xC8, 0x05, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x37 };
    // payment of 520 JPY on 2016-11-22 12:05:30, balance 1480 JPY
    static const uint8_t hist[2 * UNIVCOOP_BLOCK] = {
        0x20, 0x16, 0x11, 0x22, 0x12, 0x05, 0x30, UNIVCOOP_TXN_PAYMENT, 0x00, 0x05, 0x20, 0x00, 0x14, 0x80, 0, 0,
    };

    const transit_felica_service_t svc[] = {
        { UNIVCOOP_SERVICE_MEMBER, 3, member }, { UNIVCOOP_SERVICE_HISTORY, 2, hist }, { UNIVCOOP_SERVICE_BALANCE, 1, bal },
    };
    transit_felica_system_t sys = { .system_code = UNIVCOOP_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_univcoop_card(&card), 1);
    ok &= transit_check("member number", (uint64_t)univcoop_bcd(member, 6), 1234567890ULL);
    ok &= transit_check("points x10", transit_bits_be(member + (2 * UNIVCOOP_BLOCK), 4, 0, 32), 1234);
    ok &= transit_check("balance", transit_bits_le(bal, sizeof(bal), 0, 32), 1480);
    ok &= transit_check("usage count", (uint64_t)univcoop_bcd(bal + 13, 3), 37);
    ok &= transit_check("txn balance", (uint64_t)univcoop_bcd(hist + 11, 3), 1480);
    char buf[32];
    univcoop_time_str(buf, sizeof(buf), hist);
    ok &= transit_check_str("txn time", buf, "2016-11-22 12:05:30");
    if (ok) {
        ok &= (univcoop_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_univcoop_card(&card), 0);

    return transit_selftest_result("University CO-OP", ok);
}
