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
// Kartu Multi Trip (KRL Commuterline, Jakarta) parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsekmt.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define KMT_BLOCK               16
#define KMT_TZ_OFFSET           (7 * 3600)
// seconds since 2000 UTC; older cards count from six hours earlier,
// the switch date is Metrodroid's guess
#define KMT_OLD_EPOCH_SHIFT     (6 * 3600)
#define KMT_EPOCH_SWITCH        ((int64_t)(TRANSIT_DAYS_TO_2000 + 6940) * 86400 - KMT_TZ_OFFSET)

#define KMT_TYPE_TOPUP          0
#define KMT_TYPE_TRAIN          1
#define KMT_TYPE_POS            2

static const transit_felica_service_t *kmt_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(transit_felica_find_system(card, KMT_SYSTEM_CODE), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_kmt_card(const transit_felica_card_t *card) {
    return kmt_service(card, KMT_SERVICE_ID) != NULL || kmt_service(card, KMT_SERVICE_BALANCE) != NULL;
}

transit_id_t kmt_identify(const uint16_t *system_codes, size_t count) {
    return transit_felica_has_system_code(system_codes, count, KMT_SYSTEM_CODE) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *kmt_station_str(uint16_t id) {
    char sid[8];
    snprintf(sid, sizeof(sid), "%04X", id);
    return transit_station_field("kmt", sid, "name");
}

// Jakarta local time
static void kmt_time_str(char *out, size_t outlen, uint32_t v) {
    if (v == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    int64_t utc = ((int64_t)TRANSIT_DAYS_TO_2000 * 86400) + v;
    if (utc < KMT_EPOCH_SWITCH) {
        utc -= KMT_OLD_EPOCH_SHIFT;
    }
    transit_datetime_str(out, outlen, utc + KMT_TZ_OFFSET);
}

static const char *kmt_type_str(uint8_t type) {
    switch (type) {
        case KMT_TYPE_TOPUP:
            return "top up";
        case KMT_TYPE_TRAIN:
            return "train";
        case KMT_TYPE_POS:
            return "shop";
        default:
            return "other";
    }
}

// unused records are zero or all FF
static bool kmt_record_empty(const uint8_t *b) {
    bool ff = true;
    for (size_t i = 0; i < KMT_BLOCK && ff; i++) {
        ff = (b[i] == 0xFF);
    }
    return ff || b[0] == 0 || transit_bits_be(b + 8, 2, 0, 16) == 0;
}

int kmt_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_kmt_card(card) == false) {
        return PM3_EINVARG;
    }

    char buf[48];
    transit_print_header("Kartu Multi Trip (Jakarta)");
    const transit_felica_service_t *id = kmt_service(card, KMT_SERVICE_ID);
    if (id != NULL) {
        bool ascii = true;
        for (uint8_t i = 0; i < KMT_BLOCK; i++) {
            ascii &= (isprint(id->blocks[i]) != 0);
        }
        if (ascii) {
            transit_print_kv("Card number", _YELLOW_("%.16s"), (const char *)id->blocks);
        } else {
            transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(id->blocks, KMT_BLOCK));
        }
    }
    const transit_felica_service_t *bal = kmt_service(card, KMT_SERVICE_BALANCE);
    if (bal != NULL) {
        transit_money_str(buf, sizeof(buf), (int32_t)transit_bits_le(bal->blocks, KMT_BLOCK, 0, 32), 0, "IDR");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
        transit_money_str(buf, sizeof(buf), (int32_t)transit_bits_le(bal->blocks + 4, 4, 0, 32), 0, "IDR");
        transit_print_kv("Last amount", "%s", buf);
        transit_print_kv("Transactions", "%u", (unsigned)transit_bits_be(bal->blocks + 13, 3, 0, 24));
    }

    const transit_felica_service_t *h = kmt_service(card, KMT_SERVICE_HISTORY);
    uint8_t n = 0;
    for (uint16_t i = 0; h != NULL && i < h->block_count; i++) {
        const uint8_t *b = h->blocks + ((size_t)i * KMT_BLOCK);
        uint16_t gate = (uint16_t)transit_bits_be(b + 8, 2, 0, 16);
        if (kmt_record_empty(b)) {
            continue;
        }
        char label[16], when[32], amount[24], station[32];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)++n);
        kmt_time_str(when, sizeof(when), (uint32_t)transit_bits_be(b, 4, 0, 32));
        int32_t a = (int32_t)transit_bits_be(b + 4, 4, 0, 32);
        // fares are stored as paid, top ups and shop payments as credit
        transit_money_str(amount, sizeof(amount), (b[12] == KMT_TYPE_TRAIN) ? -a : a, 0, "IDR");
        const char *name = kmt_station_str(gate);
        if (name != NULL) {
            snprintf(station, sizeof(station), "%s", name);
        } else {
            snprintf(station, sizeof(station), "gate %04X", gate);
        }
        transit_print_kv(label, _YELLOW_("%s") "  %s, %s %s, %s, seq %u", when, kmt_type_str(b[12]),
                         (b[12] == KMT_TYPE_TRAIN) ? "exit" : "at", station, amount, (unsigned)transit_bits_be(b + 13, 3, 0, 24));
    }
    return PM3_SUCCESS;
}

int kmt_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Kartu Multi Trip decode");

    static const uint8_t id[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5' };
    // 25000 IDR, last 3000 IDR, 42 transactions
    static const uint8_t bal[16] = { 0xA8, 0x61, 0x00, 0x00, 0xB8, 0x0B, 0x00, 0x00, 0, 0, 0, 0, 0, 0x00, 0x00, 0x2A };
    // train to Manggarai, 3000 IDR, 2020-02-03 08:15:00 local
    // second record unused, all FF
    static uint8_t hist[2 * KMT_BLOCK];
    memset(hist, 0, KMT_BLOCK);
    memset(hist + KMT_BLOCK, 0xFF, KMT_BLOCK);
    uint32_t t = (uint32_t)(((int64_t)(transit_days_from_civil(2020, 2, 3) - TRANSIT_DAYS_TO_2000) * 86400) + (8 * 3600) + (15 * 60) - KMT_TZ_OFFSET);
    transit_set_bits_be(hist, 4, 0, 32, t);
    transit_set_bits_be(hist + 4, 4, 0, 32, 3000);
    transit_set_bits_be(hist + 8, 2, 0, 16, 0x0117);
    hist[12] = KMT_TYPE_TRAIN;
    hist[15] = 41;

    const transit_felica_service_t svc[] = {
        { KMT_SERVICE_ID, 1, id }, { KMT_SERVICE_BALANCE, 1, bal }, { KMT_SERVICE_HISTORY, 2, hist },
    };
    transit_felica_system_t sys = { .system_code = KMT_SYSTEM_CODE, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };

    bool ok = transit_check("detected", is_valid_kmt_card(&card), 1);
    ok &= transit_check("balance", transit_bits_le(bal, sizeof(bal), 0, 32), 25000);
    char buf[32];
    kmt_time_str(buf, sizeof(buf), t);
    ok &= transit_check_str("trip time", buf, "2020-02-03 08:15:00");
    // before 2019 the epoch is six hours earlier
    uint32_t old = (uint32_t)(((int64_t)(transit_days_from_civil(2018, 5, 6) - TRANSIT_DAYS_TO_2000) * 86400) + (12 * 3600));
    kmt_time_str(buf, sizeof(buf), old);
    ok &= transit_check_str("old epoch", buf, "2018-05-06 13:00:00");
    ok &= transit_check_str("station", kmt_station_str(0x0117), "Manggarai");
    ok &= transit_check("trip record used", kmt_record_empty(hist), 0);
    ok &= transit_check("FF record empty", kmt_record_empty(hist + KMT_BLOCK), 1);
    if (ok) {
        ok &= (kmt_parser_parse(&card) == PM3_SUCCESS);
    }

    sys.system_code = 0x0003;
    ok &= transit_check("other system not detected", is_valid_kmt_card(&card), 0);
    ok &= transit_felica_check_identify("identify", KMT_SYSTEM_CODE, "Kartu Multi Trip", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "Kartu Multi Trip", TRANSIT_ID_NONE);

    return transit_selftest_result("Kartu Multi Trip", ok);
}
