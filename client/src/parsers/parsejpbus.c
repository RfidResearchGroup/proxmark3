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
// Japan regional bus IC card parser for FeliCa dumps
//-----------------------------------------------------------------------------

#include "parsejpbus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define JPBUS_BLOCK             16

typedef struct {
    uint16_t system_code;
    const char *name;
} jpbus_card_t;

static const jpbus_card_t jpbus_cards[] = {
    { 0x8157, "CI-CA" },
    { 0x8287, "NicoPa" },
    { 0x8B43, "NorucA" },
    { 0x8B5D, "RYUTO" },
    { 0x9099, "emica" },
};

typedef struct {
    bool used;
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t board_h;
    uint8_t board_m;
    uint8_t alight_h;
    uint8_t alight_m;
    uint16_t board_stop;
    uint16_t alight_stop;
    uint8_t type;
    uint16_t balance;
} jpbus_trip_t;

static const transit_felica_system_t *jpbus_system(const transit_felica_card_t *card, const char **name) {
    for (size_t i = 0; i < ARRAYLEN(jpbus_cards); i++) {
        const transit_felica_system_t *sys = transit_felica_find_system(card, jpbus_cards[i].system_code);
        if (sys != NULL) {
            if (name != NULL) {
                *name = jpbus_cards[i].name;
            }
            return sys;
        }
    }
    return NULL;
}

static const transit_felica_service_t *jpbus_service(const transit_felica_card_t *card, uint16_t code) {
    const transit_felica_service_t *s = transit_felica_find_service(jpbus_system(card, NULL), code);
    return (s != NULL && s->block_count > 0 && s->blocks != NULL) ? s : NULL;
}

bool is_valid_jpbus_card(const transit_felica_card_t *card) {
    return jpbus_service(card, JPBUS_SERVICE_HISTORY) != NULL;
}

transit_id_t jpbus_identify(const uint16_t *system_codes, size_t count) {
    for (size_t i = 0; i < ARRAYLEN(jpbus_cards); i++) {
        if (transit_felica_has_system_code(system_codes, count, jpbus_cards[i].system_code)) {
            return TRANSIT_ID_MATCH;
        }
    }
    return TRANSIT_ID_NONE;
}

static void jpbus_read_trip(const uint8_t *b, jpbus_trip_t *t) {
    memset(t, 0, sizeof(*t));
    uint16_t date = MemBeToUint2byte(b);
    if (date == 0) {
        return;
    }
    t->used = true;
    t->year = 2000 + (date >> 9);
    t->month = (date >> 5) & 0x0F;
    t->day = date & 0x1F;
    t->board_h = (uint8_t)transit_bits_be(b, JPBUS_BLOCK, 17, 5);
    t->board_m = (uint8_t)transit_bits_be(b, JPBUS_BLOCK, 22, 6);
    t->alight_h = (uint8_t)transit_bits_be(b, JPBUS_BLOCK, 29, 5);
    t->alight_m = (uint8_t)transit_bits_be(b, JPBUS_BLOCK, 34, 6);
    t->board_stop = MemBeToUint2byte(b + 5);
    t->alight_stop = MemBeToUint2byte(b + 7);
    t->type = b[9];
    t->balance = MemBeToUint2byte(b + 14);
}

// "--:--" when not set, all ones on CI-CA and emica
static void jpbus_time_str(char *out, size_t outlen, uint8_t h, uint8_t m) {
    if (h > 23 || m > 59) {
        snprintf(out, outlen, "--:--");
    } else {
        snprintf(out, outlen, "%02u:%02u", h, m);
    }
}

static const char *jpbus_type_str(uint8_t type) {
    switch (type) {
        case 0x52:
            return "Fare";
        case 0x55:
            return "Charge";
        case 0x7A:
            return "Credit";
        case 0x7B:
            return "Debit";
        default:
            return "?";
    }
}

static bool jpbus_stop_set(uint16_t stop) {
    return stop != 0x0000 && stop != 0xFFFF;
}

static void jpbus_print_trip(uint16_t idx, const jpbus_trip_t *t, const jpbus_trip_t *older) {
    char board[8], alight[8], stops[16], amount[16];
    jpbus_time_str(board, sizeof(board), t->board_h, t->board_m);
    jpbus_time_str(alight, sizeof(alight), t->alight_h, t->alight_m);
    if (jpbus_stop_set(t->board_stop) || jpbus_stop_set(t->alight_stop)) {
        snprintf(stops, sizeof(stops), "%04X -> %04X", t->board_stop, t->alight_stop);
    } else {
        stops[0] = '\0';
    }
    if (older != NULL) {
        snprintf(amount, sizeof(amount), "%d", abs((int)t->balance - (int)older->balance));
    } else {
        amount[0] = '\0';
    }
    PrintAndLogEx(INFO, " %2u | %04u-%02u-%02u | %s | %-6s | %-6s %02X | %6s | %7u | %s",
                  idx, t->year, t->month, t->day, board, alight, jpbus_type_str(t->type), t->type,
                  amount, t->balance, stops);
}

int jpbus_parser_parse(const transit_felica_card_t *card) {
    if (is_valid_jpbus_card(card) == false) {
        return PM3_EINVARG;
    }

    const char *name = NULL;
    const transit_felica_system_t *sys = jpbus_system(card, &name);
    const transit_felica_service_t *h = jpbus_service(card, JPBUS_SERVICE_HISTORY);

    transit_print_header("Japan regional bus card");
    transit_print_kv("Card", _YELLOW_("%s"), name);
    transit_print_kv("IDm", "%s", sprint_hex_inrow(sys->idm, sizeof(sys->idm)));

    jpbus_trip_t latest;
    jpbus_read_trip(h->blocks, &latest);
    if (latest.used) {
        char s[24];
        transit_money_str(s, sizeof(s), latest.balance, 0, "JPY");
        transit_print_kv("Balance", _GREEN_("%s"), s);
    } else {
        transit_print_kv("Balance", "no history yet");
    }

    // purse keeps two amounts that add up to the history balance
    const transit_felica_service_t *purse = jpbus_service(card, JPBUS_SERVICE_PURSE);
    if (purse != NULL && latest.used) {
        uint16_t a = MemBeToUint2byte(purse->blocks);
        uint16_t b = MemBeToUint2byte(purse->blocks + 2);
        transit_print_kv("Purse 884B", "%u + %u JPY ( %s )", a, b,
                         ((uint32_t)a + b == latest.balance) ? _GREEN_("matches history") : _YELLOW_("differs from history"));
    }

    const transit_felica_service_t *info = jpbus_service(card, JPBUS_SERVICE_INFO);
    if (info != NULL && info->block_count > 1) {
        uint16_t d = MemBeToUint2byte(info->blocks + JPBUS_BLOCK);
        if (d != 0) {
            transit_print_kv("Issued", "%04u-%02u-%02u", 2000 + (d >> 9), (d >> 5) & 0x0F, d & 0x1F);
        }
    }

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "History, newest first. Amount from the balance change");
    PrintAndLogEx(INFO, "  # | Date       | Board | Alight | Type      | Amount | Balance | Stops");
    PrintAndLogEx(INFO, "----+------------+-------+--------+-----------+--------+---------+------------");

    uint16_t shown = 0;
    for (uint16_t i = 0; i < h->block_count; i++) {
        jpbus_trip_t t;
        jpbus_read_trip(h->blocks + ((size_t)i * JPBUS_BLOCK), &t);
        if (t.used == false) {
            continue;
        }
        jpbus_trip_t older;
        bool has_older = false;
        if (i + 1 < h->block_count) {
            jpbus_read_trip(h->blocks + ((size_t)(i + 1) * JPBUS_BLOCK), &older);
            has_older = older.used;
        }
        jpbus_print_trip(i, &t, has_older ? &older : NULL);
        shown++;
    }
    if (shown == 0) {
        PrintAndLogEx(INFO, "    no records");
    }
    return PM3_SUCCESS;
}

int jpbus_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Japan regional bus decode");

    // CI-CA dump: 105 JPY debit at 17:45 after a credit at 15:52, no boarding time
    static const uint8_t hist[2 * JPBUS_BLOCK] = {
        0x35, 0x33, 0x7F, 0xF4, 0x6D, 0xFF, 0xFF, 0xFF, 0xFF, 0x7B, 0x0F, 0x97, 0x00, 0x00, 0x00, 0x00,
        0x35, 0x33, 0x7F, 0xF3, 0xF4, 0xFF, 0xFF, 0xFF, 0xFF, 0x7A, 0x10, 0x69, 0x00, 0x00, 0x00, 0x69,
    };
    // NicoPa dump: boarding and alighting 08:51
    static const uint8_t nicopa[JPBUS_BLOCK] = {
        0x34, 0x9A, 0x23, 0x32, 0x33, 0x00, 0x00, 0x00, 0x00, 0x7B, 0x00, 0xA5, 0x00, 0x00, 0x00, 0x00,
    };

    jpbus_trip_t t0, t1, tn;
    jpbus_read_trip(hist, &t0);
    jpbus_read_trip(hist + JPBUS_BLOCK, &t1);
    jpbus_read_trip(nicopa, &tn);
    char buf[16];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u", t0.year, t0.month, t0.day);
    bool ok = transit_check_str("date", buf, "2026-09-19");
    jpbus_time_str(buf, sizeof(buf), t0.board_h, t0.board_m);
    ok &= transit_check_str("no boarding time", buf, "--:--");
    jpbus_time_str(buf, sizeof(buf), t0.alight_h, t0.alight_m);
    ok &= transit_check_str("alighting", buf, "17:45");
    jpbus_time_str(buf, sizeof(buf), t1.alight_h, t1.alight_m);
    ok &= transit_check_str("charge time", buf, "15:52");
    ok &= transit_check_str("debit type", jpbus_type_str(t0.type), "Debit");
    ok &= transit_check_str("credit type", jpbus_type_str(t1.type), "Credit");
    ok &= transit_check("charge balance", t1.balance, 105);
    ok &= transit_check("fare balance", t0.balance, 0);
    jpbus_time_str(buf, sizeof(buf), tn.board_h, tn.board_m);
    ok &= transit_check_str("NicoPa boarding", buf, "08:51");
    jpbus_time_str(buf, sizeof(buf), tn.alight_h, tn.alight_m);
    ok &= transit_check_str("NicoPa alighting", buf, "08:51");

    const transit_felica_service_t svc[] = { { JPBUS_SERVICE_HISTORY, 2, hist } };
    transit_felica_system_t sys = { .system_code = 0x8157, .service_count = ARRAYLEN(svc), .services = svc };
    transit_felica_card_t card = { .system_count = 1, .systems = &sys };
    ok &= transit_check("detected", is_valid_jpbus_card(&card), 1);
    if (ok) {
        ok &= (jpbus_parser_parse(&card) == PM3_SUCCESS);
    }

    // ayuca uses the same services with another layout
    sys.system_code = 0x83EE;
    ok &= transit_check("ayuca not detected", is_valid_jpbus_card(&card), 0);
    ok &= transit_felica_check_identify("identify", 0x8B5D, "Japan regional bus", TRANSIT_ID_MATCH);
    ok &= transit_felica_check_identify("other system not identified", 0x0003, "Japan regional bus", TRANSIT_ID_NONE);

    return transit_selftest_result("Japan regional bus", ok);
}
