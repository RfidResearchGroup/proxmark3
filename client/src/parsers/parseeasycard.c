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
// EasyCard (Taipei, Taiwan) parser for MIFARE Classic dumps and CPU chip cards
// Metro station names from resources/stations/easycard.json, Metrodroid
// data/easycard (GPLv3).
// English names of the other railways from Taiwan Railway open data and Wikidata.
//-----------------------------------------------------------------------------

#include "parseeasycard.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // ARRAYLEN
#include "ui.h"                     // PrintAndLogEx
#include "util.h"                   // sprint_hex_inrow
#include "parsetransitmfc.h"

#define EASYCARD_LOC_POS        1
#define EASYCARD_LOC_BUS        5
#define EASYCARD_END_TAP        0x11
// Taipei, no daylight saving
#define EASYCARD_UTC_OFFSET     (8 * 3600)

// sector 0 block 1
static const uint8_t easycard_magic[] = {
    0x0E, 0x14, 0x00, 0x01, 0x07, 0x02, 0x08, 0x03, 0x09, 0x04, 0x08, 0x10, 0x00, 0x00, 0x00, 0x00
};

// sector 3 blocks 1..2, sectors 4 and 5 blocks 0..2
static const uint8_t easycard_txn_blocks[][2] = {
    {3, 1}, {3, 2}, {4, 0}, {4, 1}, {4, 2}, {5, 0}, {5, 1}, {5, 2}
};

typedef struct {
    uint32_t time;              // seconds since 1970, UTC
    uint16_t amount;
    uint8_t location;
    bool end_tap;
    uint32_t machine;
} easycard_rec_t;

static void easycard_parse_rec(const uint8_t *b, easycard_rec_t *r) {
    r->time = (uint32_t)transit_bits_le(b + 1, 4, 0, 32);
    r->amount = (uint16_t)transit_bits_le(b + 6, 2, 0, 16);
    r->location = b[11];
    r->end_tap = (b[5] == EASYCARD_END_TAP);
    r->machine = (uint32_t)transit_bits_le(b + 12, 4, 0, 32);
}

static void easycard_time_str(char *out, size_t outlen, uint32_t t) {
    transit_datetime_str(out, outlen, (int64_t)t + EASYCARD_UTC_OFFSET);
}

bool is_valid_easycard_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 5, 2) != NULL && memcmp(b1, easycard_magic, sizeof(easycard_magic)) == 0;
}

transit_id_t easycard_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, easycard_magic, sizeof(easycard_magic)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

static const char *easycard_station_name(uint8_t location) {
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", location);
    return transit_station_field("easycard", sid, "name");
}

int easycard_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_easycard_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char buf[32];
    transit_print_header("EasyCard (Taipei)");
    transit_print_kv("Balance", _GREEN_("%d TWD"), (int32_t)transit_bits_le(transit_mfc_block(dump, dumplen, 2, 0), 4, 0, 32));

    easycard_rec_t r;
    easycard_parse_rec(transit_mfc_block(dump, dumplen, 2, 2), &r);
    if (r.time != 0) {
        easycard_time_str(buf, sizeof(buf), r.time);
        const char *st = easycard_station_name(r.location);
        transit_print_kv("Top up", _YELLOW_("%s") "  %u TWD, station %u%s%s%s, machine %08X", buf, r.amount, r.location,
                         st ? " ( " : "", st ? st : "", st ? " )" : "", r.machine);
    }

    // a tap is often logged twice, same time
    uint32_t seen[ARRAYLEN(easycard_txn_blocks)];
    uint8_t nseen = 0;
    uint8_t n = 1;
    for (uint8_t i = 0; i < ARRAYLEN(easycard_txn_blocks); i++) {
        const uint8_t *b = transit_mfc_block(dump, dumplen, easycard_txn_blocks[i][0], easycard_txn_blocks[i][1]);
        if (transit_is_zero(b, TRANSIT_MFC_BLOCK_SIZE)) {
            continue;
        }
        easycard_parse_rec(b, &r);
        bool dup = false;
        for (uint8_t j = 0; j < nseen; j++) {
            dup |= (seen[j] == r.time);
        }
        if (dup) {
            continue;
        }
        seen[nseen++] = r.time;

        char label[16];
        char where[80];
        snprintf(label, sizeof(label), "Txn %u", n++);
        easycard_time_str(buf, sizeof(buf), r.time);
        if (r.location == EASYCARD_LOC_BUS) {
            snprintf(where, sizeof(where), "bus");
        } else if (r.location == EASYCARD_LOC_POS) {
            snprintf(where, sizeof(where), "shop");
        } else {
            const char *st = easycard_station_name(r.location);
            snprintf(where, sizeof(where), "metro station %u%s%s%s", r.location, st ? " ( " : "", st ? st : "", st ? " )" : "");
        }
        transit_print_kv(label, _YELLOW_("%s") "  %s %s, %u TWD, machine %08X", buf, where,
                         r.end_tap ? "exit" : "entry", r.amount, r.machine);
    }
    return PM3_SUCCESS;
}

int easycard_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing EasyCard decode");

    static uint8_t dump[6 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    memcpy(dump + TRANSIT_MFC_BLOCK_SIZE, easycard_magic, sizeof(easycard_magic));

    // balance 245 TWD
    uint8_t *bal = dump + (8 * TRANSIT_MFC_BLOCK_SIZE);
    bal[0] = 245;

    // metro exit 2024-01-02 09:30:00 Taipei = 01:30:00 UTC, 20 TWD, station 51, twice
    uint32_t t = (uint32_t)(((int64_t)transit_days_from_civil(2024, 1, 2) * 86400) + 5400);
    uint8_t *b = dump + (13 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(b + 1, 4, 0, 32, ((t & 0xFF) << 24) | (((t >> 8) & 0xFF) << 16) | (((t >> 16) & 0xFF) << 8) | (t >> 24));
    b[5] = EASYCARD_END_TAP;
    b[6] = 20;
    b[11] = 51;
    memcpy(b + TRANSIT_MFC_BLOCK_SIZE, b, TRANSIT_MFC_BLOCK_SIZE);

    bool ok = true;
    ok &= transit_check("detect", is_valid_easycard_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "EasyCard", TRANSIT_ID_MATCH);
    easycard_rec_t r;
    easycard_parse_rec(b, &r);
    char buf[32];
    easycard_time_str(buf, sizeof(buf), r.time);
    ok &= transit_check_str("txn time", buf, "2024-01-02 09:30:00");
    ok &= transit_check("end tap", r.end_tap, true);
    ok &= transit_check("amount", r.amount, 20);
    ok &= transit_check_str("station name", easycard_station_name(7), "Songshan Airport");

    if (ok) {
        ok &= (easycard_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("EasyCard", ok);
}

//-----------------------------------------------------------------------------
// CPU chip cards, like the SuperCard
//-----------------------------------------------------------------------------

#define EASYCARD_CHIP_INFO_MIN      109
#define EASYCARD_CHIP_ISSUED        16
#define EASYCARD_CHIP_EXPIRES       20
#define EASYCARD_CHIP_BALANCE       39
#define EASYCARD_CHIP_COUNTER       42
#define EASYCARD_CHIP_TOPUP         87

#define EASYCARD_OPERATOR_METRO     2

typedef struct {
    uint32_t id;
    const char *name;
} easycard_operator_t;

static const easycard_operator_t easycard_operators[] = {
    {EASYCARD_OPERATOR_METRO, "Taipei Metro"},
    {100, "Taiwan Railway"},
    {102, "Taiwan High Speed Rail"},
    {103, "Taoyuan Metro"},
    {107, "Kaohsiung Metro"},
    {200, "Maokong Gondola"},
};

// b: operator (3 bytes), station (2 bytes)
static void easycard_chip_place_str(char *out, size_t outlen, const uint8_t *b) {
    uint32_t op = MemLeToUint3byte(b);
    uint16_t station = MemLeToUint2byte(b + 3);

    const char *opname = NULL;
    for (size_t i = 0; i < ARRAYLEN(easycard_operators); i++) {
        if (easycard_operators[i].id == op) {
            opname = easycard_operators[i].name;
        }
    }
    if (opname == NULL) {
        int n = snprintf(out, outlen, "operator %u", op);
        if (station != 0 && n > 0 && (size_t)n < outlen) {
            snprintf(out + n, outlen - n, " location %u", station);
        }
        return;
    }

    // Taipei Metro ids have no operator in the table, the MIFARE Classic cards use them too
    char sid[12];
    snprintf(sid, sizeof(sid), "%04X%04X", (op == EASYCARD_OPERATOR_METRO) ? 0 : (uint16_t)op, station);
    const char *name = transit_station_field("easycard", sid, "name");
    const char *local = transit_station_field("easycard", sid, "local_name");
    if (name == NULL && local == NULL) {
        snprintf(out, outlen, "%s station %u", opname, station);
        return;
    }
    snprintf(out, outlen, "%s, %s%s%s", opname, name ? name : "", (name && local) ? " " : "", local ? local : "");
}

// Taiwan local time, unlike the MIFARE Classic cards
static void easycard_chip_time_str(char *out, size_t outlen, const uint8_t *b) {
    transit_datetime_str(out, outlen, MemLeToUint4byte(b));
}

static int32_t easycard_chip_signed(const uint8_t *b) {
    return (int32_t)transit_sign_extend(MemLeToUint3byte(b), 24);
}

static const char *easycard_chip_type(uint8_t type) {
    switch (type) {
        case 0x00:
            return "entry";
        case EASYCARD_END_TAP:
            return "exit";
        case 0x20:
            return "purchase";
        default:
            return NULL;
    }
}

bool is_valid_easycard_chip(const easycard_chip_t *card) {
    if (card == NULL || card->info_len < EASYCARD_CHIP_INFO_MIN) {
        return false;
    }
    for (uint8_t i = 0; i < EASYCARD_CHIP_NUMBER_LEN; i++) {
        if (transit_bcd(card->info[EASYCARD_CHIP_NUMBER + i]) < 0) {
            return false;
        }
    }
    return transit_is_zero(card->info + EASYCARD_CHIP_NUMBER, EASYCARD_CHIP_NUMBER_LEN) == false;
}

int easycard_chip_parse(const easycard_chip_t *card) {
    if (is_valid_easycard_chip(card) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *info = card->info;
    char when[32];
    char place[128];
    transit_print_header("EasyCard (Taiwan)");
    transit_print_kv("Card number", "%s", sprint_hex_inrow(info + EASYCARD_CHIP_NUMBER, EASYCARD_CHIP_NUMBER_LEN));
    transit_date_str(when, sizeof(when), (int32_t)(MemLeToUint4byte(info + EASYCARD_CHIP_ISSUED) / 86400));
    transit_print_kv("Issued", "%s", when);
    transit_date_str(when, sizeof(when), (int32_t)(MemLeToUint4byte(info + EASYCARD_CHIP_EXPIRES) / 86400));
    transit_print_kv("Expires", "%s", when);
    transit_print_kv("Balance", _GREEN_("%d TWD"), easycard_chip_signed(info + EASYCARD_CHIP_BALANCE));
    transit_print_kv("Transactions", "%u", MemLeToUint3byte(info + EASYCARD_CHIP_COUNTER));

    const uint8_t *top = info + EASYCARD_CHIP_TOPUP;
    if (MemLeToUint4byte(top) != 0) {
        easycard_chip_time_str(when, sizeof(when), top);
        easycard_chip_place_str(place, sizeof(place), top + 11);
        transit_print_kv("Last top up", _YELLOW_("%s") "  %u TWD, balance %d TWD, %s", when,
                         MemLeToUint3byte(top + 5), easycard_chip_signed(top + 8), place);
    }

    uint8_t n = 0;
    for (uint8_t i = 0; i < EASYCARD_CHIP_LOGS; i++) {
        const uint8_t *b = card->log[i].data;
        if (card->log[i].len < EASYCARD_CHIP_LOG_LEN || transit_is_zero(b, EASYCARD_CHIP_LOG_LEN)) {
            continue;
        }
        char label[16];
        snprintf(label, sizeof(label), "Txn %u", ++n);
        easycard_chip_time_str(when, sizeof(when), b + 3);
        easycard_chip_place_str(place, sizeof(place), b + 14);
        const char *type = easycard_chip_type(b[7]);
        if (type == NULL) {
            transit_print_kv(label, _YELLOW_("%s") "  unknown type %02X, raw %s", when, b[7], sprint_hex_inrow(b, EASYCARD_CHIP_LOG_LEN));
            continue;
        }
        transit_print_kv(label, _YELLOW_("%s") "  %-8s %4u TWD, balance %4d TWD, %s", when, type,
                         MemLeToUint3byte(b + 8), easycard_chip_signed(b + 11), place);
    }
    if (n == 0) {
        transit_print_kv("Txn", "none");
    }
    return PM3_SUCCESS;
}

int easycard_chip_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing EasyCard chip decode");

    static easycard_chip_t card;
    memset(&card, 0, sizeof(card));
    bool ok = true;
    ok &= transit_check("empty card", is_valid_easycard_chip(&card), false);

    // synthetic card: balance -15 TWD, top up of 200 TWD at metro station 90
    static const uint8_t number[] = {0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56};
    static const uint8_t when0[] = {0x00, 0x00, 0x93, 0x65};    // 2024-01-01 18:10:08
    static const uint8_t place_metro[] = {0x02, 0x00, 0x00, 0x5A, 0x00};
    memcpy(card.info + EASYCARD_CHIP_NUMBER, number, sizeof(number));
    memcpy(card.info + EASYCARD_CHIP_ISSUED, when0, sizeof(when0));
    memcpy(card.info + EASYCARD_CHIP_EXPIRES, when0, sizeof(when0));
    memset(card.info + EASYCARD_CHIP_BALANCE, 0xFF, 3);
    card.info[EASYCARD_CHIP_BALANCE] = 0xF1;
    card.info[EASYCARD_CHIP_COUNTER] = 3;
    memcpy(card.info + EASYCARD_CHIP_TOPUP, when0, sizeof(when0));
    card.info[EASYCARD_CHIP_TOPUP + 5] = 200;
    card.info[EASYCARD_CHIP_TOPUP + 8] = 200;
    memcpy(card.info + EASYCARD_CHIP_TOPUP + 11, place_metro, sizeof(place_metro));
    card.info_len = EASYCARD_CHIP_INFO_MIN - 1;
    ok &= transit_check("short card info", is_valid_easycard_chip(&card), false);
    card.info_len = EASYCARD_CHIP_INFO_MIN;
    ok &= transit_check("detect", is_valid_easycard_chip(&card), true);
    ok &= transit_check("negative balance", (uint64_t)(-easycard_chip_signed(card.info + EASYCARD_CHIP_BALANCE)), 15);

    // exit, purchase at an operator without name, unknown type
    static const uint8_t types[] = {EASYCARD_END_TAP, 0x20, 0x7F};
    for (uint8_t i = 0; i < ARRAYLEN(types); i++) {
        card.log[i].len = EASYCARD_CHIP_LOG_LEN;
        card.log[i].data[0] = 3 - i;
        memcpy(card.log[i].data + 3, when0, sizeof(when0));
        card.log[i].data[7] = types[i];
        card.log[i].data[8] = 20;
        card.log[i].data[14] = EASYCARD_OPERATOR_METRO;
        card.log[i].data[17] = 86;
    }
    card.log[1].data[14] = 0x39;
    card.log[1].data[15] = 0x30;
    card.log[1].data[17] = 0;

    char s[128];
    easycard_chip_time_str(s, sizeof(s), when0);
    ok &= transit_check_str("local time", s, "2024-01-01 18:10:08");
    static const struct {
        uint8_t raw[5];
        const char *want;
    } places[] = {
        {{0x02, 0x00, 0x00, 0x5A, 0x00}, "Taipei Metro, Zhongxiao Fuxing \xE5\xBF\xA0\xE5\xAD\x9D\xE5\xBE\xA9\xE8\x88\x88"},
        {{0x64, 0x00, 0x00, 0x1A, 0x00}, "Taiwan Railway, Hsinchu \xE6\x96\xB0\xE7\xAB\xB9"},
        {{0x66, 0x00, 0x00, 0x05, 0x00}, "Taiwan High Speed Rail, Hsinchu \xE6\x96\xB0\xE7\xAB\xB9"},
        {{0x6B, 0x00, 0x00, 0x20, 0x00}, "Kaohsiung Metro, Lingya Sports Park \xE8\x8B\x93\xE9\x9B\x85\xE9\x81\x8B\xE5\x8B\x95\xE5\x9C\x92\xE5\x8D\x80"},
        {{0x02, 0x00, 0x00, 0xE7, 0x03}, "Taipei Metro station 999"},
        {{0x39, 0x30, 0x00, 0x00, 0x00}, "operator 12345"},
        {{0x04, 0x00, 0x00, 0x07, 0x00}, "operator 4 location 7"},
    };
    for (size_t i = 0; i < ARRAYLEN(places); i++) {
        easycard_chip_place_str(s, sizeof(s), places[i].raw);
        ok &= transit_check_str("place", s, places[i].want);
    }
    ok &= transit_check("parse", easycard_chip_parse(&card), PM3_SUCCESS);

    card.info[EASYCARD_CHIP_NUMBER] = 0x1A;
    ok &= transit_check("number not BCD", is_valid_easycard_chip(&card), false);
    return transit_selftest_result("EasyCard chip", ok);
}
