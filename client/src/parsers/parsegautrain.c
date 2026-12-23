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
// Gautrain (Gauteng, South Africa) parser for MIFARE Classic 4K dumps
// Station names from resources/stations/gautrain.json, Metrodroid
// data/gautrain (GPLv3); most are marked guess or unconfirmed there.
//-----------------------------------------------------------------------------

#include "parsegautrain.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsecalypso.h"
#include "parseovc.h"
#include "parsetransitmfc.h"

#define GAU_TAP_ON              0x29
#define GAU_TAP_OFF             0x2A

// sector 0 block 1
static const uint8_t gau_header[] = {0xB1, 0x80, 0x00, 0x00, 0x06, 0xB5, 0x5C, 0x00, 0x13, 0xAE, 0xE4};

// OV-chip structures from parseovc, bitmaps reversed. Johannesburg local time

// raw minus 0x8000, in tenths of a rand
typedef struct {
    uint16_t txn;
    int32_t balance;
} gau_balance_t;

static void gau_parse_balance(const uint8_t *blk, gau_balance_t *b) {
    b->txn = (uint16_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, 30, 16);
    b->balance = ovc_value(blk, 75);
}

bool is_valid_gautrain_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && dumplen >= OVC_DUMP_LEN && memcmp(b1, gau_header, sizeof(gau_header)) == 0;
}

transit_id_t gautrain_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, gau_header, sizeof(gau_header)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

//-----------------------------------------------------------------------------
// Print
//-----------------------------------------------------------------------------

static void gau_print_contract(uint8_t n, const uint8_t *data, uint8_t type1, bool used) {
    en1545_parsed_t c;
    (void)en1545_parse(data, OVC_SUB_LEN, 0, &ovc_contract_rev, &c);

    char label[24];
    char buf[32];
    snprintf(label, sizeof(label), "Contract %u", n);
    transit_print_kv(label, "tariff " _YELLOW_("%" PRIu64) ", provider %" PRIu64 ", %s", en1545_get_or(&c, "ContractTariff", 0, 0),
                     en1545_get_or(&c, "ContractProvider", 0, 0), (type1 == 0) ? "inactive" : (used ? "used" : "started"));

    uint64_t v;
    if (en1545_get(&c, "ContractSerialNumber", 0, &v)) {
        transit_print_kv("  Serial", "%" PRIu64, v);
    }
    if (en1545_get(&c, "ContractStartDate", 0, &v)) {
        en1545_datetime_str(buf, sizeof(buf), v, en1545_get_or(&c, "ContractStartTime", 0, 0));
        transit_print_kv("  Valid from", "%s", buf);
    }
    if (en1545_get(&c, "ContractEndDate", 0, &v)) {
        en1545_datetime_str(buf, sizeof(buf), v, en1545_get_or(&c, "ContractEndTime", 0, 0));
        transit_print_kv("  Valid until", _YELLOW_("%s"), buf);
    }
    if (en1545_get(&c, "ContractSaleDevice", 0, &v)) {
        transit_print_kv("  Sale device", "%" PRIu64, v);
    }
}

static const char *gau_trip_kind(const en1545_parsed_t *t) {
    uint64_t type;
    if (en1545_get(t, "TransactionType", 0, &type) == false) {
        return "ticket machine";
    }
    if (type == GAU_TAP_ON) {
        return "tap on";
    }
    if (type == GAU_TAP_OFF) {
        return "tap off";
    }
    return "other";
}

// Metrodroid key: provider << 16 | station
static void gau_station_id(char *out, size_t outlen, uint64_t provider, uint64_t station) {
    snprintf(out, outlen, "%08X", (uint32_t)((provider << 16) | station));
}

static void gau_print_trip(uint8_t n, const uint8_t *data) {
    en1545_parsed_t t;
    (void)en1545_parse(data, OVC_TRIP_LEN, 0, &ovc_trip_rev, &t);

    char label[16];
    char buf[32];
    snprintf(label, sizeof(label), "Trip %u", n);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&t, "EventDate", 0, 0), en1545_get_or(&t, "EventTime", 0, 0));
    uint64_t type;
    if (en1545_get(&t, "TransactionType", 0, &type)) {
        transit_print_kv(label, _YELLOW_("%s") "  %s ( %02" PRIX64 " )", buf, gau_trip_kind(&t), type);
    } else {
        transit_print_kv(label, _YELLOW_("%s") "  %s", buf, gau_trip_kind(&t));
    }

    uint64_t v;
    if (en1545_get(&t, "EventLocationId", 0, &v)) {
        char sid[12];
        gau_station_id(sid, sizeof(sid), en1545_get_or(&t, "EventServiceProvider", 0, 0), v);
        const char *name = transit_station_field("gautrain", sid, "name");
        const char *note = transit_station_field("gautrain", sid, "comment");
        if (name != NULL) {
            transit_print_kv("  Station", "%s%s%s ( %" PRIu64 " )", name, note ? ", " : "", note ? note : "", v);
        } else {
            transit_print_kv("  Station", "%" PRIu64, v);
        }
    }
    if (en1545_get(&t, "EventPriceAmount", 0, &v)) {
        transit_money_str(buf, sizeof(buf), (int64_t)v, 1, "ZAR");
        transit_print_kv("  Price", "%s", buf);
    }
    if (en1545_get(&t, "EventDeviceId", 0, &v)) {
        transit_print_kv("  Device", "%" PRIu64, v);
    }
}

int gautrain_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_gautrain_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Gautrain");
    transit_print_kv("Card number", _YELLOW_("%010u"), (uint32_t)transit_bits_be(dump, 4, 0, 32));

    // balance of the newer of two blocks
    gau_balance_t b9, b10;
    gau_parse_balance(transit_mfc_block(dump, dumplen, OVC_INFO_SECTOR, 9), &b9);
    gau_parse_balance(transit_mfc_block(dump, dumplen, OVC_INFO_SECTOR, 10), &b10);
    const gau_balance_t *bal = (b10.txn > b9.txn) ? &b10 : &b9;
    char buf[32];
    transit_money_str(buf, sizeof(buf), bal->balance, 1, "ZAR");
    transit_print_kv("Balance", _GREEN_("%s") " ( txn %u )", buf, bal->txn);
    en1545_date_str(buf, sizeof(buf), transit_bits_be(transit_mfc_block(dump, dumplen, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20));
    transit_print_kv("Valid until", "%s", buf);

    ovc_index_t idx;
    if (ovc_read_index(dump, dumplen, &idx)) {
        ovc_sub_t subs[OVC_SUB_SLOTS];
        uint8_t nsub = ovc_read_subscriptions(dump, dumplen, &idx, subs, OVC_SUB_SLOTS);
        for (uint8_t i = 0; i < nsub; i++) {
            gau_print_contract(i + 1, subs[i].data, subs[i].type1, subs[i].used);
        }
    }

    uint8_t data[OVC_TRIP_LEN];
    for (uint8_t i = 0; i < OVC_TRIPS; i++) {
        uint8_t sec = OVC_TRIP_SECTOR + (i / OVC_TRIPS_PER_SECTOR);
        if (ovc_read_blocks(dump, dumplen, sec, (i % OVC_TRIPS_PER_SECTOR) * 2, 2, data) &&
                transit_is_zero(data, OVC_TRIP_LEN) == false) {
            gau_print_trip(i + 1, data);
        }
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static uint8_t *gau_blk(uint8_t *dump, uint8_t sector, uint8_t blk) {
    return dump + ((transit_mfc_first_block(sector) + blk) * TRANSIT_MFC_BLOCK_SIZE);
}

int gautrain_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Gautrain decode");

    static uint8_t dump[OVC_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    transit_set_bits_be(dump, 4, 0, 32, 1234567890);
    memcpy(gau_blk(dump, 0, 1), gau_header, sizeof(gau_header));
    uint64_t exp = (uint64_t)(transit_days_from_civil(2029, 6, 30) - TRANSIT_DAYS_TO_1997);
    transit_set_bits_be(gau_blk(dump, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20, exp);

    // R 123.40 in the newer block 10, R 50.00 in block 9
    transit_set_bits_be(gau_blk(dump, OVC_INFO_SECTOR, 9), TRANSIT_MFC_BLOCK_SIZE, 30, 16, 7);
    transit_set_bits_be(gau_blk(dump, OVC_INFO_SECTOR, 9), TRANSIT_MFC_BLOCK_SIZE, 75, 16, 0x8000 + 500);
    transit_set_bits_be(gau_blk(dump, OVC_INFO_SECTOR, 10), TRANSIT_MFC_BLOCK_SIZE, 30, 16, 8);
    transit_set_bits_be(gau_blk(dump, OVC_INFO_SECTOR, 10), TRANSIT_MFC_BLOCK_SIZE, 75, 16, 0x8000 + 1234);

    // index slot B newer, subscription list in blocks 3..4, slot 1 at address 6
    uint8_t *ib = gau_blk(dump, OVC_INFO_SECTOR, 13);
    transit_set_bits_be(ib, 32, 10, 16, 2);
    transit_set_bits_be(ib, 32, 31 * 8, 3, 0x04);
    transit_set_bits_be(ib, 32, 108, 4, 6);
    uint8_t *sl = gau_blk(dump, OVC_INFO_SECTOR, 3);
    transit_set_bits_be(sl, 32, 0, 4, 1);
    transit_set_bits_be(sl, 32, 4, 21, (0x11u << 13) | (1u << 6) | 1);

    // contract at sector 33 block 3: provider 1, tariff 200, valid 2024-01-01 00:00 to 2024-01-31 23:59
    uint8_t *cd = gau_blk(dump, 33, 3);
    size_t off = 0;
    transit_set_bits_be(cd, OVC_SUB_LEN, off + 1, 1, 1);
    transit_set_bits_be(cd, OVC_SUB_LEN, off + 2, 1, 1);
    transit_set_bits_be(cd, OVC_SUB_LEN, off + 13, 1, 1);
    off += 20;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 16, 1);
    off += 16;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 16, 200);
    off += 16;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 4, 0xF);
    off += 9;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 1) - TRANSIT_DAYS_TO_1997));
    off += 14 + 11;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 31) - TRANSIT_DAYS_TO_1997));
    off += 14;
    transit_set_bits_be(cd, OVC_SUB_LEN, off, 11, (23 * 60) + 59);

    // trip 1: tap on 2024-01-15 07:45 at station 12, R 45.60
    uint8_t *td = gau_blk(dump, OVC_TRIP_SECTOR, 0);
    transit_set_bits_be(td, OVC_TRIP_LEN, 2, 1, 1);
    transit_set_bits_be(td, OVC_TRIP_LEN, 8, 1, 1);
    transit_set_bits_be(td, OVC_TRIP_LEN, 23, 1, 1);
    off = 28;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 15) - TRANSIT_DAYS_TO_1997));
    off += 14;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 11, (7 * 60) + 45);
    off += 11;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 7, GAU_TAP_ON);
    off += 7;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 16, 12);
    off += 16;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 16, 456);

    bool ok = true;
    ok &= transit_check("detect", is_valid_gautrain_card(dump, sizeof(dump)), true);
    ok &= transit_check("1K dump rejected", is_valid_gautrain_card(dump, 1024), false);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Gautrain", TRANSIT_ID_MATCH);

    gau_balance_t b;
    gau_parse_balance(gau_blk(dump, OVC_INFO_SECTOR, 10), &b);
    ok &= transit_check("balance", (uint64_t)b.balance, 1234);

    ovc_index_t idx;
    ok &= transit_check("index", ovc_read_index(dump, sizeof(dump), &idx), true);
    ok &= transit_check("index slot B", idx.recent_sub_slot, true);
    ok &= transit_check("subscription address", idx.sub_index[0], 6);

    en1545_parsed_t c;
    (void)en1545_parse(cd, OVC_SUB_LEN, 0, &ovc_contract_rev, &c);
    ok &= transit_check("contract tariff", en1545_get_or(&c, "ContractTariff", 0, 0), 200);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&c, "ContractEndDate", 0, 0), en1545_get_or(&c, "ContractEndTime", 0, 0));
    ok &= transit_check_str("contract end", buf, "2024-01-31 23:59");

    en1545_parsed_t t;
    (void)en1545_parse(td, OVC_TRIP_LEN, 0, &ovc_trip_rev, &t);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&t, "EventDate", 0, 0), en1545_get_or(&t, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-01-15 07:45");
    ok &= transit_check_str("trip kind", gau_trip_kind(&t), "tap on");
    ok &= transit_check("trip station", en1545_get_or(&t, "EventLocationId", 0, 0), 12);
    char sid[12];
    gau_station_id(sid, sizeof(sid), 1, 10);
    ok &= transit_check_str("station name", transit_station_field("gautrain", sid, "name"), "OR Tambo");
    ok &= transit_check("trip price", en1545_get_or(&t, "EventPriceAmount", 0, 0), 456);

    if (ok) {
        ok &= (gautrain_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Gautrain", ok);
}
