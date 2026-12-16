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
//-----------------------------------------------------------------------------

#include "parsegautrain.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsecalypso.h"
#include "parsetransitmfc.h"

#define GAU_DUMP_LEN            4096
#define GAU_INFO_SECTOR         39
#define GAU_SUB_SECTOR          32
#define GAU_TRIP_SECTOR         35
#define GAU_TRIPS_PER_SECTOR    7
#define GAU_TRIP_SECTORS        4
#define GAU_INDEX_LEN           (4 * TRANSIT_MFC_BLOCK_SIZE)
#define GAU_SUB_LIST_LEN        (2 * TRANSIT_MFC_BLOCK_SIZE)
#define GAU_SUB_LEN             (3 * TRANSIT_MFC_BLOCK_SIZE)
#define GAU_TRIP_LEN            (2 * TRANSIT_MFC_BLOCK_SIZE)
#define GAU_SUB_SLOTS           12

#define GAU_TAP_ON              0x29
#define GAU_TAP_OFF             0x2A

// sector 0 block 1
static const uint8_t gau_header[] = {0xB1, 0x80, 0x00, 0x00, 0x06, 0xB5, 0x5C, 0x00, 0x13, 0xAE, 0xE4};

//-----------------------------------------------------------------------------
// OV-chipkaart layouts, reversed bitmaps, Johannesburg local time
//-----------------------------------------------------------------------------

static const en1545_field_t gau_t_infix_fields[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
};

static const en1545_field_t gau_t_infix = EN1545_CONTAINER(gau_t_infix_fields);

static const en1545_field_t gau_t_bm[] = {
    EN1545_INT("NeverSeen1", 8),
    EN1545_INT("EventUnknownA", 24),
    EN1545_INT("TransactionType", 7),
    EN1545_INT("NeverSeen4", 8),
    EN1545_INT("EventServiceProvider", 16),
    EN1545_INT("NeverSeen6", 8),
    EN1545_INT("EventSerialNumber", 24),
    EN1545_INT("NeverSeen8", 8),
    EN1545_INT("EventLocationId", 16),
    EN1545_INT("NeverSeen10", 8),
    EN1545_INT("EventDeviceId", 24),
    EN1545_INT("NeverSeen12", 8),
    EN1545_INT("NeverSeen13", 8),
    EN1545_INT("NeverSeen14", 8),
    EN1545_INT("EventVehicleId", 16),
    EN1545_INT("NeverSeen16", 8),
    EN1545_INT("EventContractPointer", 5),
    EN1545_INT("NeverSeen18", 8),
    EN1545_INT("NeverSeen19", 8),
    EN1545_INT("NeverSeen20", 8),
    EN1545_INT("TripDurationMinutes", 16),
    EN1545_INT("NeverSeen22", 8),
    EN1545_INT("NeverSeen23", 8),
    EN1545_INT("EventPriceAmount", 16),
    EN1545_INT("EventSubscriptionID", 13),
    EN1545_INT("EventUnknownC", 10),
    EN1545_INT("NeverSeen27", 8),
    EN1545_INT("EventExtra", 0),
};

static const en1545_field_t gau_trip = EN1545_BITMAP_REV_INFIX(gau_t_infix, gau_t_bm);

static const en1545_field_t gau_c_period_bm[] = {
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractStartTime", 11),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractEndTime", 11),
    EN1545_INT("ContractUnknownC", 53),
    EN1545_INT("NeverSeenB", 8),
    EN1545_INT("NeverSeenC", 8),
    EN1545_INT("NeverSeenD", 8),
    EN1545_INT("NeverSeenE", 8),
};

static const en1545_field_t gau_c_bm[] = {
    EN1545_INT("NeverSeen1", 8),
    EN1545_INT("ContractProvider", 16),
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("ContractSerialNumber", 32),
    EN1545_INT("NeverSeen5", 8),
    EN1545_INT("ContractUnknownA", 10),
    EN1545_INT("NeverSeen7", 8),
    EN1545_INT("NeverSeen8", 8),
    EN1545_INT("NeverSeen9", 8),
    EN1545_INT("NeverSeen10", 8),
    EN1545_INT("NeverSeen11", 8),
    EN1545_INT("NeverSeen12", 8),
    EN1545_INT("NeverSeen13", 8),
    EN1545_BITMAP_REV(gau_c_period_bm),
    EN1545_INT("ContractUnknownD", 40),
    EN1545_INT("ContractSaleDevice", 24),
    EN1545_INT("NeverSeen16", 8),
    EN1545_INT("NeverSeen17", 8),
    EN1545_INT("NeverSeen18", 8),
    EN1545_INT("NeverSeen19", 8),
};

static const en1545_field_t gau_contract = EN1545_BITMAP_REV(gau_c_bm);

//-----------------------------------------------------------------------------
// Dump access
//-----------------------------------------------------------------------------

// consecutive blocks of one sector
static bool gau_read_blocks(const uint8_t *dump, size_t dumplen, uint8_t sector, uint8_t blk, uint8_t n, uint8_t *out) {
    for (uint8_t i = 0; i < n; i++) {
        const uint8_t *b = transit_mfc_block(dump, dumplen, sector, blk + i);
        if (b == NULL) {
            return false;
        }
        memcpy(out + (i * TRANSIT_MFC_BLOCK_SIZE), b, TRANSIT_MFC_BLOCK_SIZE);
    }
    return true;
}

typedef struct {
    bool recent_sub_slot;
    uint8_t sub_index[GAU_SUB_SLOTS];
} gau_index_t;

// two slots of 32 bytes, the one with the higher id is current
static void gau_parse_index(const uint8_t *data, gau_index_t *idx) {
    const uint8_t *a = data;
    const uint8_t *b = data + (GAU_INDEX_LEN / 2);
    const uint8_t *buf = (transit_bits_be(b, GAU_INDEX_LEN / 2, 10, 16) > transit_bits_be(a, GAU_INDEX_LEN / 2, 10, 16)) ? b : a;
    idx->recent_sub_slot = (transit_bits_be(buf, GAU_INDEX_LEN / 2, 31 * 8, 3) & 0x04) != 0;
    for (uint8_t i = 0; i < GAU_SUB_SLOTS; i++) {
        idx->sub_index[i] = (uint8_t)transit_bits_be(buf, GAU_INDEX_LEN / 2, 108 + (i * 4), 4);
    }
}

// raw minus 0x8000, in tenths of a rand
typedef struct {
    uint16_t txn;
    int32_t balance;
} gau_balance_t;

static void gau_parse_balance(const uint8_t *blk, gau_balance_t *b) {
    b->txn = (uint16_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, 30, 16);
    b->balance = (int32_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, 75, 16) - 0x8000;
}

bool is_valid_gautrain_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && dumplen >= GAU_DUMP_LEN && memcmp(b1, gau_header, sizeof(gau_header)) == 0;
}

transit_id_t gautrain_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, gau_header, sizeof(gau_header)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

//-----------------------------------------------------------------------------
// Print
//-----------------------------------------------------------------------------

static void gau_print_contract(uint8_t n, const uint8_t *data, uint8_t type1, bool used) {
    en1545_parsed_t c;
    (void)en1545_parse(data, GAU_SUB_LEN, 0, &gau_contract, &c);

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

static void gau_print_trip(uint8_t n, const uint8_t *data) {
    en1545_parsed_t t;
    (void)en1545_parse(data, GAU_TRIP_LEN, 0, &gau_trip, &t);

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
        transit_print_kv("  Station", "%" PRIu64, v);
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
    gau_parse_balance(transit_mfc_block(dump, dumplen, GAU_INFO_SECTOR, 9), &b9);
    gau_parse_balance(transit_mfc_block(dump, dumplen, GAU_INFO_SECTOR, 10), &b10);
    const gau_balance_t *bal = (b10.txn > b9.txn) ? &b10 : &b9;
    char buf[32];
    transit_money_str(buf, sizeof(buf), bal->balance, 1, "ZAR");
    transit_print_kv("Balance", _GREEN_("%s") " ( txn %u )", buf, bal->txn);
    en1545_date_str(buf, sizeof(buf), transit_bits_be(transit_mfc_block(dump, dumplen, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20));
    transit_print_kv("Valid until", "%s", buf);

    uint8_t data[GAU_INDEX_LEN];
    gau_index_t idx;
    if (gau_read_blocks(dump, dumplen, GAU_INFO_SECTOR, 11, 4, data)) {
        gau_parse_index(data, &idx);
        uint8_t list[GAU_SUB_LIST_LEN];
        if (gau_read_blocks(dump, dumplen, GAU_INFO_SECTOR, idx.recent_sub_slot ? 3 : 1, 2, list)) {
            uint8_t count = (uint8_t)transit_bits_be(list, sizeof(list), 0, 4);
            for (uint8_t i = 0; i < count; i++) {
                uint32_t e = (uint32_t)transit_bits_be(list, sizeof(list), 4 + (i * 21), 21);
                uint8_t slot = e & 0x0F;
                if (slot == 0 || slot > GAU_SUB_SLOTS) {
                    continue;
                }
                uint8_t addr = idx.sub_index[slot - 1];
                if (gau_read_blocks(dump, dumplen, GAU_SUB_SECTOR + (addr / 5), (addr % 5) * 3, 3, data)) {
                    gau_print_contract(i + 1, data, (uint8_t)(e >> 13), ((e >> 6) & 1) != 0);
                }
            }
        }
    }

    for (uint8_t i = 0; i < GAU_TRIP_SECTORS * GAU_TRIPS_PER_SECTOR; i++) {
        uint8_t sec = GAU_TRIP_SECTOR + (i / GAU_TRIPS_PER_SECTOR);
        if (gau_read_blocks(dump, dumplen, sec, (i % GAU_TRIPS_PER_SECTOR) * 2, 2, data) &&
                transit_is_zero(data, GAU_TRIP_LEN) == false) {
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

    static uint8_t dump[GAU_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    transit_set_bits_be(dump, 4, 0, 32, 1234567890);
    memcpy(gau_blk(dump, 0, 1), gau_header, sizeof(gau_header));
    uint64_t exp = (uint64_t)(transit_days_from_civil(2029, 6, 30) - TRANSIT_DAYS_TO_1997);
    transit_set_bits_be(gau_blk(dump, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20, exp);

    // R 123.40 in the newer block 10, R 50.00 in block 9
    transit_set_bits_be(gau_blk(dump, GAU_INFO_SECTOR, 9), TRANSIT_MFC_BLOCK_SIZE, 30, 16, 7);
    transit_set_bits_be(gau_blk(dump, GAU_INFO_SECTOR, 9), TRANSIT_MFC_BLOCK_SIZE, 75, 16, 0x8000 + 500);
    transit_set_bits_be(gau_blk(dump, GAU_INFO_SECTOR, 10), TRANSIT_MFC_BLOCK_SIZE, 30, 16, 8);
    transit_set_bits_be(gau_blk(dump, GAU_INFO_SECTOR, 10), TRANSIT_MFC_BLOCK_SIZE, 75, 16, 0x8000 + 1234);

    // index slot B newer, subscription list in blocks 3..4, slot 1 at address 6
    uint8_t *ib = gau_blk(dump, GAU_INFO_SECTOR, 13);
    transit_set_bits_be(ib, 32, 10, 16, 2);
    transit_set_bits_be(ib, 32, 31 * 8, 3, 0x04);
    transit_set_bits_be(ib, 32, 108, 4, 6);
    uint8_t *sl = gau_blk(dump, GAU_INFO_SECTOR, 3);
    transit_set_bits_be(sl, 32, 0, 4, 1);
    transit_set_bits_be(sl, 32, 4, 21, (0x11u << 13) | (1u << 6) | 1);

    // contract at sector 33 block 3: provider 1, tariff 200, valid 2024-01-01 00:00 to 2024-01-31 23:59
    uint8_t *cd = gau_blk(dump, 33, 3);
    size_t off = 0;
    transit_set_bits_be(cd, GAU_SUB_LEN, off + 1, 1, 1);
    transit_set_bits_be(cd, GAU_SUB_LEN, off + 2, 1, 1);
    transit_set_bits_be(cd, GAU_SUB_LEN, off + 13, 1, 1);
    off += 20;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 16, 1);
    off += 16;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 16, 200);
    off += 16;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 4, 0xF);
    off += 9;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 1) - TRANSIT_DAYS_TO_1997));
    off += 14 + 11;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 31) - TRANSIT_DAYS_TO_1997));
    off += 14;
    transit_set_bits_be(cd, GAU_SUB_LEN, off, 11, (23 * 60) + 59);

    // trip 1: tap on 2024-01-15 07:45 at station 12, R 45.60
    uint8_t *td = gau_blk(dump, GAU_TRIP_SECTOR, 0);
    transit_set_bits_be(td, GAU_TRIP_LEN, 2, 1, 1);
    transit_set_bits_be(td, GAU_TRIP_LEN, 8, 1, 1);
    transit_set_bits_be(td, GAU_TRIP_LEN, 23, 1, 1);
    off = 28;
    transit_set_bits_be(td, GAU_TRIP_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 1, 15) - TRANSIT_DAYS_TO_1997));
    off += 14;
    transit_set_bits_be(td, GAU_TRIP_LEN, off, 11, (7 * 60) + 45);
    off += 11;
    transit_set_bits_be(td, GAU_TRIP_LEN, off, 7, GAU_TAP_ON);
    off += 7;
    transit_set_bits_be(td, GAU_TRIP_LEN, off, 16, 12);
    off += 16;
    transit_set_bits_be(td, GAU_TRIP_LEN, off, 16, 456);

    bool ok = true;
    ok &= transit_check("detect", is_valid_gautrain_card(dump, sizeof(dump)), true);
    ok &= transit_check("1K dump rejected", is_valid_gautrain_card(dump, 1024), false);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Gautrain", TRANSIT_ID_MATCH);

    gau_balance_t b;
    gau_parse_balance(gau_blk(dump, GAU_INFO_SECTOR, 10), &b);
    ok &= transit_check("balance", (uint64_t)b.balance, 1234);

    uint8_t data[GAU_INDEX_LEN];
    gau_index_t idx;
    (void)gau_read_blocks(dump, sizeof(dump), GAU_INFO_SECTOR, 11, 4, data);
    gau_parse_index(data, &idx);
    ok &= transit_check("index slot B", idx.recent_sub_slot, true);
    ok &= transit_check("subscription address", idx.sub_index[0], 6);

    en1545_parsed_t c;
    (void)en1545_parse(cd, GAU_SUB_LEN, 0, &gau_contract, &c);
    ok &= transit_check("contract tariff", en1545_get_or(&c, "ContractTariff", 0, 0), 200);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&c, "ContractEndDate", 0, 0), en1545_get_or(&c, "ContractEndTime", 0, 0));
    ok &= transit_check_str("contract end", buf, "2024-01-31 23:59");

    en1545_parsed_t t;
    (void)en1545_parse(td, GAU_TRIP_LEN, 0, &gau_trip, &t);
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&t, "EventDate", 0, 0), en1545_get_or(&t, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-01-15 07:45");
    ok &= transit_check_str("trip kind", gau_trip_kind(&t), "tap on");
    ok &= transit_check("trip station", en1545_get_or(&t, "EventLocationId", 0, 0), 12);
    ok &= transit_check("trip price", en1545_get_or(&t, "EventPriceAmount", 0, 0), 456);

    if (ok) {
        ok &= (gautrain_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Gautrain", ok);
}
