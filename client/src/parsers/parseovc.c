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
// OV-chipkaart (Netherlands) parser for MIFARE Classic 4K dumps
// Station names from resources/stations/ovc.json, Metrodroid data/ovc (GPLv3).
//-----------------------------------------------------------------------------

#include "parseovc.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // ARRAYLEN
#include "ui.h"                     // PrintAndLogEx
#include "util.h"                   // sprint_hex_inrow
#include "parsetransitmfc.h"

#define OVC_INDEX_LEN           (4 * TRANSIT_MFC_BLOCK_SIZE)
#define OVC_ENV_LEN             (3 * TRANSIT_MFC_BLOCK_SIZE)
#define OVC_AUTOCHARGE_ON       0x05
#define OVC_BANNED              0xC0

// sector 0 block 1
static const uint8_t ovc_header[] = {0x84, 0x00, 0x00, 0x00, 0x06, 0x03, 0xA0, 0x00, 0x13, 0xAE, 0xE4};

//-----------------------------------------------------------------------------
// Layouts, sizes of the never seen fields are invented. Amsterdam local time
//-----------------------------------------------------------------------------

static const en1545_field_t ovc_t_infix_fields[] = {
    EN1545_INT("EventDate", 14),
    EN1545_INT("EventTime", 11),
};

static const en1545_field_t ovc_t_infix = EN1545_CONTAINER(ovc_t_infix_fields);

static const en1545_field_t ovc_t_bm[] = {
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

const en1545_field_t ovc_trip = EN1545_BITMAP_INFIX(ovc_t_infix, ovc_t_bm);
const en1545_field_t ovc_trip_rev = EN1545_BITMAP_REV_INFIX(ovc_t_infix, ovc_t_bm);

static const en1545_field_t ovc_c_period_bm[] = {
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

#define OVC_CONTRACT_FIELDS(period) \
    EN1545_INT("NeverSeen1", 8), \
    EN1545_INT("ContractProvider", 16), \
    EN1545_INT("ContractTariff", 16), \
    EN1545_INT("ContractSerialNumber", 32), \
    EN1545_INT("NeverSeen5", 8), \
    EN1545_INT("ContractUnknownA", 10), \
    EN1545_INT("NeverSeen7", 8), \
    EN1545_INT("NeverSeen8", 8), \
    EN1545_INT("NeverSeen9", 8), \
    EN1545_INT("NeverSeen10", 8), \
    EN1545_INT("NeverSeen11", 8), \
    EN1545_INT("NeverSeen12", 8), \
    EN1545_INT("NeverSeen13", 8), \
    period, \
    EN1545_INT("ContractUnknownD", 40), \
    EN1545_INT("ContractSaleDevice", 24), \
    EN1545_INT("NeverSeen16", 8), \
    EN1545_INT("NeverSeen17", 8), \
    EN1545_INT("NeverSeen18", 8), \
    EN1545_INT("NeverSeen19", 8)

static const en1545_field_t ovc_c_bm[] = { OVC_CONTRACT_FIELDS(EN1545_BITMAP(ovc_c_period_bm)) };
static const en1545_field_t ovc_c_bm_rev[] = { OVC_CONTRACT_FIELDS(EN1545_BITMAP_REV(ovc_c_period_bm)) };

const en1545_field_t ovc_contract = EN1545_BITMAP(ovc_c_bm);
const en1545_field_t ovc_contract_rev = EN1545_BITMAP_REV(ovc_c_bm_rev);

// sector 22 or 23 blocks 0..2
static const en1545_field_t ovc_env_holder[] = {
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("EnvUnknown3", 32),
    EN1545_INT("AutochargeActive", 3),
    EN1545_INT("AutochargeLimit", 16),
    EN1545_INT("AutochargeCharge", 16),
    EN1545_INT("AutochargeUnknown", 16),
};

static const en1545_field_t ovc_env_bm[] = {
    EN1545_INT("NeverSeen1", 8),
    EN1545_CONTAINER(ovc_env_holder),
};

static const en1545_field_t ovc_env_fields[] = {
    EN1545_INT("EnvUnknown1", 48),
    EN1545_INT("EnvApplicationIssuerId", 5),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvUnknown2", 43),
    EN1545_BITMAP(ovc_env_bm),
};

static const en1545_field_t ovc_env = EN1545_CONTAINER(ovc_env_fields);

//-----------------------------------------------------------------------------
// Shared OV-chip structures
//-----------------------------------------------------------------------------

bool ovc_read_blocks(const uint8_t *dump, size_t dumplen, uint8_t sector, uint8_t blk, uint8_t n, uint8_t *out) {
    for (uint8_t i = 0; i < n; i++) {
        const uint8_t *b = transit_mfc_block(dump, dumplen, sector, blk + i);
        if (b == NULL) {
            return false;
        }
        memcpy(out + (i * TRANSIT_MFC_BLOCK_SIZE), b, TRANSIT_MFC_BLOCK_SIZE);
    }
    return true;
}

// two slots of 32 bytes, the one with the higher id is current
bool ovc_read_index(const uint8_t *dump, size_t dumplen, ovc_index_t *idx) {
    memset(idx, 0, sizeof(*idx));
    uint8_t data[OVC_INDEX_LEN];
    if (ovc_read_blocks(dump, dumplen, OVC_INFO_SECTOR, 11, 4, data) == false) {
        return false;
    }
    const size_t half = OVC_INDEX_LEN / 2;
    uint64_t ida = transit_bits_be(data, half, 10, 16);
    uint64_t idb = transit_bits_be(data + half, half, 10, 16);
    const uint8_t *buf = (idb > ida) ? data + half : data;
    uint8_t indexes = (uint8_t)transit_bits_be(buf, half, 31 * 8, 3);
    idx->recent_txn_slot = (idb <= ida);
    idx->recent_info_slot = ((buf[3] >> 5) & 1) != 0;
    idx->recent_sub_slot = (indexes & 0x04) != 0;
    idx->recent_travel_slot = (indexes & 0x02) != 0;
    idx->recent_credit_slot = (indexes & 0x01) != 0;
    for (uint8_t i = 0; i < OVC_SUB_SLOTS; i++) {
        idx->sub_index[i] = (uint8_t)transit_bits_be(buf, half, 108 + (i * 4), 4);
    }
    return true;
}

// list in sector 39 blocks 1..2 or 3..4, entries of 21 bits after a 4 bit count
uint8_t ovc_read_subscriptions(const uint8_t *dump, size_t dumplen, const ovc_index_t *idx, ovc_sub_t *subs, uint8_t max) {
    uint8_t list[2 * TRANSIT_MFC_BLOCK_SIZE];
    if (ovc_read_blocks(dump, dumplen, OVC_INFO_SECTOR, idx->recent_sub_slot ? 3 : 1, 2, list) == false) {
        return 0;
    }
    uint8_t count = (uint8_t)transit_bits_be(list, sizeof(list), 0, 4);
    uint8_t n = 0;
    for (uint8_t i = 0; i < count && n < max; i++) {
        uint32_t e = (uint32_t)transit_bits_be(list, sizeof(list), 4 + (i * 21), 21);
        uint8_t slot = e & 0x0F;
        if (slot == 0 || slot > OVC_SUB_SLOTS) {
            continue;
        }
        uint8_t addr = idx->sub_index[slot - 1];
        if (ovc_read_blocks(dump, dumplen, 32 + (addr / 5), (addr % 5) * 3, 3, subs[n].data)) {
            subs[n].type1 = (uint8_t)(e >> 13);
            subs[n].used = ((e >> 6) & 1) != 0;
            n++;
        }
    }
    return n;
}

int32_t ovc_value(const uint8_t *blk, uint16_t bit) {
    return (int32_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, bit, 16) - 0x8000;
}

//-----------------------------------------------------------------------------
// Lookups, Metrodroid OvcLookup and ovc-tools operators
//-----------------------------------------------------------------------------

static const char *ovc_agency_str(uint64_t agency) {
    switch (agency) {
        case 0x00:
            return "TLS";
        case 0x01:
            return "Connexxion";
        case 0x02:
            return "GVB";
        case 0x03:
            return "HTM";
        case 0x04:
            return "NS";
        case 0x05:
            return "RET";
        case 0x07:
            return "Veolia";
        case 0x08:
            return "Arriva";
        case 0x09:
            return "Syntus";
        case 0x0A:
            return "Qbuzz";
        case 0x0C:
        case 0x2C:
            return "DUO";
        case 0x19:
            return "Reseller";
        case 0x2711:
            return "GVB Flex";
        default:
            return NULL;
    }
}

typedef struct {
    uint16_t tariff;
    const char *name;
} ovc_tariff_t;

static const ovc_tariff_t ovc_tariffs[] = {
    // NS
    { 0x0005, "Personal Net Pass Annual" },
    { 0x0007, "Optional Additional Season Ticket, First Class" },
    { 0x0011, "NS-Business Card" },
    { 0x0019, "Dal Voordeel (40% off-peak discount)" },
    { 0x00AF, "Studenten OV-chipkaart week (2009)" },
    { 0x00B0, "Studenten OV-chipkaart weekend (2009)" },
    { 0x00B1, "Studentenkaart korting week (2009)" },
    { 0x00B2, "Studentenkaart korting weekend (2009)" },
    { 0x00C9, "Travel on Credit, First Class" },
    { 0x00CA, "Travel on Credit, Second Class" },
    { 0x00CE, "Dal Voordeel, Travel on Credit" },
    { 0x00E5, "Travel on Credit (2-1 Day)" },
    { 0x00E6, "Travel on Credit (1-2 Day)" },
    { 0x00E7, "Travel on Credit (2-1 Discount)" },
    { 0x0226, "Travel via monthly bill (Train)" },
    { 0x0227, "Travel via monthly bill (Bus/Tram/Metro)" },
    // Arriva, Veolia, GVB, Connexxion, DUO
    { 0x059A, "Dal Korting" },
    { 0x0626, "DALU Dalkorting" },
    { 0x0675, "Travel on credit (night bus)" },
    { 0x0692, "Off-peak Discount East" },
    { 0x069C, "Off-peak Discount East" },
    { 0x09C6, "Student Weekend Vrij" },
    { 0x09C7, "Student Weekdays Discount" },
    { 0x09C9, "Student Weekdays Vrij" },
    { 0x09CA, "Student Weekend Discount" },
    { 0x0BBD, "OV-fiets Season Ticket" },
};

static const char *ovc_tariff_str(uint64_t tariff) {
    for (size_t i = 0; i < ARRAYLEN(ovc_tariffs); i++) {
        if (ovc_tariffs[i].tariff == tariff) {
            return ovc_tariffs[i].name;
        }
    }
    return NULL;
}

static const char *ovc_transaction_str(uint64_t type) {
    switch (type) {
        case 0x00:
            return "purchase";
        case 0x01:
            return "check in";
        case 0x02:
            return "check out";
        case 0x06:
            return "transfer";
        case 0x07:
            return "banned";
        default:
            return "other";
    }
}

static void ovc_agency_line(char *out, size_t outlen, uint64_t agency) {
    const char *name = ovc_agency_str(agency);
    if (name != NULL) {
        snprintf(out, outlen, "%s", name);
    } else {
        snprintf(out, outlen, "operator %" PRIX64, agency);
    }
}

//-----------------------------------------------------------------------------
// Print
//-----------------------------------------------------------------------------

// Metrodroid drops records with fields it never saw, 27 excepted
static bool ovc_trip_plausible(const en1545_parsed_t *t) {
    for (uint8_t i = 1; i <= 23; i++) {
        char name[16];
        snprintf(name, sizeof(name), "NeverSeen%u", i);
        if (en1545_get(t, name, 0, NULL)) {
            return false;
        }
    }
    return true;
}

static void ovc_print_contract(uint8_t n, const ovc_sub_t *s) {
    en1545_parsed_t c;
    (void)en1545_parse(s->data, OVC_SUB_LEN, 0, &ovc_contract, &c);

    char label[24];
    char agency[32];
    char buf[32];
    uint64_t tariff = en1545_get_or(&c, "ContractTariff", 0, 0);
    const char *name = ovc_tariff_str(tariff);
    const char *state = (s->type1 == 0) ? "inactive" : (s->used ? "used" : "started");
    ovc_agency_line(agency, sizeof(agency), en1545_get_or(&c, "ContractProvider", 0, 0));
    snprintf(label, sizeof(label), "Contract %u", n);
    if (name != NULL) {
        transit_print_kv(label, _YELLOW_("%s") " ( %04" PRIX64 " ), %s, %s", name, tariff, agency, state);
    } else {
        transit_print_kv(label, "tariff " _YELLOW_("%04" PRIX64) ", %s, %s", tariff, agency, state);
    }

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

// Metrodroid key (company - 1) << 16 | station, TLS (0) has no stations
static const char *ovc_station_name(uint64_t provider, uint64_t loc) {
    uint32_t company = (uint32_t)(provider & 0xFFFF);
    if (company == 0) {
        return NULL;
    }
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", ((company - 1) << 16) | (uint32_t)(loc & 0xFFFF));
    return transit_station_field("ovc", sid, "name");
}

static void ovc_print_trip(uint8_t n, const en1545_parsed_t *t) {
    char label[16];
    char when[32];
    char agency[32];
    snprintf(label, sizeof(label), "Trip %u", n);
    en1545_datetime_str(when, sizeof(when), en1545_get_or(t, "EventDate", 0, 0), en1545_get_or(t, "EventTime", 0, 0));
    ovc_agency_line(agency, sizeof(agency), en1545_get_or(t, "EventServiceProvider", 0, 0));
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s", when, ovc_transaction_str(en1545_get_or(t, "TransactionType", 0, 0)), agency);

    uint64_t v;
    if (en1545_get(t, "EventLocationId", 0, &v)) {
        const char *st = ovc_station_name(en1545_get_or(t, "EventServiceProvider", 0, 0), v);
        transit_print_kv("  Station", "%" PRIu64 "%s%s%s", v, st ? " ( " : "", st ? st : "", st ? " )" : "");
    }
    if (en1545_get(t, "EventPriceAmount", 0, &v)) {
        char buf[32];
        transit_money_str(buf, sizeof(buf), (int64_t)v, 2, "EUR");
        transit_print_kv("  Price", "%s", buf);
    }
    if (en1545_get(t, "EventVehicleId", 0, &v)) {
        transit_print_kv("  Vehicle", "%" PRIu64, v);
    }
    if (en1545_get(t, "EventDeviceId", 0, &v)) {
        transit_print_kv("  Device", "%" PRIu64, v);
    }
    if (en1545_get(t, "EventSerialNumber", 0, &v)) {
        transit_print_kv("  Transaction", "%" PRIu64, v);
    }
}

bool is_valid_ovc_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && dumplen >= OVC_DUMP_LEN && memcmp(b1, ovc_header, sizeof(ovc_header)) == 0;
}

transit_id_t ovc_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, ovc_header, sizeof(ovc_header)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int ovc_parser_parse(const uint8_t *dump, size_t dumplen) {
    ovc_index_t idx;
    if (is_valid_ovc_card(dump, dumplen) == false || ovc_read_index(dump, dumplen, &idx) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("OV-chipkaart");

    char buf[32];
    uint8_t type = (uint8_t)transit_bits_be(transit_mfc_block(dump, dumplen, 0, 2), TRANSIT_MFC_BLOCK_SIZE, 20, 4);
    transit_print_kv("Card type", "%s ( %u )", (type == 2) ? "personal" : "anonymous", type);
    en1545_date_str(buf, sizeof(buf), transit_bits_be(transit_mfc_block(dump, dumplen, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);

    const uint8_t *credit = transit_mfc_block(dump, dumplen, OVC_INFO_SECTOR, idx.recent_credit_slot ? 10 : 9);
    transit_money_str(buf, sizeof(buf), ovc_value(credit, 77), 2, "EUR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    uint16_t ban = (uint16_t)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 0, 9);
    transit_print_kv("Banned", "%s ( %03X )", ((ban & OVC_BANNED) == OVC_BANNED) ? _RED_("yes") : "no", ban);
    transit_print_kv("Credit slot", "%u, last credit id %u", (uint16_t)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 9, 12),
                     (uint16_t)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 56, 12));

    uint8_t env[OVC_ENV_LEN];
    if (ovc_read_blocks(dump, dumplen, idx.recent_info_slot ? 23 : 22, 0, 3, env)) {
        en1545_parsed_t e;
        (void)en1545_parse(env, sizeof(env), 0, &ovc_env, &e);
        transit_print_kv("Issuer", "%" PRIu64, en1545_get_or(&e, "EnvApplicationIssuerId", 0, 0));
        en1545_date_str(buf, sizeof(buf), en1545_get_or(&e, "EnvApplicationValidityEndDate", 0, 0));
        transit_print_kv("App valid to", "%s", buf);
        uint64_t v;
        if (en1545_get(&e, "HolderBirthDate", 0, &v)) {
            calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)v);
            transit_print_kv("Birth date", "%s", buf);
        }
        if (en1545_get(&e, "AutochargeActive", 0, &v)) {
            char lim[24];
            transit_money_str(lim, sizeof(lim), en1545_get_or(&e, "AutochargeLimit", 0, 0), 2, "EUR");
            transit_money_str(buf, sizeof(buf), en1545_get_or(&e, "AutochargeCharge", 0, 0), 2, "EUR");
            if (v == OVC_AUTOCHARGE_ON) {
                transit_print_kv("Autocharge", "yes, %s below %s", buf, lim);
            } else {
                transit_print_kv("Autocharge", "no");
            }
        }
    }

    ovc_sub_t subs[OVC_SUB_SLOTS];
    uint8_t nsub = ovc_read_subscriptions(dump, dumplen, &idx, subs, ARRAYLEN(subs));
    for (uint8_t i = 0; i < nsub; i++) {
        ovc_print_contract(i + 1, &subs[i]);
    }

    for (uint8_t i = 0; i < OVC_TRIPS; i++) {
        uint8_t data[OVC_TRIP_LEN];
        if (ovc_read_blocks(dump, dumplen, OVC_TRIP_SECTOR + (i / OVC_TRIPS_PER_SECTOR), (i % OVC_TRIPS_PER_SECTOR) * 2, 2, data) == false ||
                transit_bits_be(data, sizeof(data), 0, 28) == 0) {
            continue;
        }
        en1545_parsed_t t;
        (void)en1545_parse(data, sizeof(data), 0, &ovc_trip, &t);
        if (ovc_trip_plausible(&t)) {
            ovc_print_trip(i + 1, &t);
        }
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static uint8_t *ovc_blk(uint8_t *dump, uint8_t sector, uint8_t blk) {
    return dump + ((transit_mfc_first_block(sector) + blk) * TRANSIT_MFC_BLOCK_SIZE);
}

int ovc_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing OV-chipkaart decode");

    static uint8_t dump[OVC_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    memcpy(ovc_blk(dump, 0, 1), ovc_header, sizeof(ovc_header));
    transit_set_bits_be(ovc_blk(dump, 0, 1), TRANSIT_MFC_BLOCK_SIZE, 88, 20, (uint64_t)(transit_days_from_civil(2027, 5, 31) - TRANSIT_DAYS_TO_1997));
    transit_set_bits_be(ovc_blk(dump, 0, 2), TRANSIT_MFC_BLOCK_SIZE, 20, 4, 2);

    // index slot A: credit slot B, info slot B, subscription slot A, slot 1 at address 0
    uint8_t *ia = ovc_blk(dump, OVC_INFO_SECTOR, 11);
    transit_set_bits_be(ia, 32, 10, 16, 5);
    ia[3] |= 0x20;
    transit_set_bits_be(ia, 32, 31 * 8, 3, 0x01);
    transit_set_bits_be(ia, 32, 108, 4, 0);

    // 18.75 EUR in block 10
    transit_set_bits_be(ovc_blk(dump, OVC_INFO_SECTOR, 10), TRANSIT_MFC_BLOCK_SIZE, 77, 16, 0x8000 + 1875);

    // env in sector 23: born 1990-02-03, autocharge 20.00 below 10.00
    uint8_t *env = ovc_blk(dump, 23, 0);
    size_t off = 48 + 5;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 14, (uint64_t)(transit_days_from_civil(2030, 1, 1) - TRANSIT_DAYS_TO_1997));
    off += 14 + 43;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 2, 0x02);
    off += 2;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 32, 0x19900203);
    off += 64;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 3, OVC_AUTOCHARGE_ON);
    off += 3;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 16, 1000);
    off += 16;
    transit_set_bits_be(env, OVC_ENV_LEN, off, 16, 2000);

    // subscription list in blocks 1..2: one, index slot 1, started and used
    uint8_t *sl = ovc_blk(dump, OVC_INFO_SECTOR, 1);
    transit_set_bits_be(sl, 32, 0, 4, 1);
    transit_set_bits_be(sl, 32, 4, 21, (0x01u << 13) | (1u << 6) | 1);

    // contract at sector 32 block 0: NS, Dal Voordeel
    uint8_t *cd = ovc_blk(dump, 32, 0);
    transit_set_bits_be(cd, OVC_SUB_LEN, 0, 20, (1u << 1) | (1u << 2));
    transit_set_bits_be(cd, OVC_SUB_LEN, 20, 16, 0x04);
    transit_set_bits_be(cd, OVC_SUB_LEN, 36, 16, 0x0019);

    // trip 1: NS check in 2024-04-02 08:01 at station 8400058, price 0
    uint8_t *td = ovc_blk(dump, OVC_TRIP_SECTOR, 0);
    transit_set_bits_be(td, OVC_TRIP_LEN, 0, 28, (1u << 2) | (1u << 4) | (1u << 8));
    off = 28;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 14, (uint64_t)(transit_days_from_civil(2024, 4, 2) - TRANSIT_DAYS_TO_1997));
    off += 14;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 11, (8 * 60) + 1);
    off += 11;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 7, 0x01);
    off += 7;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 16, 0x04);
    off += 16;
    transit_set_bits_be(td, OVC_TRIP_LEN, off, 16, 58);
    // trip 2 with a never seen field is dropped
    uint8_t *tb = ovc_blk(dump, OVC_TRIP_SECTOR, 2);
    transit_set_bits_be(tb, OVC_TRIP_LEN, 0, 28, (1u << 0) | (1u << 2));
    transit_set_bits_be(tb, OVC_TRIP_LEN, 28, 14, 1);

    bool ok = true;
    ok &= transit_check("detect", is_valid_ovc_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "OV-chipkaart", TRANSIT_ID_MATCH);
    ok &= transit_mfc_check_identify("not Gautrain", dump, sizeof(dump), "Gautrain", TRANSIT_ID_NONE);

    ovc_index_t idx;
    ok &= transit_check("index", ovc_read_index(dump, sizeof(dump), &idx), true);
    ok &= transit_check("credit slot B", idx.recent_credit_slot, true);
    ok &= transit_check("info slot B", idx.recent_info_slot, true);
    ok &= transit_check("subscription slot A", idx.recent_sub_slot, false);
    ok &= transit_check("balance", (uint64_t)ovc_value(ovc_blk(dump, OVC_INFO_SECTOR, 10), 77), 1875);

    en1545_parsed_t e;
    (void)en1545_parse(env, OVC_ENV_LEN, 0, &ovc_env, &e);
    ok &= transit_check("birth date", en1545_get_or(&e, "HolderBirthDate", 0, 0), 0x19900203);
    ok &= transit_check("autocharge", en1545_get_or(&e, "AutochargeActive", 0, 0), OVC_AUTOCHARGE_ON);
    ok &= transit_check("autocharge amount", en1545_get_or(&e, "AutochargeCharge", 0, 0), 2000);

    ovc_sub_t subs[2];
    ok &= transit_check("subscriptions", ovc_read_subscriptions(dump, sizeof(dump), &idx, subs, 2), 1);
    en1545_parsed_t c;
    (void)en1545_parse(subs[0].data, OVC_SUB_LEN, 0, &ovc_contract, &c);
    ok &= transit_check("contract tariff", en1545_get_or(&c, "ContractTariff", 0, 0), 0x0019);
    ok &= transit_check("contract used", subs[0].used, true);

    en1545_parsed_t t;
    (void)en1545_parse(td, OVC_TRIP_LEN, 0, &ovc_trip, &t);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), en1545_get_or(&t, "EventDate", 0, 0), en1545_get_or(&t, "EventTime", 0, 0));
    ok &= transit_check_str("trip time", buf, "2024-04-02 08:01");
    ok &= transit_check("trip type", en1545_get_or(&t, "TransactionType", 0, 0), 1);
    ok &= transit_check("trip station", en1545_get_or(&t, "EventLocationId", 0, 0), 58);
    ok &= transit_check_str("NS station", ovc_station_name(4, 58), "Amsterdam Centraal");
    ok &= transit_check("TLS no station", ovc_station_name(0, 58) == NULL, true);
    ok &= transit_check("trip plausible", ovc_trip_plausible(&t), true);
    (void)en1545_parse(tb, OVC_TRIP_LEN, 0, &ovc_trip, &t);
    ok &= transit_check("never seen dropped", ovc_trip_plausible(&t), false);

    if (ok) {
        ok &= (ovc_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("OV-chipkaart", ok);
}

//-----------------------------------------------------------------------------
// Single-use Ultralight, layout from Metrodroid OvcUltralightTransitData
//-----------------------------------------------------------------------------

#define OVC_UL_PAGE_SIZE        4
#define OVC_UL_REC_LEN          (4 * OVC_UL_PAGE_SIZE)
#define OVC_UL_MIN_LEN          (12 * OVC_UL_PAGE_SIZE)

static const uint8_t ovc_ul_rec_pages[] = { 4, 8 };

typedef struct {
    uint8_t a;
    uint16_t serial;
    uint16_t provider;
    uint8_t type;
    uint16_t date;              // days since 1997
    uint16_t time;              // minutes
    uint8_t balance_seq;
} ovc_ul_rec_t;

bool is_valid_ovc_ul_card(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < OVC_UL_MIN_LEN) {
        return false;
    }
    uint8_t b = data[4 * OVC_UL_PAGE_SIZE];
    return b == 0xC0 || b == 0xC8;
}

static void ovc_ul_read(const uint8_t *r, ovc_ul_rec_t *x) {
    x->a = r[0];
    x->serial = (uint16_t)transit_bits_be(r, OVC_UL_REC_LEN, 8, 12);
    x->provider = (uint16_t)transit_bits_be(r, OVC_UL_REC_LEN, 20, 12);
    x->type = (uint8_t)transit_bits_be(r, OVC_UL_REC_LEN, 32, 3);
    x->date = (uint16_t)transit_bits_be(r, OVC_UL_REC_LEN, 35, 14);
    x->time = (uint16_t)transit_bits_be(r, OVC_UL_REC_LEN, 49, 11);
    x->balance_seq = (uint8_t)transit_bits_be(r, OVC_UL_REC_LEN, 60, 4);
}

int ovc_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_ovc_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("OV-chipkaart single-use");
    uint8_t n = 0;
    for (size_t i = 0; i < ARRAYLEN(ovc_ul_rec_pages); i++) {
        const uint8_t *r = data + (ovc_ul_rec_pages[i] * OVC_UL_PAGE_SIZE);
        if (transit_is_zero(r, OVC_UL_REC_LEN)) {
            continue;
        }
        ovc_ul_rec_t x;
        ovc_ul_read(r, &x);
        char label[16], when[32], agency[32];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)++n);
        en1545_datetime_str(when, sizeof(when), x.date, x.time);
        ovc_agency_line(agency, sizeof(agency), x.provider);
        transit_print_kv(label, _YELLOW_("%s") "  %s, %s, txn %u, balance seq %u, record %02X, data %s", when,
                         ovc_transaction_str(x.type), agency, x.serial, x.balance_seq, x.a, sprint_hex_inrow(r + 8, 8));
    }
    if (n == 0) {
        transit_print_kv("Trips", "%s", "none");
    }
    return PM3_SUCCESS;
}

int ovc_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing OV-chipkaart single-use decode");

    // NS check in, 2019-06-03 09:10
    uint8_t data[16 * OVC_UL_PAGE_SIZE] = { 0 };
    uint8_t *r = data + (4 * OVC_UL_PAGE_SIZE);
    r[0] = 0xC0;
    uint16_t date = (uint16_t)(transit_days_from_civil(2019, 6, 3) - TRANSIT_DAYS_TO_1997);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 8, 12, 0x123);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 20, 12, 0x004);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 32, 3, 1);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 35, 14, date);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 49, 11, (9 * 60) + 10);
    transit_set_bits_be(r, OVC_UL_REC_LEN, 60, 4, 2);

    bool ok = transit_check("detected", is_valid_ovc_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "OV-chipkaart single-use", TRANSIT_ID_POSSIBLE);
    ovc_ul_rec_t x;
    ovc_ul_read(r, &x);
    ok &= transit_check("provider", x.provider, 4);
    ok &= transit_check("type", x.type, 1);
    ok &= transit_check("balance seq", x.balance_seq, 2);
    char buf[32];
    en1545_datetime_str(buf, sizeof(buf), x.date, x.time);
    ok &= transit_check_str("time", buf, "2019-06-03 09:10");
    if (ok) {
        ok &= (ovc_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    r[0] = 0xC1;
    ok &= transit_check("other byte rejected", is_valid_ovc_ul_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("not identified", data, sizeof(data), "OV-chipkaart single-use", TRANSIT_ID_NONE);

    return transit_selftest_result("OV-chipkaart single-use", ok);
}
