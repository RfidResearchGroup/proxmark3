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
// RicaricaMi (Milan, Italy) parser for MIFARE Classic dumps
// Station names from resources/stations/ricaricami.json, Metrodroid
// data/ricaricami (GPLv3, AMAT open data).
//-----------------------------------------------------------------------------

#include "parsericaricami.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsecalypso.h"
#include "parsetransitmfc.h"

// every MAD entry of sector 0
#define RM_MAD_AID              0x0221
#define RM_TRIPS                6
#define RM_TRIP_FIRST_DATA_BLK  32
#define RM_DUMP_LEN             (16 * 4 * TRANSIT_MFC_BLOCK_SIZE)

#define RM_TRANSPORT_METRO      1
#define RM_TRANSPORT_BUS        2
#define RM_TRANSPORT_TRAM       4
#define RM_TRANSPORT_TRENORD1   7
#define RM_TRANSPORT_TRENORD2   9

#define RM_TARIFF_URBAN_2X6     0x1B39
#define RM_TARIFF_SINGLE_URBAN  0x0FFF
#define RM_TARIFF_DAILY_URBAN   0x100D

//-----------------------------------------------------------------------------
// Layouts, Rome local time
//-----------------------------------------------------------------------------

// sector 1 block 0
static const en1545_field_t rm_env0_fields[] = {
    EN1545_INT("EnvUnknownA", 9),
    EN1545_INT("HolderBirthDate", 32),
    EN1545_INT("EnvUnknownB", 47),
    EN1545_INT("EnvApplicationValidityEndDate", 14),
    EN1545_INT("EnvUnknownC", 26),
};

// sector 1 block 1
static const en1545_field_t rm_env1_fields[] = {
    EN1545_INT("EnvUnknownD", 64),
    EN1545_INT("EnvApplicationIssueDate", 14),
    EN1545_INT("EnvUnknownE", 49),
};

static const en1545_field_t rm_env0 = EN1545_CONTAINER(rm_env0_fields);
static const en1545_field_t rm_env1 = EN1545_CONTAINER(rm_env1_fields);

// subscription, the newer of two blocks
static const en1545_field_t rm_sub_dyn_fields[] = {
    EN1545_INT("ContractValidationsInDay", 6),
    EN1545_INT("ContractLastUseDate", 14),
    EN1545_INT("ContractUnknownA", 10),
    EN1545_INT("ContractTariffB", 16),
    EN1545_INT("ContractStartDate", 14),
    EN1545_INT("ContractEndDate", 14),
    EN1545_INT("ContractUnknownB", 12),
    EN1545_INT("ContractUnknownC", 40),
};

// subscription static part, last 16 bits a hash
static const en1545_field_t rm_sub_stat_bm[] = {
    EN1545_INT("ContractTariff", 16),
    EN1545_INT("NeverSeen1", 0),
    EN1545_INT("NeverSeen2", 0),
    EN1545_INT("NeverSeen3", 0),
    EN1545_INT("ContractUnknownD", 16),
    EN1545_INT("ContractSerialNumber", 32),
    EN1545_INT("NeverSeen6", 0),
    EN1545_INT("NeverSeen7", 0),
    EN1545_INT("ContractUnknownE", 2),
    EN1545_INT("ContractUnknownF1", 9),
    EN1545_INT("ContractUnknownF2", 8),
    EN1545_INT("ContractUnknownF3", 7),
    EN1545_INT("ContractUnknownF4", 8),
};

static const en1545_field_t rm_sub_dyn = EN1545_CONTAINER(rm_sub_dyn_fields);
static const en1545_field_t rm_sub_stat = EN1545_BITMAP(rm_sub_stat_bm);

static const en1545_field_t rm_t_used[] = {
    EN1545_INT("TrainUsed", 1),
    EN1545_INT("TramUsed", 1),
};

static const en1545_field_t rm_t_extra_bm[] = {
    EN1545_INT("NeverSeenExtra0", 0),
    EN1545_INT("NeverSeenExtra1", 0),
    EN1545_INT("NeverSeenExtra2", 0),
    EN1545_INT("NeverSeenExtra3", 0),
    EN1545_INT("NeverSeenExtra4", 0),
    EN1545_INT("NeverSeenExtra5", 0),
    EN1545_INT("EventFirstStampTime", 11),
    EN1545_INT("EventUnknownG", 1),
    EN1545_INT("EventFirstLocationId", 11),
    EN1545_INT("EventUnknownH1", 1),
    EN1545_INT("EventUnknownH2", 2),
    EN1545_INT("TransactionCounter", 4),
    EN1545_INT("NeverSeenExtra12", 0),
    EN1545_CONTAINER(rm_t_used),
    EN1545_INT("NeverSeenExtra14", 0),
    EN1545_INT("EventUnknownI", 1),
};

static const en1545_field_t rm_t_bm[] = {
    EN1545_INT("NeverSeen0", 0),
    EN1545_INT("NeverSeen1", 0),
    EN1545_INT("NeverSeen2", 0),
    EN1545_INT("TransactionType", 3),
    EN1545_INT("NeverSeen4", 0),
    EN1545_INT("EventResult", 6),
    EN1545_INT("NeverSeen6", 0),
    EN1545_INT("NeverSeen7", 0),
    EN1545_INT("EventLocationId", 11),
    EN1545_INT("NeverSeen9", 0),
    EN1545_INT("NeverSeen10", 0),
    EN1545_INT("NeverSeen11", 0),
    EN1545_INT("EventUnknownC", 2),
    EN1545_INT("NeverSeen13", 0),
    EN1545_INT("EventRouteNumber", 10),
    EN1545_INT("EventUnknownD", 12),
    EN1545_INT("TransportTypeA", 1),
    EN1545_INT("EventVehicleId", 13),
    EN1545_INT("NeverSeen18", 0),
    EN1545_INT("TransportTypeB", 4),
    EN1545_INT("NeverSeen20", 0),
    EN1545_INT("EventUnknownE1", 5),
    EN1545_INT("EventUnknownE2", 16),
    EN1545_INT("NeverSeen23", 0),
    EN1545_INT("NeverSeen24", 0),
    EN1545_INT("NeverSeen25", 0),
    EN1545_INT("NeverSeen26", 0),
    EN1545_INT("EventContractPointer", 4),
    EN1545_BITMAP(rm_t_extra_bm),
};

// two data blocks, rest 64 bits of zero
static const en1545_field_t rm_t_fields[] = {
    EN1545_INT("EventFirstStampDate", 14),
    EN1545_INT("EventTime", 11),
    EN1545_INT("EventUnknownA", 2),
    EN1545_BITMAP(rm_t_bm),
};

static const en1545_field_t rm_trip = EN1545_CONTAINER(rm_t_fields);

//-----------------------------------------------------------------------------
// Lookups, from Metrodroid RicaricaMiLookup
//-----------------------------------------------------------------------------

static const char *rm_tariff_str(uint64_t tariff) {
    switch (tariff) {
        case RM_TARIFF_SINGLE_URBAN:
            return "Urban ticket";
        case RM_TARIFF_DAILY_URBAN:
            return "Urban daily ticket";
        case RM_TARIFF_URBAN_2X6:
            return "Urban weekly 2x6 ticket";
        case 45:
            return "Urban annual subscription";
        case 46:
            return "Urban monthly subscription";
        case 7095:
            return "Ordinary Nr.1 3 zones Mi1-Mi3";
        default:
            return NULL;
    }
}

static const char *rm_agency_str(uint64_t transport) {
    switch (transport) {
        case RM_TRANSPORT_METRO:
        case RM_TRANSPORT_BUS:
        case RM_TRANSPORT_TRAM:
            return "ATM";
        case RM_TRANSPORT_TRENORD1:
            return "Trenord (1)";
        case RM_TRANSPORT_TRENORD2:
            return "Trenord (2)";
        default:
            return NULL;
    }
}

static const char *rm_mode_str(const en1545_parsed_t *t) {
    uint64_t transport = en1545_get_or(t, "TransportTypeB", 0, 0);
    uint64_t type_a = en1545_get_or(t, "TransportTypeA", 0, 0);
    if (type_a != 0 && transport != RM_TRANSPORT_BUS) {
        return "other";
    }
    switch (transport) {
        case RM_TRANSPORT_BUS: {
            if (type_a == 0) {
                return "tram";
            }
            uint64_t route = en1545_get_or(t, "EventRouteNumber", 0, 0);
            return (route >= 90 && route <= 93) ? "trolleybus" : "bus";
        }
        case RM_TRANSPORT_METRO:
            return "metro";
        case RM_TRANSPORT_TRAM:
            return "tram";
        case RM_TRANSPORT_TRENORD1:
        case RM_TRANSPORT_TRENORD2:
            return "train";
        default:
            return "other";
    }
}

// false when the route is only a placeholder
static bool rm_route_str(const en1545_parsed_t *t, char *out, size_t outlen) {
    uint64_t route;
    if (en1545_get(t, "EventRouteNumber", 0, &route) == false) {
        return false;
    }
    uint64_t transport = en1545_get_or(t, "TransportTypeB", 0, 0);
    if (transport == RM_TRANSPORT_METRO) {
        const char *m = NULL;
        switch (route) {
            case 101:
                m = "M1";
                break;
            case 104:
                m = "M2";
                break;
            case 107:
                m = "M5";
                break;
            case 301:
                m = "M3";
                break;
            default:
                break;
        }
        if (m != NULL) {
            snprintf(out, outlen, "%s", m);
            return true;
        }
    }
    if ((transport == RM_TRANSPORT_TRENORD1 || transport == RM_TRANSPORT_TRENORD2) && route == 1000) {
        return false;
    }
    if (transport == RM_TRANSPORT_TRAM && route == 60) {
        return false;
    }
    snprintf(out, outlen, "%" PRIu64, route);
    return true;
}

static const char *rm_transaction_str(uint64_t type) {
    switch (type) {
        case 1:
            return "tap on";
        case 2:
            return "tap on, transfer";
        case 3:
            return "tap off";
        default:
            return "event";
    }
}

//-----------------------------------------------------------------------------
// Dump access
//-----------------------------------------------------------------------------

// data blocks counted without the trailers
static const uint8_t *rm_data_block(const uint8_t *dump, size_t dumplen, uint16_t n) {
    return transit_mfc_block(dump, dumplen, (uint8_t)(n / 3), (uint8_t)(n % 3));
}

// index of the newer subscription block: date, then tap number, then content
static uint8_t rm_select_sub(const uint8_t *b0, const uint8_t *b1) {
    uint64_t d0 = transit_bits_be(b0, TRANSIT_MFC_BLOCK_SIZE, 6, 14);
    uint64_t d1 = transit_bits_be(b1, TRANSIT_MFC_BLOCK_SIZE, 6, 14);
    if (d0 != d1) {
        return (d0 > d1) ? 0 : 1;
    }
    uint64_t n0 = transit_bits_be(b0, TRANSIT_MFC_BLOCK_SIZE, 0, 6);
    uint64_t n1 = transit_bits_be(b1, TRANSIT_MFC_BLOCK_SIZE, 0, 6);
    if (n0 != n1) {
        return (n0 > n1) ? 0 : 1;
    }
    if (transit_is_zero(b1, TRANSIT_MFC_BLOCK_SIZE)) {
        return 0;
    }
    if (transit_is_zero(b0, TRANSIT_MFC_BLOCK_SIZE)) {
        return 1;
    }
    return (memcmp(b0, b1, TRANSIT_MFC_BLOCK_SIZE) > 0) ? 0 : 1;
}

static bool rm_mad_match(const uint8_t *blk, uint8_t first) {
    for (uint8_t j = first; j < 8; j++) {
        if (((blk[j * 2] << 8) | blk[(j * 2) + 1]) != RM_MAD_AID) {
            return false;
        }
    }
    return true;
}

bool is_valid_ricaricami_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, 0, 2);
    if (b1 == NULL || b2 == NULL || dumplen < RM_DUMP_LEN) {
        return false;
    }
    return rm_mad_match(b1, 1) && rm_mad_match(b2, 0);
}

transit_id_t ricaricami_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && rm_mad_match(info->block1, 1)) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

//-----------------------------------------------------------------------------
// Print
//-----------------------------------------------------------------------------

static void rm_print_subscription(uint8_t n, const uint8_t *data, const uint8_t *counter, const uint8_t *xdata) {
    en1545_parsed_t dyn;
    en1545_parsed_t stat;
    (void)en1545_parse(data, TRANSIT_MFC_BLOCK_SIZE, 0, &rm_sub_dyn, &dyn);
    (void)en1545_parse(xdata, TRANSIT_MFC_BLOCK_SIZE, 0, &rm_sub_stat, &stat);

    uint32_t ctr = (uint32_t)transit_bits_le(counter, 4, 0, 32);
    uint64_t tariff = en1545_get_or(&stat, "ContractTariff", 0, 0);
    uint64_t validated = en1545_get_or(&dyn, "ContractValidationsInDay", 0, 0);
    uint64_t start = en1545_get_or(&dyn, "ContractStartDate", 0, 0);

    char label[24];
    char buf[32];
    const char *name = rm_tariff_str(tariff);
    snprintf(label, sizeof(label), "Contract %u", n);
    if (name != NULL) {
        transit_print_kv(label, _YELLOW_("%s") " ( %04" PRIX64 " )", name, tariff);
    } else {
        transit_print_kv(label, "tariff " _YELLOW_("%04" PRIX64), tariff);
    }

    uint64_t serial;
    if (en1545_get(&stat, "ContractSerialNumber", 0, &serial)) {
        transit_print_kv("  Serial", "%" PRIu64, serial);
    }
    en1545_date_str(buf, sizeof(buf), start);
    transit_print_kv("  Start", "%s", buf);
    // 2x6 runs six days from the first use
    uint64_t end = en1545_get_or(&dyn, "ContractEndDate", 0, 0);
    if (tariff == RM_TARIFF_URBAN_2X6 && start != 0) {
        end = start + 6;
    }
    en1545_date_str(buf, sizeof(buf), end);
    transit_print_kv("  Valid until", _YELLOW_("%s"), buf);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&dyn, "ContractLastUseDate", 0, 0));
    transit_print_kv("  Last used", "%s, %" PRIu64 " validation(s) that day", buf, validated);

    if (tariff == RM_TARIFF_SINGLE_URBAN) {
        transit_print_kv("  Trips left", _GREEN_("%u"), ctr);
    } else if (tariff == RM_TARIFF_DAILY_URBAN) {
        transit_print_kv("  Days left", _GREEN_("%u"), ctr);
    } else if (tariff == RM_TARIFF_URBAN_2X6) {
        uint32_t days = (validated == 0 && ctr == 6) ? 6 : ((ctr > 0) ? ctr - 1 : 0);
        transit_print_kv("  Days left", _GREEN_("%u") ", %d trip(s) left today", days, 2 - (int)validated);
    } else {
        transit_print_kv("  Counter", "%u", ctr);
    }
}

// two data blocks, possibly across a trailer
static bool rm_trip_data(const uint8_t *dump, size_t dumplen, uint8_t i, uint8_t *out) {
    uint16_t base = RM_TRIP_FIRST_DATA_BLK + (i * 2);
    const uint8_t *a = rm_data_block(dump, dumplen, base);
    const uint8_t *b = rm_data_block(dump, dumplen, base + 1);
    if (a == NULL || b == NULL) {
        return false;
    }
    memcpy(out, a, TRANSIT_MFC_BLOCK_SIZE);
    memcpy(out + TRANSIT_MFC_BLOCK_SIZE, b, TRANSIT_MFC_BLOCK_SIZE);
    return transit_is_zero(out, 2 * TRANSIT_MFC_BLOCK_SIZE) == false;
}

// event day is the first stamp day, the next one when the time wrapped
static void rm_trip_when(const en1545_parsed_t *t, char *out, size_t outlen) {
    uint64_t date = en1545_get_or(t, "EventFirstStampDate", 0, 0);
    uint64_t time = en1545_get_or(t, "EventTime", 0, 0);
    if (time < en1545_get_or(t, "EventFirstStampTime", 0, 0)) {
        date++;
    }
    en1545_datetime_str(out, outlen, date, time);
}

// Metrodroid key: transport << 24 | location
static const char *rm_station_name(uint64_t transport, uint64_t loc) {
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", (uint32_t)((transport << 24) | loc));
    return transit_station_field("ricaricami", sid, "name");
}

static void rm_print_trip(uint8_t n, const uint8_t *data) {
    en1545_parsed_t t;
    (void)en1545_parse(data, 2 * TRANSIT_MFC_BLOCK_SIZE, 0, &rm_trip, &t);

    char label[16];
    char when[32];
    snprintf(label, sizeof(label), "Trip %u", n);
    rm_trip_when(&t, when, sizeof(when));
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s", when, rm_mode_str(&t),
                     rm_transaction_str(en1545_get_or(&t, "TransactionType", 0, 0)));

    uint64_t transport = en1545_get_or(&t, "TransportTypeB", 0, 0);
    const char *agency = rm_agency_str(transport);
    char route[16];
    char buf[64];
    int len = (agency != NULL) ? snprintf(buf, sizeof(buf), "%s", agency) : snprintf(buf, sizeof(buf), "transport %" PRIu64, transport);
    if (len > 0 && (size_t)len < sizeof(buf) && rm_route_str(&t, route, sizeof(route))) {
        snprintf(buf + len, sizeof(buf) - len, ", route %s", route);
    }
    transit_print_kv("  Agency", "%s", buf);

    // bus stop 999 is no stop
    uint64_t loc;
    if (en1545_get(&t, "EventLocationId", 0, &loc) && loc != 0 && !(transport == RM_TRANSPORT_BUS && loc == 999)) {
        const char *name = rm_station_name(transport, loc);
        if (name != NULL) {
            transit_print_kv("  Station", "%s ( %03" PRIX64 " )", name, loc);
        } else {
            transit_print_kv("  Station", "%03" PRIX64, loc);
        }
    }
    uint64_t v;
    if (en1545_get(&t, "EventVehicleId", 0, &v)) {
        transit_print_kv("  Vehicle", "%" PRIu64, v);
    }
    // 0x0B is outside the urban area
    uint64_t res = en1545_get_or(&t, "EventResult", 0, 0);
    if (res != 0) {
        transit_print_kv("  Result", "%02" PRIX64 "%s", res, (res == 0x0B) ? " ( outside urban area )" : "");
    }
}

int ricaricami_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_ricaricami_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    en1545_parsed_t env0;
    en1545_parsed_t env1;
    (void)en1545_parse(transit_mfc_block(dump, dumplen, 1, 0), TRANSIT_MFC_BLOCK_SIZE, 0, &rm_env0, &env0);
    (void)en1545_parse(transit_mfc_block(dump, dumplen, 1, 1), TRANSIT_MFC_BLOCK_SIZE, 0, &rm_env1, &env1);

    transit_print_header("RicaricaMi (Milan)");

    char buf[32];
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env1, "EnvApplicationIssueDate", 0, 0));
    transit_print_kv("Issued", "%s", buf);
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&env0, "EnvApplicationValidityEndDate", 0, 0));
    transit_print_kv("Valid until", _YELLOW_("%s"), buf);
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&env0, "HolderBirthDate", 0, 0));
    transit_print_kv("Birth date", "%s", buf);

    // sectors 6..8 with counter and static part in sectors 2..4, then sector 9 with sector 5
    uint8_t n = 1;
    for (uint8_t i = 0; i < 4; i++) {
        uint8_t sec = (i < 3) ? (6 + i) : 9;
        uint8_t csec = (i < 3) ? (2 + i) : 5;
        const uint8_t *b0 = transit_mfc_block(dump, dumplen, sec, (i < 3) ? 0 : 1);
        const uint8_t *b1 = transit_mfc_block(dump, dumplen, sec, (i < 3) ? 1 : 2);
        bool empty = transit_is_zero(b0, TRANSIT_MFC_BLOCK_SIZE) && transit_is_zero(b1, TRANSIT_MFC_BLOCK_SIZE);
        if (i < 3) {
            empty &= transit_is_zero(transit_mfc_block(dump, dumplen, sec, 2), TRANSIT_MFC_BLOCK_SIZE);
        }
        if (empty) {
            continue;
        }
        uint8_t sel = rm_select_sub(b0, b1);
        const uint8_t *ctr = transit_mfc_block(dump, dumplen, csec, (i < 3) ? sel : 1);
        rm_print_subscription(n++, sel ? b1 : b0, ctr, transit_mfc_block(dump, dumplen, csec, 2));
    }

    for (uint8_t i = 0; i < RM_TRIPS; i++) {
        uint8_t data[2 * TRANSIT_MFC_BLOCK_SIZE];
        if (rm_trip_data(dump, dumplen, i, data)) {
            rm_print_trip(i + 1, data);
        }
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static void rm_set_blk(uint8_t *dump, uint8_t sector, uint8_t blk, size_t off, uint8_t n, uint64_t v) {
    uint8_t *b = dump + ((transit_mfc_first_block(sector) + blk) * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, off, n, v);
}

int ricaricami_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing RicaricaMi decode");

    static uint8_t dump[RM_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    for (uint8_t j = 1; j < 8; j++) {
        rm_set_blk(dump, 0, 1, j * 16, 16, RM_MAD_AID);
    }
    for (uint8_t j = 0; j < 8; j++) {
        rm_set_blk(dump, 0, 2, j * 16, 16, RM_MAD_AID);
    }

    int32_t d0 = TRANSIT_DAYS_TO_1997;
    uint64_t born = 0x19850704;
    uint64_t issued = (uint64_t)(transit_days_from_civil(2022, 1, 10) - d0);
    uint64_t until = (uint64_t)(transit_days_from_civil(2032, 1, 9) - d0);
    rm_set_blk(dump, 1, 0, 9, 32, born);
    rm_set_blk(dump, 1, 0, 88, 14, until);
    rm_set_blk(dump, 1, 1, 64, 14, issued);

    // slot 1: urban 2x6, first used 2024-05-06, block 1 newer, counter 5
    uint64_t start = (uint64_t)(transit_days_from_civil(2024, 5, 6) - d0);
    uint64_t last = (uint64_t)(transit_days_from_civil(2024, 5, 8) - d0);
    rm_set_blk(dump, 6, 0, 0, 6, 1);
    rm_set_blk(dump, 6, 0, 6, 14, start);
    rm_set_blk(dump, 6, 1, 0, 6, 1);
    rm_set_blk(dump, 6, 1, 6, 14, last);
    rm_set_blk(dump, 6, 1, 46, 14, start);
    rm_set_blk(dump, 2, 1, 0, 8, 5);
    // static: bitmap tariff and serial, then the fields
    rm_set_blk(dump, 2, 2, 0, 13, 0x21);
    rm_set_blk(dump, 2, 2, 13, 16, RM_TARIFF_URBAN_2X6);
    rm_set_blk(dump, 2, 2, 29, 32, 12345678);

    // trip 1 (data blocks 32 + 33, sector 10 block 2 and sector 11 block 0)
    // metro M2 tap on 2024-05-08 23:50, first stamp the same
    uint8_t *t1 = dump + ((transit_mfc_first_block(10) + 2) * TRANSIT_MFC_BLOCK_SIZE);
    uint8_t trip[32] = {0};
    size_t off = 0;
    transit_set_bits_be(trip, sizeof(trip), off, 14, last);
    off += 14;
    transit_set_bits_be(trip, sizeof(trip), off, 11, (23 * 60) + 50);
    off += 11 + 2;
    // TransactionType, EventLocationId, EventRouteNumber, TransportTypeB, extra bitmap
    uint32_t bm = (1u << 3) | (1u << 8) | (1u << 14) | (1u << 19) | (1u << 28);
    transit_set_bits_be(trip, sizeof(trip), off, 29, bm);
    off += 29;
    transit_set_bits_be(trip, sizeof(trip), off, 3, 1);
    off += 3;
    transit_set_bits_be(trip, sizeof(trip), off, 11, 0x123);
    off += 11;
    transit_set_bits_be(trip, sizeof(trip), off, 10, 104);
    off += 10;
    transit_set_bits_be(trip, sizeof(trip), off, 4, RM_TRANSPORT_METRO);
    off += 4;
    // extra: first stamp time only
    transit_set_bits_be(trip, sizeof(trip), off, 16, 1u << 6);
    off += 16;
    transit_set_bits_be(trip, sizeof(trip), off, 11, (23 * 60) + 50);
    memcpy(t1, trip, 16);
    memcpy(dump + (transit_mfc_first_block(11) * TRANSIT_MFC_BLOCK_SIZE), trip + 16, 16);

    // trip 2: time wrapped past midnight, 00:10 after a 23:50 first stamp
    transit_set_bits_be(trip, sizeof(trip), 14, 11, 10);
    memcpy(dump + ((transit_mfc_first_block(11) + 1) * TRANSIT_MFC_BLOCK_SIZE), trip, 16);
    memcpy(dump + ((transit_mfc_first_block(11) + 2) * TRANSIT_MFC_BLOCK_SIZE), trip + 16, 16);

    bool ok = true;
    ok &= transit_check("detect", is_valid_ricaricami_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "RicaricaMi", TRANSIT_ID_MATCH);

    char buf[32];
    en1545_parsed_t e0;
    (void)en1545_parse(transit_mfc_block(dump, sizeof(dump), 1, 0), TRANSIT_MFC_BLOCK_SIZE, 0, &rm_env0, &e0);
    calypso_bcd_date_str(buf, sizeof(buf), (uint32_t)en1545_get_or(&e0, "HolderBirthDate", 0, 0));
    ok &= transit_check_str("birth date", buf, "1985-07-04");
    en1545_date_str(buf, sizeof(buf), en1545_get_or(&e0, "EnvApplicationValidityEndDate", 0, 0));
    ok &= transit_check_str("valid until", buf, "2032-01-09");

    const uint8_t *s0 = transit_mfc_block(dump, sizeof(dump), 6, 0);
    const uint8_t *s1 = transit_mfc_block(dump, sizeof(dump), 6, 1);
    ok &= transit_check("newer block", rm_select_sub(s0, s1), 1);
    ok &= transit_check("newer block swapped", rm_select_sub(s1, s0), 0);

    en1545_parsed_t st;
    (void)en1545_parse(transit_mfc_block(dump, sizeof(dump), 2, 2), TRANSIT_MFC_BLOCK_SIZE, 0, &rm_sub_stat, &st);
    ok &= transit_check("contract tariff", en1545_get_or(&st, "ContractTariff", 0, 0), RM_TARIFF_URBAN_2X6);
    ok &= transit_check("contract serial", en1545_get_or(&st, "ContractSerialNumber", 0, 0), 12345678);

    uint8_t td[32];
    ok &= transit_check("trip 1 used", rm_trip_data(dump, sizeof(dump), 0, td), true);
    en1545_parsed_t tp;
    (void)en1545_parse(td, sizeof(td), 0, &rm_trip, &tp);
    rm_trip_when(&tp, buf, sizeof(buf));
    ok &= transit_check_str("trip 1 time", buf, "2024-05-08 23:50");
    ok &= transit_check_str("trip 1 mode", rm_mode_str(&tp), "metro");
    ok &= transit_check("trip 1 has route", rm_route_str(&tp, buf, sizeof(buf)), true);
    ok &= transit_check_str("trip 1 route", buf, "M2");
    ok &= transit_check("trip 1 location", en1545_get_or(&tp, "EventLocationId", 0, 0), 0x123);
    ok &= transit_check_str("metro station", rm_station_name(RM_TRANSPORT_METRO, 0x39F), "CENTRALE FS");
    ok &= transit_check_str("trenord station", rm_station_name(RM_TRANSPORT_TRENORD2, 0x4A6), "Malpensa T1");
    ok &= transit_check("trip 2 used", rm_trip_data(dump, sizeof(dump), 1, td), true);
    (void)en1545_parse(td, sizeof(td), 0, &rm_trip, &tp);
    rm_trip_when(&tp, buf, sizeof(buf));
    ok &= transit_check_str("trip 2 wraps day", buf, "2024-05-09 00:10");
    ok &= transit_check("trip 3 unused", rm_trip_data(dump, sizeof(dump), 2, td), false);

    if (ok) {
        ok &= (ricaricami_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("RicaricaMi", ok);
}
