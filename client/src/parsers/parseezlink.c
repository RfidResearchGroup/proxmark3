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
// EZ-Link / NETS FlashPay (Singapore) parser for CEPAS purses
//-----------------------------------------------------------------------------
// Station names from resources/cepas/stations.json: LTA DataMall data,
// Singapore Open Data Licence v1.0, line codes from Metrodroid.
//-----------------------------------------------------------------------------

#include "parseezlink.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "fileutils.h"          // loadFileJSONrootArray
#include "jansson.h"
#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define EZLINK_STATIONS_RESOURCE    "cepas/stations"

#define EZLINK_TYPE_RETAIL      0x01
#define EZLINK_TYPE_TOPUP_OLD   0x03
#define EZLINK_TYPE_SERVICE     0x04
#define EZLINK_TYPE_CREATION    0x05
#define EZLINK_TYPE_MRT         0x30
#define EZLINK_TYPE_BUS         0x31
#define EZLINK_TYPE_TOPUP       0x75
#define EZLINK_TYPE_BUS_REFUND  0x76
#define EZLINK_TYPE_CREATION2   0xF0

static json_t *ezlink_stations = NULL;
static bool ezlink_stations_loaded = false;

// days and seconds count from 1995-01-01, Singapore local time
static int32_t ezlink_epoch_days(void) {
    return transit_days_from_civil(1995, 1, 1);
}

bool is_valid_ezlink_purse(const uint8_t *purse, size_t purse_len) {
    return purse != NULL && purse_len >= EZLINK_PURSE_MIN_LEN;
}

static const char *ezlink_station_name(const char *id) {
    if (ezlink_stations_loaded == false) {
        ezlink_stations_loaded = true;
        if (loadFileJSONrootArray(EZLINK_STATIONS_RESOURCE, (void **)&ezlink_stations, false) != PM3_SUCCESS) {
            ezlink_stations = NULL;
        }
    }

    for (size_t i = 0; ezlink_stations != NULL && i < json_array_size(ezlink_stations); i++) {
        json_t *e = json_array_get(ezlink_stations, i);
        const char *sid = json_string_value(json_object_get(e, "id"));
        if (sid != NULL && strcmp(sid, id) == 0) {
            return json_string_value(json_object_get(e, "name"));
        }
    }
    return NULL;
}

static const char *ezlink_issuer(const uint8_t *can) {
    switch (can[0]) {
        case 0x10:
            return ((can[1] >> 4) == 0x0) ? "EZ-Link" : "CEPAS";
        case 0x11:
            return ((can[1] >> 4) == 0x1) ? "NETS FlashPay" : "CEPAS";
        default:
            return "CEPAS";
    }
}

static const char *ezlink_type_str(uint8_t type) {
    switch (type) {
        case EZLINK_TYPE_MRT:
            return "MRT";
        case EZLINK_TYPE_BUS:
            return "bus";
        case EZLINK_TYPE_BUS_REFUND:
            return "bus refund";
        case EZLINK_TYPE_TOPUP:
        case EZLINK_TYPE_TOPUP_OLD:
            return "top up";
        case EZLINK_TYPE_CREATION:
        case EZLINK_TYPE_CREATION2:
            return "first use";
        case EZLINK_TYPE_SERVICE:
            return "service charge";
        case EZLINK_TYPE_RETAIL:
            return "retail";
        default:
            return "other";
    }
}

static void ezlink_name_or_id(char *out, size_t outlen, const char *id) {
    const char *name = ezlink_station_name(id);
    snprintf(out, outlen, "%s", (name != NULL) ? name : id);
}

// 8 ASCII bytes: "BFT-CGA " MRT entry/exit, "SVC106 " / "BUS106 " bus service
static void ezlink_user_data_str(char *out, size_t outlen, uint8_t type, const uint8_t *ud) {
    char s[9] = {0};
    for (uint8_t i = 0; i < 8; i++) {
        s[i] = isprint(ud[i]) ? (char)ud[i] : ' ';
    }
    for (int i = 7; i >= 0 && s[i] == ' '; i--) {
        s[i] = 0;
    }

    if (type == EZLINK_TYPE_BUS && (strncmp(s, "SVC", 3) == 0 || strncmp(s, "BUS", 3) == 0)) {
        char route[5] = {0};
        uint8_t n = 0;
        for (uint8_t i = 3; i < 7 && s[i] != 0; i++) {
            if (s[i] != ' ') {
                route[n++] = s[i];
            }
        }
        snprintf(out, outlen, "service %s", route);
        return;
    }

    if (type != EZLINK_TYPE_CREATION && type != EZLINK_TYPE_CREATION2 && type != EZLINK_TYPE_RETAIL &&
            strlen(s) > 6 && (s[3] == '-' || s[3] == ' ')) {
        const char from[4] = { s[0], s[1], s[2], 0 };
        const char to[4] = { s[4], s[5], s[6], 0 };
        char a[40], b[40];
        ezlink_name_or_id(a, sizeof(a), from);
        ezlink_name_or_id(b, sizeof(b), to);
        snprintf(out, outlen, "%s -> %s", a, b);
        return;
    }
    snprintf(out, outlen, "%s", s);
}

static void ezlink_time_str(char *out, size_t outlen, uint32_t secs) {
    if (secs == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, ((int64_t)ezlink_epoch_days() * 86400) + secs);
}

static void ezlink_date_str(char *out, size_t outlen, uint16_t days) {
    if (days == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_date_str(out, outlen, ezlink_epoch_days() + days);
}

static void ezlink_print_record(const char *label, const uint8_t *r) {
    char when[32], amount[24], where[96];
    ezlink_time_str(when, sizeof(when), (uint32_t)transit_bits_be(r + 4, 4, 0, 32));
    transit_money_str(amount, sizeof(amount), transit_sign_extend(transit_bits_be(r + 1, 3, 0, 24), 24), 2, "SGD");
    ezlink_user_data_str(where, sizeof(where), r[0], r + 8);
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s%s%s", when, ezlink_type_str(r[0]), amount,
                     (where[0] != 0) ? ", " : "", where);
}

int ezlink_parser_parse(const uint8_t *purse, size_t purse_len, const uint8_t *history, size_t history_len) {
    if (is_valid_ezlink_purse(purse, purse_len) == false) {
        return PM3_EINVARG;
    }

    char buf[48];
    const uint8_t *can = purse + 8;
    transit_print_header(ezlink_issuer(can));
    transit_print_kv("Card number", _YELLOW_("%02X%02X %02X%02X %02X%02X %02X%02X"), can[0], can[1], can[2], can[3], can[4], can[5], can[6], can[7]);
    transit_money_str(buf, sizeof(buf), transit_sign_extend(transit_bits_be(purse + 2, 3, 0, 24), 24), 2, "SGD");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    transit_money_str(buf, sizeof(buf), transit_sign_extend(transit_bits_be(purse + 5, 3, 0, 24), 24), 2, "SGD");
    transit_print_kv("Auto top-up", "%s", buf);
    ezlink_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(purse + 26, 2, 0, 16));
    transit_print_kv("Created", "%s", buf);
    ezlink_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(purse + 24, 2, 0, 16));
    transit_print_kv("Expires", "%s", buf);
    transit_print_kv("CSN", "%s", sprint_hex_inrow(purse + 16, 8));
    transit_print_kv("CEPAS version", "%u", purse[0]);
    transit_print_kv("Purse status", "0x%02X", purse[1]);
    transit_print_kv("Log records", "%u", purse[40]);
    transit_print_kv("Last TRP", "%u", (unsigned)transit_bits_be(purse + 42, 4, 0, 32));
    transit_print_kv("Top-up TRP", "%u", (unsigned)transit_bits_be(purse + 28, 4, 0, 32));
    transit_print_kv("Top-up header", "%s", sprint_hex_inrow(purse + 32, 8));

    size_t idl = purse[41];
    if (purse_len >= EZLINK_PURSE_MIN_LEN + idl + 1) {
        transit_print_kv("Issuer data", "%s", (idl > 0) ? sprint_hex_inrow(purse + 62, idl) : TRANSIT_NA);
        transit_print_kv("Debit options", "0x%02X", purse[62 + idl]);
    } else {
        transit_print_kv("Issuer data", "%u bytes, purse is cut short", (unsigned)idl);
    }
    if (transit_is_zero(purse + 46, EZLINK_RECORD_LEN) == false) {
        ezlink_print_record("Last txn", purse + 46);
    }

    if (history != NULL && history_len >= EZLINK_RECORD_LEN) {
        transit_print_section("History");
        uint8_t n = 0;
        for (size_t off = 0; off + EZLINK_RECORD_LEN <= history_len; off += EZLINK_RECORD_LEN) {
            if (transit_is_zero(history + off, EZLINK_RECORD_LEN)) {
                continue;
            }
            char label[16];
            snprintf(label, sizeof(label), "Txn %u", (unsigned)++n);
            ezlink_print_record(label, history + off);
        }
    }
    return PM3_SUCCESS;
}

static void ezlink_set_record(uint8_t *r, uint8_t type, int32_t amount, uint32_t secs, const char *ud) {
    memset(r, 0, EZLINK_RECORD_LEN);
    r[0] = type;
    transit_set_bits_be(r + 1, 3, 0, 24, (uint32_t)amount & 0xFFFFFF);
    transit_set_bits_be(r + 4, 4, 0, 32, secs);
    memcpy(r + 8, ud, strlen(ud) > 8 ? 8 : strlen(ud));
}

int ezlink_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing EZ-Link decode");

    // Metrodroid cepas/legacy test card, times in seconds since 1995 SGT
    static uint8_t purse[EZLINK_PURSE_MIN_LEN + 1];
    memset(purse, 0, sizeof(purse));
    static const uint8_t can[] = { 0x11, 0x23, 0x45, 0x67, 0x89, 0x12, 0x34, 0x56 };
    memcpy(purse + 8, can, sizeof(can));
    transit_set_bits_be(purse + 2, 3, 0, 24, 897);
    transit_set_bits_be(purse + 26, 2, 0, 16, 5478);

    const uint32_t d2010 = (uint32_t)(transit_days_from_civil(2010, 1, 1) - ezlink_epoch_days()) * 86400U;
    static uint8_t hist[4 * EZLINK_RECORD_LEN];
    ezlink_set_record(hist, EZLINK_TYPE_CREATION2, 65536, d2010 - 86400, "");
    ezlink_set_record(hist + 16, EZLINK_TYPE_BUS, -30, d2010 + 86400, "BUS106 ");
    ezlink_set_record(hist + 32, EZLINK_TYPE_BUS_REFUND, 30, d2010 + 86400, "BUS106 ");
    ezlink_set_record(hist + 48, EZLINK_TYPE_MRT, -169, d2010, "BFT-CGA ");

    bool ok = transit_check("detected", is_valid_ezlink_purse(purse, sizeof(purse)), 1);
    ok &= transit_check_str("issuer", ezlink_issuer(can), "CEPAS");
    static const uint8_t can_ez[] = { 0x10, 0x09 };
    ok &= transit_check_str("issuer EZ-Link", ezlink_issuer(can_ez), "EZ-Link");
    ok &= transit_check("balance", (uint64_t)transit_sign_extend(transit_bits_be(purse + 2, 3, 0, 24), 24), 897);
    ok &= transit_check("bus fare", (uint64_t)(-transit_sign_extend(transit_bits_be(hist + 17, 3, 0, 24), 24)), 30);

    char buf[96];
    ezlink_time_str(buf, sizeof(buf), d2010);
    ok &= transit_check_str("mrt time", buf, "2010-01-01 00:00:00");
    ezlink_user_data_str(buf, sizeof(buf), EZLINK_TYPE_MRT, hist + 56);
    ok &= transit_check_str("mrt stations", buf, "Bayfront -> Changi Airport");
    ezlink_user_data_str(buf, sizeof(buf), EZLINK_TYPE_BUS, hist + 24);
    ok &= transit_check_str("bus route", buf, "service 106");
    ezlink_date_str(buf, sizeof(buf), 5478);
    ok &= transit_check_str("created", buf, "2009-12-31");
    if (ok) {
        ok &= (ezlink_parser_parse(purse, sizeof(purse), hist, sizeof(hist)) == PM3_SUCCESS);
    }
    ok &= transit_check("short purse not detected", is_valid_ezlink_purse(purse, EZLINK_PURSE_MIN_LEN - 1), 0);

    return transit_selftest_result("EZ-Link", ok);
}
