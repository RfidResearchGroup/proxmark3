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
// Tampere travel card parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------

#include "parsetampere.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // MemLeToUint2byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

// days from 1900-01-01 to 1970-01-01
#define TAMPERE_DAYS_TO_1970    25567
#define TAMPERE_CONTRACT_COPY   48
#define TAMPERE_CONTRACT_LEN    12
#define TAMPERE_TRIP_LEN        16
#define TAMPERE_EVENT_TOPUP     3
#define TAMPERE_EVENT_TAP       5
#define TAMPERE_EVENT_TRANSFER  11
#define TAMPERE_FLAG_TRANSFER   0x04
// first day of the Tampere tram, routes 1xx and 3xx
#define TAMPERE_TRAM_DAY        0xAD7F

// days since 1900-01-01, Helsinki local time
static void tampere_date_str(char *out, size_t outlen, uint16_t day) {
    if (day == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_date_str(out, outlen, (int32_t)day - TAMPERE_DAYS_TO_1970);
}

static void tampere_serial_str(char *out, size_t outlen, const uint8_t *d) {
    // hex digits 2..19 grouped 6 4 4 3 1
    char hex[24];
    snprintf(hex, sizeof(hex), "%s", sprint_hex_inrow(d, 10));
    snprintf(out, outlen, "%.6s %.4s %.4s %.3s %.1s", hex + 2, hex + 8, hex + 12, hex + 16, hex + 19);
}

typedef struct {
    uint16_t day;
    uint16_t minute;
    uint8_t since_first;
    uint32_t abc;
    uint8_t event;
    uint16_t fare;
    uint8_t d;
    uint16_t route;
    uint8_t e;
    uint8_t passengers;
    uint8_t f;
    uint8_t flags;
} tampere_trip_t;

static void tampere_parse_trip(const uint8_t *r, tampere_trip_t *t) {
    uint16_t mf = MemLeToUint2byte(r + 6);
    uint16_t cf = MemLeToUint2byte(r + 10);
    t->day = MemLeToUint2byte(r);
    t->since_first = r[2];
    t->abc = MemLeToUint3byte(r + 3);
    t->minute = mf >> 5;
    t->event = mf & 0x1F;
    t->fare = MemLeToUint2byte(r + 8);
    t->d = cf & 3;
    t->route = cf >> 2;
    t->e = r[12];
    t->passengers = r[13] >> 4;
    t->f = r[13] & 0x0F;
    t->flags = r[14];
}

static const char *tampere_mode_str(const tampere_trip_t *t) {
    switch (t->event) {
        case TAMPERE_EVENT_TAP:
        case TAMPERE_EVENT_TRANSFER: {
            uint16_t line = t->route / 100;
            return ((line == 1 || line == 3) && t->day >= TAMPERE_TRAM_DAY) ? "tram" : "bus";
        }
        case TAMPERE_EVENT_TOPUP:
            return "top up";
        default:
            return "other";
    }
}

transit_id_t tampere_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, TAMPERE_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_tampere_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return tampere_identify(&info) == TRANSIT_ID_MATCH;
}

// Contracts, newer of two 48 byte copies; true when one holds the balance
static bool tampere_print_contracts(const uint8_t *d, int32_t *balance) {
    bool has_balance = false;
    uint8_t ptr = (((uint8_t)(d[0] - d[TAMPERE_CONTRACT_COPY])) > 0x80) ? TAMPERE_CONTRACT_COPY : 0;
    for (uint8_t i = 0; i < 3; i++) {
        const uint8_t *c = d + ptr + 4 + (TAMPERE_CONTRACT_LEN * i);
        uint8_t type = c[2];
        char buf[24], buf2[24];
        switch (type) {
            case 0:
                break;
            case 0x03:
                tampere_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(c + 6, 2, 0, 16));
                transit_print_kv("Subscription", "type %u, valid to %s, A %s B %s C %s", type, buf,
                                 sprint_hex_inrow(c, 2), sprint_hex_inrow(c + 3, 3), sprint_hex_inrow(c + 8, 4));
                break;
            case 0x07:
                *balance = (int32_t)transit_bits_be(c + 7, 2, 0, 16);
                has_balance = true;
                break;
            case 0x0F:
                tampere_date_str(buf, sizeof(buf), (uint16_t)transit_bits_be(c + 6, 2, 0, 16));
                tampere_date_str(buf2, sizeof(buf2), (uint16_t)transit_bits_be(c + 8, 2, 0, 16));
                transit_print_kv("Subscription", "type %u, %s to %s, A %s B %s C %s", type, buf, buf2,
                                 sprint_hex_inrow(c, 2), sprint_hex_inrow(c + 3, 3), sprint_hex_inrow(c + 10, 2));
                break;
            default:
                transit_print_kv("Subscription", "type %u, %s", type, sprint_hex_inrow(c, TAMPERE_CONTRACT_LEN));
                break;
        }
    }
    return has_balance;
}

int tampere_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_tampere_card(dump) == false) {
        return PM3_EINVARG;
    }

    char buf[64];
    transit_print_header("Tampere travel card");

    const uint8_t *s = transit_mfdes_file_data(dump, TAMPERE_AID, TAMPERE_FID_SERIAL, 10, NULL);
    if (s != NULL) {
        tampere_serial_str(buf, sizeof(buf), s);
        transit_print_kv("Serial", _YELLOW_("%s"), buf);
    }

    const uint8_t *h = transit_mfdes_file_data(dump, TAMPERE_AID, TAMPERE_FID_HOLDER, 0x2C, NULL);
    if (h != NULL) {
        char name[25] = {0};
        for (uint8_t i = 0; i < 24 && h[6 + i] != 0; i++) {
            name[i] = isprint(h[6 + i]) ? (char)h[6 + i] : '.';
        }
        if (name[0] != '\0') {
            transit_print_kv("Holder", _YELLOW_("%s"), name);
        }
        uint16_t birth = MemLeToUint2byte(h + 0x22);
        if (birth != 0) {
            tampere_date_str(buf, sizeof(buf), birth);
            transit_print_kv("Date of birth", "%s", buf);
        }
        tampere_date_str(buf, sizeof(buf), MemLeToUint2byte(h + 0x2A));
        transit_print_kv("Issued", "%s", buf);
    }

    int32_t balance = 0;
    bool has_balance = false;
    const uint8_t *c = transit_mfdes_file_data(dump, TAMPERE_AID, TAMPERE_FID_CONTRACTS, 2 * TAMPERE_CONTRACT_COPY, NULL);
    if (c != NULL) {
        has_balance = tampere_print_contracts(c, &balance);
    }
    if (has_balance == false) {
        const desfire_dump_file_t *v = transit_mfdes_file(transit_mfdes_app(dump, TAMPERE_AID), TAMPERE_FID_VALUE);
        if (v != NULL && v->read_ok) {
            balance = (int32_t)v->value;
            has_balance = true;
        }
    }
    if (has_balance) {
        transit_money_str(buf, sizeof(buf), balance, 2, "EUR");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
    }

    const desfire_dump_file_t *tf = transit_mfdes_file(transit_mfdes_app(dump, TAMPERE_AID), TAMPERE_FID_TRIPS);
    if (tf != NULL && tf->read_ok && tf->data != NULL) {
        uint32_t rl = (tf->settings_ok && tf->recordsize >= TAMPERE_TRIP_LEN) ? tf->recordsize : TAMPERE_TRIP_LEN;
        uint8_t n = 0;
        for (uint32_t off = 0; off + TAMPERE_TRIP_LEN <= tf->datalen; off += rl) {
            if (transit_is_zero(tf->data + off, TAMPERE_TRIP_LEN)) {
                continue;
            }
            tampere_trip_t t;
            tampere_parse_trip(tf->data + off, &t);
            char label[16], when[32], fare[24], route[24];
            snprintf(label, sizeof(label), "Trip %u", ++n);
            transit_datetime_str(when, sizeof(when), (((int64_t)t.day - TAMPERE_DAYS_TO_1970) * 86400) + ((int64_t)t.minute * 60));
            transit_money_str(fare, sizeof(fare), (t.event == TAMPERE_EVENT_TOPUP) ? t.fare : -(int32_t)t.fare, 2, "EUR");
            snprintf(route, sizeof(route), "%u/%u", t.route / 100, t.route % 100);
            transit_print_kv(label, _YELLOW_("%s") "  %s %s, %s%s, %u pax, event %u, %u min since first, ABC %06X D %u E %02X F %X",
                             when, tampere_mode_str(&t), route, fare, (t.flags & TAMPERE_FLAG_TRANSFER) ? ", transfer" : "",
                             t.passengers, t.event, t.since_first, t.abc, t.d, t.e, t.f);
        }
    }
    return PM3_SUCCESS;
}

int tampere_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Tampere decode");

    static uint8_t serial[10] = { 0x01, 0x92, 0x46, 0x13, 0x00, 0x12, 0x34, 0x56, 0x78, 0x90 };
    static uint8_t holder[48];
    static uint8_t contracts[96];
    static uint8_t trips[TAMPERE_TRIP_LEN];
    memset(holder, 0, sizeof(holder));
    memset(contracts, 0, sizeof(contracts));
    memset(trips, 0, sizeof(trips));

    // issued 2020-02-01 = day 0xAB54 since 1900
    memcpy(holder + 6, "MEIKALAINEN MATTI", 17);
    holder[0x2A] = 0x54;
    holder[0x2B] = 0xAB;

    // second copy newer, holds a 12.50 EUR purse
    contracts[0] = 0x10;
    contracts[48] = 0x11;
    uint8_t *ct = contracts + 48 + 4;
    ct[2] = 0x07;
    ct[7] = 0x04;
    ct[8] = 0xE2;

    // tram 3/1 on 2021-08-09 07:45, 2.10 EUR, first tap
    uint16_t day = (uint16_t)(transit_days_from_civil(2021, 8, 9) + TAMPERE_DAYS_TO_1970);
    trips[0] = (uint8_t)day;
    trips[1] = (uint8_t)(day >> 8);
    uint16_t mf = (uint16_t)((((7 * 60) + 45) << 5) | TAMPERE_EVENT_TAP);
    trips[6] = (uint8_t)mf;
    trips[7] = (uint8_t)(mf >> 8);
    trips[8] = 210;
    uint16_t cf = (uint16_t)(301 << 2);
    trips[10] = (uint8_t)cf;
    trips[11] = (uint8_t)(cf >> 8);
    trips[13] = 0x10;

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = TAMPERE_AID;
    app->filecount = 4;
    const struct {
        uint8_t fid;
        uint8_t *data;
        uint32_t len;
    } files[] = {
        {TAMPERE_FID_SERIAL, serial, sizeof(serial)}, {TAMPERE_FID_HOLDER, holder, sizeof(holder)},
        {TAMPERE_FID_CONTRACTS, contracts, sizeof(contracts)}, {TAMPERE_FID_TRIPS, trips, sizeof(trips)},
    };
    for (uint8_t i = 0; i < ARRAYLEN(files); i++) {
        app->files[i].num = files[i].fid;
        app->files[i].read_ok = true;
        app->files[i].data = files[i].data;
        app->files[i].datalen = files[i].len;
    }

    bool ok = transit_check("detected", is_valid_tampere_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "Tampere", TRANSIT_ID_MATCH);
    char buf[32];
    tampere_serial_str(buf, sizeof(buf), serial);
    ok &= transit_check_str("serial", buf, "924613 0012 3456 789 0");
    tampere_date_str(buf, sizeof(buf), MemLeToUint2byte(holder + 0x2A));
    ok &= transit_check_str("issued", buf, "2020-02-01");
    int32_t balance = 0;
    ok &= transit_check("purse found", tampere_print_contracts(contracts, &balance), 1);
    ok &= transit_check("balance", (uint64_t)balance, 1250);
    tampere_trip_t t;
    tampere_parse_trip(trips, &t);
    ok &= transit_check("minute", t.minute, (7 * 60) + 45);
    ok &= transit_check("route", t.route, 301);
    ok &= transit_check_str("tram", tampere_mode_str(&t), "tram");
    ok &= transit_check("passengers", t.passengers, 1);

    if (ok) {
        ok &= (tampere_parser_parse(dump) == PM3_SUCCESS);
    }
    dump->app[0].aid = 0x0121EF;
    ok &= transit_check("reversed AID rejected", is_valid_tampere_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "Tampere", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("Tampere", ok);
}
