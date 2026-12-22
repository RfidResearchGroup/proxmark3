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
// Leap (Dublin, TFI) parser for MIFARE DESFire dumps
// Stop names from resources/stations/leap.json, Metrodroid data/tfi_leap
// (GPLv3, TFI GTFS under CC BY 4.0), see its NOTICE.
//-----------------------------------------------------------------------------

#include "parseleap.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

// file 6 holds two copies of this size
#define LEAP_BLOCK              0x180
#define LEAP_PURSE_LEN          (2 * LEAP_BLOCK)
#define LEAP_TRIP_REC           0x80
#define LEAP_TRIP_RECS          7
#define LEAP_MAX_EVENTS         (8 + LEAP_TRIP_RECS)
#define LEAP_EVENT_OUT          0x0C
#define LEAP_EXPIRY_YEARS       12

static const struct {
    uint16_t id;
    const char *name;
} leap_agencies[] = {
    {10, "Ticket machine"}, {11, "Leap top-up app"}, {20, "Dublin Bus"}, {21, "Irish Rail"}, {23, "Luas"},
};

typedef struct {
    uint32_t time;              // seconds since 1997, UTC
    uint32_t start;             // trip start when known, 0 otherwise
    uint16_t agency;
    int32_t amount;             // purse change, top ups positive
    uint8_t code;
    int32_t from;               // -1 when unknown
    int32_t to;
    bool topup;
} leap_event_t;

static const char *leap_agency_str(uint16_t id) {
    for (size_t i = 0; i < ARRAYLEN(leap_agencies); i++) {
        if (leap_agencies[i].id == id) {
            return leap_agencies[i].name;
        }
    }
    return NULL;
}

static uint32_t leap_be(const uint8_t *d, uint8_t n) {
    uint32_t v = 0;
    for (uint8_t i = 0; i < n; i++) {
        v = (v << 8) | d[i];
    }
    return v;
}

static int32_t leap_balance(const uint8_t *d) {
    return (int32_t)transit_sign_extend(leap_be(d, 3), 24);
}

static void leap_time_str(char *out, size_t outlen, uint32_t secs) {
    if (secs == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, ((int64_t)TRANSIT_DAYS_TO_1997 * 86400) + secs);
}

// newer of the two copies by transaction id
static uint32_t leap_choose_block(const uint8_t *f6, uint32_t txid_off) {
    return (leap_be(f6 + txid_off, 2) > leap_be(f6 + LEAP_BLOCK + txid_off, 2)) ? 0 : LEAP_BLOCK;
}

// card number: 9 digits, check digit, init month and year
static void leap_serial_str(char *out, size_t outlen, uint32_t serial, uint32_t init) {
    char digits[16];
    snprintf(digits, sizeof(digits), "%u", serial);
    // the Luhn digit of the bare number is always off by 6
    int check = (transit_luhn(digits) + 6) % 10;
    char pad[16];
    snprintf(pad, sizeof(pad), "%09u", serial);
    int64_t secs = ((int64_t)TRANSIT_DAYS_TO_1997 * 86400) + init;
    int year;
    unsigned month, day;
    transit_civil_from_days((int32_t)(secs / 86400), &year, &month, &day);
    snprintf(out, outlen, "%.*s %s%d %02u%02d", (int)strlen(pad) - 4, pad, pad + strlen(pad) - 4, check, month, year % 100);
}

transit_id_t leap_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, LEAP_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_leap_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return leap_identify(&info) == TRANSIT_ID_MATCH;
}

static void leap_add(leap_event_t *ev, uint8_t *n, const leap_event_t *e) {
    for (uint8_t i = 0; i < *n; i++) {
        // the purse log repeats trips the trip file has
        if (ev[i].time == e->time && ev[i].agency == e->agency) {
            if (ev[i].from < 0) {
                ev[i].from = e->from;
            }
            if (ev[i].to < 0) {
                ev[i].to = e->to;
            }
            if (ev[i].start == 0) {
                ev[i].start = e->start;
            }
            return;
        }
    }
    if (*n >= LEAP_MAX_EVENTS) {
        return;
    }
    uint8_t i = (*n)++;
    while (i > 0 && ev[i - 1].time < e->time) {
        ev[i] = ev[i - 1];
        i--;
    }
    ev[i] = *e;
}

static void leap_collect(const uint8_t *f6, const uint8_t *f9, uint32_t f9len, leap_event_t *ev, uint8_t *n) {
    static const uint32_t topups[] = { 0x20, 0x35, 0x20 + LEAP_BLOCK, 0x35 + LEAP_BLOCK };
    static const uint32_t purse[] = { 0x80, 0x90, 0x80 + LEAP_BLOCK, 0x90 + LEAP_BLOCK };
    leap_event_t e;

    for (size_t i = 0; i < ARRAYLEN(topups); i++) {
        const uint8_t *d = f6 + topups[i];
        int32_t amount = leap_balance(d + 0x0E);
        if (transit_is_zero(d, 9) || amount == 0) {
            continue;
        }
        memset(&e, 0, sizeof(e));
        e.time = leap_be(d + 3, 4);
        e.agency = (uint16_t)leap_be(d + 7, 2);
        e.amount = amount;
        e.from = e.to = -1;
        e.topup = true;
        leap_add(ev, n, &e);
    }

    for (size_t i = 0; i < ARRAYLEN(purse); i++) {
        const uint8_t *d = f6 + purse[i];
        if (transit_is_zero(d, 7)) {
            continue;
        }
        memset(&e, 0, sizeof(e));
        e.code = d[0];
        e.time = leap_be(d + 1, 4);
        // the purse log keeps the fare, the trip file the purse change
        e.amount = -leap_balance(d + 5);
        e.agency = (uint16_t)leap_be(d + 0x0B, 2);
        e.from = e.to = -1;
        leap_add(ev, n, &e);
    }

    for (uint32_t off = 0; f9 != NULL && off + LEAP_TRIP_REC <= f9len && off < LEAP_TRIP_RECS * LEAP_TRIP_REC; off += LEAP_TRIP_REC) {
        const uint8_t *d = f9 + off;
        if (transit_is_zero(d, 7)) {
            continue;
        }
        memset(&e, 0, sizeof(e));
        uint8_t code2 = d[0];
        e.time = leap_be(d + 1, 4);
        e.agency = (uint16_t)leap_be(d + 5, 2);
        e.amount = leap_balance(d + 0x14);
        e.code = d[0x39];
        e.from = (int32_t)leap_be(d + 0x42, 2);
        e.to = -1;
        if (code2 == 0x04) {
            e.topup = true;
            if (e.from == 0) {
                e.from = -1;
            }
        } else if (code2 == 0xCE) {
            e.start = leap_be(d + 0x56, 4);
            e.to = (int32_t)leap_be(d + 0x44, 2);
        }
        leap_add(ev, n, &e);
    }
}

static void leap_print_accumulators(const char *label, const uint8_t *d) {
    char when[32], buf[24], line[160];
    leap_time_str(when, sizeof(when), leap_be(d, 4));
    transit_money_str(buf, sizeof(buf), (int64_t)leap_be(d + 5, 3), 2, "EUR");
    size_t o = (size_t)snprintf(line, sizeof(line), "from %s, region %u, total %s", when, d[4], buf);
    for (uint8_t i = 0; i < 4 && o < sizeof(line); i++) {
        int32_t v = leap_balance(d + 0x10 + (3 * i));
        if (v == 0) {
            continue;
        }
        uint16_t a = (uint16_t)leap_be(d + 8 + (2 * i), 2);
        const char *name = leap_agency_str(a);
        transit_money_str(buf, sizeof(buf), v, 2, "EUR");
        if (name != NULL) {
            o += (size_t)snprintf(line + o, sizeof(line) - o, ", %s %s", name, buf);
        } else {
            o += (size_t)snprintf(line + o, sizeof(line) - o, ", agency %u %s", a, buf);
        }
    }
    transit_print_kv(label, "%s", line);
}

// Metrodroid key: agency << 16 | stop
static void leap_stop_str(char *out, size_t outlen, uint16_t agency, int32_t stop) {
    char sid[12];
    snprintf(sid, sizeof(sid), "%08X", ((uint32_t)agency << 16) | ((uint32_t)stop & 0xFFFF));
    const char *st = transit_station_field("leap", sid, "name");
    snprintf(out, outlen, "%d%s%s%s", stop, st ? " ( " : "", st ? st : "", st ? " )" : "");
}

int leap_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_leap_card(dump) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("Leap (Dublin)");
    const uint8_t *f2 = transit_mfdes_file_data(dump, LEAP_AID, LEAP_FID_ISSUER, 0x29, NULL);
    const uint8_t *f4 = transit_mfdes_file_data(dump, LEAP_AID, LEAP_FID_ISSUE, 0x26, NULL);
    const uint8_t *f6 = transit_mfdes_file_data(dump, LEAP_AID, LEAP_FID_PURSE, LEAP_PURSE_LEN, NULL);
    if (f2 == NULL || f6 == NULL) {
        PrintAndLogEx(INFO, "Card files are locked, TFI unlocks them online");
        return PM3_SUCCESS;
    }

    char buf[64], buf2[32];
    uint32_t bb = leap_choose_block(f6, 6);
    uint32_t init = leap_be(f6 + bb + 1, 4);
    leap_serial_str(buf, sizeof(buf), leap_be(f2 + 0x25, 4), leap_be(f6 + 1, 4));
    transit_print_kv("Card number", _YELLOW_("%s"), buf);
    transit_print_kv("Issuer", "%u", leap_be(f2 + 0x22, 3));
    transit_money_str(buf, sizeof(buf), leap_balance(f6 + bb + 9), 2, "EUR");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    leap_time_str(buf, sizeof(buf), init);
    transit_print_kv("Initialised", "%s UTC", buf);
    if (init != 0) {
        int year;
        unsigned month, day;
        int64_t secs = ((int64_t)TRANSIT_DAYS_TO_1997 * 86400) + init;
        transit_civil_from_days((int32_t)(secs / 86400), &year, &month, &day);
        transit_print_kv("Expires", "%04d-%02u-%02u", year + LEAP_EXPIRY_YEARS, month, day);
    }
    if (f4 != NULL) {
        leap_time_str(buf, sizeof(buf), leap_be(f4 + 0x22, 4));
        transit_print_kv("Issued", "%s UTC", buf);
    }

    // fare caps
    uint32_t cb = leap_choose_block(f6, 0xA6);
    leap_print_accumulators("Daily caps", f6 + cb + 0x140);
    leap_print_accumulators("Weekly caps", f6 + cb + 0x160);

    leap_event_t *ev = calloc(LEAP_MAX_EVENTS, sizeof(leap_event_t));
    if (ev == NULL) {
        return PM3_EMALLOC;
    }
    uint8_t n = 0;
    uint32_t f9len = 0;
    const uint8_t *f9 = transit_mfdes_file_data(dump, LEAP_AID, LEAP_FID_TRIPS, LEAP_TRIP_REC, &f9len);
    leap_collect(f6, f9, f9len, ev, &n);

    for (uint8_t i = 0; i < n; i++) {
        const leap_event_t *e = &ev[i];
        char label[16], agency[24], where[192] = {0};
        snprintf(label, sizeof(label), "Event %u", i + 1);
        leap_time_str(buf, sizeof(buf), e->time);
        transit_money_str(buf2, sizeof(buf2), e->amount, 2, "EUR");
        const char *a = leap_agency_str(e->agency);
        if (a != NULL) {
            snprintf(agency, sizeof(agency), "%s", a);
        } else {
            snprintf(agency, sizeof(agency), "agency %u", e->agency);
        }
        if (e->from >= 0 && e->to >= 0) {
            char from[80], to[80];
            leap_stop_str(from, sizeof(from), e->agency, e->from);
            leap_stop_str(to, sizeof(to), e->agency, e->to);
            snprintf(where, sizeof(where), ", stop %s to %s", from, to);
        } else if (e->from >= 0) {
            char from[80];
            leap_stop_str(from, sizeof(from), e->agency, e->from);
            snprintf(where, sizeof(where), ", stop %s", from);
        }
        transit_print_kv(label, _YELLOW_("%s") " UTC  %s%s%s, %s, code %02X", buf, e->topup ? "top up, " : "", agency, where, buf2, e->code);
    }
    free(ev);
    return PM3_SUCCESS;
}

static void leap_put(uint8_t *d, uint32_t v, uint8_t n) {
    for (uint8_t i = 0; i < n; i++) {
        d[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    }
}

int leap_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Leap decode");

    static uint8_t f2[0x30];
    static uint8_t f6[LEAP_PURSE_LEN];
    memset(f2, 0, sizeof(f2));
    memset(f6, 0, sizeof(f6));

    // initialised 2017-08-01 00:00 UTC, second copy newer, balance 12.34
    uint32_t init = (uint32_t)((transit_days_from_civil(2017, 8, 1) - TRANSIT_DAYS_TO_1997) * 86400);
    leap_put(f2 + 0x25, 123456789, 4);
    leap_put(f6 + 1, init, 4);
    leap_put(f6 + 6, 4, 2);
    leap_put(f6 + LEAP_BLOCK + 6, 5, 2);
    leap_put(f6 + LEAP_BLOCK + 1, init, 4);
    leap_put(f6 + LEAP_BLOCK + 9, 1234, 3);

    // Luas fare 2.00 on 2018-03-02 08:00, logged in the purse
    uint32_t t = (uint32_t)((transit_days_from_civil(2018, 3, 2) - TRANSIT_DAYS_TO_1997) * 86400) + (8 * 3600);
    f6[0x80] = 0x0B;
    leap_put(f6 + 0x81, t, 4);
    leap_put(f6 + 0x85, 200, 3);
    leap_put(f6 + 0x8B, 23, 2);

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = LEAP_AID;
    app->filecount = 2;
    app->files[0].num = LEAP_FID_ISSUER;
    app->files[0].read_ok = true;
    app->files[0].data = f2;
    app->files[0].datalen = sizeof(f2);
    app->files[1].num = LEAP_FID_PURSE;
    app->files[1].read_ok = true;
    app->files[1].data = f6;
    app->files[1].datalen = sizeof(f6);

    bool ok = transit_check("detected", is_valid_leap_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "Leap", TRANSIT_ID_MATCH);
    char buf[32];
    leap_serial_str(buf, sizeof(buf), 123456789, init);
    // Luhn of 123456789 is 7, plus 6
    ok &= transit_check_str("card number", buf, "12345 67893 0817");
    ok &= transit_check("newer copy", leap_choose_block(f6, 6), LEAP_BLOCK);
    ok &= transit_check("balance", (uint64_t)leap_balance(f6 + LEAP_BLOCK + 9), 1234);

    leap_event_t ev[LEAP_MAX_EVENTS];
    uint8_t n = 0;
    leap_collect(f6, NULL, 0, ev, &n);
    ok &= transit_check("events", n, 1);
    ok &= transit_check("Luas", ev[0].agency, 23);
    char st[80];
    leap_stop_str(st, sizeof(st), 0x14, 0x41);
    ok &= transit_check_str("stop name", st, "65 ( UCD )");
    ok &= transit_check_str("fare", (ev[0].amount == -200) ? "ok" : "bad", "ok");

    if (ok) {
        ok &= (leap_parser_parse(dump) == PM3_SUCCESS);
    }
    app->files[1].read_ok = false;
    ok &= transit_check("locked card parsed", leap_parser_parse(dump), PM3_SUCCESS);
    app->aid = 0xAF1122;
    ok &= transit_check("reversed AID rejected", is_valid_leap_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "Leap", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("Leap", ok);
}
