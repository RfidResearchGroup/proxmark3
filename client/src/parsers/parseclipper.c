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
// Clipper (San Francisco Bay Area) parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------
// Station names from resources/stations/clipper.json. VTA, Muni and GG Ferry
// stops and all ID mappings from Metrodroid data/clipper (GPLv3), see its NOTICE.
//-----------------------------------------------------------------------------

#include "parseclipper.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemBeToUint
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransit.h"

#define CLIPPER_RECORD_LEN      32
#define CLIPPER_MAX_RECORDS     64

// Timestamps count seconds, the expiry days, both from 1900-01-01 UTC
#define CLIPPER_EPOCH_OFFSET    2208988800LL
#define CLIPPER_DAYS_TO_1970    25567

#define CLIPPER_AGENCY_BART     0x0004

typedef struct {
    uint16_t id;
    const char *name;
} clipper_name_t;

static const clipper_name_t clipper_agencies[] = {
    {0x0001, "AC Transit"},
    {0x0004, "BART"},
    {0x0006, "Caltrain"},
    {0x0008, "CCTA"},
    {0x000b, "GGT"},
    {0x000c, "SMART"},
    {0x000f, "SamTrans"},
    {0x0011, "VTA"},
    {0x0012, "Muni"},
    {0x0019, "GG Ferry"},
    {0x001b, "SF Bay Ferry"},
};

typedef struct {
    uint16_t agency;
    int16_t fare;
    uint16_t vehicle;
    uint32_t start;
    uint32_t end;
    uint16_t from;
    uint16_t to;
    uint16_t route;
    uint16_t transport;
} clipper_trip_t;

//-----------------------------------------------------------------------------
// Dump access
//-----------------------------------------------------------------------------

static const desfire_dump_app_t *clipper_find_app(const desfire_dump_t *dump) {
    if (dump == NULL) {
        return NULL;
    }
    for (uint8_t i = 0; i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        if (dump->app[i].aid == CLIPPER_AID_CARD || dump->app[i].aid == CLIPPER_AID_MOBILE) {
            return &dump->app[i];
        }
    }
    return NULL;
}

static const desfire_dump_file_t *clipper_find_file(const desfire_dump_app_t *app, uint8_t fid) {
    for (uint8_t i = 0; i < app->filecount && i < DESFIRE_MAX_FILE_COUNT; i++) {
        if (app->files[i].num == fid) {
            return &app->files[i];
        }
    }
    return NULL;
}

// File contents when read and at least minlen long, NULL otherwise
static const uint8_t *clipper_file_data(const desfire_dump_app_t *app, uint8_t fid, uint32_t minlen, uint32_t *len) {
    const desfire_dump_file_t *f = clipper_find_file(app, fid);
    if (f == NULL || f->read_ok == false || f->data == NULL || f->datalen < minlen) {
        return NULL;
    }
    if (len != NULL) {
        *len = f->datalen;
    }
    return f->data;
}

//-----------------------------------------------------------------------------
// Decoding
//-----------------------------------------------------------------------------

static const char *clipper_lookup(const clipper_name_t *t, size_t n, uint16_t id) {
    for (size_t i = 0; i < n; i++) {
        if (t[i].id == id) {
            return t[i].name;
        }
    }
    return NULL;
}

static const char *clipper_agency_name(uint16_t agency) {
    const char *s = clipper_lookup(clipper_agencies, ARRAYLEN(clipper_agencies), agency);
    return (s != NULL) ? s : "unknown";
}

static void clipper_station_str(char *out, size_t outlen, uint16_t agency, uint16_t station) {
    // agency, then station, 4 hex digits each
    char sid[12];
    snprintf(sid, sizeof(sid), "%04X%04X", agency, station);
    const char *s = transit_station_field("clipper", sid, "name");
    if (s != NULL) {
        snprintf(out, outlen, "%s", s);
    } else {
        snprintf(out, outlen, "%04X", station);
    }
}

// Newer Muni readers store a 4 digit vehicle number and a letter, 20461 is 2046A
static void clipper_vehicle_str(char *out, size_t outlen, uint16_t v) {
    if (v == 0 || v == 0xFFFF) {
        snprintf(out, outlen, TRANSIT_NA);
    } else if (v <= 9999) {
        snprintf(out, outlen, "%u", v);
    } else {
        snprintf(out, outlen, "%u%X", (unsigned)(v / 10), (unsigned)((v % 10) + 9));
    }
}

static const char *clipper_mode_str(uint16_t transport, uint16_t agency) {
    switch (transport) {
        case 0x62:
            if (agency == 0x19 || agency == 0x1b) {
                return "ferry";
            }
            if (agency == 0x06 || agency == 0x0c) {
                return "train";
            }
            return "tram";
        case 0x6f:
            return "metro";
        case 0x61:
        case 0x75:
        case 0x77:
            return "bus";
        case 0x73:
            return "ferry";
        case 0x78:
            return "train";
        default:
            return "other";
    }
}

static void clipper_time_str(char *out, size_t outlen, uint32_t t) {
    if (t == 0) {
        snprintf(out, outlen, TRANSIT_NA);
        return;
    }
    transit_datetime_str(out, outlen, (int64_t)t - CLIPPER_EPOCH_OFFSET);
}

static void clipper_read_trip(const uint8_t *r, clipper_trip_t *t) {
    t->agency    = MemBeToUint2byte(r + 0x02);
    t->fare      = (int16_t)MemBeToUint2byte(r + 0x06);
    t->vehicle   = MemBeToUint2byte(r + 0x0A);
    t->start     = MemBeToUint4byte(r + 0x0C);
    t->end       = MemBeToUint4byte(r + 0x10);
    t->from      = MemBeToUint2byte(r + 0x14);
    t->to        = MemBeToUint2byte(r + 0x16);
    t->route     = MemBeToUint2byte(r + 0x1C);
    t->transport = MemBeToUint2byte(r + 0x1E);
}

static int clipper_trip_cmp(const void *a, const void *b) {
    uint32_t x = ((const clipper_trip_t *)a)->start;
    uint32_t y = ((const clipper_trip_t *)b)->start;
    return (x < y) ? 1 : (x > y) ? -1 : 0;
}

// Temporary records share the start time of the final one, keep the one with an exit
static size_t clipper_collect_trips(const uint8_t *d, uint32_t len, clipper_trip_t *out, size_t max) {
    size_t n = 0;
    for (uint32_t pos = 0; pos + CLIPPER_RECORD_LEN <= len; pos += CLIPPER_RECORD_LEN) {
        clipper_trip_t t;
        clipper_read_trip(d + pos, &t);
        if (t.agency == 0) {
            continue;
        }
        bool skip = false;
        for (size_t i = 0; i < n; i++) {
            if (out[i].start == t.start) {
                if (out[i].end == 0) {
                    out[i] = t;
                }
                skip = true;
                break;
            }
        }
        if (skip == false && n < max) {
            out[n++] = t;
        }
    }
    qsort(out, n, sizeof(clipper_trip_t), clipper_trip_cmp);
    return n;
}

//-----------------------------------------------------------------------------
// Detection and printing
//-----------------------------------------------------------------------------

transit_id_t clipper_identify(const transit_mfdes_info_t *info) {
    return (transit_mfdes_info_has_aid(info, CLIPPER_AID_CARD) || transit_mfdes_info_has_aid(info, CLIPPER_AID_MOBILE)) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_clipper_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return clipper_identify(&info) == TRANSIT_ID_MATCH;
}

static void clipper_print_trips(const desfire_dump_app_t *app) {
    uint32_t len = 0;
    const uint8_t *d = clipper_file_data(app, CLIPPER_FID_HISTORY, CLIPPER_RECORD_LEN, &len);
    if (d == NULL) {
        return;
    }

    clipper_trip_t *trips = calloc(CLIPPER_MAX_RECORDS, sizeof(clipper_trip_t));
    if (trips == NULL) {
        return;
    }
    size_t n = clipper_collect_trips(d, len, trips, CLIPPER_MAX_RECORDS);

    transit_print_header("Clipper trips, newest first");
    char ts[32], te[32], from[40], to[40], veh[16], fare[24];
    for (size_t i = 0; i < n; i++) {
        const clipper_trip_t *t = &trips[i];
        clipper_time_str(ts, sizeof(ts), t->start);
        clipper_time_str(te, sizeof(te), t->end);
        clipper_station_str(from, sizeof(from), t->agency, t->from);
        clipper_station_str(to, sizeof(to), t->agency, t->to);
        clipper_vehicle_str(veh, sizeof(veh), t->vehicle);
        transit_money_str(fare, sizeof(fare), t->fare, 2, "USD");
        PrintAndLogEx(INFO, "%s UTC  %-12s %-5s  fare " _YELLOW_("%s"), ts,
                      clipper_agency_name(t->agency), clipper_mode_str(t->transport, t->agency), fare);
        PrintAndLogEx(INFO, "    from %s  to %s  exit %s  vehicle %s  route %04X", from,
                      (t->end != 0) ? to : TRANSIT_NA, te, veh, t->route);
    }
    if (n == 0) {
        PrintAndLogEx(INFO, "no trips recorded");
    }
    free(trips);
}

static void clipper_print_refills(const desfire_dump_app_t *app) {
    uint32_t len = 0;
    const uint8_t *d = clipper_file_data(app, CLIPPER_FID_REFILLS, CLIPPER_RECORD_LEN, &len);
    if (d == NULL) {
        return;
    }

    transit_print_header("Clipper refills");
    char ts[32], amount[24];
    int n = 0;
    for (uint32_t pos = 0; pos + CLIPPER_RECORD_LEN <= len; pos += CLIPPER_RECORD_LEN) {
        const uint8_t *r = d + pos;
        uint32_t t = MemBeToUint4byte(r + 0x04);
        if (t == 0) {
            continue;
        }
        uint16_t agency = MemBeToUint2byte(r + 0x02);
        clipper_time_str(ts, sizeof(ts), t);
        transit_money_str(amount, sizeof(amount), MemBeToUint2byte(r + 0x0E), 2, "USD");
        PrintAndLogEx(INFO, "%s UTC  " _YELLOW_("+%s") "  agency %04X ( %s )  machine %s", ts, amount,
                      agency, clipper_agency_name(agency), sprint_hex_inrow(r + 0x08, 4));
        n++;
    }
    if (n == 0) {
        PrintAndLogEx(INFO, "no refills recorded");
    }
}

int clipper_parser_parse(const desfire_dump_t *dump) {

    const desfire_dump_app_t *app = clipper_find_app(dump);
    if (app == NULL) {
        return PM3_EINVARG;
    }

    transit_print_header("Clipper");
    transit_print_kv("Issuer", "Metropolitan Transportation Commission, SF Bay Area");
    transit_print_kv("Application", "%06X ( %s )", app->aid,
                     (app->aid == CLIPPER_AID_MOBILE) ? "mobile device" : "card");

    bool any = false;
    const uint8_t *d = clipper_file_data(app, CLIPPER_FID_IDENTITY, 5, NULL);
    if (d != NULL) {
        transit_print_kv("Serial", _YELLOW_("%u"), MemBeToUint4byte(d + 1));
        any = true;
    }

    uint32_t len = 0;
    d = clipper_file_data(app, CLIPPER_FID_ECASH, 0x14, &len);
    if (d != NULL) {
        char buf[32];
        transit_money_str(buf, sizeof(buf), (int16_t)MemBeToUint2byte(d + 0x12), 2, "USD");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
        uint32_t upd = MemBeToUint4byte(d + 0x04);
        clipper_time_str(buf, sizeof(buf), upd);
        transit_print_kv("Last update", "%s%s", buf, (upd != 0) ? " UTC" : "");
        transit_print_kv("Terminal", "%04X", MemBeToUint2byte(d + 0x08));
        transit_print_kv("Transaction id", "%u", MemBeToUint2byte(d + 0x10));
        transit_print_kv("Counter", "%u", MemBeToUint2byte(d + 0x02));
        any = true;
    }

    d = clipper_file_data(app, CLIPPER_FID_INFO, 10, NULL);
    if (d != NULL) {
        uint16_t exp = MemBeToUint2byte(d + 8);
        if (exp != 0) {
            char buf[16];
            transit_date_str(buf, sizeof(buf), (int32_t)exp - CLIPPER_DAYS_TO_1970);
            transit_print_kv("Expiry", "%s", buf);
        }
    }

    clipper_print_trips(app);
    clipper_print_refills(app);

    if (any == false) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test, Metrodroid ClipperTest vectors
//-----------------------------------------------------------------------------

static void clipper_test_file(desfire_dump_file_t *f, uint8_t fid, uint8_t *data, uint32_t len) {
    f->num = fid;
    f->read_ok = true;
    f->data = data;
    f->datalen = len;
}

int clipper_selftest(void) {

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Clipper decode");

    // mocked card from Metrodroid
    static uint8_t ecash[20] = {
        [0x12] = 0x77, [0x13] = 0x77
    };
    static uint8_t identity[] = { 0x00, 0x22, 0x22, 0x95, 0x33 };
    static uint8_t refill[CLIPPER_RECORD_LEN] = {
        0x00, 0x00, 0x02, 0xcf, 0xde, 0x44, 0x00, 0x00, 0x78, 0x12, 0x34, 0x56, 0x00, 0x00, 0x13, 0x88
    };
    static uint8_t trip[CLIPPER_RECORD_LEN] = {
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x02, 0x76, 0x00, 0x00, 0x00, 0x00, 0xde, 0x58, 0x00, 0x00,
        0xde, 0x58, 0x10, 0x00, 0x00, 0x08, 0x00, 0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6f
    };

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = CLIPPER_AID_CARD;
    app->filecount = 4;
    clipper_test_file(&app->files[0], CLIPPER_FID_ECASH, ecash, sizeof(ecash));
    clipper_test_file(&app->files[1], CLIPPER_FID_REFILLS, refill, sizeof(refill));
    clipper_test_file(&app->files[2], CLIPPER_FID_IDENTITY, identity, sizeof(identity));
    clipper_test_file(&app->files[3], CLIPPER_FID_HISTORY, trip, sizeof(trip));

    bool ok = true;
    ok &= transit_check("detected", is_valid_clipper_card(dump), true);
    ok &= transit_mfdes_check_identify("identify", dump, "Clipper", TRANSIT_ID_MATCH);

    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    transit_mfdes_file_t sf[4];
    ok &= transit_check("summary files", transit_mfdes_summary_files(&info, sf, ARRAYLEN(sf)), 2);
    ok &= transit_check("serial", MemBeToUint4byte(clipper_file_data(app, CLIPPER_FID_IDENTITY, 5, NULL) + 1), 572691763);
    ok &= transit_check("balance cents", (uint16_t)MemBeToUint2byte(ecash + 0x12), 30583);

    char buf[40];
    clipper_time_str(buf, sizeof(buf), MemBeToUint4byte(refill + 4));
    ok &= transit_check_str("refill time", buf, "2018-03-02 16:53:20");
    ok &= transit_check("refill amount", MemBeToUint2byte(refill + 0x0E), 5000);

    clipper_trip_t t[2];
    ok &= transit_check("trip count", clipper_collect_trips(trip, sizeof(trip), t, ARRAYLEN(t)), 1);
    ok &= transit_check("trip agency", t[0].agency, CLIPPER_AGENCY_BART);
    ok &= transit_check("trip fare", (uint64_t)t[0].fare, 630);
    clipper_time_str(buf, sizeof(buf), t[0].start);
    ok &= transit_check_str("trip start", buf, "2018-03-17 20:58:40");
    clipper_station_str(buf, sizeof(buf), t[0].agency, t[0].from);
    ok &= transit_check_str("trip from", buf, "Powell St");
    clipper_station_str(buf, sizeof(buf), t[0].agency, t[0].to);
    ok &= transit_check_str("trip to", buf, "Dublin/Pleasanton");
    ok &= transit_check_str("trip mode", clipper_mode_str(t[0].transport, t[0].agency), "metro");
    clipper_station_str(buf, sizeof(buf), 0x0011, 0x001A);
    ok &= transit_check_str("VTA station", buf, "Diridon");

    // vehicle numbers from real cards
    clipper_vehicle_str(buf, sizeof(buf), 0x0422);
    ok &= transit_check_str("vehicle 0422", buf, "1058");
    clipper_vehicle_str(buf, sizeof(buf), 0x4e85);
    ok &= transit_check_str("vehicle 4E85", buf, "2010A");
    clipper_vehicle_str(buf, sizeof(buf), 0x5084);
    ok &= transit_check_str("vehicle 5084", buf, "2061B");
    clipper_vehicle_str(buf, sizeof(buf), 0xffff);
    ok &= transit_check_str("vehicle FFFF", buf, TRANSIT_NA);

    app->aid = 0x534531;
    ok &= transit_check("other AID rejected", is_valid_clipper_card(dump), false);
    ok &= transit_mfdes_check_identify("not identified", dump, "Clipper", TRANSIT_ID_NONE);
    app->aid = CLIPPER_AID_CARD;

    if (ok) {
        clipper_parser_parse(dump);
    }

    free(dump);
    return transit_selftest_result("Clipper", ok);
}

//-----------------------------------------------------------------------------
// Clipper Ultralight, layout from Metrodroid ClipperUltralight*
//-----------------------------------------------------------------------------

#define CLIPPER_UL_PAGE_SIZE    4
#define CLIPPER_UL_MIN_LEN      (16 * CLIPPER_UL_PAGE_SIZE)
#define CLIPPER_UL_TRIP_LEN     (5 * CLIPPER_UL_PAGE_SIZE)
#define CLIPPER_UL_HIDDEN       1

// Two trip records of five pages each, last 4 bytes a hash
static const uint8_t clipper_ul_trip_pages[] = { 6, 11 };

typedef struct {
    bool used;
    uint8_t seq;
    uint32_t type;
    uint32_t minutes;           // since 1900, UTC
    uint32_t station;
    uint8_t agency;
    uint8_t balance_seq;
    uint8_t trips_left;
    uint16_t transfer;          // minutes after the trip, 0 none
} clipper_ul_trip_t;

bool is_valid_clipper_ul_card(const uint8_t *data, size_t datalen) {
    return data != NULL && datalen >= CLIPPER_UL_MIN_LEN && data[4 * CLIPPER_UL_PAGE_SIZE] == 0x13;
}

static void clipper_ul_read_trip(const uint8_t *r, uint16_t base, clipper_ul_trip_t *t) {
    t->used = (transit_is_zero(r, CLIPPER_UL_TRIP_LEN) == false);
    t->seq = (uint8_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 0, 7);
    t->type = (uint32_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 7, 17);
    t->minutes = ((uint32_t)base * 1440U) - (uint32_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 24, 17);
    t->station = (uint32_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 41, 17);
    t->agency = (uint8_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 68, 5);
    t->balance_seq = (uint8_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 80, 4);
    t->trips_left = (uint8_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 84, 6);
    t->transfer = (uint16_t)transit_bits_be(r, CLIPPER_UL_TRIP_LEN, 100, 10);
}

// balance sequence first, both wrap
static bool clipper_ul_seq_greater(const clipper_ul_trip_t *a, const clipper_ul_trip_t *b) {
    if (a->balance_seq != b->balance_seq) {
        return ((a->balance_seq - b->balance_seq) & 0x8) == 0;
    }
    return ((a->seq - b->seq) & 0x40) == 0;
}

static const char *clipper_ul_rider_str(uint8_t type) {
    switch (type) {
        case 0x04:
            return "adult";
        case 0x44:
            return "senior";
        case 0x84:
            return "RTC";
        case 0xC4:
            return "youth";
        default:
            return "unknown";
    }
}

static void clipper_ul_product_str(char *out, size_t outlen, uint16_t product) {
    uint8_t p = product & 0x0F;
    if (p >= 0x3 && p <= 0xA) {
        static const char *riders[] = { "adult", "senior", "RTC", "youth" };
        snprintf(out, outlen, "%s, %s", ((p & 1) == 1) ? "single" : "return", riders[(p - 3) / 2]);
    } else {
        snprintf(out, outlen, "%04X", product);
    }
}

static void clipper_ul_minutes_str(char *out, size_t outlen, uint32_t minutes) {
    transit_datetime_str(out, outlen, ((int64_t)minutes * 60) - CLIPPER_EPOCH_OFFSET);
    out[16] = 0;
}

int clipper_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_clipper_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *p4 = data + (4 * CLIPPER_UL_PAGE_SIZE);
    const uint8_t *p5 = data + (5 * CLIPPER_UL_PAGE_SIZE);
    uint16_t product = (p5[0] << 8) | p5[1];
    uint16_t base = (p5[2] << 8) | p5[3];
    char buf[48];

    clipper_ul_trip_t t[ARRAYLEN(clipper_ul_trip_pages)];
    const clipper_ul_trip_t *last = NULL;
    for (size_t i = 0; i < ARRAYLEN(clipper_ul_trip_pages); i++) {
        clipper_ul_read_trip(data + (clipper_ul_trip_pages[i] * CLIPPER_UL_PAGE_SIZE), base, &t[i]);
        if (t[i].used && (last == NULL || clipper_ul_seq_greater(&t[i], last))) {
            last = &t[i];
        }
    }

    transit_print_header("Clipper Ultralight");
    transit_print_kv("Serial", _YELLOW_("%u"), (unsigned)MemBeToUint4byte(data + (3 * CLIPPER_UL_PAGE_SIZE)));
    transit_print_kv("Ticket type", "%s ( %02X )", clipper_ul_rider_str(p4[1]), p4[1]);
    clipper_ul_product_str(buf, sizeof(buf), product);
    transit_print_kv("Product", "%s", buf);
    // Muni products carry 0x21, not its agency id
    uint16_t pagency = ((product >> 4) == 0x21) ? 0x12 : (product >> 4);
    transit_print_kv("Agency", "%s ( %02X )", clipper_agency_name(pagency), product >> 4);
    clipper_ul_minutes_str(buf, sizeof(buf), (uint32_t)(base - 89) * 1440U);
    transit_print_kv("Purchased", "%.10s", buf);
    clipper_ul_minutes_str(buf, sizeof(buf), (uint32_t)base * 1440U);
    transit_print_kv("Valid until", "%.10s", buf);

    if (last == NULL) {
        transit_print_kv("Trips left", "%s", "unused");
    } else {
        transit_print_kv("Trips left", "%u", last->trips_left);
        if (last->transfer != 0) {
            clipper_ul_minutes_str(buf, sizeof(buf), last->minutes + last->transfer);
            transit_print_kv("Transfer until", "%s", buf);
        }
    }

    transit_print_section("Trips, newest first");
    for (size_t n = 0; n < ARRAYLEN(clipper_ul_trip_pages); n++) {
        const clipper_ul_trip_t *x = (n == 0) ? last : NULL;
        if (n == 1 && last != NULL) {
            x = (last == &t[0]) ? &t[1] : &t[0];
        }
        if (x == NULL || x->used == false) {
            continue;
        }
        char label[16], when[32], where[48];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)n + 1U);
        clipper_ul_minutes_str(when, sizeof(when), x->minutes);
        clipper_station_str(where, sizeof(where), x->agency, (uint16_t)x->station);
        transit_print_kv(label, _YELLOW_("%s") "  %s, %s%s, seq %u, type %05X", when, clipper_agency_name(x->agency), where,
                         (x->type == CLIPPER_UL_HIDDEN) ? ", hidden" : "", x->seq, (unsigned)x->type);
    }
    return PM3_SUCCESS;
}

int clipper_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Clipper Ultralight decode");

    // adult return ticket, base 2019-03-01, one BART trip at Powell St
    uint8_t data[20 * CLIPPER_UL_PAGE_SIZE] = { 0 };
    data[3 * 4] = 0x00;
    data[3 * 4 + 1] = 0x12;
    data[3 * 4 + 2] = 0x34;
    data[3 * 4 + 3] = 0x56;
    data[4 * 4] = 0x13;
    data[4 * 4 + 1] = 0x04;
    uint16_t base = (uint16_t)(transit_days_from_civil(2019, 3, 1) + CLIPPER_DAYS_TO_1970);
    data[5 * 4] = 0x00;
    data[5 * 4 + 1] = 0x44;
    data[5 * 4 + 2] = base >> 8;
    data[5 * 4 + 3] = base & 0xFF;

    uint8_t *r = data + (6 * 4);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 0, 7, 3);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 7, 17, 0x00010);
    // 2019-02-27 08:15, one day and 15:45 before the base
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 24, 17, 1440 + (15 * 60) + 45);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 41, 17, 0x0008);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 68, 5, CLIPPER_AGENCY_BART);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 80, 4, 1);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 84, 6, 1);
    transit_set_bits_be(r, CLIPPER_UL_TRIP_LEN, 100, 10, 120);

    bool ok = transit_check("detected", is_valid_clipper_ul_card(data, sizeof(data)), true);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Clipper Ultralight", TRANSIT_ID_POSSIBLE);

    clipper_ul_trip_t t;
    clipper_ul_read_trip(r, base, &t);
    ok &= transit_check("seq", t.seq, 3);
    ok &= transit_check("agency", t.agency, CLIPPER_AGENCY_BART);
    ok &= transit_check("trips left", t.trips_left, 1);
    char buf[48];
    clipper_ul_minutes_str(buf, sizeof(buf), t.minutes);
    ok &= transit_check_str("trip time", buf, "2019-02-27 08:15");
    clipper_station_str(buf, sizeof(buf), t.agency, (uint16_t)t.station);
    ok &= transit_check_str("station", buf, "Powell St");
    clipper_ul_product_str(buf, sizeof(buf), 0x0044);
    ok &= transit_check_str("product", buf, "return, adult");

    clipper_ul_trip_t o = t;
    o.balance_seq = 0xF;
    ok &= transit_check("balance seq wraps", clipper_ul_seq_greater(&t, &o), true);
    if (ok) {
        ok &= (clipper_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    data[4 * 4] = 0x14;
    ok &= transit_check("other header rejected", is_valid_clipper_ul_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("not identified", data, sizeof(data), "Clipper Ultralight", TRANSIT_ID_NONE);

    return transit_selftest_result("Clipper Ultralight", ok);
}
