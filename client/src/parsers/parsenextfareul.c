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
// Nextfare Ultralight parser: Compass (Vancouver) and unknown issuers
//-----------------------------------------------------------------------------
// Compass station names from resources/stations/compass.json:
// Copyright (C) 2018 Toomas Losin, Apache License 2.0.
//-----------------------------------------------------------------------------

#include "parsenextfareul.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "parsetransit.h"
#include "parseventra.h"
#include "ui.h"                 // PrintAndLogEx

#define NFUL_PAGE_SIZE          4
#define NFUL_MIN_LEN            (16 * NFUL_PAGE_SIZE)
#define NFUL_TXN_LEN            16

#define NFUL_TYPE_CONCESSION    8

// Two transaction records of four pages each
static const uint8_t nful_txn_pages[] = { 8, 12 };

typedef struct {
    bool used;
    uint8_t record;
    uint16_t minutes;           // time of day
    uint8_t day;                // days before the base date
    uint8_t seq;
    uint16_t balance;           // cents
    uint8_t expiry;             // days before the base date
    uint16_t location;
    uint8_t route;
    uint16_t machine;
} nful_txn_t;

static const struct {
    uint8_t code;
    const char *name;
} compass_products[] = {
    {0x01, "DayPass"}, {0x02, "One Zone"}, {0x03, "Two Zone"}, {0x04, "Three Zone"},
    {0x0F, "Four Zone WCE (one way)"}, {0x11, "Sea Island free ticket"}, {0x16, "Exit"},
    {0x1E, "One Zone with YVR"}, {0x1F, "Two Zone with YVR"}, {0x20, "Three Zone with YVR"},
    {0x21, "DayPass with YVR"}, {0x22, "Bulk DayPass"}, {0x23, "Bulk One Zone"}, {0x24, "Bulk Two Zone"},
    {0x25, "Bulk Three Zone"}, {0x26, "Bulk One Zone"}, {0x27, "Bulk Two Zone"}, {0x28, "Bulk Three Zone"},
    {0x29, "GradPass"},
};

static const uint8_t *nful_page(const uint8_t *data, uint8_t page) {
    return data + (page * NFUL_PAGE_SIZE);
}

static bool nful_header(const uint8_t *data, size_t datalen) {
    if (data == NULL || datalen < NFUL_MIN_LEN) {
        return false;
    }
    const uint8_t *p4 = nful_page(data, 4);
    return p4[0] == 0x0A && (p4[1] == 0x04 || p4[1] == 0x08) && p4[2] == 0x00;
}

// Ventra and Compass only differ in the top bit of the product byte
static bool nful_known_layout(const uint8_t *data) {
    const uint8_t *p5 = nful_page(data, 5);
    const uint8_t *p6 = nful_page(data, 6);
    return p5[1] == 0x01 && p5[3] == 0x00 && p6[0] == 0 && p6[1] == 0 && p6[2] == 0;
}

bool is_valid_compass_card(const uint8_t *data, size_t datalen) {
    return nful_header(data, datalen) && nful_known_layout(data) && (nful_page(data, 5)[2] & 0x80);
}

bool is_valid_nextfare_ul_card(const uint8_t *data, size_t datalen) {
    return nful_header(data, datalen) && is_valid_compass_card(data, datalen) == false &&
           is_valid_ventra_card(data, datalen) == false;
}

// UID based number as printed on the ticket, 20 digits in groups of four
static void nful_serial_str(const uint8_t *data, char *out, size_t outlen) {
    uint64_t num = (((uint64_t)((data[1] << 8) | data[2]) << 32) | MemBeToUint4byte(data + 4)) + 1000000000000000ULL;
    char digits[24];
    snprintf(digits, sizeof(digits), "%" PRIu64, num);
    char f[24];
    snprintf(f, sizeof(f), "%019" PRIu64 "%d", num, transit_luhn(digits));
    snprintf(out, outlen, "%.4s %.4s %.4s %.4s %.4s", f, f + 4, f + 8, f + 12, f + 16);
}

// year since 2000 : 7, month : 4, day : 5
static int32_t nful_base_days(const uint8_t *data) {
    uint16_t b = nful_page(data, 4)[3] | (nful_page(data, 5)[0] << 8);
    return transit_days_from_civil((b >> 9) + 2000, (b >> 5) & 0x0F, b & 0x1F);
}

static void nful_read_txn(const uint8_t *data, uint8_t page, nful_txn_t *t) {
    const uint8_t *r = nful_page(data, page);
    uint16_t ts = r[0] | (r[1] << 8);
    uint32_t sq = r[4] | (r[5] << 8) | ((uint32_t)r[6] << 16);
    t->used = (transit_is_zero(r, 3 * NFUL_PAGE_SIZE) == false);
    t->record = ts & 0x1F;
    t->minutes = ts >> 5;
    t->day = r[2];
    // as Metrodroid, the two fields overlap in bits 5..6
    t->seq = sq & 0x7F;
    t->balance = (sq >> 5) & 0x7FF;
    t->expiry = r[8];
    t->location = r[9] | (r[10] << 8);
    t->route = r[11];
    t->machine = (r[12] << 8) | r[13];
}

// sequence numbers wrap at 7 bits
static bool nful_seq_greater(const nful_txn_t *a, const nful_txn_t *b) {
    return ((a->seq - b->seq) & 0x7F) < 0x3F;
}

static const char *compass_product_str(uint8_t code) {
    for (size_t i = 0; i < ARRAYLEN(compass_products); i++) {
        if (compass_products[i].code == code) {
            return compass_products[i].name;
        }
    }
    return NULL;
}

static bool compass_is_bus(uint8_t route) {
    return route == 5 || route == 7;
}

static const char *compass_mode_str(uint8_t route) {
    if (compass_is_bus(route)) {
        return "bus";
    }
    if (route == 3 || route == 9 || route == 0x0A) {
        return "train";
    }
    return (route == 0) ? "ticket machine" : "other";
}

static const char *nful_tap_str(const nful_txn_t *t, bool bus) {
    if (t->record == 6) {
        return bus ? "tap on" : "tap off";
    }
    if (t->record == 2 || t->record == 4 || t->record == 0x12 || t->record == 0x16) {
        return "tap on";
    }
    return "event";
}

static void nful_print_txn(const char *label, const nful_txn_t *t, int32_t base, bool compass) {
    char when[32];
    transit_datetime_str(when, sizeof(when), (((int64_t)base - t->day) * 86400) + ((int64_t)t->minutes * 60));
    when[16] = '\0';

    char where[64] = {0};
    if (t->location != 0) {
        char sid[8];
        snprintf(sid, sizeof(sid), "%04X", t->location);
        const char *name = compass ? transit_station_field("compass", sid, "name") : NULL;
        if (name != NULL) {
            snprintf(where, sizeof(where), ", %s", name);
        } else {
            snprintf(where, sizeof(where), ", location %u", t->location);
        }
    }

    bool bus = compass && compass_is_bus(t->route);
    transit_print_kv(label, _YELLOW_("%s") "  %s, %s, route %X%s, seq %u, record %02X", when,
                     compass ? compass_mode_str(t->route) : ((t->route == 0) ? "ticket machine" : "other"),
                     nful_tap_str(t, bus), t->route, where, t->seq, t->record);
}

static int nful_parse(const uint8_t *data, const char *title, const char *currency, bool compass) {
    const uint8_t *p4 = nful_page(data, 4);
    const uint8_t *p5 = nful_page(data, 5);
    int32_t base = nful_base_days(data);
    char buf[48];

    nful_txn_t t[ARRAYLEN(nful_txn_pages)];
    const nful_txn_t *last = NULL;
    for (size_t i = 0; i < ARRAYLEN(nful_txn_pages); i++) {
        nful_read_txn(data, nful_txn_pages[i], &t[i]);
        if (t[i].used && (last == NULL || nful_seq_greater(&t[i], last))) {
            last = &t[i];
        }
    }

    transit_print_header(title);
    nful_serial_str(data, buf, sizeof(buf));
    transit_print_kv("Serial", _YELLOW_("%s"), buf);
    transit_print_kv("Ticket type", "%s ( %02X )", (p4[1] == NFUL_TYPE_CONCESSION) ? "concession" : "regular", p4[1]);
    uint8_t product = p5[2] & 0x7F;
    const char *pname = compass ? compass_product_str(product) : NULL;
    if (pname != NULL) {
        transit_print_kv("Product", "%s ( %02X )", pname, product);
    } else {
        transit_print_kv("Product", "%02X", product);
    }
    transit_print_kv("Machine code", "%04X", (unsigned)(nful_page(data, 7)[0] | (nful_page(data, 7)[1] << 8)));
    transit_date_str(buf, sizeof(buf), base);
    transit_print_kv("Base date", "%s", buf);

    if (last != NULL) {
        if (currency != NULL) {
            transit_money_str(buf, sizeof(buf), last->balance, 2, currency);
        } else {
            snprintf(buf, sizeof(buf), "%u", last->balance);
        }
        transit_print_kv("Balance", _GREEN_("%s"), buf);
        transit_date_str(buf, sizeof(buf), base - last->expiry);
        transit_print_kv("Valid until", "%s", buf);
    }

    transit_print_section("Transactions, newest first");
    for (size_t n = 0; n < ARRAYLEN(nful_txn_pages); n++) {
        const nful_txn_t *x = (n == 0) ? last : NULL;
        if (n == 1 && last != NULL) {
            x = (last == &t[0]) ? &t[1] : &t[0];
        }
        if (x == NULL || x->used == false) {
            continue;
        }
        char label[16];
        snprintf(label, sizeof(label), "Txn %u", (unsigned)n + 1U);
        nful_print_txn(label, x, base, compass);
    }
    return PM3_SUCCESS;
}

int compass_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_compass_card(data, datalen) == false) {
        return PM3_EINVARG;
    }
    return nful_parse(data, "Compass (Vancouver)", "CAD", true);
}

int nextfare_ul_parser_parse(const uint8_t *data, size_t datalen) {
    if (is_valid_nextfare_ul_card(data, datalen) == false) {
        return PM3_EINVARG;
    }
    // issuer, currency and time zone unknown
    return nful_parse(data, "Nextfare Ultralight", NULL, false);
}

// Compass one zone ticket, base 2024-05-19, two train taps at Waterfront
static void nful_test_card(uint8_t *data, size_t len, bool compass) {
    memset(data, 0, len);
    static const uint8_t hdr[] = { 0x04, 0x12, 0x34, 0x00, 0x56, 0x78, 0x9A, 0xBC };
    memcpy(data, hdr, sizeof(hdr));
    uint16_t b = (24 << 9) | (5 << 5) | 19;
    uint8_t *p = data;
    p[4 * 4] = 0x0A;
    p[4 * 4 + 1] = 0x04;
    p[4 * 4 + 3] = b & 0xFF;
    p[5 * 4] = b >> 8;
    p[5 * 4 + 1] = 0x01;
    p[5 * 4 + 2] = compass ? 0x82 : 0x02;
    p[7 * 4] = 0x34;
    p[7 * 4 + 1] = 0x12;

    // seq 5 tap on 08:30 one day before base, 300 cents, expires base
    uint16_t ts = ((8 * 60 + 30) << 5) | 2;
    uint32_t sq = 5 | (300U << 5);
    uint8_t *r = p + 8 * 4;
    r[0] = ts & 0xFF;
    r[1] = ts >> 8;
    r[2] = 1;
    r[4] = sq & 0xFF;
    r[5] = (sq >> 8) & 0xFF;
    r[6] = (sq >> 16) & 0xFF;
    r[9] = 0x01;
    r[11] = 0x03;

    // seq 6 tap off 08:50, same day
    ts = ((8 * 60 + 50) << 5) | 6;
    sq = 6 | (300U << 5);
    r = p + 12 * 4;
    r[0] = ts & 0xFF;
    r[1] = ts >> 8;
    r[2] = 1;
    r[4] = sq & 0xFF;
    r[5] = (sq >> 8) & 0xFF;
    r[6] = (sq >> 16) & 0xFF;
    r[9] = 0x0B;
    r[11] = 0x03;
}

int compass_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Compass decode");

    uint8_t data[20 * NFUL_PAGE_SIZE];
    nful_test_card(data, sizeof(data), true);

    bool ok = transit_check("detected", is_valid_compass_card(data, sizeof(data)), true);
    ok &= transit_check("not Ventra", is_valid_ventra_card(data, sizeof(data)), false);
    ok &= transit_check("not unknown Nextfare", is_valid_nextfare_ul_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Compass", TRANSIT_ID_POSSIBLE);

    nful_txn_t a, b;
    nful_read_txn(data, 8, &a);
    nful_read_txn(data, 12, &b);
    ok &= transit_check("seq", a.seq, 5);
    ok &= transit_check("balance", a.balance, 300);
    ok &= transit_check("minutes", b.minutes, 530);
    ok &= transit_check("newer", nful_seq_greater(&b, &a), true);
    a.seq = 0x7F;
    b.seq = 0x01;
    ok &= transit_check("seq wraps", nful_seq_greater(&b, &a), true);
    ok &= transit_check_str("product", compass_product_str(0x02), "One Zone");
    ok &= transit_check_str("station", transit_station_field("compass", "000B", "name"), "Metrotown Station");
    char buf[40];
    nful_serial_str(data, buf, sizeof(buf));
    ok &= transit_check_str("serial", buf, "0001 0200 1599 8343 8681");
    if (ok) {
        ok &= (compass_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    data[4 * 4] = 0x0B;
    ok &= transit_check("other header rejected", is_valid_compass_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("not identified", data, sizeof(data), "Compass", TRANSIT_ID_NONE);

    return transit_selftest_result("Compass", ok);
}

int nextfare_ul_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Nextfare Ultralight decode");

    uint8_t data[20 * NFUL_PAGE_SIZE];
    nful_test_card(data, sizeof(data), false);
    bool ok = transit_check("Ventra layout not claimed", is_valid_nextfare_ul_card(data, sizeof(data)), false);

    // layout byte neither Ventra nor Compass use
    data[5 * 4 + 1] = 0x02;
    ok &= transit_check("detected", is_valid_nextfare_ul_card(data, sizeof(data)), true);
    ok &= transit_check("not Compass", is_valid_compass_card(data, sizeof(data)), false);
    ok &= transit_mfu_check_identify("identify", data, sizeof(data), "Nextfare Ultralight", TRANSIT_ID_POSSIBLE);
    if (ok) {
        ok &= (nextfare_ul_parser_parse(data, sizeof(data)) == PM3_SUCCESS);
    }

    data[4 * 4 + 1] = 0x05;
    ok &= transit_check("other header rejected", is_valid_nextfare_ul_card(data, sizeof(data)), false);

    return transit_selftest_result("Nextfare Ultralight", ok);
}
