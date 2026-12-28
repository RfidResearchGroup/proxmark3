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
// GeldKarte / girogo e-purse parser
//
// Files and records from the interface specification of the ec card with chip,
// version 2.2. Contactless payment log as in android-nfc-paycardreader.
//-----------------------------------------------------------------------------

#include "parsegeldkarte.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define GELDKARTE_ID_MIN        22
#define GELDKARTE_AMOUNTS_MIN   9
#define GELDKARTE_ISSUER_MIN    5

bool is_valid_geldkarte_card(const geldkarte_card_t *card) {
    if (card == NULL || card->id.len < GELDKARTE_ID_MIN || card->id.data[0] != 0x67) {
        return false;
    }
    // later cards have a longer record
    return (card->id.len == GELDKARTE_ID_MIN) || (card->id.data[GELDKARTE_ID_MIN] == 0x00);
}

// BCD number, -1 when a nibble is not a digit
static int64_t geldkarte_bcd(const uint8_t *d, size_t len) {
    int64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        int b = transit_bcd(d[i]);
        if (b < 0) {
            return -1;
        }
        v = (v * 100) + b;
    }
    return v;
}

// 0 when unknown
static uint32_t geldkarte_multiplier(uint8_t b) {
    switch (b) {
        case 0x01:
            return 1;
        case 0x02:
            return 10;
        case 0x04:
            return 100;
        case 0x08:
            return 1000;
        case 0x10:
            return 10000;
        case 0x20:
            return 100000;
        default:
            return 0;
    }
}

// 3 byte BCD amount in cents
static void geldkarte_amount_str(char *out, size_t outlen, const uint8_t *amount, const uint8_t *id) {
    int64_t v = geldkarte_bcd(amount, 3);
    uint32_t mult = geldkarte_multiplier(id[20]);
    if (v < 0 || mult == 0) {
        snprintf(out, outlen, "raw %s", sprint_hex_inrow(amount, 3));
        return;
    }
    char cur[4] = {0};
    for (uint8_t i = 0; i < 3; i++) {
        cur[i] = isalpha(id[17 + i]) ? (char)id[17 + i] : '?';
    }
    transit_money_str(out, outlen, v * mult, 2, cur);
}

typedef struct {
    uint8_t minlen;
    uint8_t maxlen;             // 0 for any
    uint8_t amount;
    uint8_t date;
    uint8_t datelen;            // 4 for YYYYMMDD, 3 for YYMMDD, hhmm follows
    uint8_t merchant;           // last byte of the merchant card number, 0 for none
} geldkarte_log_t;

static const geldkarte_log_t geldkarte_load_log[] = {
    {30, 0, 4, 24, 4, 0},
};

// Sources differ, the first layout with a valid date is used
static const geldkarte_log_t geldkarte_payment_log[] = {
    {35, 0, 5, 29, 4, 17},      // specification 2.2
    {36, 36, 5, 29, 3, 17},     // libchipcard blog_24
    {34, 0, 17, 28, 4, 12},     // android-nfc-paycardreader
};

// False when the date is not possible
static bool geldkarte_time_str(char *out, size_t outlen, const uint8_t *d, uint8_t datelen, int minyear) {
    if (geldkarte_bcd(d, datelen + 2) < 0) {
        return false;
    }
    int year = (datelen == 4) ? (int)geldkarte_bcd(d, 2) : 2000 + transit_bcd(d[0]);
    if (datelen == 3 && year >= 2090) {
        year -= 100;
    }
    d += datelen - 2;
    int month = transit_bcd(d[0]), day = transit_bcd(d[1]), hour = transit_bcd(d[2]), min = transit_bcd(d[3]);
    if (year < minyear || year > 2089 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59) {
        return false;
    }
    snprintf(out, outlen, "%04d-%02d-%02d %02d:%02d", year, month, day, hour, min);
    return true;
}

// Year the card is valid from, no log entry can be older
static int geldkarte_first_year(const uint8_t *id) {
    int y = transit_bcd(id[12]);
    if (y < 0) {
        return 1990;
    }
    return (y >= 90) ? 1900 + y : 2000 + y;
}

// Record 1 is personalised with a status byte, in the load log also with byte 4, the repeat counter
static bool geldkarte_is_unused(const geldkarte_record_t *r) {
    for (uint8_t i = 1; i < r->len; i++) {
        if (r->data[i] != 0x00 && i != 3) {
            return false;
        }
    }
    return true;
}

// NULL when no layout fits
static const geldkarte_log_t *geldkarte_log_layout(const geldkarte_record_t *r, const geldkarte_log_t *logs, size_t count, int minyear, char *when, size_t whenlen) {
    const geldkarte_log_t *no_clock = NULL;
    for (size_t i = 0; i < count; i++) {
        const geldkarte_log_t *l = &logs[i];
        if (r->len < l->minlen || (l->maxlen && r->len > l->maxlen)) {
            continue;
        }
        if (geldkarte_time_str(when, whenlen, r->data + l->date, l->datelen, minyear)) {
            return l;
        }
        // Date and time are zeros when the terminal has no clock. The merchant card number
        // ends with a D digit, without it the first layout is used
        if (transit_is_zero(r->data + l->date, l->datelen + 2) &&
                (no_clock == NULL || (r->data[l->merchant] & 0x0F) == 0x0D)) {
            no_clock = l;
        }
    }
    if (no_clock != NULL) {
        snprintf(when, whenlen, "n/a");
    }
    return no_clock;
}

// Bits 6-5 command, 4-2 variant, 1 secure messaging, 0 all files written
static void geldkarte_status_str(char *out, size_t outlen, uint8_t status) {
    static const char *const names[] = {
        "loading started", "loaded", "unloading started", "unloaded",
        "payment started", "payment", "refund started", "refund"
    };
    uint8_t type = (status >> 4) & 0x07;
    bool limits = (type == 1 || type == 3) && (status & 0x04);
    snprintf(out, outlen, "%s%s%s%s", names[type]
             , (status & 0x02) ? ", secure messaging" : ""
             , (limits) ? ", limits changed" : ""
             , (status & 0x01) ? "" : ", not finished");
}

static void geldkarte_print_log(const char *title, const geldkarte_record_t *recs, size_t count, const geldkarte_log_t *logs, size_t nlogs, const uint8_t *id) {
    uint8_t n = 0;
    transit_print_section(title);
    for (size_t i = 0; i < count; i++) {
        const geldkarte_record_t *r = &recs[i];
        if (geldkarte_is_unused(r)) {
            continue;
        }
        char when[32], amount[32], status[64];
        const geldkarte_log_t *l = geldkarte_log_layout(r, logs, nlogs, geldkarte_first_year(id), when, sizeof(when));
        if (l == NULL) {
            PrintAndLogEx(INFO, "  no valid date, raw %s", sprint_hex_inrow(r->data, r->len));
        } else {
            geldkarte_amount_str(amount, sizeof(amount), r->data + l->amount, id);
            geldkarte_status_str(status, sizeof(status), r->data[0]);
            PrintAndLogEx(SUCCESS, "  %-16s  %12s  %s ( %02X )", when, amount, status, r->data[0]);
        }
        n++;
    }
    if (n == 0) {
        // record 1 always exists, else the file could not be read
        PrintAndLogEx(INFO, "  %s", (recs[0].len) ? "none" : TRANSIT_NA);
    }
}

int geldkarte_parser_parse(const geldkarte_card_t *card) {
    if (is_valid_geldkarte_card(card) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *id = card->id.data;
    char s[48];

    transit_print_header("GeldKarte / girogo");
    transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(id + 4, 5));
    transit_print_kv("Short bank code", "%02X-%02X%02X", id[1], id[2], id[3]);
    transit_print_kv("Valid from", "%s%02X-%02X-%02X", (id[12] >= 0x90) ? "19" : "20", id[12], id[13], id[14]);
    transit_print_kv("Valid until", "%s%02X-%02X", (id[10] >= 0x90) ? "19" : "20", id[10], id[11]);
    transit_print_kv("Country", "%02X%02X", id[15], id[16]);

    if (card->issuer.len >= GELDKARTE_ISSUER_MIN) {
        const uint8_t *d = card->issuer.data;
        transit_print_kv("Card type", "%s", (d[0] == 0x00) ? "linked to an account" : (d[0] == 0xFF) ? "value card, no account" : TRANSIT_NA);
        transit_print_kv("Bank code (BLZ)", "%s", sprint_hex_inrow(d + 1, 4));
    }

    if (card->amounts.len >= GELDKARTE_AMOUNTS_MIN) {
        const uint8_t *d = card->amounts.data;
        geldkarte_amount_str(s, sizeof(s), d, id);
        transit_print_kv("Balance", _GREEN_("%s"), s);
        geldkarte_amount_str(s, sizeof(s), d + 3, id);
        transit_print_kv("Max balance", "%s", s);
        geldkarte_amount_str(s, sizeof(s), d + 6, id);
        transit_print_kv("Max payment", "%s", s);
    } else {
        transit_print_kv("Balance", TRANSIT_NA);
    }

    geldkarte_print_log("Payments", card->payments, ARRAYLEN(card->payments), geldkarte_payment_log, ARRAYLEN(geldkarte_payment_log), id);
    geldkarte_print_log("Loads", card->loads, ARRAYLEN(card->loads), geldkarte_load_log, ARRAYLEN(geldkarte_load_log), id);
    return PM3_SUCCESS;
}

// Synthetic card, not from a real one
int geldkarte_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing GeldKarte decode");

    static const uint8_t id[24] = {
        0x67, 0x25, 0x12, 0x34, 0x01, 0x23, 0x45, 0x67, 0x89, 0x0D, 0x15, 0x12, 0x11, 0x10, 0x01,
        0x02, 0x80, 'E', 'U', 'R', 0x01, 0x00, 0x00, 0x00
    };
    static const uint8_t amounts[GELDKARTE_AMOUNTS_MIN] = {0x00, 0x12, 0x34, 0x02, 0x00, 0x00, 0x02, 0x00, 0x00};
    static const uint8_t issuer[GELDKARTE_ISSUER_MIN] = {0x00, 0x12, 0x34, 0x56, 0x78};
    static const uint8_t when[] = {0x20, 0x14, 0x07, 0x13, 0x21, 0x05};

    geldkarte_card_t card;
    memset(&card, 0, sizeof(card));
    bool ok = transit_check("empty not detected", is_valid_geldkarte_card(&card), 0);

    card.id.len = sizeof(id);
    memcpy(card.id.data, id, sizeof(id));
    card.amounts.len = sizeof(amounts);
    memcpy(card.amounts.data, amounts, sizeof(amounts));
    card.issuer.len = sizeof(issuer);
    memcpy(card.issuer.data, issuer, sizeof(issuer));

    // one payment per layout
    geldkarte_record_t *p = card.payments;
    p[0].len = 37;
    p[0].data[0] = 0xD1;
    p[0].data[6] = 0x02;
    p[0].data[7] = 0x50;
    memcpy(p[0].data + 29, when, sizeof(when));
    p[1].len = 36;
    p[1].data[0] = 0xC1;
    p[1].data[6] = 0x03;
    memcpy(p[1].data + 29, when + 1, sizeof(when) - 1);
    p[2].len = 34;
    p[2].data[0] = 0xF3;
    p[2].data[18] = 0x04;
    memcpy(p[2].data + 28, when, sizeof(when));
    // unused record
    p[3].len = 37;
    p[3].data[0] = 0x71;
    // no clock in the terminal, the merchant card number ends with D
    p[4].len = 37;
    p[4].data[0] = 0x51;
    p[4].data[6] = 0x05;
    p[4].data[17] = 0x1D;
    p[5].len = 37;
    p[5].data[0] = 0x51;
    p[5].data[12] = 0x1D;
    p[5].data[18] = 0x06;
    p[6].len = 37;
    p[6].data[0] = 0x51;
    p[6].data[6] = 0x07;

    geldkarte_record_t *l = &card.loads[0];
    l->len = 33;
    l->data[0] = 0x97;
    l->data[5] = 0x20;
    memcpy(l->data + 24, when, sizeof(when));
    l[1] = l[0];
    memset(l[1].data + 24, 0, sizeof(when));
    // record 1 of a card that was never loaded
    l[2].len = 33;
    l[2].data[0] = 0x13;
    l[2].data[3] = 0x01;

    char s[48];
    ok &= transit_check("detected", is_valid_geldkarte_card(&card), 1);
    geldkarte_amount_str(s, sizeof(s), amounts, id);
    ok &= transit_check_str("balance", s, "12.34 EUR");
    static const char *const amount[] = {"2.50 EUR", "3.00 EUR", "4.00 EUR"};
    for (size_t i = 0; i < ARRAYLEN(amount); i++) {
        const geldkarte_log_t *f = geldkarte_log_layout(&p[i], geldkarte_payment_log, ARRAYLEN(geldkarte_payment_log), geldkarte_first_year(id), s, sizeof(s));
        ok &= transit_check("payment layout", f == &geldkarte_payment_log[i], 1);
        ok &= transit_check_str("time", s, "2014-07-13 21:05");
        if (f != NULL) {
            geldkarte_amount_str(s, sizeof(s), p[i].data + f->amount, id);
            ok &= transit_check_str("amount", s, amount[i]);
        }
    }
    ok &= transit_check("empty time", geldkarte_time_str(s, sizeof(s), p[3].data + 29, 4, 1990), 0);
    // contactless layout, 2020-05-12 21:05 also reads as 2005-12-21 one byte later
    static const uint8_t when2020[] = {0x20, 0x20, 0x05, 0x12, 0x21, 0x05, 0x30};
    p[7].len = 37;
    p[7].data[0] = 0xD1;
    memcpy(p[7].data + 28, when2020, sizeof(when2020));
    const geldkarte_log_t *v = geldkarte_log_layout(&p[7], geldkarte_payment_log, ARRAYLEN(geldkarte_payment_log), geldkarte_first_year(id), s, sizeof(s));
    ok &= transit_check("ambiguous date layout", v == &geldkarte_payment_log[2], 1);
    ok &= transit_check_str("ambiguous date", s, "2020-05-12 21:05");
    memset(&p[7], 0, sizeof(p[7]));

    static const char *const no_clock[] = {"5.00 EUR", "6.00 EUR", "7.00 EUR"};
    for (size_t i = 0; i < ARRAYLEN(no_clock); i++) {
        v = geldkarte_log_layout(&p[4 + i], geldkarte_payment_log, ARRAYLEN(geldkarte_payment_log), geldkarte_first_year(id), s, sizeof(s));
        ok &= transit_check("no clock layout", v == &geldkarte_payment_log[(i == 1) ? 2 : 0], 1);
        ok &= transit_check_str("no clock", s, "n/a");
        if (v != NULL) {
            geldkarte_amount_str(s, sizeof(s), p[4 + i].data + v->amount, id);
            ok &= transit_check_str("no clock amount", s, no_clock[i]);
        }
    }
    v = geldkarte_log_layout(&l[1], geldkarte_load_log, ARRAYLEN(geldkarte_load_log), geldkarte_first_year(id), s, sizeof(s));
    ok &= transit_check("load without clock", v == &geldkarte_load_log[0], 1);
    ok &= transit_check_str("load without clock", s, "n/a");
    ok &= transit_check("unused payment", geldkarte_is_unused(&p[3]), 1);
    ok &= transit_check("never loaded", geldkarte_is_unused(&l[2]), 1);
    ok &= transit_check("used load", geldkarte_is_unused(&l[1]), 0);
    geldkarte_status_str(s, sizeof(s), 0x97);
    ok &= transit_check_str("load status", s, "loaded, secure messaging, limits changed");
    geldkarte_status_str(s, sizeof(s), 0xF1);
    ok &= transit_check_str("payment status", s, "refund");
    geldkarte_status_str(s, sizeof(s), 0x50);
    ok &= transit_check_str("payment status", s, "payment, not finished");
    geldkarte_status_str(s, sizeof(s), 0x35);
    ok &= transit_check_str("unload status", s, "unloaded, limits changed");
    ok &= transit_check("multiplier", geldkarte_multiplier(0x04), 100);
    static const uint8_t bad[] = {0x1A, 0x00, 0x00};
    geldkarte_amount_str(s, sizeof(s), bad, id);
    ok &= transit_check_str("not BCD", s, "raw 1A0000");
    ok &= transit_check("parse", geldkarte_parser_parse(&card), PM3_SUCCESS);

    card.id.data[GELDKARTE_ID_MIN] = 0x01;
    ok &= transit_check("wrong EF_ID", is_valid_geldkarte_card(&card), 0);
    card.id.len = GELDKARTE_ID_MIN;
    ok &= transit_check("22 byte EF_ID", is_valid_geldkarte_card(&card), 1);
    card.id.len = GELDKARTE_ID_MIN - 1;
    ok &= transit_check("short EF_ID", is_valid_geldkarte_card(&card), 0);
    return transit_selftest_result("GeldKarte", ok);
}
