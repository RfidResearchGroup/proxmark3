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
// China CPU card parsers: T-Union, City Union, Beijing, Wuhan Tong, Shenzhen Tong
//
// Layout from Metrodroid (GPLv3), transit/china. Transaction types from the
// PBOC e-purse log (JR/T 0025). Shenzhen metro names from
// resources/stations/shenzhen.json, Metrodroid data/szt.
//-----------------------------------------------------------------------------

#include "parsechina.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemBeToUint2byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

#define CHINA_TYPE_EP_LOAD      0x02
#define CHINA_SZT_BUS           3
#define CHINA_SZT_METRO         6
#define CHINA_SHANGHAI          0x2000

static const uint8_t china_aid_tunion[] = {0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05};
static const uint8_t china_aid_cityunion[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x86, 0x98, 0x07, 0x01};

// card number issuer codes, from TransitICScanner cnTunion
#define TUNION_ISSUERS          "parsers/tunion_issuers"

static bool china_name_is(const transit_china_card_t *card, const void *name, size_t len) {
    return card != NULL && card->name_len == len && memcmp(card->name, name, len) == 0;
}

static bool china_has(const transit_china_file_t *f, size_t off, size_t n) {
    return f->len >= off + n;
}

static uint32_t china_be32(const transit_china_file_t *f, size_t off) {
    return (uint32_t)transit_bits_be(f->data + off, 4, 0, 32);
}

static uint32_t china_le32(const transit_china_file_t *f, size_t off) {
    return (uint32_t)transit_bits_le(f->data + off, 4, 0, 32);
}

// hex BCD YYYYMMDD, 0 = not set
static void china_date_str(char *out, size_t outlen, uint32_t v) {
    if (v == 0) {
        snprintf(out, outlen, "%s", TRANSIT_NA);
        return;
    }
    snprintf(out, outlen, "%04X-%02X-%02X", (unsigned)(v >> 16), (unsigned)((v >> 8) & 0xFF), (unsigned)(v & 0xFF));
}

// balance word 0, upper bit is not part of the value
static bool china_balance(const transit_china_card_t *card, int64_t *out) {
    if (card->has_balance[0] == false) {
        return false;
    }
    *out = transit_sign_extend(transit_bits_be(card->balance[0], 4, 1, 31), 31);
    return true;
}

static const char *china_type_str(uint8_t type) {
    switch (type) {
        case 0x01:
            return "ED load";
        case 0x02:
            return "EP load";
        case 0x03:
            return "unload";
        case 0x04:
            return "ED withdrawal";
        case 0x05:
            return "ED purchase";
        case 0x06:
            return "EP purchase";
        case 0x07:
            return "overdraft update";
        case 0x08:
            return "credit purchase";
        case 0x09:
            return "composite purchase";
        default:
            return NULL;
    }
}

static bool china_trip_valid(const uint8_t *r) {
    return transit_is_zero(r + 5, 4) == false || transit_is_zero(r + 16, 7) == false;
}

static void china_trip_str(char *out, size_t outlen, const uint8_t *r, bool szt) {
    char amount[24], type[24];
    uint32_t cost = (uint32_t)transit_bits_be(r + 5, 4, 0, 32);
    uint64_t station = transit_bits_be(r + 10, 6, 0, 48);
    uint32_t transport = (uint32_t)(station >> 28);
    const char *name = china_type_str(r[9]);

    transit_money_str(amount, sizeof(amount), (int32_t)cost, 2, "CNY");
    if (name != NULL) {
        snprintf(type, sizeof(type), "%s", name);
    } else {
        snprintf(type, sizeof(type), "type 0x%02X", r[9]);
    }

    int n = snprintf(out, outlen, "%02X%02X-%02X-%02X %02X:%02X:%02X  #%u, %s, %s, ",
                     r[16], r[17], r[18], r[19], r[20], r[21], r[22],
                     (unsigned)transit_bits_be(r, 2, 0, 16), type, amount);
    if (n < 0 || (size_t)n >= outlen) {
        return;
    }

    if (szt && r[9] != CHINA_TYPE_EP_LOAD && transport == CHINA_SZT_METRO) {
        // Metrodroid key: low 32 bits without the gate byte
        char sid[12];
        snprintf(sid, sizeof(sid), "%08X", (uint32_t)(station & 0xFFFFFF00));
        const char *st = transit_station_field("shenzhen", sid, "name");
        if (st != NULL) {
            snprintf(out + n, outlen - n, "metro %s ( %06X ) gate %02X",
                     st, (unsigned)((station >> 8) & 0xFFFFFF), (unsigned)(station & 0xFF));
        } else {
            snprintf(out + n, outlen - n, "metro station %06X gate %02X",
                     (unsigned)((station >> 8) & 0xFFFFFF), (unsigned)(station & 0xFF));
        }
    } else if (szt && r[9] != CHINA_TYPE_EP_LOAD && transport == CHINA_SZT_BUS) {
        snprintf(out + n, outlen - n, "bus %X", (unsigned)(station & 0xFFFFFFFF));
    } else {
        snprintf(out + n, outlen - n, "terminal %012llX", (unsigned long long)station);
    }
}

static void china_print_name(const transit_china_card_t *card) {
    bool ascii = card->name_len > 0;
    for (uint8_t i = 0; i < card->name_len; i++) {
        if (card->name[i] < 0x20 || card->name[i] > 0x7E) {
            ascii = false;
        }
    }

    if (ascii) {
        transit_print_kv("Application", "%.*s", card->name_len, (const char *)card->name);
    } else {
        transit_print_kv("Application", "%s", sprint_hex_inrow(card->name, card->name_len));
    }
}

static void china_print_validity(const transit_china_file_t *f, size_t start_off, size_t end_off) {
    char buf[24];
    if (china_has(f, start_off, 4)) {
        china_date_str(buf, sizeof(buf), china_be32(f, start_off));
        transit_print_kv("Valid from", "%s", buf);
    } else {
        transit_print_kv("Valid from", TRANSIT_NA);
    }

    if (china_has(f, end_off, 4)) {
        china_date_str(buf, sizeof(buf), china_be32(f, end_off));
        transit_print_kv("Valid to", "%s", buf);
    } else {
        transit_print_kv("Valid to", TRANSIT_NA);
    }
}

static void china_print_balance(bool has, int64_t minor) {
    if (has == false) {
        transit_print_kv("Balance", TRANSIT_NA);
        return;
    }
    char buf[24];
    transit_money_str(buf, sizeof(buf), minor, 2, "CNY");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
}

static void china_print_trips(const transit_china_card_t *card, bool szt) {
    bool section = false;
    unsigned n = 0;
    for (uint8_t i = 0; i < card->log_count && i < TRANSIT_CHINA_LOG_MAX; i++) {
        if (china_trip_valid(card->log[i]) == false) {
            continue;
        }

        if (section == false) {
            transit_print_section("History");
            section = true;
        }

        char label[16], buf[128];
        snprintf(label, sizeof(label), "Txn %u", ++n);
        china_trip_str(buf, sizeof(buf), card->log[i], szt);
        transit_print_kv(label, "%s", buf);
    }
}

//-----------------------------------------------------------------------------
// T-Union, nationwide transport card
//-----------------------------------------------------------------------------

static bool tunion_serial_str(const transit_china_card_t *card, char *out, size_t outlen) {
    if (china_has(&card->file15, 10, 10) == false) {
        return false;
    }
    // hex of bytes 10..19 without its first digit
    snprintf(out, outlen, "%s", sprint_hex_inrow(card->file15.data + 10, 10) + 1);
    return true;
}

// card number digits 4..8, after the fixed 0310 prefix
static bool tunion_issuer_id(const transit_china_card_t *card, char *out, size_t outlen) {
    if (china_has(&card->file15, 10, 5) == false) {
        return false;
    }
    snprintf(out, outlen, "%.5s", sprint_hex_inrow(card->file15.data + 10, 5) + 4);
    return true;
}

static void tunion_print_issuer(const transit_china_card_t *card) {
    char id[8];
    if (tunion_issuer_id(card, id, sizeof(id)) == false) {
        return;
    }
    const char *name = transit_table_field(TUNION_ISSUERS, id, "name");
    const char *local = transit_table_field(TUNION_ISSUERS, id, "local_name");
    if (name == NULL || local == NULL) {
        transit_print_kv("Issuer", TRANSIT_NA " ( %s )", id);
        return;
    }
    transit_print_kv("Issuer", "%s, %s ( %s )", local, name, id);
}

static bool tunion_balance(const transit_china_card_t *card, int64_t *out) {
    if (card->has_balance[0] == false) {
        return false;
    }
    int64_t bal = (int64_t)transit_bits_be(card->balance[0], 4, 1, 31);
    if (bal == 0 && card->has_balance[1]) {
        bal = -(int64_t)transit_bits_be(card->balance[1], 4, 1, 31);
    }
    *out = bal;
    return true;
}

// EF 17: country 0..3, province 4..5, city 6..7, union card type 8..9, card type 10, all hex
static void tunion_print_region(const transit_china_file_t *f) {
    if (china_has(f, 0, 8)) {
        transit_print_kv("Region", "country %s, province %04X, city %04X", sprint_hex_inrow(f->data, 4),
                         MemBeToUint2byte(f->data + 4), MemBeToUint2byte(f->data + 6));
    }
    if (china_has(f, 8, 3)) {
        transit_print_kv("Card type", "%02X ( union type %04X )", f->data[10], MemBeToUint2byte(f->data + 8));
    }
}

// SFI 1E: type 0, id 1..2, amount 17..20, signed balance 21..24, BCD time 25..31
static bool tunion_trip_valid(const uint8_t *r) {
    bool ff = true;
    for (size_t i = 0; i < TRANSIT_CHINA_TRIP_REC_LEN && ff; i++) {
        ff = (r[i] == 0xFF);
    }
    return ff == false && transit_is_zero(r, TRANSIT_CHINA_TRIP_REC_LEN) == false;
}

// type 03 is a station record without amount, 04 / 06 are fares
static void tunion_trip_str(char *out, size_t outlen, const uint8_t *r) {
    char what[48], balance[24];
    uint32_t cost = (uint32_t)transit_bits_be(r + 17, 4, 0, 32);
    int32_t bal = (int32_t)transit_bits_be(r + 21, 4, 0, 32);
    if (r[0] == 0x03) {
        snprintf(what, sizeof(what), "station");
    } else {
        char amount[24];
        bool fare = (r[0] == 0x04 || r[0] == 0x06);
        transit_money_str(amount, sizeof(amount), fare ? -(int64_t)cost : (int64_t)cost, 2, "CNY");
        if (fare) {
            snprintf(what, sizeof(what), "fare, %s", amount);
        } else {
            snprintf(what, sizeof(what), "type 0x%02X, %s", r[0], amount);
        }
    }
    transit_money_str(balance, sizeof(balance), bal, 2, "CNY");
    snprintf(out, outlen, "%02X%02X-%02X-%02X %02X:%02X:%02X  #%u, %s, balance %s",
             r[25], r[26], r[27], r[28], r[29], r[30], r[31], MemBeToUint2byte(r + 1), what, balance);
}

static void tunion_print_trips(const transit_china_card_t *card) {
    bool section = false;
    unsigned n = 0;
    for (uint8_t i = 0; i < card->trip_count && i < TRANSIT_CHINA_TRIP_MAX; i++) {
        if (tunion_trip_valid(card->trip[i]) == false) {
            continue;
        }

        if (section == false) {
            transit_print_section("Trips");
            section = true;
        }

        char label[16], buf[128];
        snprintf(label, sizeof(label), "Trip %u", ++n);
        tunion_trip_str(buf, sizeof(buf), card->trip[i]);
        transit_print_kv(label, "%s", buf);
    }
}

bool is_valid_tunion_card(const transit_china_card_t *card) {
    return china_name_is(card, china_aid_tunion, sizeof(china_aid_tunion));
}

int tunion_parser_parse(const transit_china_card_t *card) {
    if (is_valid_tunion_card(card) == false) {
        return PM3_EINVARG;
    }

    char buf[32];
    int64_t bal = 0;
    transit_print_header("China T-Union");
    china_print_name(card);
    transit_print_kv("Card number", _YELLOW_("%s"), tunion_serial_str(card, buf, sizeof(buf)) ? buf : TRANSIT_NA);
    tunion_print_issuer(card);
    bool has = tunion_balance(card, &bal);
    china_print_balance(has, bal);
    china_print_validity(&card->file15, 20, 24);
    tunion_print_region(&card->file17);
    china_print_trips(card, false);
    tunion_print_trips(card);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// City Union, Shanghai and other cities
//-----------------------------------------------------------------------------

static bool cityunion_city(const transit_china_card_t *card, uint16_t *city) {
    if (china_has(&card->file15, 2, 2) == false) {
        return false;
    }
    *city = (uint16_t)transit_bits_be(card->file15.data + 2, 2, 0, 16);
    return true;
}

static bool cityunion_serial(const transit_china_card_t *card, uint32_t *serial) {
    uint16_t city = 0;
    if (cityunion_city(card, &city) == false || china_has(&card->file15, 16, 4) == false) {
        return false;
    }
    *serial = (city == CHINA_SHANGHAI) ? china_be32(&card->file15, 16) : china_le32(&card->file15, 16);
    return true;
}

bool is_valid_cityunion_card(const transit_china_card_t *card) {
    return china_name_is(card, china_aid_cityunion, sizeof(china_aid_cityunion));
}

int cityunion_parser_parse(const transit_china_card_t *card) {
    if (is_valid_cityunion_card(card) == false) {
        return PM3_EINVARG;
    }

    uint16_t city = 0;
    uint32_t serial = 0;
    int64_t bal = 0;
    bool has_city = cityunion_city(card, &city);
    transit_print_header((has_city && city == CHINA_SHANGHAI) ? "Shanghai Public Transportation Card" : "City Union");
    china_print_name(card);
    if (cityunion_serial(card, &serial)) {
        transit_print_kv("Card number", _YELLOW_("%u"), serial);
    } else {
        transit_print_kv("Card number", TRANSIT_NA);
    }

    if (has_city) {
        transit_print_kv("City", "0x%04X%s", city, (city == CHINA_SHANGHAI) ? " ( Shanghai )" : "");
    } else {
        transit_print_kv("City", TRANSIT_NA);
    }
    bool has = china_balance(card, &bal);
    china_print_balance(has, bal);
    china_print_validity(&card->file15, 20, 24);
    china_print_trips(card, false);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Beijing Yikatong
//-----------------------------------------------------------------------------

bool is_valid_beijing_card(const transit_china_card_t *card) {
    return china_name_is(card, "OC", 2) || china_name_is(card, "PBOC", 4);
}

int beijing_parser_parse(const transit_china_card_t *card) {
    if (is_valid_beijing_card(card) == false) {
        return PM3_EINVARG;
    }

    int64_t bal = 0;
    transit_print_header("Beijing Yikatong");
    china_print_name(card);
    if (china_has(&card->file04, 0, 8)) {
        transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(card->file04.data, 8));
    } else {
        transit_print_kv("Card number", TRANSIT_NA);
    }
    bool has = china_balance(card, &bal);
    china_print_balance(has, bal);
    china_print_validity(&card->file04, 0x18, 0x1C);
    china_print_trips(card, false);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Wuhan Tong
//-----------------------------------------------------------------------------

bool is_valid_wuhantong_card(const transit_china_card_t *card) {
    return china_name_is(card, "AP1.WHCTC", 9);
}

int wuhantong_parser_parse(const transit_china_card_t *card) {
    if (is_valid_wuhantong_card(card) == false) {
        return PM3_EINVARG;
    }

    int64_t bal = 0;
    transit_print_header("Wuhan Tong");
    china_print_name(card);
    if (china_has(&card->file0a, 0, 5)) {
        transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(card->file0a.data, 5));
    } else {
        transit_print_kv("Card number", TRANSIT_NA);
    }
    bool has = china_balance(card, &bal);
    china_print_balance(has, bal);
    // end date comes first in this file
    china_print_validity(&card->file05, 20, 16);
    china_print_trips(card, false);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Shenzhen Tong, CPU card application
//-----------------------------------------------------------------------------

static bool szt_serial_str(const transit_china_card_t *card, char *out, size_t outlen) {
    if (china_has(&card->file15, 16, 4) == false) {
        return false;
    }
    uint32_t sn = china_le32(&card->file15, 16);
    unsigned sum = 0;
    for (uint32_t v = sn; v > 0; v /= 10) {
        sum += v % 10;
    }
    // digit sum including the check digit is a multiple of 10
    snprintf(out, outlen, "%u(%u)", sn, (10 - sum % 10) % 10);
    return true;
}

bool is_valid_szt_cpu_card(const transit_china_card_t *card) {
    return china_name_is(card, "PAY.SZT", 7);
}

int szt_cpu_parser_parse(const transit_china_card_t *card) {
    if (is_valid_szt_cpu_card(card) == false) {
        return PM3_EINVARG;
    }

    char buf[32];
    int64_t bal = 0;
    transit_print_header("Shenzhen Tong");
    china_print_name(card);
    transit_print_kv("Card number", _YELLOW_("%s"), szt_serial_str(card, buf, sizeof(buf)) ? buf : TRANSIT_NA);
    bool has = china_balance(card, &bal);
    china_print_balance(has, bal);
    china_print_validity(&card->file15, 20, 24);
    china_print_trips(card, true);
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Selftests
//-----------------------------------------------------------------------------

static void china_test_card(transit_china_card_t *card, const void *name, size_t name_len) {
    memset(card, 0, sizeof(*card));
    memcpy(card->name, name, name_len);
    card->name_len = (uint8_t)name_len;
    card->has_balance[0] = true;
    // top bit set, must be ignored
    transit_set_bits_be(card->balance[0], 4, 0, 32, 0x80000000U | 1234);
}

static void china_test_trip(uint8_t *r, uint16_t seq, uint32_t cost, uint8_t type, uint64_t station) {
    static const uint8_t when[] = {0x20, 0x19, 0x03, 0x14, 0x08, 0x30, 0x59};
    memset(r, 0, TRANSIT_CHINA_LOG_REC_LEN);
    transit_set_bits_be(r, 2, 0, 16, seq);
    transit_set_bits_be(r + 5, 4, 0, 32, cost);
    r[9] = type;
    transit_set_bits_be(r + 10, 2, 0, 16, (uint32_t)(station >> 32));
    transit_set_bits_be(r + 12, 4, 0, 32, (uint32_t)station);
    memcpy(r + 16, when, sizeof(when));
}

static bool china_check_balance(const transit_china_card_t *card, int64_t want) {
    int64_t bal = 0;
    bool has = china_balance(card, &bal);
    return transit_check("balance", has ? (uint64_t)bal : UINT64_MAX, (uint64_t)want);
}

static bool china_check_date(const char *what, const transit_china_file_t *f, size_t off, const char *want) {
    char buf[24];
    china_date_str(buf, sizeof(buf), china_has(f, off, 4) ? china_be32(f, off) : 0);
    return transit_check_str(what, buf, want);
}

int tunion_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing China T-Union decode");

    transit_china_card_t card;
    china_test_card(&card, china_aid_tunion, sizeof(china_aid_tunion));
    // Shanghai issuer 47700
    static const uint8_t sn[] = {0x03, 0x10, 0x47, 0x70, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01};
    card.file15.len = 30;
    memcpy(card.file15.data + 10, sn, sizeof(sn));
    transit_set_bits_be(card.file15.data + 20, 4, 0, 32, 0x20190301);
    transit_set_bits_be(card.file15.data + 24, 4, 0, 32, 0x20290301);
    card.has_balance[1] = true;
    transit_set_bits_be(card.balance[1], 4, 0, 32, 150);
    card.log_count = 2;
    china_test_trip(card.log[0], 7, 200, 0x09, 0x123456789ABCULL);

    char buf[128];
    int64_t bal = 0;
    bool ok = transit_china_check_identify("identify", &card, "China T-Union", TRANSIT_ID_MATCH);
    ok &= transit_check_str("serial", tunion_serial_str(&card, buf, sizeof(buf)) ? buf : "", "3104770012345678901");
    ok &= transit_check_str("issuer id", tunion_issuer_id(&card, buf, sizeof(buf)) ? buf : "", "47700");
    ok &= transit_check_str("issuer", transit_table_field(TUNION_ISSUERS, buf, "local_name"), "\xE4\xB8\x8A\xE6\xB5\xB7\xE5\x85\xAC\xE5\x85\xB1\xE4\xBA\xA4\xE9\x80\x9A\xE5\x8D\xA1");
    ok &= transit_check_str("issuer place", transit_table_field(TUNION_ISSUERS, "48500", "name"), "Hong Kong");
    ok &= transit_check("balance", tunion_balance(&card, &bal) ? (uint64_t)bal : UINT64_MAX, 1234);
    ok &= china_check_date("valid from", &card.file15, 20, "2019-03-01");
    ok &= china_check_date("valid to", &card.file15, 24, "2029-03-01");
    china_trip_str(buf, sizeof(buf), card.log[0], false);
    ok &= transit_check_str("trip", buf, "2019-03-14 08:30:59  #7, composite purchase, 2.00 CNY, terminal 123456789ABC");
    ok &= transit_check("empty trip skipped", china_trip_valid(card.log[1]), 0);

    // EF 17 Shanghai, SFI 1E fare 3.00 leaving 9.34, unused record FF
    static const uint8_t ef17[] = {0x00, 0x00, 0x01, 0x56, 0x31, 0x00, 0x31, 0x00, 0x00, 0x01, 0x02};
    card.file17.len = sizeof(ef17);
    memcpy(card.file17.data, ef17, sizeof(ef17));
    static const uint8_t when[] = {0x20, 0x25, 0x11, 0x02, 0x18, 0x05, 0x09};
    card.trip_count = 2;
    card.trip[0][0] = 0x06;
    transit_set_bits_be(card.trip[0] + 1, 2, 0, 16, 42);
    transit_set_bits_be(card.trip[0] + 17, 4, 0, 32, 300);
    transit_set_bits_be(card.trip[0] + 21, 4, 0, 32, 934);
    memcpy(card.trip[0] + 25, when, sizeof(when));
    memset(card.trip[1], 0xFF, TRANSIT_CHINA_TRIP_REC_LEN);
    tunion_trip_str(buf, sizeof(buf), card.trip[0]);
    ok &= transit_check_str("SFI 1E trip", buf, "2025-11-02 18:05:09  #42, fare, -3.00 CNY, balance 9.34 CNY");
    ok &= transit_check("FF trip skipped", tunion_trip_valid(card.trip[1]), 0);
    // negative balance is signed
    transit_set_bits_be(card.trip[0] + 21, 4, 0, 32, 0xFFFFFF38U);
    card.trip[0][0] = 0x03;
    tunion_trip_str(buf, sizeof(buf), card.trip[0]);
    ok &= transit_check_str("station trip", buf, "2025-11-02 18:05:09  #42, station, balance -2.00 CNY");
    if (ok) {
        ok &= (tunion_parser_parse(&card) == PM3_SUCCESS);
    }

    // zero balance falls back to the negative purse
    transit_set_bits_be(card.balance[0], 4, 0, 32, 0x80000000U);
    ok &= transit_check("negative balance", tunion_balance(&card, &bal) ? (uint64_t)bal : UINT64_MAX, (uint64_t)(int64_t) -150);

    card.name_len--;
    ok &= transit_china_check_identify("not identified", &card, "China T-Union", TRANSIT_ID_NONE);
    return transit_selftest_result("China T-Union", ok);
}

int cityunion_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing City Union decode");

    transit_china_card_t card;
    china_test_card(&card, china_aid_cityunion, sizeof(china_aid_cityunion));
    card.file15.len = 28;
    transit_set_bits_be(card.file15.data + 2, 2, 0, 16, CHINA_SHANGHAI);
    transit_set_bits_be(card.file15.data + 16, 4, 0, 32, 12345678);
    transit_set_bits_be(card.file15.data + 24, 4, 0, 32, 0x20301231);

    uint32_t serial = 0;
    bool ok = transit_china_check_identify("identify", &card, "City Union", TRANSIT_ID_MATCH);
    ok &= transit_check("serial shanghai", cityunion_serial(&card, &serial) ? serial : 0, 12345678);
    ok &= china_check_balance(&card, 1234);
    ok &= china_check_date("valid from unset", &card.file15, 20, TRANSIT_NA);
    ok &= china_check_date("valid to", &card.file15, 24, "2030-12-31");

    // other cities store the serial little endian
    transit_set_bits_be(card.file15.data + 2, 2, 0, 16, 0x1000);
    ok &= transit_check("serial other", cityunion_serial(&card, &serial) ? serial : 0, 0x4E61BC00);

    // negative balance
    transit_set_bits_be(card.balance[0], 4, 0, 32, 0x7FFFFFFFU);
    ok &= china_check_balance(&card, -1);
    return transit_selftest_result("City Union", ok);
}

int beijing_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Beijing Yikatong decode");

    transit_china_card_t card;
    china_test_card(&card, "PBOC", 4);
    static const uint8_t sn[] = {0x10, 0x00, 0x51, 0x00, 0x12, 0x34, 0x56, 0x78};
    card.file04.len = 32;
    memcpy(card.file04.data, sn, sizeof(sn));
    transit_set_bits_be(card.file04.data + 0x18, 4, 0, 32, 0x20120615);
    transit_set_bits_be(card.file04.data + 0x1C, 4, 0, 32, 0x20220615);

    bool ok = transit_china_check_identify("identify", &card, "Beijing Yikatong", TRANSIT_ID_MATCH);
    ok &= transit_check_str("serial", sprint_hex_inrow(card.file04.data, 8), "1000510012345678");
    ok &= china_check_balance(&card, 1234);
    ok &= china_check_date("valid from", &card.file04, 0x18, "2012-06-15");
    ok &= china_check_date("valid to", &card.file04, 0x1C, "2022-06-15");

    china_test_card(&card, "OC", 2);
    ok &= transit_china_check_identify("identify OC", &card, "Beijing Yikatong", TRANSIT_ID_MATCH);
    ok &= transit_china_check_identify("not T-Union", &card, "China T-Union", TRANSIT_ID_NONE);
    return transit_selftest_result("Beijing Yikatong", ok);
}

int wuhantong_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Wuhan Tong decode");

    transit_china_card_t card;
    china_test_card(&card, "AP1.WHCTC", 9);
    card.file05.len = 24;
    transit_set_bits_be(card.file05.data + 16, 4, 0, 32, 0x20250101);
    transit_set_bits_be(card.file05.data + 20, 4, 0, 32, 0x20150101);
    card.file0a.len = 5;
    static const uint8_t sn[] = {0x27, 0x10, 0x01, 0x23, 0x45};
    memcpy(card.file0a.data, sn, sizeof(sn));
    card.log_count = 1;
    china_test_trip(card.log[0], 3, 5000, 0x02, 0x000010000001ULL);

    char buf[128];
    bool ok = transit_china_check_identify("identify", &card, "Wuhan Tong", TRANSIT_ID_MATCH);
    ok &= transit_check_str("serial", sprint_hex_inrow(card.file0a.data, 5), "2710012345");
    ok &= china_check_balance(&card, 1234);
    ok &= china_check_date("valid from", &card.file05, 20, "2015-01-01");
    ok &= china_check_date("valid to", &card.file05, 16, "2025-01-01");
    china_trip_str(buf, sizeof(buf), card.log[0], false);
    ok &= transit_check_str("top-up", buf, "2019-03-14 08:30:59  #3, EP load, 50.00 CNY, terminal 000010000001");
    return transit_selftest_result("Wuhan Tong", ok);
}

int szt_cpu_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Shenzhen Tong decode");

    transit_china_card_t card;
    china_test_card(&card, "PAY.SZT", 7);
    card.file15.len = 28;
    // 295018271 little endian, digit sum 35
    transit_set_bits_le(card.file15.data + 16, 4, 0, 32, 295018271);
    transit_set_bits_be(card.file15.data + 20, 4, 0, 32, 0x20180101);
    transit_set_bits_be(card.file15.data + 24, 4, 0, 32, 0x20280101);
    card.log_count = 3;
    china_test_trip(card.log[0], 11, 400, 0x09, 0x0000612345FEULL);
    china_test_trip(card.log[1], 12, 200, 0x06, 0x000030004567ULL);
    china_test_trip(card.log[2], 13, 300, 0x06, 0x00006800110AULL);

    char buf[128];
    bool ok = transit_china_check_identify("identify", &card, "Shenzhen Tong", TRANSIT_ID_MATCH);
    ok &= transit_check_str("serial", szt_serial_str(&card, buf, sizeof(buf)) ? buf : "", "295018271(5)");
    ok &= china_check_balance(&card, 1234);
    ok &= china_check_date("valid to", &card.file15, 24, "2028-01-01");
    china_trip_str(buf, sizeof(buf), card.log[0], true);
    ok &= transit_check_str("metro", buf, "2019-03-14 08:30:59  #11, composite purchase, 4.00 CNY, metro station 612345 gate FE");
    china_trip_str(buf, sizeof(buf), card.log[1], true);
    ok &= transit_check_str("bus", buf, "2019-03-14 08:30:59  #12, EP purchase, 2.00 CNY, bus 30004567");
    china_trip_str(buf, sizeof(buf), card.log[2], true);
    ok &= transit_check_str("metro name", buf, "2019-03-14 08:30:59  #13, EP purchase, 3.00 CNY, metro Luohu ( 680011 ) gate 0A");
    return transit_selftest_result("Shenzhen Tong", ok);
}
