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
// iCash 2.0 (Taiwan) parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------

#include "parseicash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemBeToUint4byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow

transit_id_t icash_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, ICASH_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_icash_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return icash_identify(&info) == TRANSIT_ID_MATCH;
}

// BCD digits, -1 on a non digit nibble
static int64_t icash_bcd(const uint8_t *b, size_t n) {
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        int d = transit_bcd(b[i]);
        if (d < 0) {
            return -1;
        }
        v = (v * 100) + d;
    }
    return v;
}

// spends per TransitICScanner, everything else adds value
static bool icash_is_debit(uint8_t code) {
    return code <= 0x15 || code == 0x48 || code == 0x49 || code == 0x51 || code == 0x54;
}

static bool icash_bus_code(const char *m) {
    static const char *const bus[] = {
        "ADB", "AIR", "ALS", "CAP", "CHB", "CLB", "CNB", "CPB", "CTB", "CYB", "DAN", "DDB", "EDA", "EIB", "ETT", "FHB",
        "FYB", "GDB", "GTC", "GYB", "HCB", "HHB", "HLB", "HTB", "JSB", "JYB", "KCB", "KHB", "KIN", "KLB", "KML", "KSB",
        "MLB", "MTC", "ORB", "NTB", "RYB", "SCB", "SDB", "SEB", "SEK", "SFB", "SHI", "SIB", "SLB", "SLS", "SNB", "STB",
        "T02", "TCB", "TPE", "TSB", "TYB", "UBG", "UBS", "YLB", "ZBC", "ZNB",
    };
    for (size_t i = 0; i < ARRAYLEN(bus); i++) {
        if (strcmp(m, bus[i]) == 0) {
            return true;
        }
    }
    // B01..B99
    return m[0] == 'B' && m[1] >= '0' && m[1] <= '9' && m[2] >= '0' && m[2] <= '9' && (m[1] != '0' || m[2] != '0');
}

// operator class from the 3 letter mapping id
static const char *icash_mapping_str(const char *m) {
    static const struct {
        const char *id;
        const char *name;
    } ops[] = {
        {"KRT", "Kaohsiung MRT"}, {"TRT", "Taipei Metro"}, {"TRA", "Taiwan Railway"}, {"TMC", "Taoyuan Metro"},
        {"TCT", "Taichung MRT"}, {"THR", "High Speed Rail"}, {"TTB", "Bike share"}, {"KPB", "Bike share"},
        {"KCS", "Ferry"}, {"TLR", "Light rail"}, {"KLR", "Light rail"}, {"I00", "Parking"}, {"I01", "Parking"},
    };
    for (size_t i = 0; i < ARRAYLEN(ops); i++) {
        if (strcmp(m, ops[i].id) == 0) {
            return ops[i].name;
        }
    }
    if (m[0] == 'P') {
        return "Parking";
    }
    if (icash_bus_code(m)) {
        return "Bus";
    }
    return "Purchase";
}

// printable ASCII up to the first NUL, trailing blanks dropped
static void icash_ascii(char *out, size_t outlen, const uint8_t *b, size_t n) {
    size_t j = 0;
    for (size_t i = 0; i < n && b[i] != 0x00 && j + 1 < outlen; i++) {
        out[j++] = (b[i] >= 0x20 && b[i] < 0x7F) ? (char)b[i] : '.';
    }
    while (j > 0 && out[j - 1] == ' ') {
        j--;
    }
    out[j] = '\0';
}

// date, mapping id, dealer, signed amount; false for an empty or undated record
static bool icash_record_str(char *out, size_t outlen, const uint8_t *r) {
    int64_t year = icash_bcd(r + 4, 2), mon = icash_bcd(r + 6, 1), day = icash_bcd(r + 7, 1);
    int64_t hour = icash_bcd(r + 8, 1), min = icash_bcd(r + 9, 1), sec = icash_bcd(r + 10, 1);
    if (year < 2000 || mon < 1 || mon > 12 || day < 1 || day > 31 || hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return false;
    }
    char mapping[4], dealer[12], money[24];
    icash_ascii(mapping, sizeof(mapping), r + 19, 3);
    icash_ascii(dealer, sizeof(dealer), r + 22, 11);
    int64_t amount = icash_bcd(r + 43, 4);
    if (amount < 0) {
        amount = 0;
    }
    uint8_t code = r[38];
    transit_money_str(money, sizeof(money), icash_is_debit(code) ? -amount : amount, 0, "TWD");
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u:%02u  %s %s%s%s, %s, code %02X, txn %u",
             (unsigned)year, (unsigned)mon, (unsigned)day, (unsigned)hour, (unsigned)min, (unsigned)sec,
             mapping, icash_mapping_str(mapping), dealer[0] ? ", " : "", dealer, money, code, MemBeToUint4byte(r));
    return true;
}

int icash_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_icash_card(dump) == false) {
        return PM3_EINVARG;
    }

    transit_print_header("iCash 2.0");
    const desfire_dump_app_t *app = transit_mfdes_app(dump, ICASH_AID);
    const uint8_t *num = transit_mfdes_file_data(dump, ICASH_AID, ICASH_FID_NUMBER, 8, NULL);
    if (num != NULL) {
        transit_print_kv("Card number", _YELLOW_("%s"), sprint_hex_inrow(num, 8));
    }

    const desfire_dump_file_t *v = transit_mfdes_file(app, ICASH_FID_BALANCE);
    if (v != NULL && v->read_ok) {
        char buf[24];
        transit_money_str(buf, sizeof(buf), (int32_t)v->value, 0, "TWD");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
    }

    if (num == NULL && (v == NULL || v->read_ok == false)) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
        return PM3_SUCCESS;
    }

    const desfire_dump_file_t *h = transit_mfdes_file(app, ICASH_FID_HISTORY);
    if (h == NULL || h->read_ok == false || h->data == NULL) {
        return PM3_SUCCESS;
    }

    // newest record last
    uint8_t n = 0;
    for (uint32_t k = h->datalen / ICASH_RECORD_LEN; k > 0; k--) {
        const uint8_t *r = h->data + ((k - 1) * ICASH_RECORD_LEN);
        char label[16], line[128];
        if (icash_record_str(line, sizeof(line), r) == false) {
            continue;
        }
        snprintf(label, sizeof(label), "Txn %u", ++n);
        transit_print_kv(label, "%s", line);
    }
    return PM3_SUCCESS;
}

static void icash_test_record(uint8_t *r, uint32_t txn, const uint8_t when[7], const char *mapping, const char *dealer, uint8_t code, uint32_t amount_bcd) {
    memset(r, 0, ICASH_RECORD_LEN);
    r[0] = txn >> 24;
    r[1] = txn >> 16;
    r[2] = txn >> 8;
    r[3] = txn;
    memcpy(r + 4, when, 7);
    memcpy(r + 19, mapping, 3);
    memcpy(r + 22, dealer, strlen(dealer));
    r[38] = code;
    r[43] = amount_bcd >> 24;
    r[44] = amount_bcd >> 16;
    r[45] = amount_bcd >> 8;
    r[46] = amount_bcd;
}

int icash_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing iCash 2.0 decode");

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    // TransitICScanner sample: card 7311235747421931, 500 top-up on THR, 20 fare on TRT, 980 left
    static uint8_t number[8] = { 0x73, 0x11, 0x23, 0x57, 0x47, 0x42, 0x19, 0x31 };
    static uint8_t hist[2 * ICASH_RECORD_LEN];
    static const uint8_t t1[7] = { 0x20, 0x25, 0x12, 0x23, 0x19, 0x21, 0x00 };
    static const uint8_t t2[7] = { 0x20, 0x26, 0x01, 0x03, 0x12, 0x58, 0x30 };
    icash_test_record(hist, 151, t1, "THR", "", 0x30, 0x00000500);
    icash_test_record(hist + ICASH_RECORD_LEN, 152, t2, "TRT", "TAIPEI ", 0x00, 0x00000020);

    desfire_dump_app_t *app = &dump->app[0];
    dump->appcount = 1;
    app->aid = ICASH_AID;
    app->filecount = 3;
    app->files[0] = (desfire_dump_file_t) { .num = ICASH_FID_NUMBER, .read_ok = true, .datalen = sizeof(number), .data = number };
    app->files[1] = (desfire_dump_file_t) { .num = ICASH_FID_BALANCE, .read_ok = true, .value = 980 };
    app->files[2] = (desfire_dump_file_t) { .num = ICASH_FID_HISTORY, .read_ok = true, .datalen = sizeof(hist), .data = hist };

    char buf[128];
    bool ok = transit_check("detected", is_valid_icash_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "iCash 2.0", TRANSIT_ID_MATCH);
    ok &= transit_check("fare record", icash_record_str(buf, sizeof(buf), hist + ICASH_RECORD_LEN), 1);
    ok &= transit_check_str("fare", buf, "2026-01-03 12:58:30  TRT Taipei Metro, TAIPEI, -20 TWD, code 00, txn 152");
    ok &= transit_check("top-up record", icash_record_str(buf, sizeof(buf), hist), 1);
    ok &= transit_check_str("top-up", buf, "2025-12-23 19:21:00  THR High Speed Rail, 500 TWD, code 30, txn 151");
    ok &= transit_check_str("bus number", icash_mapping_str("B07"), "Bus");
    ok &= transit_check_str("parking", icash_mapping_str("P1A"), "Parking");
    static const uint8_t blank[ICASH_RECORD_LEN] = { 0 };
    ok &= transit_check("empty record", icash_record_str(buf, sizeof(buf), blank), 0);
    if (ok) {
        ok &= (icash_parser_parse(dump) == PM3_SUCCESS);
    }
    app->aid = 0x118716;
    ok &= transit_check("reversed AID rejected", is_valid_icash_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "iCash 2.0", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("iCash 2.0", ok);
}
