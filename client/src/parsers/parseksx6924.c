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
// KS X 6924 trip log parser: T-money (Seoul), Snapper (Wellington) and Cashbee
//
// Layout from Metrodroid (GPLv3) transit/tmoney and transit/snapper.
// Cashbee layout worked out from one card.
//-----------------------------------------------------------------------------

#include "parseksx6924.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemBeToUint4byte
#include "ksx6924/ksx6924core.h"  // KSX6924ParseConfigFCI
#include "parsetransit.h"
#include "ui.h"                 // PrintAndLogEx

#define KSX6924_TYPE_TOPUP          2
#define KSX6924_TMONEY_REC_LEN      33  // up to the end of the time field
#define KSX6924_SNAPPER_BAL_LEN     46
#define KSX6924_SNAPPER_TRIP_LEN    52
#define KSX6924_CASHBEE_BAL_LEN     26
#define KSX6924_CASHBEE_TRIP_LEN    52

// BCD yyyymmddhhmmss, local time; false when unset (all FF) or not BCD
static bool ksx6924_time_str(char *out, size_t outlen, const uint8_t *t) {
    int v[7];
    for (uint8_t i = 0; i < 7; i++) {
        v[i] = transit_bcd(t[i]);
        if (v[i] < 0) {
            snprintf(out, outlen, "%s", TRANSIT_NA);
            return false;
        }
    }
    snprintf(out, outlen, "%02d%02d-%02d-%02d %02d:%02d:%02d", v[0], v[1], v[2], v[3], v[4], v[5], v[6]);
    return true;
}

// 33 bits from the top: year - 2000 (7), month (4), day (5), hour (5), minute (6), second (6)
static bool ksx6924_packed_time_str(char *out, size_t outlen, const uint8_t *t) {
    uint64_t v = bytes_to_num(t, 5) >> 7;
    uint8_t sec = v & 0x3F, min = (v >> 6) & 0x3F, hour = (v >> 12) & 0x1F;
    uint8_t day = (v >> 17) & 0x1F, month = (v >> 22) & 0x0F, year = (v >> 26) & 0x7F;

    if (month < 1 || month > 12 || day < 1 || hour > 23 || min > 59 || sec > 59) {
        snprintf(out, outlen, "%s", TRANSIT_NA);
        return false;
    }
    snprintf(out, outlen, "20%02u-%02u-%02u %02u:%02u:%02u", year, month, day, hour, min, sec);
    return true;
}

// type 2 is a top up, its amount is credited
static int64_t ksx6924_amount(const uint8_t *bal) {
    int64_t cost = (int64_t)MemBeToUint4byte(bal + 10);
    return (bal[0] == KSX6924_TYPE_TOPUP) ? -cost : cost;
}

static bool ksx6924_tmoney_used(const uint8_t *r) {
    char when[32];
    return MemBeToUint4byte(r + 10) != 0 || ksx6924_time_str(when, sizeof(when), r + 26);
}

bool ksx6924_is_snapper(const ksx6924_records_t *balances) {
    if (balances == NULL || balances->count == 0) {
        return false;
    }

    for (uint8_t i = 0; i < balances->count; i++) {
        if (balances->len[i] != KSX6924_SNAPPER_BAL_LEN) {
            return false;
        }
        for (uint8_t j = 26; j < KSX6924_SNAPPER_BAL_LEN; j++) {
            if (balances->data[i][j] != 0xFF) {
                return false;
            }
        }
    }
    return true;
}

bool ksx6924_is_cashbee(const ksx6924_records_t *balances) {
    if (balances == NULL || balances->count == 0) {
        return false;
    }

    for (uint8_t i = 0; i < balances->count; i++) {
        if (balances->len[i] != KSX6924_CASHBEE_BAL_LEN) {
            return false;
        }
    }
    return true;
}

static void ksx6924_print_tmoney(const ksx6924_records_t *balances) {
    transit_print_header("T-money");
    transit_print_section("History");
    uint8_t n = 0;
    for (uint8_t i = 0; i < balances->count; i++) {
        const uint8_t *r = balances->data[i];
        if (balances->len[i] < KSX6924_TMONEY_REC_LEN || ksx6924_tmoney_used(r) == false) {
            continue;
        }
        char label[16], when[32], amount[24], bal[24];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)++n);
        ksx6924_time_str(when, sizeof(when), r + 26);
        transit_money_str(amount, sizeof(amount), ksx6924_amount(r), 0, "KRW");
        transit_money_str(bal, sizeof(bal), (int64_t)MemBeToUint4byte(r + 2), 0, "KRW");
        transit_print_kv(label, _YELLOW_("%s") "  type %u%s, %s, balance %s, txn %u", when, r[0],
                         (r[0] == KSX6924_TYPE_TOPUP) ? " ( top up )" : "", amount, bal, MemBeToUint4byte(r + 6));
    }
    if (n == 0) {
        transit_print_kv("Trips", "none");
    }
}

// trip record (SFI 3) pairs with the balance record (SFI 4) of the same index
static void ksx6924_print_snapper(const ksx6924_records_t *trips, const ksx6924_records_t *balances) {
    transit_print_header("Snapper");
    transit_print_section("History");
    uint8_t n = 0;
    uint8_t count = (trips != NULL) ? MIN(trips->count, balances->count) : 0;
    for (uint8_t i = 0; i < count; i++) {
        const uint8_t *t = trips->data[i];
        const uint8_t *b = balances->data[i];
        if (trips->len[i] < KSX6924_SNAPPER_TRIP_LEN) {
            continue;
        }
        char label[16], when[32], amount[24], bal[24];
        snprintf(label, sizeof(label), "Trip %u", (unsigned)++n);
        ksx6924_time_str(when, sizeof(when), t + 13);
        transit_money_str(amount, sizeof(amount), ksx6924_amount(b), 2, "NZD");
        transit_money_str(bal, sizeof(bal), (int64_t)MemBeToUint4byte(b + 2), 2, "NZD");
        // operator is the first 9 hex digits of bytes 14..18
        transit_print_kv(label, _YELLOW_("%s") "  %s, journey %u / %u, %s, balance %s, operator %02X%02X%02X%02X%X",
                         when, (t[51] & 0x10) ? "tap on" : "tap off", t[5], t[4], amount, bal,
                         b[14], b[15], b[16], b[17], b[18] >> 4);
    }
    if (n == 0) {
        transit_print_kv("Trips", "none");
    }
}

// 2 and 3 are seen in place of 0 and 1 on some rides, reason unknown
static const char *ksx6924_cashbee_event(uint8_t event) {
    switch (event) {
        case 0:
        case 2:
            return "enter";
        case 1:
        case 3:
            return "exit ";
        default:
            return "?    ";
    }
}

static void ksx6924_print_cashbee(const ksx6924_records_t *trips, const ksx6924_records_t *balances) {
    transit_print_header("Cashbee");
    transit_print_section("Trips");
    uint8_t n = 0;
    uint8_t count = (trips != NULL) ? trips->count : 0;
    for (uint8_t i = 0; i < count; i++) {
        const uint8_t *t = trips->data[i];
        char label[16], when[32], fare[24];
        if (trips->len[i] < KSX6924_CASHBEE_TRIP_LEN || ksx6924_packed_time_str(when, sizeof(when), t + 11) == false) {
            continue;
        }
        snprintf(label, sizeof(label), "Trip %u", (unsigned)++n);
        transit_money_str(fare, sizeof(fare), (int64_t)MemBeToUint3byte(t + 21), 0, "KRW");
        // station is the middle 4 of 10 digits, distance is in metres
        transit_print_kv(label, _YELLOW_("%s") "  %s ride %u leg %u, station %X%02X%X / %02X, gate %u, %u m, fare %s",
                         when, ksx6924_cashbee_event(t[2]), t[4], t[3] + 1,
                         t[6] & 0x0F, t[7], t[8] >> 4, t[10],
                         MemBeToUint4byte(t + 24), MemBeToUint4byte(t + 17), fare);
    }
    if (n == 0) {
        transit_print_kv("Trips", "none");
    }

    transit_print_section("Purse");
    n = 0;
    for (uint8_t i = 0; i < balances->count; i++) {
        const uint8_t *b = balances->data[i];
        if (b[0] == 0) {
            continue;
        }
        char label[16], amount[24], bal[24];
        snprintf(label, sizeof(label), "Entry %u", (unsigned)++n);
        transit_money_str(amount, sizeof(amount), ksx6924_amount(b), 0, "KRW");
        transit_money_str(bal, sizeof(bal), (int64_t)MemBeToUint4byte(b + 2), 0, "KRW");
        transit_print_kv(label, "type %u%s, %s, balance %s, txn %u", b[0],
                         (b[0] == KSX6924_TYPE_TOPUP) ? " ( top up )" : "", amount, bal, MemBeToUint4byte(b + 6));
    }
    if (n == 0) {
        transit_print_kv("Entries", "none");
    }
}

int ksx6924_print_history(const ksx6924_records_t *trips, const ksx6924_records_t *balances) {
    if (balances == NULL) {
        return PM3_EINVARG;
    }

    if (ksx6924_is_snapper(balances)) {
        ksx6924_print_snapper(trips, balances);
    } else if (ksx6924_is_cashbee(balances)) {
        ksx6924_print_cashbee(trips, balances);
    } else {
        ksx6924_print_tmoney(balances);
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static void ksx6924_add(ksx6924_records_t *r, const uint8_t *data, size_t len) {
    memcpy(r->data[r->count], data, len);
    r->len[r->count++] = len;
}

int ksx6924_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing KS X 6924 decode");

    // Metrodroid oldtmoney test card, SFI 4 records 1, 5 and 6
    static const uint8_t trip[46] = {
        0x01, 0x2C, 0x00, 0x00, 0x44, 0xF2, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x34, 0xBC, 0x07, 0x20,
        0x09, 0x00, 0x20, 0x01, 0x91, 0x37, 0x00, 0x03, 0xB5, 0x42, 0x20, 0x16, 0x12, 0x11, 0x11, 0x26,
        0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t topup[46] = {
        0x02, 0x2C, 0x00, 0x00, 0xB3, 0xB0, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0xB3, 0xB0, 0x07, 0x20,
        0x09, 0x00, 0x30, 0x01, 0x88, 0x05, 0x00, 0x00, 0x3E, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    static const uint8_t unused[46] = {
        0x01, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x07, 0x20,
        0x01, 0x00, 0x20, 0x00, 0x10, 0x08, 0x00, 0x40, 0x54, 0x7E, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };

    static ksx6924_records_t bal;
    memset(&bal, 0, sizeof(bal));
    ksx6924_add(&bal, trip, sizeof(trip));
    ksx6924_add(&bal, topup, sizeof(topup));
    ksx6924_add(&bal, unused, sizeof(unused));

    char when[32];
    bool ok = transit_check("T-money is not Snapper", ksx6924_is_snapper(&bal), false);
    ok &= transit_check("trip time valid", ksx6924_time_str(when, sizeof(when), trip + 26), true);
    ok &= transit_check_str("trip time", when, "2016-12-11 11:26:27");
    ok &= transit_check("trip fare", (uint64_t)ksx6924_amount(trip), 13500);
    ok &= transit_check("trip balance", MemBeToUint4byte(trip + 2), 17650);
    ok &= transit_check("trip txn id", MemBeToUint4byte(trip + 6), 8);
    ok &= transit_check("top up amount", (uint64_t)(-ksx6924_amount(topup)), 46000);
    ok &= transit_check("top up has no time", ksx6924_time_str(when, sizeof(when), topup + 26), false);
    ok &= transit_check("top up shown", ksx6924_tmoney_used(topup), true);
    ok &= transit_check("unused record skipped", ksx6924_tmoney_used(unused), false);
    ok &= transit_check("parse", ksx6924_print_history(NULL, &bal), PM3_SUCCESS);

    // synthetic Snapper card: tap on, journey 7 leg 1, 2.50 NZD fare
    static uint8_t strip[KSX6924_SNAPPER_TRIP_LEN];
    static uint8_t sbal[KSX6924_SNAPPER_BAL_LEN];
    memset(strip, 0, sizeof(strip));
    memset(sbal, 0xFF, sizeof(sbal));
    memset(sbal, 0, 26);
    strip[4] = 1;
    strip[5] = 7;
    memcpy(strip + 13, "\x20\x19\x03\x04\x08\x15\x30", 7);
    strip[51] = 0x10;
    sbal[0] = 1;
    memcpy(sbal + 2, "\x00\x00\x03\xE8", 4);
    memcpy(sbal + 10, "\x00\x00\x00\xFA", 4);

    static ksx6924_records_t st, sb;
    memset(&st, 0, sizeof(st));
    memset(&sb, 0, sizeof(sb));
    ksx6924_add(&st, strip, sizeof(strip));
    ksx6924_add(&sb, sbal, sizeof(sbal));

    ok &= transit_check("Snapper detected", ksx6924_is_snapper(&sb), true);
    ksx6924_time_str(when, sizeof(when), strip + 13);
    ok &= transit_check_str("Snapper time", when, "2019-03-04 08:15:30");
    ok &= transit_check("Snapper fare", (uint64_t)ksx6924_amount(sbal), 250);
    ok &= transit_check("parse Snapper", ksx6924_print_history(&st, &sb), PM3_SUCCESS);

    // synthetic Cashbee card: exit on ride 7 leg 2, top up of 5000 KRW
    static const uint8_t ctrip[KSX6924_CASHBEE_TRIP_LEN] = {
        0x01, 0x32, 0x01, 0x01, 0x07, 0x00, 0x01, 0x23, 0x40, 0x00, 0xC9, 0x30, 0xCF, 0x43, 0xD6, 0x80,
        0x00, 0x00, 0x00, 0x0A, 0x28, 0x00, 0x05, 0x78, 0x00, 0x00, 0x01, 0x19, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t cbal[KSX6924_CASHBEE_BAL_LEN] = {
        0x02, 0x18, 0x00, 0x00, 0x18, 0x38, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x13, 0x88, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static ksx6924_records_t ct, cb;
    memset(&ct, 0, sizeof(ct));
    memset(&cb, 0, sizeof(cb));
    ksx6924_add(&ct, ctrip, sizeof(ctrip));
    ksx6924_add(&cb, cbal, sizeof(cbal));

    ok &= transit_check("Cashbee detected", ksx6924_is_cashbee(&cb), true);
    ok &= transit_check("Cashbee is not Snapper", ksx6924_is_snapper(&cb), false);
    ok &= transit_check("T-money is not Cashbee", ksx6924_is_cashbee(&bal), false);
    ok &= transit_check("Snapper is not Cashbee", ksx6924_is_cashbee(&sb), false);
    ok &= transit_check("Cashbee time valid", ksx6924_packed_time_str(when, sizeof(when), ctrip + 11), true);
    ok &= transit_check_str("Cashbee time", when, "2024-06-15 08:30:45");
    ok &= transit_check("Cashbee empty time", ksx6924_packed_time_str(when, sizeof(when), ctrip + 30), false);
    ok &= transit_check("Cashbee top up amount", (uint64_t)(-ksx6924_amount(cbal)), 5000);
    ok &= transit_check("parse Cashbee", ksx6924_print_history(&ct, &cb), PM3_SUCCESS);
    ok &= transit_check("parse Cashbee, no trips", ksx6924_print_history(NULL, &cb), PM3_SUCCESS);

    // Config DF FCI naming the Cashbee ADF and balance command 90 4C 00 01, Le 4
    static const uint8_t cfg[] = {
        0x6F, 0x21, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x04, 0x52, 0x00, 0x01,
        0xA5, 0x16, 0x4F, 0x07, 0xD4, 0x10, 0x00, 0x00, 0x14, 0x00, 0x01, 0x11, 0x05, 0x90, 0x4C, 0x00, 0x01, 0x04,
        0x9F, 0x10, 0x03, 0x84, 0x00, 0x34
    };
    uint8_t adf[KSX6924_AID_MAX] = {0};
    size_t adf_len = 0;
    uint8_t hdr[4] = {0x90, 0x4C, 0x00, 0x00};
    ok &= transit_check("Config DF ADF found", KSX6924ParseConfigFCI(cfg, sizeof(cfg), adf, &adf_len, hdr), true);
    ok &= transit_check_str("Config DF ADF brand", KSX6924LookupBrand(adf, adf_len, "none"), "Cashbee / EZL");
    ok &= transit_check("Config DF balance P2", hdr[3], 0x01);
    uint8_t files[KSX6924_FILES_MAX * 3];
    size_t nfiles = KSX6924ParseConfigFiles(cfg, sizeof(cfg), files, KSX6924_FILES_MAX);
    ok &= transit_check("Config DF files", nfiles, 1);
    char fs[64];
    KSX6924ConfigFilesStr(fs, sizeof(fs), files, nfiles);
    ok &= transit_check_str("Config DF file", fs, "SFI 04 type 4 max 52");

    // Cashbee Config DF, zero padding inside tag BF0C
    static const uint8_t cfg_padded[] = {
        0x6F, 0x2C, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x04, 0x52, 0x00, 0x01,
        0xA5, 0x21, 0x11, 0x05, 0x90, 0x5C, 0x00, 0x00, 0x04, 0x4F, 0x07, 0xD4, 0x10, 0x00, 0x00, 0x14, 0x00, 0x01,
        0x9F, 0x10, 0x03, 0xE3, 0x00, 0x34, 0xBF, 0x0C, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    memset(adf, 0, sizeof(adf));
    adf_len = 0;
    ok &= transit_check("padded Config DF ADF found", KSX6924ParseConfigFCI(cfg_padded, sizeof(cfg_padded), adf, &adf_len, hdr), true);
    ok &= transit_check_str("padded Config DF ADF brand", KSX6924LookupBrand(adf, adf_len, "none"), "Cashbee / EZL");
    ok &= transit_check("padded Config DF balance INS", hdr[1], 0x5C);
    ok &= transit_check("padded Config DF files", KSX6924ParseConfigFiles(cfg_padded, sizeof(cfg_padded), files, KSX6924_FILES_MAX), 1);

    // FCI without tag 4F falls back to the default ADF
    static const uint8_t cfg_no_adf[] = {0x6F, 0x09, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x04, 0x52, 0x00, 0x01};
    ok &= transit_check("no tag 4F", KSX6924ParseConfigFCI(cfg_no_adf, sizeof(cfg_no_adf), adf, &adf_len, hdr), false);
    ok &= transit_check_str("unknown ADF brand", KSX6924LookupBrand(cfg + 4, 7, "none"), "none");

    // B0 cut after balMax still parses, shorter is refused
    static uint8_t b0[47];
    memset(b0, 0, sizeof(b0));
    b0[3] = 0x01;
    memcpy(b0 + 27, "\x00\x07\xA1\x20", 4);
    struct ksx6924_purse_info pi;
    ok &= transit_check("B0 full", KSX6924ParsePurseInfo(b0, sizeof(b0), &pi), true);
    ok &= transit_check("B0 31 bytes", KSX6924ParsePurseInfo(b0, KSX6924_PURSE_MIN_LEN, &pi), true);
    ok &= transit_check("B0 31 bytes balMax", pi.balMax, 500000);
    ok &= transit_check("B0 31 bytes len", pi.len, KSX6924_PURSE_MIN_LEN);
    ok &= transit_check("B0 30 bytes", KSX6924ParsePurseInfo(b0, KSX6924_PURSE_MIN_LEN - 1, &pi), false);

    return transit_selftest_result("KS X 6924", ok);
}
