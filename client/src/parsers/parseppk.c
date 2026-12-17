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
// Russian suburban rail (PPK) ticket parser for MIFARE Classic dumps:
// SevPPK, SKPPK and SZPPK
//
// Layout and keys from the Momentum / Unleashed Flipper Zero sevppk_tk,
// sk_tk and szppk_so plugins (GPLv3). Station names from
// resources/stations/{sevppk,skppk,szppk}.json, the plugins' nfc/assets files.
//-----------------------------------------------------------------------------

#include "parseppk.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "parsetransitmfc.h"

#define PPK_KEY_SECTOR          19
#define PPK_TICKET1_SECTOR      19      // ticket block 0, value blocks 1..2
#define PPK_TICKET2_SECTOR      22

#define PPK_STATUS_UNUSED       0x00
#define PPK_STATUS_ENTERED      0x80

typedef struct {
    const char *name;
    const char *network;        // station file
    uint64_t key;               // sector 19 key A
    uint8_t exited;             // status after the exit gate
    bool accompany;             // departure == destination is an accompany card
} ppk_config_t;

static const ppk_config_t ppk_sev = { "SevPPK", "sevppk", 0x9AC9A9B5E809, 0x1F, false };
static const ppk_config_t ppk_sk = { "SKPPK", "skppk", 0xE9E3265B45B1, 0x1F, false };
static const ppk_config_t ppk_sz = { "SZPPK", "szppk", 0x2EA9493CAA7C, 0x1E, true };

static const transit_mfc_key_t sevppk_keys[] = { {PPK_KEY_SECTOR, TRANSIT_MFC_KEY_A, 0x9AC9A9B5E809} };
static const transit_mfc_key_t skppk_keys[] = { {PPK_KEY_SECTOR, TRANSIT_MFC_KEY_A, 0xE9E3265B45B1} };
static const transit_mfc_key_t szppk_keys[] = { {PPK_KEY_SECTOR, TRANSIT_MFC_KEY_A, 0x2EA9493CAA7C} };

const transit_mfc_keyset_t sevppk_keyset = { sevppk_keys, ARRAYLEN(sevppk_keys), false };
const transit_mfc_keyset_t skppk_keyset = { skppk_keys, ARRAYLEN(skppk_keys), false };
const transit_mfc_keyset_t szppk_keyset = { szppk_keys, ARRAYLEN(szppk_keys), false };

typedef struct {
    uint8_t marker;             // ticket type
    uint16_t departure;
    uint16_t destination;
    uint16_t trip_start;
    uint16_t trip_end;
    uint8_t rides;
    uint8_t status;
    uint16_t valid_from;        // days since 2000
    uint16_t valid_to;
    uint32_t tap;               // minutes since 2014
    uint8_t counter;
} ppk_ticket_t;

static bool ppk_is_valid(const ppk_config_t *cfg, const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, PPK_TICKET2_SECTOR, 2) == NULL) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, PPK_KEY_SECTOR, false) == cfg->key;
}

static void ppk_read(const uint8_t *dump, size_t dumplen, uint8_t sector, ppk_ticket_t *t) {
    const uint8_t *tb = transit_mfc_block(dump, dumplen, sector, 0);
    const uint8_t *v0 = transit_mfc_block(dump, dumplen, sector, 1);
    const uint8_t *v1 = transit_mfc_block(dump, dumplen, sector, 2);
    memset(t, 0, sizeof(*t));
    t->marker = tb[0];
    t->valid_from = (uint16_t)((tb[2] << 8) | tb[1]);
    t->valid_to = (uint16_t)((tb[4] << 8) | tb[3]);
    t->departure = (uint16_t)((tb[6] << 8) | tb[5]);
    t->destination = (uint16_t)((tb[9] << 8) | tb[8]);
    t->rides = v0[0];
    t->tap = (uint32_t)((v1[2] << 16) | (v1[1] << 8) | v1[0]);
    t->trip_start = (uint16_t)((v1[4] << 8) | v1[3]);
    t->trip_end = (uint16_t)((v1[7] << 8) | v1[6]);
    t->status = v1[8];
    t->counter = v1[10];
}

static void ppk_station_str(const ppk_config_t *cfg, uint16_t id, char *out, size_t outlen) {
    char sid[8];
    snprintf(sid, sizeof(sid), "%04X", id);
    const char *s = transit_station_field(cfg->network, sid, "name");
    if (s != NULL && strlen(s) > 2) {
        snprintf(out, outlen, "%s", s);
    } else {
        snprintf(out, outlen, "%02X%04X", cfg->exited, id);
    }
}

static const char *ppk_type_str(uint8_t marker) {
    switch (marker) {
        case 0x02:
            return "5 days unlimited";
        case 0x06:
            return "10 rides";
        case 0x18:
            return "30 days unlimited";
        case 0x1B:
            return "20 rides";
        default:
            return "unknown";
    }
}

static void ppk_date_str(uint16_t days, char *out, size_t outlen) {
    transit_date_str(out, outlen, TRANSIT_DAYS_TO_2000 + days);
}

static void ppk_tap_str(uint32_t minutes, char *out, size_t outlen) {
    transit_datetime_str(out, outlen, ((int64_t)transit_days_from_civil(2014, 1, 1) * 86400) + ((int64_t)minutes * 60));
}

static void ppk_print_status(const ppk_config_t *cfg, const ppk_ticket_t *t) {
    char when[32], where[48];
    ppk_tap_str(t->tap, when, sizeof(when));
    if (t->status == PPK_STATUS_UNUSED) {
        transit_print_kv("Status", "not used");
    } else if (t->status == PPK_STATUS_ENTERED) {
        ppk_station_str(cfg, t->trip_start, where, sizeof(where));
        transit_print_kv("Status", "entered %s, " _YELLOW_("%s"), where, when);
    } else if (t->status == cfg->exited) {
        ppk_station_str(cfg, t->trip_end, where, sizeof(where));
        transit_print_kv("Status", "exited %s, " _YELLOW_("%s"), where, when);
    } else {
        transit_print_kv("Status", "unknown ( 0x%02X )", t->status);
    }
    transit_print_kv("PPK counter", "%u", t->counter);
}

static void ppk_print_ticket(const ppk_config_t *cfg, const ppk_ticket_t *t) {
    char buf[48];
    if (t->departure == 0) {
        transit_print_kv("Ticket", "none, not issued or unknown layout");
        return;
    }

    if (cfg->accompany && t->departure == t->destination) {
        transit_print_kv("Type", "accompany card");
        ppk_date_str(t->valid_from, buf, sizeof(buf));
        transit_print_kv("Valid on", "%s", buf);
        ppk_station_str(cfg, t->departure, buf, sizeof(buf));
        transit_print_kv("Station", "%s", buf);
        ppk_print_status(cfg, t);
        return;
    }

    transit_print_kv("Type", "%s ( 0x%02X )", ppk_type_str(t->marker), t->marker);
    ppk_station_str(cfg, t->departure, buf, sizeof(buf));
    transit_print_kv("From", "%s", buf);
    ppk_station_str(cfg, t->destination, buf, sizeof(buf));
    transit_print_kv("To", "%s", buf);
    ppk_date_str(t->valid_from, buf, sizeof(buf));
    transit_print_kv("Valid from", "%s", buf);
    ppk_date_str(t->valid_to, buf, sizeof(buf));
    transit_print_kv("Valid to", "%s", buf);
    if (t->rides > 0) {
        transit_print_kv("Rides left", "%u", t->rides);
    }
    ppk_print_status(cfg, t);
}

static int ppk_parse(const ppk_config_t *cfg, const uint8_t *dump, size_t dumplen) {
    if (ppk_is_valid(cfg, dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char title[32];
    snprintf(title, sizeof(title), "%s ticket", cfg->name);
    transit_print_header(title);

    ppk_ticket_t t;
    ppk_read(dump, dumplen, PPK_TICKET1_SECTOR, &t);
    ppk_print_ticket(cfg, &t);

    // the second ticket's type byte decides whether there is one
    ppk_read(dump, dumplen, PPK_TICKET2_SECTOR, &t);
    if (t.marker != 0) {
        transit_print_section("Second ticket");
        ppk_print_ticket(cfg, &t);
    }
    return PM3_SUCCESS;
}

bool is_valid_sevppk_card(const uint8_t *dump, size_t dumplen) {
    return ppk_is_valid(&ppk_sev, dump, dumplen);
}

int sevppk_parser_parse(const uint8_t *dump, size_t dumplen) {
    return ppk_parse(&ppk_sev, dump, dumplen);
}

bool is_valid_skppk_card(const uint8_t *dump, size_t dumplen) {
    return ppk_is_valid(&ppk_sk, dump, dumplen);
}

int skppk_parser_parse(const uint8_t *dump, size_t dumplen) {
    return ppk_parse(&ppk_sk, dump, dumplen);
}

bool is_valid_szppk_card(const uint8_t *dump, size_t dumplen) {
    return ppk_is_valid(&ppk_sz, dump, dumplen);
}

int szppk_parser_parse(const uint8_t *dump, size_t dumplen) {
    return ppk_parse(&ppk_sz, dump, dumplen);
}

//-----------------------------------------------------------------------------
// Selftests
//-----------------------------------------------------------------------------

static void ppk_test_ticket(uint8_t *dump, uint8_t sector, uint8_t marker, uint16_t from, uint16_t to) {
    uint8_t *tb = dump + (transit_mfc_first_block(sector) * 16);
    tb[0] = marker;
    // 2024-01-01 .. 2024-01-31, days since 2000
    tb[1] = 0x3E;
    tb[2] = 0x22;
    tb[3] = 0x5C;
    tb[4] = 0x22;
    tb[5] = from & 0xFF;
    tb[6] = from >> 8;
    tb[8] = to & 0xFF;
    tb[9] = to >> 8;
    tb[16] = 7;
    // 2024-01-02 08:30, minutes since 2014
    uint32_t tap = 5260830;
    tb[32] = tap & 0xFF;
    tb[33] = (tap >> 8) & 0xFF;
    tb[34] = (tap >> 16) & 0xFF;
    tb[35] = from & 0xFF;
    tb[36] = from >> 8;
    tb[40] = PPK_STATUS_ENTERED;
    tb[42] = 3;
}

static bool ppk_selftest_one(const ppk_config_t *cfg, uint16_t station, const char *want_station) {
    uint8_t dump[2048] = {0};
    transit_mfc_set_key(dump, sizeof(dump), PPK_KEY_SECTOR, false, cfg->key);
    ppk_test_ticket(dump, PPK_TICKET1_SECTOR, 0x06, station, station + 1);

    char buf[48];
    ppk_ticket_t t;
    bool ok = transit_check("detected", ppk_is_valid(cfg, dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), cfg->name, TRANSIT_ID_MATCH);
    ppk_read(dump, sizeof(dump), PPK_TICKET1_SECTOR, &t);
    ok &= transit_check("rides", t.rides, 7);
    ok &= transit_check("counter", t.counter, 3);
    ppk_date_str(t.valid_from, buf, sizeof(buf));
    ok &= transit_check_str("valid from", buf, "2024-01-01");
    ppk_date_str(t.valid_to, buf, sizeof(buf));
    ok &= transit_check_str("valid to", buf, "2024-01-31");
    ppk_tap_str(t.tap, buf, sizeof(buf));
    ok &= transit_check_str("tap", buf, "2024-01-02 08:30:00");
    ppk_station_str(cfg, t.departure, buf, sizeof(buf));
    ok &= transit_check_str("station", buf, want_station);
    ppk_station_str(cfg, 0x0001, buf, sizeof(buf));
    char unknown[16];
    snprintf(unknown, sizeof(unknown), "%02X0001", cfg->exited);
    ok &= transit_check_str("unknown station", buf, unknown);

    ok &= transit_check("short dump rejected", ppk_is_valid(cfg, dump, 1024), 0);
    transit_mfc_set_key(dump, sizeof(dump), PPK_KEY_SECTOR, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", ppk_is_valid(cfg, dump, sizeof(dump)), 0);
    ok &= transit_mfc_check_identify("not identified", dump, sizeof(dump), cfg->name, TRANSIT_ID_NONE);
    return ok;
}

int sevppk_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing SevPPK decode");
    return transit_selftest_result("SevPPK", ppk_selftest_one(&ppk_sev, 0x968C, "UGLICH"));
}

int skppk_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing SKPPK decode");
    return transit_selftest_result("SKPPK", ppk_selftest_one(&ppk_sk, 0x7ED0, "ESSENTUKI"));
}

int szppk_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing SZPPK decode");
    return transit_selftest_result("SZPPK", ppk_selftest_one(&ppk_sz, 0x9957, "LAKHTA"));
}
