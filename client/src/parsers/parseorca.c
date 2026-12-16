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
// ORCA (Seattle) parser for MIFARE DESFire dumps
//-----------------------------------------------------------------------------

#include "parseorca.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx

#define ORCA_REC_LEN            48
#define ORCA_MAX_TRIPS          32

#define ORCA_AGENCY_CT          0x02
#define ORCA_AGENCY_KCM         0x04
#define ORCA_AGENCY_ST          0x07
#define ORCA_AGENCY_WSF         0x08

#define ORCA_TRANS_CANCEL       0x01
#define ORCA_TRANS_TAP_IN       0x03
#define ORCA_TRANS_TAP_OUT      0x07
#define ORCA_TRANS_PURSE        0x0C
#define ORCA_TRANS_PASS         0x60

#define ORCA_FTP_FERRY          0x08
#define ORCA_FTP_SOUNDER        0x09
#define ORCA_FTP_STREETCAR      0xF9
#define ORCA_FTP_BRT            0xFA
#define ORCA_FTP_LINK           0xFB
// Monorail and Water Taxi
#define ORCA_FTP_PURSE_DEBIT    0xFE
#define ORCA_COACH_MONORAIL     0x03

static const struct {
    uint8_t id;
    const char *name;
} orca_agencies[] = {
    {2, "Community Transit"}, {3, "Everett Transit"}, {4, "King County Metro"}, {5, "Kitsap Transit"},
    {6, "Pierce Transit"}, {7, "Sound Transit"}, {8, "Washington State Ferries"},
};

static const struct {
    uint8_t id;
    const char *name;
} orca_lines[] = {
    {1, "Link 1 Line"}, {6, "Sounder N Line"}, {7, "Sounder S Line"},
};

// agency << 16 | reader
static const struct {
    uint32_t id;
    uint8_t line;
    const char *name;
} orca_stations[] = {
    {0x70001, 6, "Everett Station"},
    {0x70002, 6, "Edmonds Station"},
    {0x70003, 6, "King Street"},
    {0x70004, 7, "Tukwila Station"},
    {0x70005, 7, "Kent"},
    {0x70006, 7, "Auburn Station"},
    {0x70007, 7, "Sumner Station"},
    {0x70008, 7, "Puyallup Station"},
    {0x70009, 7, "Tacoma Dome Station"},
    {0x71E01, 6, "Mukilteo Station"},
    {0x71E02, 7, "Lakewood Station"},
    {0x7286F, 1, "University of Washington"},
    {0x72870, 1, "Capitol Hill"},
    {0x72871, 1, "Angle Lake"},
    {0x73389, 1, "Westlake"},
    {0x7338A, 1, "University Street"},
    {0x7338B, 1, "Pioneer Square"},
    {0x7338C, 1, "International District/Chinatown"},
    {0x7338D, 1, "Stadium"},
    {0x7338E, 1, "SODO"},
    {0x7338F, 1, "Beacon Hill"},
    {0x73390, 1, "Mount Baker"},
    {0x73391, 1, "Columbia City"},
    {0x73392, 1, "Othello"},
    {0x73393, 1, "Rainier Beach"},
    {0x73394, 1, "Tukwila International Blvd"},
    {0x73395, 1, "SeaTac/Airport"},
    {0x737E5, 7, "South Tacoma Station"},
    {0x73AA8, 1, "Northgate"},
    {0x73AA9, 1, "Roosevelt"},
    {0x73AAA, 1, "U District"},
    {0x82775, 0, "Seattle Terminal"},
    {0x82777, 0, "Bainbridge Island Terminal"},
    {0x82778, 0, "Fauntleroy Terminal"},
    {0x82783, 0, "Anacortes Terminal"},
};

typedef struct {
    bool topup;
    uint8_t agency;
    uint32_t time;              // seconds since 1970, UTC
    uint8_t ftp;
    uint32_t coach;
    uint16_t fare;
    uint8_t type;
    uint16_t balance;
} orca_txn_t;

static void orca_parse_txn(const uint8_t *r, bool topup, orca_txn_t *t) {
    t->topup = topup;
    t->agency = (uint8_t)transit_bits_be(r, ORCA_REC_LEN, 24, 4);
    t->time = (uint32_t)transit_bits_be(r, ORCA_REC_LEN, 28, 32);
    t->ftp = (uint8_t)transit_bits_be(r, ORCA_REC_LEN, 60, 8);
    t->coach = (uint32_t)transit_bits_be(r, ORCA_REC_LEN, 68, 24);
    t->fare = (uint16_t)transit_bits_be(r, ORCA_REC_LEN, 120, 15);
    t->type = (uint8_t)transit_bits_be(r, ORCA_REC_LEN, 136, 8);
    t->balance = (uint16_t)transit_bits_be(r, ORCA_REC_LEN, 272, 16);
}

static const char *orca_agency_str(uint8_t id) {
    for (size_t i = 0; i < ARRAYLEN(orca_agencies); i++) {
        if (orca_agencies[i].id == id) {
            return orca_agencies[i].name;
        }
    }
    return NULL;
}

static const char *orca_line_str(uint8_t id) {
    for (size_t i = 0; i < ARRAYLEN(orca_lines); i++) {
        if (orca_lines[i].id == id) {
            return orca_lines[i].name;
        }
    }
    return NULL;
}

static int orca_station_idx(uint8_t agency, uint32_t coach) {
    uint32_t id = ((uint32_t)agency << 16) | (coach & 0xFFFF);
    for (size_t i = 0; i < ARRAYLEN(orca_stations); i++) {
        if (orca_stations[i].id == id) {
            return (int)i;
        }
    }
    return -1;
}

static const char *orca_type_str(uint8_t type) {
    switch (type) {
        case ORCA_TRANS_CANCEL:
            return "cancel";
        case ORCA_TRANS_TAP_IN:
            return "tap on";
        case ORCA_TRANS_TAP_OUT:
            return "tap off";
        case ORCA_TRANS_PURSE:
            return "purse use";
        case ORCA_TRANS_PASS:
            return "pass use";
        default:
            return "type";
    }
}

// Mode and where, as Metrodroid tells them apart
static void orca_where_str(char *out, size_t outlen, const orca_txn_t *t) {
    if (t->topup) {
        snprintf(out, outlen, "top up, machine %u", t->coach);
        return;
    }

    int st = orca_station_idx(t->agency, t->coach);
    const char *line = (st >= 0) ? orca_line_str(orca_stations[st].line) : NULL;
    if (st >= 0) {
        snprintf(out, outlen, "%s%s%s", orca_stations[st].name, line ? ", " : "", line ? line : "");
    } else if (t->agency == ORCA_AGENCY_ST && t->ftp == ORCA_FTP_LINK) {
        snprintf(out, outlen, "light rail, station %u", t->coach);
    } else if (t->agency == ORCA_AGENCY_ST && t->ftp == ORCA_FTP_SOUNDER) {
        snprintf(out, outlen, "train, station %u", t->coach);
    } else if (t->agency == ORCA_AGENCY_WSF) {
        snprintf(out, outlen, "ferry, terminal %u", t->coach);
    } else if (t->ftp == ORCA_FTP_STREETCAR) {
        snprintf(out, outlen, "streetcar, stop %u", t->coach);
    } else if (t->ftp == ORCA_FTP_BRT && (t->agency == ORCA_AGENCY_KCM || t->agency == ORCA_AGENCY_CT)) {
        snprintf(out, outlen, "%s, stop %u", (t->agency == ORCA_AGENCY_KCM) ? "RapidRide" : "Swift", t->coach);
    } else if (t->agency == ORCA_AGENCY_KCM && t->ftp == ORCA_FTP_PURSE_DEBIT) {
        snprintf(out, outlen, "%s", (t->coach == ORCA_COACH_MONORAIL) ? "Seattle Monorail" : "King County Water Taxi");
    } else if (t->agency == ORCA_AGENCY_ST) {
        snprintf(out, outlen, "express bus, vehicle %u", t->coach);
    } else {
        snprintf(out, outlen, "bus, vehicle %u", t->coach);
    }
}

transit_id_t orca_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, ORCA_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_orca_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return orca_identify(&info) == TRANSIT_ID_MATCH;
}

static uint8_t orca_collect(const desfire_dump_t *dump, uint8_t fid, bool topup, orca_txn_t *txns, uint8_t n) {
    uint32_t len = 0;
    const uint8_t *d = transit_mfdes_file_data(dump, ORCA_AID, fid, ORCA_REC_LEN, &len);
    for (uint32_t off = 0; d != NULL && off + ORCA_REC_LEN <= len && n < ORCA_MAX_TRIPS; off += ORCA_REC_LEN) {
        if (transit_is_zero(d + off, ORCA_REC_LEN)) {
            continue;
        }
        orca_txn_t t;
        orca_parse_txn(d + off, topup, &t);
        // newest first
        uint8_t i = n++;
        while (i > 0 && txns[i - 1].time < t.time) {
            txns[i] = txns[i - 1];
            i--;
        }
        txns[i] = t;
    }
    return n;
}

int orca_parser_parse(const desfire_dump_t *dump) {
    if (is_valid_orca_card(dump) == false) {
        return PM3_EINVARG;
    }

    char buf[64];
    transit_print_header("ORCA (Seattle)");

    const uint8_t *s = transit_mfdes_file_data(dump, ORCA_AID_INFO, ORCA_FID_SERIAL, 8, NULL);
    if (s != NULL) {
        transit_print_kv("Serial", _YELLOW_("%u"), (unsigned)transit_bits_be(s + 4, 4, 0, 32));
    }

    const uint8_t *b = transit_mfdes_file_data(dump, ORCA_AID, ORCA_FID_BALANCE, 43, NULL);
    if (b != NULL) {
        transit_money_str(buf, sizeof(buf), (int32_t)transit_bits_be(b + 41, 2, 0, 16), 2, "USD");
        transit_print_kv("Balance", _GREEN_("%s"), buf);
    }

    orca_txn_t *txns = calloc(ORCA_MAX_TRIPS, sizeof(orca_txn_t));
    if (txns == NULL) {
        return PM3_EMALLOC;
    }
    uint8_t n = orca_collect(dump, ORCA_FID_TRIPS, false, txns, 0);
    n = orca_collect(dump, ORCA_FID_TOPUPS, true, txns, n);

    for (uint8_t i = 0; i < n; i++) {
        const orca_txn_t *t = &txns[i];
        char label[16], when[32], fare[24], bal[24], where[80], agency[32];
        snprintf(label, sizeof(label), "Txn %u", i + 1);
        transit_datetime_str(when, sizeof(when), t->time);
        // refunds on tap off and top ups add to the purse
        bool credit = t->topup || t->type == ORCA_TRANS_TAP_OUT;
        transit_money_str(fare, sizeof(fare), credit ? t->fare : -(int32_t)t->fare, 2, "USD");
        transit_money_str(bal, sizeof(bal), t->balance, 2, "USD");
        const char *a = orca_agency_str(t->agency);
        if (a != NULL) {
            snprintf(agency, sizeof(agency), "%s", a);
        } else {
            snprintf(agency, sizeof(agency), "agency %X", t->agency);
        }
        orca_where_str(where, sizeof(where), t);
        transit_print_kv(label, _YELLOW_("%s") " UTC  %s, %s, %s %02X, %s, balance %s", when, agency, where,
                         t->topup ? "type" : orca_type_str(t->type), t->type, fare, bal);
    }
    if (n == 0 && transit_mfdes_file(transit_mfdes_app(dump, ORCA_AID), ORCA_FID_TRIPS) == NULL) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "` for the trips");
    }
    free(txns);
    return PM3_SUCCESS;
}

int orca_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing ORCA decode");

    // Metrodroid OrcaTest mocked data, records are zero past byte 17
    static const uint8_t recs[5][18] = {
        {0x00, 0x00, 0x00, 0x25, 0xA4, 0xAA, 0xDC, 0x68, 0x00, 0x07, 0x62, 0x60, 0x00, 0x00, 0x00, 0x04, 0x2C, 0x00},
        {0x00, 0x00, 0x00, 0xF5, 0xA4, 0xAA, 0xCC, 0x68, 0x00, 0x07, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x42, 0x00},
        {0x00, 0x00, 0x00, 0x75, 0xA4, 0xAA, 0xBC, 0x6F, 0xB0, 0x03, 0x38, 0xD0, 0x00, 0x00, 0x00, 0x01, 0x66, 0x00},
        {0x00, 0x00, 0x00, 0x75, 0xA4, 0xAA, 0xAC, 0x60, 0x90, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x64, 0x00},
        {0x00, 0x00, 0x00, 0x85, 0xA4, 0xAA, 0x9C, 0x60, 0x80, 0x02, 0x77, 0x50, 0x00, 0x00, 0x00, 0x01, 0x62, 0x00},
    };
    static uint8_t trips[5 * ORCA_REC_LEN];
    static uint8_t balance[64];
    static uint8_t serial[9] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0xB7, 0x92, 0xA1, 0x00 };
    memset(trips, 0, sizeof(trips));
    for (uint8_t i = 0; i < ARRAYLEN(recs); i++) {
        memcpy(trips + (i * ORCA_REC_LEN), recs[i], sizeof(recs[i]));
    }
    bool ok = true;
    memset(balance, 0, sizeof(balance));
    balance[41] = 0x5B;
    balance[42] = 0x88;

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    dump->appcount = 2;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = ORCA_AID;
    app->filecount = 2;
    app->files[0].num = ORCA_FID_TRIPS;
    app->files[0].read_ok = true;
    app->files[0].data = trips;
    app->files[0].datalen = sizeof(trips);
    app->files[1].num = ORCA_FID_BALANCE;
    app->files[1].read_ok = true;
    app->files[1].data = balance;
    app->files[1].datalen = sizeof(balance);
    app = &dump->app[1];
    app->aid = ORCA_AID_INFO;
    app->filecount = 1;
    app->files[0].num = ORCA_FID_SERIAL;
    app->files[0].read_ok = true;
    app->files[0].data = serial;
    app->files[0].datalen = sizeof(serial);

    ok &= transit_check("detected", is_valid_orca_card(dump), 1);
    ok &= transit_mfdes_check_identify("identify", dump, "ORCA", TRANSIT_ID_MATCH);
    ok &= transit_check("serial", transit_bits_be(serial + 4, 4, 0, 32), 12030625);
    ok &= transit_check("balance", transit_bits_be(balance + 41, 2, 0, 16), 23432);

    orca_txn_t t;
    orca_parse_txn(trips, false, &t);
    ok &= transit_check("CT agency", t.agency, ORCA_AGENCY_CT);
    ok &= transit_check("CT time", t.time, 1514843334 + 256);
    ok &= transit_check("CT fare", t.fare, 534);
    ok &= transit_check("CT vehicle", t.coach, 30246);
    char buf[80];
    orca_parse_txn(trips + (2 * ORCA_REC_LEN), false, &t);
    orca_where_str(buf, sizeof(buf), &t);
    ok &= transit_check_str("Link station", buf, "Stadium, Link 1 Line");
    orca_parse_txn(trips + (3 * ORCA_REC_LEN), false, &t);
    orca_where_str(buf, sizeof(buf), &t);
    ok &= transit_check_str("Sounder station", buf, "King Street, Sounder N Line");
    orca_parse_txn(trips + (4 * ORCA_REC_LEN), false, &t);
    orca_where_str(buf, sizeof(buf), &t);
    ok &= transit_check_str("ferry terminal", buf, "Seattle Terminal");
    ok &= transit_check("ferry fare", t.fare, 177);

    if (ok) {
        ok &= (orca_parser_parse(dump) == PM3_SUCCESS);
    }

    dump->app[0].aid = 0xF21031;
    ok &= transit_check("other AID rejected", is_valid_orca_card(dump), 0);
    ok &= transit_mfdes_check_identify("not identified", dump, "ORCA", TRANSIT_ID_NONE);
    free(dump);

    return transit_selftest_result("ORCA", ok);
}
