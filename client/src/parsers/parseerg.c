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
// ERG parser for MIFARE Classic dumps: Christchurch Metrocard, Manly Fast Ferry, others
// Christchurch operator names from resources/stations/chc_operators.json, Metrodroid
// data/chc_metrocard (GPLv3).
//-----------------------------------------------------------------------------

#include "parseerg.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define ERG_DUMP_LEN            (16 * 4 * TRANSIT_MFC_BLOCK_SIZE)
#define ERG_FIRST_SECTOR        3
#define ERG_SECTORS             16
#define ERG_INDEX_SLOTS         (ERG_SECTORS * 3)
#define ERG_MAX_TXN             (ERG_INDEX_SLOTS)

#define ERG_REC_BALANCE         0x03
#define ERG_REC_PURSE_FIRST     0x14
#define ERG_REC_PURSE_LAST      0x1D

#define ERG_AGENCY_CHC          0x0136
#define ERG_AGENCY_MANLY        0x0227

// epoch and day count from 2000-01-01
#define ERG_DAYS_TO_2000        10957

// sector 0 block 1
static const uint8_t erg_signature[] = {0x32, 0x32, 0x00, 0x00, 0x00, 0x01, 0x01};

typedef enum {
    ERG_TXN_DEBIT,
    ERG_TXN_CREDIT,
    ERG_TXN_TRIP,
} erg_txn_kind_t;

typedef struct {
    uint16_t agency;
    uint32_t day;
    uint16_t minute;
    uint32_t value;
    erg_txn_kind_t kind;
} erg_txn_t;

typedef struct {
    uint16_t version;
    uint8_t type[ERG_INDEX_SLOTS];  // record type by data block, sector * 3 + block
} erg_index_t;

typedef struct {
    const char *name;
    const char *currency;       // NULL prints raw units
} erg_system_t;

static erg_system_t erg_system(uint16_t agency) {
    switch (agency) {
        case ERG_AGENCY_CHC:
            return (erg_system_t) { "Metrocard (Christchurch)", "NZD" };
        case ERG_AGENCY_MANLY:
            return (erg_system_t) { "Manly Fast Ferry", "AUD" };
        default:
            return (erg_system_t) { "ERG", NULL };
    }
}

static uint32_t erg_be(const uint8_t *p, uint8_t n) {
    uint32_t v = 0;
    for (uint8_t i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

// blocks 0..2 of sectors 1 and 2, slots counted from data block 9
static void erg_parse_index(const uint8_t *dump, size_t dumplen, uint8_t sector, erg_index_t *idx) {
    memset(idx, 0, sizeof(*idx));
    const uint8_t *b0 = transit_mfc_block(dump, dumplen, sector, 0);
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, sector, 1);
    const uint8_t *b2 = transit_mfc_block(dump, dumplen, sector, 2);
    idx->version = (uint16_t)erg_be(b0 + 1, 2);
    for (uint8_t x = 3; x < 16; x++) {
        idx->type[6 + x] = b0[x];
    }
    for (uint8_t i = 0; i < 16; i++) {
        idx->type[22 + i] = b1[i];
    }
    for (uint8_t i = 0; i < 10; i++) {
        idx->type[38 + i] = b2[i];
    }
}

static bool erg_parse_purse(const uint8_t *blk, erg_txn_t *t) {
    switch (blk[3]) {
        case 0x09:  // manly
        case 0x0D:  // chc
            t->kind = ERG_TXN_DEBIT;
            break;
        case 0x08:
            t->kind = ERG_TXN_CREDIT;
            break;
        case 0x02:  // chc, every trip, paid ones also get a 0x0D
            t->kind = ERG_TXN_TRIP;
            break;
        default:
            return false;
    }
    t->agency = (uint16_t)erg_be(blk + 1, 2);
    t->day = (uint32_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, 32, 20);
    t->minute = (uint16_t)transit_bits_be(blk, TRANSIT_MFC_BLOCK_SIZE, 52, 12);
    t->value = erg_be(blk + 8, 4);
    return t->minute <= 1440;
}

// other records share the slot type, bytes 7..8 tell them apart
static bool erg_parse_balance(const uint8_t *blk, uint16_t *version, int32_t *balance) {
    if (blk[7] != 0x00 || blk[8] != 0x00) {
        return false;
    }
    *version = (uint16_t)erg_be(blk + 1, 2);
    *balance = (int32_t)erg_be(blk + 11, 4);
    return true;
}

static void erg_time_str(char *out, size_t outlen, uint32_t epoch, uint32_t day, uint16_t minute) {
    transit_datetime_str(out, outlen, ((int64_t)ERG_DAYS_TO_2000 + epoch + day) * 86400 + ((int64_t)minute * 60));
    // minutes only
    size_t n = strlen(out);
    if (n > 3) {
        out[n - 3] = '\0';
    }
}

static void erg_amount_str(char *out, size_t outlen, int64_t v, const char *currency) {
    if (currency != NULL) {
        transit_money_str(out, outlen, v, 2, currency);
    } else {
        snprintf(out, outlen, "%" PRId64, v);
    }
}

bool is_valid_erg_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && dumplen >= ERG_DUMP_LEN && memcmp(b1, erg_signature, sizeof(erg_signature)) == 0;
}

transit_id_t erg_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && memcmp(info->block1, erg_signature, sizeof(erg_signature)) == 0) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int erg_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_erg_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *pre = transit_mfc_block(dump, dumplen, 0, 1);
    const uint8_t *meta = transit_mfc_block(dump, dumplen, 0, 2);
    uint16_t agency = (uint16_t)erg_be(meta + 2, 2);
    uint32_t epoch = erg_be(meta + 5, 2);
    uint32_t serial = erg_be(meta + 7, 4);
    erg_system_t sys = erg_system(agency);

    transit_print_header(sys.name);
    if (agency == ERG_AGENCY_CHC) {
        transit_print_kv("Card number", _YELLOW_("%u"), serial);
    } else {
        transit_print_kv("Card number", _YELLOW_("%08X"), serial);
    }
    // not set on 2012 era cards
    if (transit_is_zero(pre + 10, 3) == false) {
        transit_print_kv("Preamble", "%08X", erg_be(pre + 10, 4));
    }
    transit_print_kv("Agency", "%04X", agency);
    char buf[48];
    erg_time_str(buf, sizeof(buf), epoch, 0, 0);
    transit_print_kv("Card epoch", "%.10s", buf);

    erg_index_t i1, i2;
    erg_parse_index(dump, dumplen, 1, &i1);
    erg_parse_index(dump, dumplen, 2, &i2);
    const erg_index_t *idx = (i1.version > i2.version) ? &i1 : &i2;
    transit_print_kv("Index", "%u ( sector %u )", idx->version, (idx == &i1) ? 1 : 2);

    bool has_balance = false;
    uint16_t bal_version = 0;
    int32_t balance = 0;
    erg_txn_t txns[ERG_MAX_TXN];
    uint8_t ntxn = 0;
    for (uint8_t s = ERG_FIRST_SECTOR; s < ERG_SECTORS; s++) {
        for (uint8_t b = 0; b < 3; b++) {
            const uint8_t *blk = transit_mfc_block(dump, dumplen, s, b);
            uint8_t type = idx->type[(s * 3) + b];
            if (type == ERG_REC_BALANCE) {
                uint16_t v;
                int32_t bal;
                // newest version wins
                if (erg_parse_balance(blk, &v, &bal) && (has_balance == false || v >= bal_version)) {
                    has_balance = true;
                    bal_version = v;
                    balance = bal;
                }
            } else if (type >= ERG_REC_PURSE_FIRST && type <= ERG_REC_PURSE_LAST && ntxn < ERG_MAX_TXN) {
                if (erg_parse_purse(blk, &txns[ntxn])) {
                    ntxn++;
                }
            }
        }
    }

    if (has_balance) {
        erg_amount_str(buf, sizeof(buf), balance, sys.currency);
        transit_print_kv("Balance", _GREEN_("%s") " ( version %u )", buf, bal_version);
    }

    // oldest first
    for (uint8_t i = 1; i < ntxn; i++) {
        for (uint8_t j = i; j > 0; j--) {
            uint64_t a = ((uint64_t)txns[j - 1].day << 12) | txns[j - 1].minute;
            uint64_t b = ((uint64_t)txns[j].day << 12) | txns[j].minute;
            if (a <= b) {
                break;
            }
            erg_txn_t tmp = txns[j];
            txns[j] = txns[j - 1];
            txns[j - 1] = tmp;
        }
    }

    // Christchurch cards expire three years after last use
    if (agency == ERG_AGENCY_CHC && ntxn > 0) {
        int y;
        unsigned m, d;
        transit_civil_from_days((int32_t)(ERG_DAYS_TO_2000 + epoch + txns[ntxn - 1].day), &y, &m, &d);
        transit_print_kv("Expires", "%04d-%02u-%02u", y + 3, m, d);
    }

    for (uint8_t i = 0; i < ntxn; i++) {
        const erg_txn_t *t = &txns[i];
        static const char *kinds[] = { "purchase", "top up", "trip" };
        char label[16];
        char when[32];
        snprintf(label, sizeof(label), "Txn %u", i + 1);
        erg_time_str(when, sizeof(when), epoch, t->day, t->minute);
        erg_amount_str(buf, sizeof(buf), (int64_t)t->value, sys.currency);
        char sid[12];
        snprintf(sid, sizeof(sid), "%08X", t->agency);
        const char *op = (agency == ERG_AGENCY_CHC) ? transit_station_field("chc_operators", sid, "name") : NULL;
        transit_print_kv(label, _YELLOW_("%s") "  %s, %s, agency %04X%s%s%s", when, kinds[t->kind], buf, t->agency,
                         op ? " ( " : "", op ? op : "", op ? " )" : "");
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Self test
//-----------------------------------------------------------------------------

static uint8_t *erg_blk(uint8_t *dump, uint8_t sector, uint8_t blk) {
    return dump + ((transit_mfc_first_block(sector) + blk) * TRANSIT_MFC_BLOCK_SIZE);
}

static void erg_put_be(uint8_t *p, uint8_t n, uint32_t v) {
    for (uint8_t i = 0; i < n; i++) {
        p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    }
}

int erg_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing ERG decode");

    static uint8_t dump[ERG_DUMP_LEN];
    memset(dump, 0, sizeof(dump));
    memcpy(erg_blk(dump, 0, 1), erg_signature, sizeof(erg_signature));

    // Christchurch, epoch 2010-01-01, card 12345678
    uint32_t epoch = (uint32_t)(transit_days_from_civil(2010, 1, 1) - ERG_DAYS_TO_2000);
    uint8_t *meta = erg_blk(dump, 0, 2);
    erg_put_be(meta + 2, 2, ERG_AGENCY_CHC);
    erg_put_be(meta + 5, 2, epoch);
    erg_put_be(meta + 7, 4, 12345678);

    // index sector 2 newer: sector 3 block 0 balance v1, block 1 balance v2,
    // sector 4 blocks 0..2 purse
    erg_put_be(erg_blk(dump, 1, 0) + 1, 2, 1);
    uint8_t *i0 = erg_blk(dump, 2, 0);
    erg_put_be(i0 + 1, 2, 2);
    i0[3] = ERG_REC_BALANCE;
    i0[4] = ERG_REC_BALANCE;
    i0[6] = ERG_REC_PURSE_FIRST;
    i0[7] = ERG_REC_PURSE_FIRST + 1;
    i0[8] = ERG_REC_PURSE_FIRST + 2;

    erg_put_be(erg_blk(dump, 3, 0) + 1, 2, 1);
    erg_put_be(erg_blk(dump, 3, 0) + 11, 4, 500);
    erg_put_be(erg_blk(dump, 3, 1) + 1, 2, 2);
    erg_put_be(erg_blk(dump, 3, 1) + 11, 4, 1250);

    // top up 20.00 day 5000 09:00, trip day 5001 08:15, purchase 3.10 day 5001 08:15
    uint8_t *p = erg_blk(dump, 4, 0);
    p[3] = 0x08;
    erg_put_be(p + 1, 2, ERG_AGENCY_CHC);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 32, 20, 5000);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 52, 12, 9 * 60);
    erg_put_be(p + 8, 4, 2000);
    p = erg_blk(dump, 4, 1);
    p[3] = 0x02;
    erg_put_be(p + 1, 2, 0x0137);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 32, 20, 5001);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 52, 12, (8 * 60) + 15);
    p = erg_blk(dump, 4, 2);
    p[3] = 0x0D;
    erg_put_be(p + 1, 2, 0x0137);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 32, 20, 5001);
    transit_set_bits_be(p, TRANSIT_MFC_BLOCK_SIZE, 52, 12, (8 * 60) + 15);
    erg_put_be(p + 8, 4, 310);

    bool ok = true;
    ok &= transit_check("detect", is_valid_erg_card(dump, sizeof(dump)), true);
    ok &= transit_check_str("CHC operator", transit_station_field("chc_operators", "00000006", "name"), "Metro");
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "ERG", TRANSIT_ID_MATCH);

    erg_index_t i1, i2;
    erg_parse_index(dump, sizeof(dump), 1, &i1);
    erg_parse_index(dump, sizeof(dump), 2, &i2);
    ok &= transit_check("index version", i2.version, 2);
    ok &= transit_check("index slot 9", i2.type[9], ERG_REC_BALANCE);
    ok &= transit_check("index slot 14", i2.type[14], ERG_REC_PURSE_FIRST + 2);

    uint16_t v = 0;
    int32_t bal = 0;
    ok &= transit_check("balance record", erg_parse_balance(erg_blk(dump, 3, 1), &v, &bal), true);
    ok &= transit_check("balance", (uint64_t)bal, 1250);

    erg_txn_t t;
    ok &= transit_check("purse record", erg_parse_purse(erg_blk(dump, 4, 0), &t), true);
    ok &= transit_check("credit", t.kind, ERG_TXN_CREDIT);
    char buf[32];
    erg_time_str(buf, sizeof(buf), epoch, t.day, t.minute);
    ok &= transit_check_str("txn time", buf, "2023-09-10 09:00");
    ok &= transit_check("empty slot", erg_parse_purse(erg_blk(dump, 5, 0), &t), false);

    erg_blk(dump, 0, 1)[0] = 0x33;
    ok &= transit_check("rejects other", is_valid_erg_card(dump, sizeof(dump)), false);
    erg_blk(dump, 0, 1)[0] = 0x32;

    if (ok) {
        ok &= (erg_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("ERG", ok);
}
