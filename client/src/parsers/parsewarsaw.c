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
// Warszawska Karta Miejska (Warsaw, Poland) parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parsewarsaw.h"

#include <stdio.h>
#include <string.h>

#include "ui.h"                     // PrintAndLogEx
#include "parsetransitmfc.h"

#define WARSAW_MAD_AID          0x1320
#define WARSAW_TICKET_90_DAYS   0xBF6

// ticket type and trip type are educated guesses
typedef struct {
    uint8_t counter;
    uint16_t expiry;            // packed date, 0 when unset
    uint16_t ticket_type;
    uint32_t trip_type;
    uint32_t trip;              // packed date and time, 0 when unset
} warsaw_sector_t;

static void warsaw_parse_sector(const uint8_t *b, warsaw_sector_t *s) {
    s->counter = b[1];
    s->expiry = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 16, 16);
    s->ticket_type = (uint16_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 32, 12);
    s->trip_type = (uint32_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 72, 24);
    s->trip = (uint32_t)transit_bits_be(b, TRANSIT_MFC_BLOCK_SIZE, 44, 26);
}

// 7 bit year from 2000, 4 bit month, 5 bit day
static void warsaw_date_str(char *out, size_t outlen, uint16_t v) {
    snprintf(out, outlen, "%04u-%02u-%02u", (v >> 9) + 2000, (v >> 5) & 0x0F, v & 0x1F);
}

// 6 bit year from 2000, 4 bit month, 5 bit day, 5 bit hour, 6 bit minute
static void warsaw_datetime_str(char *out, size_t outlen, uint32_t v) {
    snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u", (v >> 20) + 2000, (v >> 16) & 0x0F, (v >> 11) & 0x1F, (v >> 6) & 0x1F, v & 0x3F);
}

// newer trip wins, then the counter modulo 256
static bool warsaw_a_newer(const warsaw_sector_t *a, const warsaw_sector_t *b) {
    if (a->trip != b->trip) {
        return a->trip > b->trip;
    }
    return ((uint8_t)(a->counter - b->counter)) < 0x80;
}

static bool warsaw_mad_match(const uint8_t *blk) {
    for (uint8_t j = 1; j <= 3; j++) {
        if (((blk[j * 2] << 8) | blk[(j * 2) + 1]) != WARSAW_MAD_AID) {
            return false;
        }
    }
    return true;
}

bool is_valid_warsaw_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    return b1 != NULL && transit_mfc_block(dump, dumplen, 3, 0) != NULL && warsaw_mad_match(b1);
}

transit_id_t warsaw_identify(const transit_mfc_info_t *info) {
    return (info->block1 != NULL && warsaw_mad_match(info->block1)) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

int warsaw_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_warsaw_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b0 = transit_mfc_block(dump, dumplen, 0, 0);
    transit_print_header("Warszawska Karta Miejska");
    transit_print_kv("Card number", _YELLOW_("%03u %08u"), b0[3], (uint32_t)transit_bits_le(b0, 3, 0, 24));

    warsaw_sector_t s[2];
    warsaw_parse_sector(transit_mfc_block(dump, dumplen, 2, 0), &s[0]);
    warsaw_parse_sector(transit_mfc_block(dump, dumplen, 3, 0), &s[1]);

    // subscription of the newer sector
    const warsaw_sector_t *cur = warsaw_a_newer(&s[0], &s[1]) ? &s[0] : &s[1];
    char buf[32];
    if (cur->expiry != 0) {
        warsaw_date_str(buf, sizeof(buf), cur->expiry);
        if (cur->ticket_type == WARSAW_TICKET_90_DAYS) {
            transit_print_kv("Subscription", _YELLOW_("90-day subscription") ", valid until %s", buf);
        } else {
            transit_print_kv("Subscription", "type %03X, valid until %s", cur->ticket_type, buf);
        }
    }

    for (uint8_t i = 0; i < 2; i++) {
        char label[16];
        snprintf(label, sizeof(label), "Sector %u", i + 2);
        if (s[i].trip != 0) {
            warsaw_datetime_str(buf, sizeof(buf), s[i].trip);
            transit_print_kv(label, _YELLOW_("%s") "  trip type %06X, counter %u%s", buf, s[i].trip_type, s[i].counter, (&s[i] == cur) ? ", current" : "");
        } else {
            transit_print_kv(label, "no trip, counter %u", s[i].counter);
        }
    }
    return PM3_SUCCESS;
}

int warsaw_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Warsaw decode");

    static uint8_t dump[4 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    // card 012 00123456
    uint8_t *b0 = dump;
    b0[0] = 0x40;
    b0[1] = 0xE2;
    b0[2] = 0x01;
    b0[3] = 12;
    uint8_t *b1 = dump + TRANSIT_MFC_BLOCK_SIZE;
    for (uint8_t j = 1; j <= 3; j++) {
        b1[j * 2] = 0x13;
        b1[(j * 2) + 1] = 0x20;
    }

    // sector 2: 90 days to 2024-08-31, trip 2024-06-01 07:30, counter 0xFF
    uint8_t *sa = dump + (8 * TRANSIT_MFC_BLOCK_SIZE);
    sa[1] = 0xFF;
    transit_set_bits_be(sa, TRANSIT_MFC_BLOCK_SIZE, 16, 16, (24u << 9) | (8u << 5) | 31);
    transit_set_bits_be(sa, TRANSIT_MFC_BLOCK_SIZE, 32, 12, WARSAW_TICKET_90_DAYS);
    transit_set_bits_be(sa, TRANSIT_MFC_BLOCK_SIZE, 44, 26, (24u << 20) | (6u << 16) | (1u << 11) | (7u << 6) | 30);
    // sector 3: same trip, counter wrapped to 0x01, so newer
    uint8_t *sb = dump + (12 * TRANSIT_MFC_BLOCK_SIZE);
    memcpy(sb, sa, TRANSIT_MFC_BLOCK_SIZE);
    sb[1] = 0x01;

    bool ok = true;
    ok &= transit_check("detect", is_valid_warsaw_card(dump, sizeof(dump)), true);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Warsaw", TRANSIT_ID_MATCH);

    warsaw_sector_t a, b;
    warsaw_parse_sector(sa, &a);
    warsaw_parse_sector(sb, &b);
    char buf[32];
    warsaw_date_str(buf, sizeof(buf), a.expiry);
    ok &= transit_check_str("expiry", buf, "2024-08-31");
    warsaw_datetime_str(buf, sizeof(buf), a.trip);
    ok &= transit_check_str("trip", buf, "2024-06-01 07:30");
    ok &= transit_check("counter wrap", warsaw_a_newer(&b, &a), true);
    ok &= transit_check("counter wrap back", warsaw_a_newer(&a, &b), false);

    if (ok) {
        ok &= (warsaw_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }
    return transit_selftest_result("Warsaw", ok);
}
