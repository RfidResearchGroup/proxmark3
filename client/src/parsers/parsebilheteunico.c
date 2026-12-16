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
// Bilhete Unico (Sao Paulo) parser for MIFARE Classic dumps
//-----------------------------------------------------------------------------

#include "parsebilheteunico.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // MemLeToUint4byte
#include "crc16.h"                  // update_crc16_ex
#include "ui.h"                     // PrintAndLogEx
#include "parsetransit.h"
#include "parsetransitmfc.h"

#define BILHETE_BUS             0xB4
#define BILHETE_TRAM            0x78
// bus trips on this line carry the route in the location field
#define BILHETE_BUS_LINE        0x38222
#define BILHETE_SECTOR_DATA     (3 * TRANSIT_MFC_BLOCK_SIZE)

// CRC-16/ARC
static uint16_t bilhete_crc16(const uint8_t *d, size_t n) {
    uint16_t crc = 0;
    for (size_t i = 0; i < n; i++) {
        crc = update_crc16_ex(crc, d[i], 0xA001);
    }
    return crc;
}

// Blocks 0..2 with the CRC appended; a blank sector would pass too
static bool bilhete_sector_crc_ok(const uint8_t *dump, size_t dumplen, uint8_t sector) {
    const uint8_t *b = transit_mfc_block(dump, dumplen, sector, 0);
    return b != NULL && transit_is_zero(b, BILHETE_SECTOR_DATA) == false && bilhete_crc16(b, BILHETE_SECTOR_DATA) == 0;
}

// Value block whose address bytes hold addr
static bool bilhete_value_block_ok(const uint8_t *b, uint8_t addr) {
    uint32_t v = MemLeToUint4byte(b);
    return v == ~MemLeToUint4byte(b + 4) && v == MemLeToUint4byte(b + 8) &&
           b[12] == addr && b[14] == addr && b[13] == b[15] && b[13] == (uint8_t)~addr;
}

// days since 2000-01-01 and minutes, local time
static void bilhete_datetime_str(char *out, size_t outlen, uint32_t day, uint32_t min) {
    transit_datetime_str(out, outlen, ((int64_t)day + TRANSIT_DAYS_TO_2000) * 86400 + ((int64_t)min * 60));
}

// s2b0 bytes 3..7
static void bilhete_serial_str(char *out, size_t outlen, const uint8_t *id) {
    uint64_t serial = transit_bits_be(id + 3, 5, 0, 40);
    snprintf(out, outlen, "%02u0 %09u", (unsigned)(serial >> 36), (unsigned)((serial >> 4) & 0xFFFFFFFF));
}

static const char *bilhete_mode_str(uint8_t transport) {
    switch (transport) {
        case BILHETE_BUS:
            return "bus";
        case BILHETE_TRAM:
            return "metro / train";
        default:
            return "other";
    }
}

bool is_valid_bilhete_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, 8, 3) == NULL) {
        return false;
    }
    // one of the two trip copies may be corrupt
    if (bilhete_sector_crc_ok(dump, dumplen, 3) == false && bilhete_sector_crc_ok(dump, dumplen, 4) == false) {
        return false;
    }
    for (uint8_t s = 5; s <= 8; s++) {
        uint8_t addr = (uint8_t)((s * 4) + 1);
        if (bilhete_value_block_ok(transit_mfc_block(dump, dumplen, s, 1), addr) == false ||
                bilhete_value_block_ok(transit_mfc_block(dump, dumplen, s, 2), addr) == false) {
            return false;
        }
    }
    return true;
}

int bilhete_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_bilhete_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *id = transit_mfc_block(dump, dumplen, 2, 0);
    const uint8_t *credit = transit_mfc_block(dump, dumplen, 8, 0);
    uint8_t trip_sector = bilhete_sector_crc_ok(dump, dumplen, 3) ? 3 : 4;
    const uint8_t *t0 = transit_mfc_block(dump, dumplen, trip_sector, 0);
    const uint8_t *t1 = transit_mfc_block(dump, dumplen, trip_sector, 1);
    const uint8_t *t2 = transit_mfc_block(dump, dumplen, trip_sector, 2);
    char buf[64];

    transit_print_header("Bilhete Unico");
    bilhete_serial_str(buf, sizeof(buf), id);
    transit_print_kv("Serial", _YELLOW_("%s"), buf);
    transit_money_str(buf, sizeof(buf), (int32_t)MemLeToUint4byte(transit_mfc_block(dump, dumplen, 8, 1)), 2, "BRL");
    transit_print_kv("Balance", _GREEN_("%s"), buf);
    transit_print_kv("Trips", "%u", (unsigned)transit_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 48, 14));
    transit_print_kv("Refills", "%u", (unsigned)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 44, 14));
    // looks like an issue date, but some cards have it after their trips
    uint32_t day2 = (uint32_t)transit_bits_be(id, TRANSIT_MFC_BLOCK_SIZE, 2, 14);
    if (day2 == 0) {
        transit_print_kv("Date 1", TRANSIT_NA);
    } else {
        transit_date_str(buf, sizeof(buf), (int32_t)day2 + TRANSIT_DAYS_TO_2000);
        transit_print_kv("Date 1", "%s", buf);
    }
    transit_print_kv("Trip copy", "sector %u", trip_sector);

    uint32_t day = (uint32_t)transit_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 76, 14);
    uint32_t time = (uint32_t)transit_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 90, 11);
    if (day != 0) {
        uint8_t transport = t0[0];
        uint32_t location = (uint32_t)transit_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 8, 20);
        uint32_t line = (uint32_t)transit_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 28, 20);
        char fare[24], where[48];
        bilhete_datetime_str(buf, sizeof(buf), day, time);
        transit_money_str(fare, sizeof(fare), -(int32_t)transit_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 36, 16), 2, "BRL");
        if (transport == BILHETE_BUS && line == BILHETE_BUS_LINE) {
            snprintf(where, sizeof(where), "route %X", location);
        } else {
            snprintf(where, sizeof(where), "line %X, location %u", line, location);
        }
        transit_print_kv("Last trip", _YELLOW_("%s") "  %s (%02X), %s, %s", buf, bilhete_mode_str(transport), transport, where, fare);
    }

    uint32_t ft_day = (uint32_t)transit_bits_be(t2, TRANSIT_MFC_BLOCK_SIZE, 2, 14);
    uint32_t ft_time = (uint32_t)transit_bits_be(t2, TRANSIT_MFC_BLOCK_SIZE, 16, 11);
    if (ft_day != 0 && (ft_day != day || ft_time != time)) {
        uint32_t ft_line = (uint32_t)transit_bits_be(t2, TRANSIT_MFC_BLOCK_SIZE, 27, 9);
        uint32_t m = ft_line >> 5;
        bilhete_datetime_str(buf, sizeof(buf), ft_day, ft_time);
        transit_print_kv("First tap", _YELLOW_("%s") "  %s, line %X", buf, (m == 1) ? "bus" : (m == 2) ? "metro / train" : "other", ft_line);
    }

    uint32_t refill_day = (uint32_t)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 2, 14);
    if (refill_day != 0) {
        char amount[24];
        transit_date_str(buf, sizeof(buf), (int32_t)refill_day + TRANSIT_DAYS_TO_2000);
        transit_money_str(amount, sizeof(amount), (int32_t)transit_bits_be(credit, TRANSIT_MFC_BLOCK_SIZE, 29, 11), 2, "BRL");
        transit_print_kv("Last refill", _YELLOW_("%s") "  %s", buf, amount);
    }
    return PM3_SUCCESS;
}

static void bilhete_set_value_block(uint8_t *b, uint32_t v, uint8_t addr) {
    for (uint8_t i = 0; i < 4; i++) {
        b[i] = (uint8_t)(v >> (8 * i));
        b[4 + i] = (uint8_t)~b[i];
        b[8 + i] = b[i];
    }
    b[12] = addr;
    b[13] = (uint8_t)~addr;
    b[14] = addr;
    b[15] = (uint8_t)~addr;
}

// Synthetic card built from the layout
int bilhete_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Bilhete Unico decode");

    static uint8_t dump[9 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));

    // serial 030 123456789 in s2b0 bytes 3..7
    uint8_t *id = dump + (8 * TRANSIT_MFC_BLOCK_SIZE);
    transit_set_bits_be(id + 3, 5, 0, 40, (3ULL << 36) | (123456789ULL << 4));

    // bus trip 2024-03-10 18:25, line 715F location 1234, fare 4.40 BRL
    uint8_t *t0 = dump + (12 * TRANSIT_MFC_BLOCK_SIZE);
    uint8_t *t1 = t0 + TRANSIT_MFC_BLOCK_SIZE;
    uint8_t *t2 = t1 + TRANSIT_MFC_BLOCK_SIZE;
    uint32_t day = (uint32_t)(transit_days_from_civil(2024, 3, 10) - TRANSIT_DAYS_TO_2000);
    t0[0] = BILHETE_BUS;
    transit_set_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 8, 20, 1234);
    transit_set_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 28, 20, 0x715F);
    transit_set_bits_be(t0, TRANSIT_MFC_BLOCK_SIZE, 48, 14, 321);
    transit_set_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 36, 16, 440);
    transit_set_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 76, 14, day);
    transit_set_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 90, 11, (18 * 60) + 25);
    uint16_t crc = bilhete_crc16(t0, BILHETE_SECTOR_DATA - 2);
    t2[14] = (uint8_t)crc;
    t2[15] = (uint8_t)(crc >> 8);

    // balance 12.30 BRL
    for (uint8_t s = 5; s <= 8; s++) {
        uint8_t addr = (uint8_t)((s * 4) + 1);
        uint32_t v = (s == 8) ? 1230 : 0;
        bilhete_set_value_block(dump + ((s * 4) + 1) * TRANSIT_MFC_BLOCK_SIZE, v, addr);
        bilhete_set_value_block(dump + ((s * 4) + 2) * TRANSIT_MFC_BLOCK_SIZE, v, addr);
    }

    bool ok = transit_check("detected", is_valid_bilhete_card(dump, sizeof(dump)), 1);
    ok &= transit_check("trip CRC", bilhete_sector_crc_ok(dump, sizeof(dump), 3), 1);
    ok &= transit_check("balance", MemLeToUint4byte(dump + (33 * TRANSIT_MFC_BLOCK_SIZE)), 1230);
    char buf[32];
    bilhete_serial_str(buf, sizeof(buf), id);
    ok &= transit_check_str("serial", buf, "030 123456789");
    bilhete_datetime_str(buf, sizeof(buf), (uint32_t)transit_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 76, 14),
                         (uint32_t)transit_bits_be(t1, TRANSIT_MFC_BLOCK_SIZE, 90, 11));
    ok &= transit_check_str("trip time", buf, "2024-03-10 18:25:00");

    if (ok) {
        ok &= (bilhete_parser_parse(dump, sizeof(dump)) == PM3_SUCCESS);
    }

    dump[(21 * TRANSIT_MFC_BLOCK_SIZE) + 13] ^= 0x01;
    ok &= transit_check("bad value block rejected", is_valid_bilhete_card(dump, sizeof(dump)), 0);
    dump[(21 * TRANSIT_MFC_BLOCK_SIZE) + 13] ^= 0x01;
    ok &= transit_check("blank copy not used", bilhete_sector_crc_ok(dump, sizeof(dump), 4), 0);
    t1[0] ^= 0x01;
    ok &= transit_check("both trip CRCs bad rejected", is_valid_bilhete_card(dump, sizeof(dump)), 0);

    return transit_selftest_result("Bilhete Unico", ok);
}
