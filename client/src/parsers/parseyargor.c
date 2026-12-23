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
// YarGorTrans (Yaroslavl) parser for MIFARE Classic dumps
// Route names from resources/stations/yargor_lines.json, Metrodroid data/yargor (GPLv3).
//-----------------------------------------------------------------------------

#include "parseyargor.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"             // MemLeToUint4byte
#include "ui.h"                     // PrintAndLogEx
#include "util.h"                   // sprint_hex_inrow
#include "mbedtls/md5.h"
#include "parsetransit.h"
#include "parsetransitmfc.h"

#define YARGOR_SALT             "yaroslavl"
#define YARGOR_SUB_SECTOR       10
#define YARGOR_TRIP_SECTOR      12
#define YARGOR_SERIAL_BASE      90000000000ULL

// md5(salt || key || salt) of the sector 10 keys, from Metrodroid; the keys are not public
static const uint8_t yargor_digests[][16] = {
    {0x0D, 0xEA, 0xF0, 0x60, 0x98, 0xF0, 0xF7, 0xAB, 0x47, 0xA7, 0xEA, 0x22, 0x94, 0x5E, 0xE8, 0x1A},
    {0x67, 0x75, 0xE7, 0xC1, 0xA7, 0x3E, 0x0E, 0x9C, 0x98, 0x16, 0x7A, 0x76, 0x65, 0xEF, 0x4B, 0xC1},
};

static bool yargor_key_digest(const uint8_t *key, const char *salt, uint8_t *md) {
    uint8_t buf[32];
    size_t sl = strlen(salt);
    if ((2 * sl) + 6 > sizeof(buf)) {
        return false;
    }
    memcpy(buf, salt, sl);
    memcpy(buf + sl, key, 6);
    memcpy(buf + sl + 6, salt, sl);
    return mbedtls_md5_ret(buf, (2 * sl) + 6, md) == 0;
}

static bool yargor_key_matches(const uint8_t *key) {
    uint8_t md[16];
    if (yargor_key_digest(key, YARGOR_SALT, md) == false) {
        return false;
    }
    for (size_t i = 0; i < ARRAYLEN(yargor_digests); i++) {
        if (memcmp(md, yargor_digests[i], sizeof(md)) == 0) {
            return true;
        }
    }
    return false;
}

bool is_valid_yargor_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *t = transit_mfc_block(dump, dumplen, YARGOR_SUB_SECTOR, 3);
    if (t == NULL || transit_mfc_block(dump, dumplen, YARGOR_TRIP_SECTOR, 0) == NULL) {
        return false;
    }
    return yargor_key_matches(t) || yargor_key_matches(t + 10);
}

static const char *yargor_sub_str(uint16_t type) {
    switch (type) {
        case 0x9613:
            return "Weekday tram";
        case 0x9615:
            return "Weekday trolleybus";
        case 0x9621:
            return "All day, all transport";
        default:
            return "unknown";
    }
}

static const char *yargor_mode_str(uint16_t route) {
    switch (route / 100) {
        case 0:
        case 20:
            return "bus";
        case 1:
            return "tram";
        case 2:
        case 3:
            return "trolleybus";
        default:
            return "other";
    }
}

// bus, tram, trolleybus bits
static void yargor_transports_str(char *out, size_t outlen, uint8_t v) {
    static const char *const names[] = { "bus", "tram", "trolleybus" };
    size_t o = 0;
    out[0] = '\0';
    for (uint8_t i = 0; i < 8 && o < outlen; i++) {
        if ((v & (1 << i)) == 0) {
            continue;
        }
        int w;
        if (i < ARRAYLEN(names)) {
            w = snprintf(out + o, outlen - o, "%s%s", (o != 0) ? ", " : "", names[i]);
        } else {
            w = snprintf(out + o, outlen - o, "%sbit %u", (o != 0) ? ", " : "", i);
        }
        if (w < 0) {
            break;
        }
        o += (size_t)w;
    }
}

// BCD yy mm dd hh mm ss
static bool yargor_bcd_time_str(char *out, size_t outlen, const uint8_t *b) {
    int v[6];
    for (uint8_t i = 0; i < 6; i++) {
        v[i] = transit_bcd(b[i]);
        if (v[i] < 0) {
            return false;
        }
    }
    snprintf(out, outlen, "%04d-%02d-%02d %02d:%02d:%02d", v[0] + 2000, v[1], v[2], v[3], v[4], v[5]);
    return true;
}

// card layout without the key check, the keys are not public
static void yargor_print(const uint8_t *dump, size_t dumplen) {
    const uint8_t *s0 = dump;
    const uint8_t *sub0 = transit_mfc_block(dump, dumplen, YARGOR_SUB_SECTOR, 0);
    const uint8_t *sub1 = transit_mfc_block(dump, dumplen, YARGOR_SUB_SECTOR, 1);
    const uint8_t *trip = transit_mfc_block(dump, dumplen, YARGOR_TRIP_SECTOR, 0);
    char buf[64];

    transit_print_header("YarGorTrans (Yaroslavl)");
    snprintf(buf, sizeof(buf), "%011" PRIu64, (uint64_t)(YARGOR_SERIAL_BASE + MemLeToUint4byte(s0)));
    transit_print_kv("Serial", _YELLOW_("%.4s.%s"), buf, buf + 4);

    uint16_t type = (uint16_t)transit_bits_be(sub0, 2, 0, 16);
    transit_print_kv("Subscription", _YELLOW_("%s") " ( %04X )", yargor_sub_str(type), type);
    transit_print_kv("Valid", "%04u-%02u-%02u to %04u-%02u-%02u", sub0[2] + 2000, sub0[3], sub0[4], sub0[5] + 2000, sub0[6], sub0[7]);
    yargor_transports_str(buf, sizeof(buf), sub0[14]);
    transit_print_kv("Transports", "%s", buf);
    transit_print_kv("Purchased", "%04u-%02u-%02u %02u:%02u", sub1[0] + 2000, sub1[1], sub1[2], sub1[3], sub1[4]);
    transit_print_kv("L", "%s", sprint_hex_inrow(sub0 + 8, 6));
    transit_print_kv("M", "%02X", sub0[15]);
    transit_print_kv("N", "%s", sprint_hex_inrow(sub1 + 5, 5));
    transit_print_kv("Checksum", "%s", sprint_hex_inrow(sub1 + 10, 6));

    if (trip[9] == 0) {
        transit_print_kv("Last trip", "none");
        return;
    }
    uint16_t route = (uint16_t)(trip[3] | (trip[4] << 8));
    if (yargor_bcd_time_str(buf, sizeof(buf), trip + 9) == false) {
        snprintf(buf, sizeof(buf), "%s", sprint_hex_inrow(trip + 9, 6));
    }
    // route name from the table, else the last two digits
    char sid[12], line[16];
    snprintf(sid, sizeof(sid), "%08X", route);
    const char *name = transit_station_field("yargor_lines", sid, "name");
    if (name != NULL) {
        snprintf(line, sizeof(line), "%s", name);
    } else {
        snprintf(line, sizeof(line), "%u", route % 100);
    }
    transit_print_kv("Last trip", _YELLOW_("%s") "  %s %s, vehicle %u, track %u, A %02X B %04X", buf,
                     yargor_mode_str(route), line, trip[0] | (trip[1] << 8), (unsigned)transit_bits_be(trip + 7, 2, 0, 16),
                     trip[2], trip[5] | (trip[6] << 8));
}

int yargor_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_yargor_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }
    yargor_print(dump, dumplen);
    return PM3_SUCCESS;
}

// Synthetic card built from the layout; the digest is checked with the public Bonobus key
int yargor_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing YarGorTrans decode");

    static uint8_t dump[16 * 4 * TRANSIT_MFC_BLOCK_SIZE];
    memset(dump, 0, sizeof(dump));
    const uint8_t uid[] = { 0x78, 0x56, 0x34, 0x12 };
    memcpy(dump, uid, sizeof(uid));

    // all day subscription 2024-02-01 .. 2024-02-29, bus and trolleybus
    uint8_t *sub0 = dump + (40 * TRANSIT_MFC_BLOCK_SIZE);
    const uint8_t s0[] = { 0x96, 0x21, 24, 2, 1, 24, 2, 29 };
    memcpy(sub0, s0, sizeof(s0));
    sub0[14] = 0x05;
    const uint8_t s1[] = { 24, 1, 30, 12, 5 };
    memcpy(sub0 + TRANSIT_MFC_BLOCK_SIZE, s1, sizeof(s1));

    // trolleybus 9, vehicle 1234, 2024-02-03 08:15:59
    uint8_t *trip = dump + (48 * TRANSIT_MFC_BLOCK_SIZE);
    trip[0] = 0xD2;
    trip[1] = 0x04;
    trip[3] = 209 & 0xFF;
    trip[4] = 209 >> 8;
    const uint8_t when[] = { 0x24, 0x02, 0x03, 0x08, 0x15, 0x59 };
    memcpy(trip + 9, when, sizeof(when));

    const uint8_t cadiz_key[] = { 0x01, 0x72, 0x06, 0x6B, 0x2F, 0x03 };
    const uint8_t cadiz_md[] = { 0xCC, 0x2F, 0x0D, 0x40, 0x5A, 0x49, 0x68, 0xF9, 0x51, 0x00, 0xF7, 0x76, 0x16, 0x19, 0x29, 0xF6 };
    uint8_t md[16] = {0};
    bool ok = transit_check("digest", yargor_key_digest(cadiz_key, "cadiz", md) && memcmp(md, cadiz_md, sizeof(md)) == 0, 1);
    ok &= transit_check("unknown key rejected", is_valid_yargor_card(dump, sizeof(dump)), 0);
    char buf[32];
    ok &= transit_check("trip time decoded", yargor_bcd_time_str(buf, sizeof(buf), trip + 9), 1);
    ok &= transit_check_str("trip time", buf, "2024-02-03 08:15:59");
    ok &= transit_check_str("route name", transit_station_field("yargor_lines", "0000005B", "name"), "9");
    yargor_transports_str(buf, sizeof(buf), sub0[14]);
    ok &= transit_check_str("transports", buf, "bus, trolleybus");
    ok &= transit_check_str("mode", yargor_mode_str(209), "trolleybus");

    if (ok) {
        yargor_print(dump, sizeof(dump));
    }
    return transit_selftest_result("YarGorTrans", ok);
}
