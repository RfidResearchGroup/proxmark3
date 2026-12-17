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
// Bambu Lab filament spool tag parser for MIFARE Classic dumps
//
// Layout from the Bambu Research Group RFID-Tag-Guide and the Flipper Zero bambu
// plugin by U-Zyn Chua (GPLv3), filament names from Bambu-Lab-RFID-Library.
//-----------------------------------------------------------------------------

#include "parsebambu.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemLeToUint2byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "generator.h"          // mfc_algo_bambu_one
#include "parsetransit.h"
#include "parsetransitmfc.h"

#define BAMBU_TABLE             "parsers/bambu_filaments"

static const uint8_t *bambu_block(const uint8_t *dump, size_t dumplen, uint8_t blockno) {
    return transit_mfc_block(dump, dumplen, blockno / 4, blockno % 4);
}

bool is_valid_bambu_card(const uint8_t *dump, size_t dumplen) {
    const uint8_t *b1 = bambu_block(dump, dumplen, 1);
    if (dumplen != 1024 || transit_mfc_uid_len(dump, dumplen) != 4 || b1 == NULL) {
        return false;
    }

    uint8_t uid[4];
    memcpy(uid, dump, sizeof(uid));
    uint64_t key = 0;
    if (mfc_algo_bambu_one(uid, 0, 0, &key) != PM3_SUCCESS) {
        return false;
    }
    return (transit_mfc_key(dump, dumplen, 0, false) == key) && (b1[8] == 'G') && (b1[9] == 'F');
}

// printable prefix of a zero padded field
static void bambu_str(char *out, const uint8_t *src, size_t len) {
    size_t i = 0;
    for (; i < len && src[i] >= 0x20 && src[i] <= 0x7E; i++) {
        out[i] = (char)src[i];
    }
    out[i] = '\0';
}

static float bambu_float(const uint8_t *p) {
    uint32_t u = MemLeToUint4byte(p);
    float f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

// "A00-K00" and "A00-K0" name the same filament, the table holds the short form
static const char *bambu_filament(const char *variant, const char *field) {
    const char *v = transit_table_field(BAMBU_TABLE, variant, field);
    const char *dash = strchr(variant, '-');
    if (v != NULL || dash == NULL || dash[1] == '\0') {
        return v;
    }

    const char *digits = dash + 2;
    for (const char *p = digits; *p; p++) {
        if (isdigit((unsigned char)*p) == 0) {
            return NULL;
        }
    }
    while (digits[0] == '0' && digits[1] != '\0') {
        digits++;
    }

    char shortid[16];
    snprintf(shortid, sizeof(shortid), "%.*s%s", (int)(dash + 2 - variant), variant, digits);
    return transit_table_field(BAMBU_TABLE, shortid, field);
}

int bambu_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_bambu_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    char variant[9], material[9], type[17], detail[17], date[17], shortdate[17];
    const uint8_t *b1 = bambu_block(dump, dumplen, 1);
    const uint8_t *b5 = bambu_block(dump, dumplen, 5);
    const uint8_t *b6 = bambu_block(dump, dumplen, 6);
    const uint8_t *b8 = bambu_block(dump, dumplen, 8);
    const uint8_t *b16 = bambu_block(dump, dumplen, 16);
    bambu_str(variant, b1, 8);
    bambu_str(material, b1 + 8, 8);
    bambu_str(type, bambu_block(dump, dumplen, 2), 16);
    bambu_str(detail, bambu_block(dump, dumplen, 4), 16);
    bambu_str(date, bambu_block(dump, dumplen, 12), 16);
    bambu_str(shortdate, bambu_block(dump, dumplen, 13), 16);

    // YYYY_MM_DD_HH_MM
    if (strlen(date) == 16 && date[4] == '_' && date[7] == '_' && date[10] == '_' && date[13] == '_') {
        date[4] = '-';
        date[7] = '-';
        date[10] = ' ';
        date[13] = ':';
    }

    const char *color = bambu_filament(variant, "color");
    const char *code = bambu_filament(variant, "code");

    transit_print_header("Bambu Lab filament");
    transit_print_kv("UID", "%s", sprint_hex_inrow(dump, 4));
    transit_print_kv("Type", _YELLOW_("%s"), detail);
    transit_print_kv("Filament type", "%s", type);
    transit_print_kv("Color name", "%s", color ? color : "unknown");
    transit_print_kv("Color", "#%02X%02X%02X, alpha %02X", b5[0], b5[1], b5[2], b5[3]);
    transit_print_kv("Filament code", "%s", code ? code : "unknown");
    transit_print_kv("Material ID", "%s", material);
    transit_print_kv("Variant ID", "%s", variant);
    transit_print_kv("Produced", "%s", date);
    transit_print_kv("Short date", "%s", shortdate);

    transit_print_section("Settings");
    transit_print_kv("Hotend", "%u - %u C", MemLeToUint2byte(b6 + 10), MemLeToUint2byte(b6 + 8));
    transit_print_kv("Bed", "%u C, type %u", MemLeToUint2byte(b6 + 6), MemLeToUint2byte(b6 + 4));
    transit_print_kv("Drying", "%u C for %u h", MemLeToUint2byte(b6), MemLeToUint2byte(b6 + 2));
    transit_print_kv("Nozzle", ">= %.2f mm", (double)bambu_float(b8 + 12));
    transit_print_kv("X Cam info", "%s", sprint_hex_inrow(b8, 12));

    transit_print_section("Spool");
    transit_print_kv("Weight", "%u g", MemLeToUint2byte(b5 + 4));
    transit_print_kv("Diameter", "%.2f mm", (double)bambu_float(b5 + 8));
    transit_print_kv("Width", "%.2f mm", MemLeToUint2byte(bambu_block(dump, dumplen, 10) + 4) / 100.0);
    transit_print_kv("Length", "%u m", MemLeToUint2byte(bambu_block(dump, dumplen, 14) + 4));
    transit_print_kv("Tray UID", "%s", sprint_hex_inrow(bambu_block(dump, dumplen, 9), 16));

    // block 16 format 2 carries a second color, stored ABGR
    if (MemLeToUint2byte(b16) == 0x0002) {
        transit_print_kv("Colors", "%u", MemLeToUint2byte(b16 + 2));
        transit_print_kv("Second color", "#%02X%02X%02X, alpha %02X", b16[7], b16[6], b16[5], b16[4]);
    }
    return PM3_SUCCESS;
}

int bambu_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Bambu Lab decode");

    // PLA Basic Gradient, Arctic Whisper, from Bambu-Lab-RFID-Library
    static const struct {
        uint8_t blockno;
        uint8_t data[16];
    } blocks[] = {
        {0, {0x02, 0x07, 0xA6, 0xEE, 0x4D, 0x08, 0x04, 0x00, 0x05, 0xCE, 0xB3, 0xDE, 0x65, 0xBF, 0x81, 0x90}},
        {1, {0x41, 0x30, 0x30, 0x2D, 0x4D, 0x30, 0x00, 0x00, 0x47, 0x46, 0x41, 0x30, 0x30, 0x00, 0x00, 0x00}},
        {2, {0x50, 0x4C, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {3, {0x2A, 0x15, 0x6A, 0x5C, 0x51, 0x9F, 0x87, 0x87, 0x87, 0x69, 0xF7, 0xFA, 0x09, 0x14, 0x61, 0xFE}},
        {4, {0x50, 0x4C, 0x41, 0x20, 0x42, 0x61, 0x73, 0x69, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {5, {0x9C, 0xDB, 0xD9, 0xFF, 0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x00, 0x00, 0x00, 0x00}},
        {6, {0x37, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE6, 0x00, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {8, {0x88, 0x13, 0xD0, 0x07, 0xE8, 0x03, 0xE8, 0x03, 0xCD, 0xCC, 0x4C, 0x3F, 0xCD, 0xCC, 0x4C, 0x3E}},
        {10, {0x00, 0x00, 0x00, 0x00, 0xE1, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {12, {0x32, 0x30, 0x32, 0x36, 0x5F, 0x30, 0x32, 0x5F, 0x30, 0x35, 0x5F, 0x31, 0x33, 0x5F, 0x35, 0x31}},
        {14, {0x00, 0x00, 0x00, 0x00, 0x4A, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
    };

    uint8_t dump[1024] = {0};
    for (size_t i = 0; i < ARRAYLEN(blocks); i++) {
        memcpy(dump + (blocks[i].blockno * 16), blocks[i].data, 16);
    }

    char s[17];
    bool ok = transit_check("detected", is_valid_bambu_card(dump, sizeof(dump)), 1);
    bambu_str(s, dump + (4 * 16), 16);
    ok &= transit_check_str("type", s, "PLA Basic");
    ok &= transit_check_str("color name", bambu_filament("A00-M0", "color"), "Arctic Whisper");
    ok &= transit_check_str("padded variant", bambu_filament("A00-M00", "code"), "10900");
    ok &= transit_check("weight", MemLeToUint2byte(dump + (5 * 16) + 4), 1000);
    ok &= transit_check("diameter x100", (uint64_t)(bambu_float(dump + (5 * 16) + 8) * 100), 175);
    ok &= transit_check("spool width", MemLeToUint2byte(dump + (10 * 16) + 4), 6625);
    ok &= transit_check("length", MemLeToUint2byte(dump + (14 * 16) + 4), 330);

    dump[(3 * 16)] ^= 0x01;
    ok &= transit_check("wrong key rejected", is_valid_bambu_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Bambu Lab", ok);
}
