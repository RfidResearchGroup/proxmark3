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
// Skylanders figure parser for MIFARE Classic dumps
//
// Block 1 layout from hf_mf_tnp3_dump.lua and the Flipper Zero skylanders plugin (GPLv3),
// variants from Dolphin Skylander.cpp fd7d53a7f7 (GPL-2.0-or-later) and Cemu
// nsyshid/Skylander.cpp 5b8d513383 (MPL-2.0), figure names from the Flipper skylanders.nfc asset
//-----------------------------------------------------------------------------

#include "parseskylanders.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN, MemLeToUint2byte
#include "crc16.h"              // init_table, crc16_ccitt
#include "jansson.h"
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "parsetransitmfc.h"

#define SKYLANDERS_KEY_A        0x4B0B20107CCB
#define SKYLANDERS_TABLE        "parsers/skylanders"

static const transit_mfc_key_t skylanders_keys[] = {
    {0, TRANSIT_MFC_KEY_A, SKYLANDERS_KEY_A},
};

const transit_mfc_keyset_t skylanders_keyset = { skylanders_keys, ARRAYLEN(skylanders_keys), false };

bool is_valid_skylanders_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_block(dump, dumplen, 0, 3) == NULL) {
        return false;
    }
    return transit_mfc_keyset_match_dump(&skylanders_keyset, dump, dumplen);
}

// entry for figure and variant, else the figure only entry
static const json_t *skylanders_lookup(uint16_t figure, uint16_t variant) {
    char id[8];
    char var[8];
    snprintf(id, sizeof(id), "%04X", figure);
    snprintf(var, sizeof(var), "%04X", variant);

    const json_t *root = transit_table(SKYLANDERS_TABLE);
    const json_t *fallback = NULL;
    for (size_t i = 0; root != NULL && i < json_array_size(root); i++) {
        const json_t *e = json_array_get(root, i);
        const char *eid = json_string_value(json_object_get(e, "id"));
        if (eid == NULL || strcmp(eid, id) != 0) {
            continue;
        }

        const char *evar = json_string_value(json_object_get(e, "variant"));
        if (evar == NULL) {
            fallback = e;
        } else if (strcmp(evar, var) == 0) {
            return e;
        }
    }
    return fallback;
}

static const char *skylanders_field(const json_t *e, const char *field) {
    return (e == NULL) ? NULL : json_string_value(json_object_get(e, field));
}

// CRC-16/CCITT-FALSE over blocks 0 and 1 up to byte 0x1D, stored little endian at 0x1E
static bool skylanders_crc_ok(const uint8_t *dump) {
    init_table(CRC_CCITT);
    return crc16_ccitt(dump, 0x1E) == MemLeToUint2byte(dump + 0x1E);
}

int skylanders_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_skylanders_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    const uint8_t *b1 = transit_mfc_block(dump, dumplen, 0, 1);
    uint16_t figure = MemLeToUint2byte(b1);
    uint16_t variant = MemLeToUint2byte(b1 + 12);
    const json_t *e = skylanders_lookup(figure, variant);
    const char *name = skylanders_field(e, "name");
    const char *element = skylanders_field(e, "element");
    const char *group = skylanders_field(e, "group");
    const char *game = skylanders_field(e, "game");

    transit_print_header("Skylanders");
    transit_print_kv("UID", "%s", sprint_hex_inrow(dump, transit_mfc_uid_len(dump, dumplen)));
    transit_print_kv("Figure", _YELLOW_("%s"), name ? name : "unknown");
    if (element != NULL) {
        transit_print_kv("Element", "%s", element);
    }
    if (group != NULL) {
        transit_print_kv("Group", "%s", group);
    }

    if (game != NULL) {
        transit_print_kv("Game", "%s", game);
    }
    transit_print_kv("Figure ID", "%04X ( %u )", figure, figure);
    transit_print_kv("Variant", "%04X", variant);
    transit_print_kv("Trading card ID", "%s", sprint_hex_inrow(b1 + 4, 8));
    transit_print_kv("Checksum", "%s", skylanders_crc_ok(dump) ? _GREEN_("ok") : _RED_("fail"));
    return PM3_SUCCESS;
}

int skylanders_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Skylanders decode");

    uint8_t dump[1024] = {0};
    const uint8_t b0[] = {
        0x11, 0x22, 0x33, 0x44, 0x44, 0x81, 0x01, 0x0F,
        0xC4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12
    };
    // figure 01CE variant 3402 is Snap Shot (Dark)
    const uint8_t b1[] = {
        0xCE, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x02, 0x34, 0xDE, 0xCA
    };
    memcpy(dump, b0, sizeof(b0));
    memcpy(dump + 16, b1, sizeof(b1));
    transit_mfc_set_key(dump, sizeof(dump), 0, false, SKYLANDERS_KEY_A);

    bool ok = transit_check("detected", is_valid_skylanders_card(dump, sizeof(dump)), 1);
    ok &= transit_mfc_check_identify("identify", dump, sizeof(dump), "Skylanders", TRANSIT_ID_MATCH);
    ok &= transit_check("checksum", skylanders_crc_ok(dump), 1);
    ok &= transit_check_str("figure and variant", skylanders_field(skylanders_lookup(0x01CE, 0x3402), "name"), "Snap Shot (Dark)");
    ok &= transit_check_str("element", skylanders_field(skylanders_lookup(0x01CE, 0x3402), "element"), "water");
    ok &= transit_check_str("game", skylanders_field(skylanders_lookup(0x01CE, 0x3402), "game"), "trap team");
    ok &= transit_check_str("figure only", skylanders_field(skylanders_lookup(0x00D2, 0x1234), "name"), "Trap - Magic");

    dump[16] ^= 0x01;
    ok &= transit_check("bad checksum seen", skylanders_crc_ok(dump), 0);
    transit_mfc_set_key(dump, sizeof(dump), 0, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_skylanders_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Skylanders", ok);
}
