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
// Disney Infinity figure parser for MIFARE Classic Mini dumps
//
// Keys and block 1 layout from hf_mf_mini_dumpdecrypt.lua, names from default_toys_di.lua
//-----------------------------------------------------------------------------

#include "parsedisneyinfinity.h"

#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // MemBeToUint4byte
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "generator.h"          // mfc_algo_di_one
#include "mbedtls/sha1.h"
#include "crypto/libpcrypto.h"  // aes_decode
#include "parsetransit.h"
#include "parsetransitmfc.h"

#define DI_UID_LEN              7
#define DI_TABLE                "parsers/disney_infinity"

bool is_valid_disneyinfinity_card(const uint8_t *dump, size_t dumplen) {
    if (transit_mfc_uid_len(dump, dumplen) != DI_UID_LEN || transit_mfc_block(dump, dumplen, 0, 3) == NULL) {
        return false;
    }

    uint8_t uid[DI_UID_LEN];
    memcpy(uid, dump, sizeof(uid));
    uint64_t key = 0;
    if (mfc_algo_di_one(uid, 0, 0, &key) != PM3_SUCCESS) {
        return false;
    }
    return transit_mfc_key(dump, dumplen, 0, false) == key;
}

// AES-128 key: SHA1 of a constant, "(c) Disney 2013" and the UID, words byte swapped
static void di_aes_key(const uint8_t *uid, uint8_t *key) {
    static const uint8_t foo[] = {
        0xAF, 0x62, 0xD2, 0xEC, 0x04, 0x91, 0x96, 0x8C,
        0xC5, 0x2A, 0x1A, 0x71, 0x65, 0xF8, 0x65, 0xFE
    };
    static const char bar[] = "(c) Disney 2013";

    uint8_t in[sizeof(foo) + sizeof(bar) - 1 + DI_UID_LEN];
    memcpy(in, foo, sizeof(foo));
    memcpy(in + sizeof(foo), bar, sizeof(bar) - 1);
    memcpy(in + sizeof(foo) + sizeof(bar) - 1, uid, DI_UID_LEN);

    uint8_t hash[20];
    mbedtls_sha1(in, sizeof(in), hash);
    for (uint8_t i = 0; i < 16; i++) {
        key[i] = hash[(i & ~3) + (3 - (i & 3))];
    }
}

// reflected CRC-32, init 0, no final xor
static uint32_t di_crc32(const uint8_t *d, size_t n) {
    uint32_t crc = 0;
    for (size_t i = 0; i < n; i++) {
        crc ^= d[i];
        for (uint8_t b = 0; b < 8; b++) {
            crc = (crc & 1) ? (crc >> 1) ^ 0xEDB88320 : (crc >> 1);
        }
    }
    return crc;
}

static void di_decrypt_block(const uint8_t *dump, const uint8_t *blk, uint8_t *out) {
    uint8_t key[16];
    uint8_t in[16];
    di_aes_key(dump, key);
    memcpy(in, blk, sizeof(in));
    aes_decode(NULL, key, in, out, sizeof(in));
}

int disneyinfinity_parser_parse(const uint8_t *dump, size_t dumplen) {
    if (is_valid_disneyinfinity_card(dump, dumplen) == false) {
        return PM3_EINVARG;
    }

    uint8_t b1[16];
    di_decrypt_block(dump, transit_mfc_block(dump, dumplen, 0, 1), b1);
    uint32_t figure = MemBeToUint4byte(b1);
    bool crc_ok = (di_crc32(b1, 12) == MemBeToUint4byte(b1 + 12));

    char id[12];
    snprintf(id, sizeof(id), "%u", figure);
    const char *name = transit_table_field(DI_TABLE, id, "name");
    const char *edition = transit_table_field(DI_TABLE, id, "edition");

    transit_print_header("Disney Infinity");
    transit_print_kv("UID", "%s", sprint_hex_inrow(dump, DI_UID_LEN));
    transit_print_kv("Figure", _YELLOW_("%s"), name ? name : "unknown");
    transit_print_kv("Figure ID", "%u", figure);
    if (edition != NULL) {
        transit_print_kv("Edition", "%s.0", edition);
    }
    transit_print_kv("Block 1", "%s", sprint_hex_inrow(b1, sizeof(b1)));
    transit_print_kv("Checksum", "%s", crc_ok ? _GREEN_("ok") : _RED_("fail"));
    transit_print_kv("Key A", "%012" PRIX64, transit_mfc_key(dump, dumplen, 0, false));
    return PM3_SUCCESS;
}

int disneyinfinity_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing Disney Infinity decode");

    // UID and key from the hf_mf_mini_dumpdecrypt.lua self test, block 1 is figure 1000003
    uint8_t dump[320] = {0};
    const uint8_t uid[] = {0x04, 0x56, 0x26, 0x3A, 0x87, 0x3A, 0x80};
    const uint8_t enc[] = {
        0xF3, 0x06, 0xD3, 0xA0, 0x99, 0x02, 0xF2, 0x58,
        0x73, 0x19, 0x84, 0xED, 0x08, 0x52, 0xFD, 0x5B
    };
    memcpy(dump, uid, sizeof(uid));
    memcpy(dump + 16, enc, sizeof(enc));
    transit_mfc_set_key(dump, sizeof(dump), 0, false, 0x29564AF75805);

    uint8_t b1[16];
    di_decrypt_block(dump, enc, b1);
    bool ok = transit_check("detected", is_valid_disneyinfinity_card(dump, sizeof(dump)), 1);
    ok &= transit_check_str("block 1", sprint_hex_inrow(b1, sizeof(b1)), "000F42430D0A14000001D11F5D738517");
    ok &= transit_check("checksum", di_crc32(b1, 12), MemBeToUint4byte(b1 + 12));
    ok &= transit_check_str("figure", transit_table_field(DI_TABLE, "1000003", "name"), "Captain Jack Sparrow");

    transit_mfc_set_key(dump, sizeof(dump), 0, false, 0xFFFFFFFFFFFF);
    ok &= transit_check("wrong key rejected", is_valid_disneyinfinity_card(dump, sizeof(dump)), 0);
    return transit_selftest_result("Disney Infinity", ok);
}
