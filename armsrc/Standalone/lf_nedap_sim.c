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
// This simple mode encode, then emulate a Nedap identificator until button pressed
//-----------------------------------------------------------------------------
#include "standalone.h" // standalone definitions
#include "proxmark3_arm.h"
#include "appmain.h"
#include "fpga_apis.h"
#include "fpga_loader.h"
#include "lfops.h"
#include "util.h"
#include "dbprint.h"
#include "string.h"
#include "BigBuf.h"
#include "crc16.h"
#include "lfnedap.h"

#define MODULE_LONG_NAME    "LF Nedap simple simulator"

typedef struct _NEDAP_TAG {
    uint8_t subType;
    uint16_t customerCode;
    uint32_t id;

    uint8_t bIsLong;
} NEDAP_TAG;

const NEDAP_TAG Tag = {.subType = 0x5, .customerCode = 0x123, .id = 42424, .bIsLong = 1};

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag);
static void biphaseSimBitInverted(uint8_t c, int *n, uint8_t *phase);
static void NedapGen(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data);
static void bytes_to_bytebits(const void *src, const size_t srclen, void *dest);

void ModInfo(void) {
    DbpString("  " MODULE_LONG_NAME);
}

void RunMod(void) {
    int n;

    StandAloneMode();

    Dbprintf("[=] " MODULE_LONG_NAME " -- started");
    FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
    Dbprintf("[=] NEDAP (%s) - ID: " _GREEN_("%0*u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X"), Tag.bIsLong ? "128b" : "64b", ((Tag.subType >= 8) && (Tag.subType <= 11)) ? 6 : 5, Tag.id, Tag.subType, Tag.customerCode, Tag.customerCode);

    n = NedapPrepareBigBuffer(&Tag);
    do {
        WDT_HIT();

        if (data_available()) {
            break;
        }

        SimulateTagLowFrequency(n, 0, true);

    } while (BUTTON_HELD(1000) == BUTTON_NO_CLICK);

    Dbprintf("[=] " MODULE_LONG_NAME " -- exiting");

    LEDsoff();
}

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag) {
    int ret = 0;
    uint8_t data[16], bitStream[sizeof(data) * 8], phase = 0;
    uint16_t i, size = pTag->bIsLong ? sizeof(data) : (sizeof(data) / 2);

    NedapGen(pTag->subType, pTag->customerCode, pTag->id, pTag->bIsLong, data);
    bytes_to_bytebits(data, size, bitStream);
    size <<= 3;

    for (i = 0; i < size; i++) {
        biphaseSimBitInverted(!bitStream[i], &ret, &phase);
    }
    if (phase == 1) { //run a second set inverted to keep phase in check
        for (i = 0; i < size; i++) {
            biphaseSimBitInverted(!bitStream[i], &ret, &phase);
        }
    }

    return ret;
}

static void biphaseSimBitInverted(uint8_t c, int *n, uint8_t *phase) {
    uint8_t *dest = BigBuf_get_addr();

    if (c) {
        memset(dest + (*n), c ^ 1 ^ *phase, 32);
        memset(dest + (*n) + 32, c ^ *phase, 32);
    } else {
        memset(dest + (*n), c ^ *phase, 64);
        *phase ^= 1;
    }
    *n += 64;
}

static void NedapGen(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data) { // 8 or 16
    static const uint8_t translateTable[10] = {8, 2, 1, 12, 4, 5, 10, 13, 0, 9};
    uint8_t buffer[7], i, tmp, carry = 0, id0, id1, id2, idxC0 = 0, idxC1, idxC2, idxC3, idxC4, idxC5;
    uint16_t checksum;
    uint8_t r0 = 0;
    uint8_t r1 = (uint8_t)((id % 100000) / 10000);
    uint8_t r2 = (uint8_t)((id % 10000) / 1000);
    uint8_t r3 = (uint8_t)((id % 1000) / 100);
    uint8_t r4 = (uint8_t)((id % 100) / 10);
    uint8_t r5 = (uint8_t)(id % 10);
    bool six_digits = (subType >= 8) && (subType <= 11);

    // first part
    idxC1 = (r1 + (customerCode & 7) + 7) % 10;
    if (six_digits) {
        r0 = (uint8_t)(id / 100000);
        idxC0 = (r0 + (customerCode & 7) + 7) % 10;
        idxC1 = (idxC0 + 1 + r1) % 10;
    }
    idxC2 = (idxC1 + 1 + r2) % 10;
    idxC3 = (idxC2 + 1 + r3) % 10;
    idxC4 = (idxC3 + 1 + r4) % 10;
    idxC5 = (idxC4 + 1 + r5) % 10;

    buffer[0] = 0xc0 | (subType & 0x0F);
    // Six-digit formats use an 8-bit customer code and one extra digit symbol.
    buffer[1] = six_digits ? (customerCode & 0xF0) | translateTable[idxC0] : (customerCode & 0x0FF0) >> 4;
    buffer[2] = ((customerCode & 0x000F) << 4) | translateTable[idxC1];
    buffer[3] = (translateTable[idxC2] << 4) | translateTable[idxC3];
    buffer[4] = (translateTable[idxC4] << 4) | translateTable[idxC5];

    // checksum
    init_table(CRC_XMODEM);
    checksum = crc16_xmodem(buffer, 5);

    buffer[6] = ((checksum & 0x000F) << 4) | (buffer[4] & 0x0F);
    buffer[5] = (checksum & 0x00F0) | ((buffer[4] & 0xF0) >> 4);
    buffer[4] = ((checksum & 0x0F00) >> 4) | (buffer[3] & 0x0F);
    buffer[3] = ((checksum & 0xF000) >> 8) | ((buffer[3] & 0xF0) >> 4);

    // carry calc
    for (i = 0; i < sizeof(buffer); i++) {
        tmp = buffer[sizeof(buffer) - 1 - i];
        data[7 - i] = ((tmp & 0x7F) << 1) | carry;
        carry = (tmp & 0x80) >> 7;
    }
    data[0] = 0xFE | carry;
    data[7] |= nedap_identity_parity(data);

    // second part
    if (isLong) {
        id0 = (r0 << 4) | r1;
        id1 = (r2 << 4) | r3;
        id2 = (r4 << 4) | r5;
        buffer[0] = id2;
        buffer[1] = id1;
        buffer[2] = id0;
        buffer[3] = NEDAP_ID_FIXED_0;
        buffer[4] = NEDAP_ID_FIXED_1;
        checksum = crc16_xmodem(buffer, 5);

        data[8] = (id2 >> 1);
        data[9] = ((id2 & 0x01) << 7) | (id1 >> 2);
        data[10] = ((id1 & 0x03) << 6) | (id0 >> 3);
        data[11] = ((id0 & 0x07) << 5) | (NEDAP_ID_FIXED_0 >> 4);
        data[12] = ((NEDAP_ID_FIXED_0 & 0x0F) << 4) | (NEDAP_ID_FIXED_1 >> 5);
        data[13] = ((NEDAP_ID_FIXED_1 & 0x1F) << 3) | (checksum >> 15);
        data[14] = ((checksum >> 7) & 0xfc) | ((checksum >> 8) & 1);
        data[15] = checksum & 0xff;
    }
}

static void bytes_to_bytebits(const void *src, const size_t srclen, void *dest) {
    const uint8_t *s = src;
    uint8_t *d = dest;
    uint8_t b;
    size_t i = srclen * 8, j = srclen;

    while (j--) {
        b = s[j];
        d[--i] = (b >> 0) & 1;
        d[--i] = (b >> 1) & 1;
        d[--i] = (b >> 2) & 1;
        d[--i] = (b >> 3) & 1;
        d[--i] = (b >> 4) & 1;
        d[--i] = (b >> 5) & 1;
        d[--i] = (b >> 6) & 1;
        d[--i] = (b >> 7) & 1;
    }
}
