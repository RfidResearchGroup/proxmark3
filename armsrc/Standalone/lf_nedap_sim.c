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
// lots of code from client side, cmdlfnedap, util, etc.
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
#include "lfnedap.h"

#define MODULE_LONG_NAME    "LF Nedap simple simulator"

typedef struct _NEDAP_TAG {
    uint8_t subType;
    uint16_t customerCode;
    uint32_t id;

    uint8_t bIsLong;
} NEDAP_TAG, *PNEDAP_TAG;

const NEDAP_TAG Tag = {.subType = 0x5, .customerCode = 0x123, .id = 42424, .bIsLong = 1};

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag);
static void biphaseSimBitInverted(uint8_t c, int *n, uint8_t *phase);

void ModInfo(void) {
    DbpString("  " MODULE_LONG_NAME);
}

void RunMod(void) {
    int n;

    StandAloneMode();

    Dbprintf("[=] " MODULE_LONG_NAME " -- started");
    FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
    Dbprintf("[=] NEDAP (%s) - ID: " _GREEN_("%05u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X"), Tag.bIsLong ? "128b" : "64b", Tag.id, Tag.subType, Tag.customerCode, Tag.customerCode);

    n = NedapPrepareBigBuffer(&Tag);
    if (n > 0) {
        do {
            WDT_HIT();

            if (data_available())
                break;

            SimulateTagLowFrequency(n, 0, true);

        } while (BUTTON_HELD(1000) == BUTTON_NO_CLICK);
    }

    Dbprintf("[=] " MODULE_LONG_NAME " -- exiting");

    LEDsoff();
}

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag) {
    int ret = 0;
    uint8_t data[16], phase = 0;
    uint16_t i, size = pTag->bIsLong ? sizeof(data) : (sizeof(data) / 2);

    if (nedap_generate(pTag->subType, pTag->customerCode, pTag->id, pTag->bIsLong, data)) {
        size <<= 3;
        for (i = 0; i < size; i++) {
            biphaseSimBitInverted(!((data[i / 8] >> (7 - i % 8)) & 1), &ret, &phase);
        }
        if (phase == 1) { //run a second set inverted to keep phase in check
            for (i = 0; i < size; i++) {
                biphaseSimBitInverted(!((data[i / 8] >> (7 - i % 8)) & 1), &ret, &phase);
            }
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
