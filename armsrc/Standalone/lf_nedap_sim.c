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
#include "fpga_loader.h"
#include "lfops.h"
#include "util.h"
#include "dbprint.h"
#include "BigBuf.h"
#include "lfnedap.h"

#define MODULE_LONG_NAME    "LF Nedap simple simulator"

typedef struct _NEDAP_TAG {
    uint8_t subType;
    uint16_t customerCode;
    uint32_t id;

    uint8_t bIsLong;
} NEDAP_TAG;

static const NEDAP_TAG Tag = {.subType = 0x5, .customerCode = 0x123, .id = 42424, .bIsLong = 1};

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag);

void ModInfo(void) {
    DbpString("  " MODULE_LONG_NAME);
}

void RunMod(void) {
    int n;

    StandAloneMode();

    Dbprintf("[=] " MODULE_LONG_NAME " -- started");
    FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
    BigBuf_free_keep_EM();
    clear_trace();
    Dbprintf("[=] NEDAP (%s) - ID: " _GREEN_("%0*u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X"), Tag.bIsLong ? "128b" : "64b", ((Tag.subType >= 8) && (Tag.subType <= 11)) ? 6 : 5, Tag.id, Tag.subType, Tag.customerCode, Tag.customerCode);

    n = NedapPrepareBigBuffer(&Tag);
    if (n > 0) {
        do {
            WDT_HIT();

            if (data_available()) {
                break;
            }

            SimulateTagLowFrequency(n, 0, true);

        } while (BUTTON_HELD(1000) == BUTTON_NO_CLICK);
    } else {
        DbpString("Not enough memory");
    }

    Dbprintf("[=] " MODULE_LONG_NAME " -- exiting");

    LEDsoff();
}

static int NedapPrepareBigBuffer(const NEDAP_TAG *pTag) {
    int ret = 0;
    uint8_t data[16], phase = 0;
    uint16_t i, size = pTag->bIsLong ? sizeof(data) : (sizeof(data) / 2);

    size <<= 3;
    if (size * NEDAP_XS_ID_BIT_CYCLES <= BigBuf_max_traceLen()) {
        nedap_identity_generate(pTag->subType, pTag->customerCode, pTag->id, pTag->bIsLong, data);
        for (i = 0; i < size; i++) {
            biphaseSimBit(!((data[i / 8] >> (7 - i % 8)) & 1), &ret, NEDAP_XS_ID_BIT_CYCLES, &phase);
        }
    }
    return ret;
}
