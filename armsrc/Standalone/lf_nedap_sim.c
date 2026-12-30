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
// Simulate a configured Nedap identity with optional XS authentication.
//-----------------------------------------------------------------------------
#include "standalone.h" // standalone definitions
#include "proxmark3_arm.h"
#include "appmain.h"
#include "fpga_apis.h"
#include "fpga_loader.h"
#include "lfops.h"
#include "util.h"
#include "dbprint.h"
#include "lfnedap.h"
#include "nedap.h"
#include "mbedtls/platform_util.h"
#ifdef WITH_FLASH
#include "spiffs.h"
#endif

#define MODULE_LONG_NAME    "LF Nedap simulator"
#define NEDAP_STANDALONE_SLOTS 4

#ifndef WITH_FLASH
// Entries generated with lf nedap create --no-flash.
static const lf_nedap_profile_t Profiles[NEDAP_STANDALONE_SLOTS] = {
    // lf nedap create --st 5 --cc 0x123 --id 42424 --long --no-flash
    {.id = (const uint8_t[]) {0xff, 0x8a, 0x24, 0x68, 0x1a, 0x43, 0x4b, 0xd1, 0x12, 0x09, 0x00, 0x87, 0x12, 0x01, 0xa5, 0x61}, .id_len = 16, .keys = NULL},
    // lf nedap create --st 5 --cc 0x123 --id 42425 --long --km 0123456789ABCDEF23456789ABCDEF01 --no-flash
    {.id = (const uint8_t[]) {0xff, 0x8a, 0x24, 0x69, 0x5a, 0x63, 0xca, 0x85, 0x12, 0x89, 0x00, 0x87, 0x12, 0x00, 0xf1, 0x30}, .id_len = 16, .keys = (const uint8_t[]) {/* Kchall */ 0x75, 0xcf, 0x99, 0xa5, 0xd2, 0x0c, 0xd1, 0x09, /* Kresp */ 0x79, 0xf4, 0x4b, 0x1d, 0xc9, 0xaa, 0x20, 0x36}},
    // lf nedap create --st 5 --cc 0x123 --id 42426 --long --no-flash
    {.id = (const uint8_t[]) {0xff, 0x8a, 0x24, 0x69, 0x3a, 0x63, 0x0a, 0xe3, 0x13, 0x09, 0x00, 0x87, 0x12, 0x01, 0x2d, 0xe2}, .id_len = 16, .keys = NULL},
    // lf nedap create --st 5 --cc 0x123 --id 42427 --long --kchall 5CD225FB2428C5E5 --kresp 23BE93ADD7457ACA --no-flash
    {.id = (const uint8_t[]) {0xff, 0x8a, 0x24, 0x68, 0x9a, 0x42, 0x4b, 0x59, 0x13, 0x89, 0x00, 0x87, 0x12, 0x00, 0x79, 0xb3}, .id_len = 16, .keys = (const uint8_t[]) {/* Kchall */ 0x5c, 0xd2, 0x25, 0xfb, 0x24, 0x28, 0xc5, 0xe5, /* Kresp */ 0x23, 0xbe, 0x93, 0xad, 0xd7, 0x45, 0x7a, 0xca}},
};
#else
static int NedapCheckProfileRead(uint32_t offset, const uint8_t *data, uint16_t len) {
    int ret = PM3_EFILE;

    (void)data;
    // Later chunks would overwrite the beginning of the profile buffer.
    if ((offset == 0) && (len <= (sizeof(((lf_nedap_sim_t *)0)->id) + sizeof(((lf_nedap_sim_t *)0)->key)))) {
        ret = PM3_SUCCESS;
    }
    return ret;
}
#endif

void ModInfo(void) {
    DbpString("  " MODULE_LONG_NAME);
}

void RunMod(void) {
    const lf_nedap_profile_t *profile;
    lf_nedap_sim_t request = {0};
    uint8_t mask = 0, slot = 0, phase;
    uint16_t i;
    int n, button, ret = PM3_SUCCESS;
    bool done = false;
#ifdef WITH_FLASH
    lf_nedap_profile_t profiles[NEDAP_STANDALONE_SLOTS];
    uint8_t data[NEDAP_STANDALONE_SLOTS][sizeof(request.id) + sizeof(request.key)] = {0};
    char filename[] = "nedap/card_a";
    int mounted, count, size;
#else
    const lf_nedap_profile_t *profiles = Profiles;
#endif

#ifdef WITH_FLASH
    mounted = rdv40_spiffs_lazy_mount();
    for (i = 0; i < NEDAP_STANDALONE_SLOTS; i++) {
        filename[sizeof(filename) - 2] = 'a' + i;
        if (exists_in_spiffs(filename)) {
            size = size_in_spiffs(filename);
            if ((size > 0) && (size <= (int)sizeof(data[i]))) {
                count = rdv40_spiffs_read_stream(filename, 0, size, data[i], sizeof(data[i]), NedapCheckProfileRead, RDV40_SPIFFS_SAFETY_NORMAL);
                if ((count == size) && nedap_profile_decode(data[i], size, &profiles[i])) {
                    mask |= 1 << i;
                }
            }
        }
    }
    rdv40_spiffs_lazy_mount_rollback(mounted);
#else
    for (i = 0; i < NEDAP_STANDALONE_SLOTS; i++) {
        if (nedap_xs_identity_valid(profiles[i].id, profiles[i].id_len)) {
            mask |= 1 << i;
        }
    }
#endif

    if (mask == 0) {
        DbpString("No Nedap profiles configured");
        ret = PM3_ENODATA;
    }
    StandAloneMode();
    Dbprintf("[=] " MODULE_LONG_NAME " -- started");

    if (ret == PM3_SUCCESS) {
        FpgaDownloadAndGo(FPGA_BITSTREAM_LF);
        WAIT_BUTTON_RELEASED();
        while ((mask & (1 << slot)) == 0) {
            slot = (slot + 1) % NEDAP_STANDALONE_SLOTS;
        }
        while (!done && ((ret == PM3_SUCCESS) || (ret == PM3_EOPABORTED))) {
            WDT_HIT();
            if (data_available()) {
                done = true;
            } else {
                profile = &profiles[slot];
                LEDsoff();
                LED(1 << slot, 0);
                Dbprintf("[=] Slot %c: NEDAP ( %ub ), %s", 'A' + slot, profile->id_len * 8, (profile->keys != NULL) ? "Kchall/Kresp" : "identity only");
                if (profile->keys != NULL) {
                    nedap_profile_to_sim(profile, &request);
                    ret = NedapSimulate(&request, false);
                    mbedtls_platform_zeroize(&request, sizeof(request));
                } else {
                    n = 0;
                    phase = 0;
                    for (i = 0; i < (profile->id_len * 8); i++) {
                        biphaseSimBit(!((profile->id[i / 8] >> (7 - (i % 8))) & 1), &n, NEDAP_XS_ID_BIT_CYCLES, &phase);
                    }
                    SimulateTagLowFrequency(n, 0, false);
                }
                if (data_available()) {
                    done = true;
                } else if ((ret == PM3_SUCCESS) || (ret == PM3_EOPABORTED)) {
                    button = BUTTON_HELD(1000);
                    if (button == BUTTON_HOLD) {
                        done = true;
                        WAIT_BUTTON_RELEASED();
                    } else {
                        // The click may already be released when simulation returns.
                        do {
                            slot = (slot + 1) % NEDAP_STANDALONE_SLOTS;
                        } while ((mask & (1 << slot)) == 0);
                    }
                }
            }
        }
    }

    if ((ret != PM3_SUCCESS) && (ret != PM3_EOPABORTED)) {
        Dbprintf("Nedap simulation failed ( %d )", ret);
    }
#ifdef WITH_FLASH
    mbedtls_platform_zeroize(data, sizeof(data));
#endif
    Dbprintf("[=] " MODULE_LONG_NAME " -- exiting");

    LEDsoff();
}
