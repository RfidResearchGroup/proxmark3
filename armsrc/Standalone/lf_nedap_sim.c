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
// Nedap identity and authentication simulation.
//-----------------------------------------------------------------------------
#include "standalone.h" // standalone definitions
#include "proxmark3_arm.h"
#include "appmain.h"
#include "util.h"
#include "dbprint.h"
#include "lfnedap.h"
#include "nedap.h"

#define MODULE_LONG_NAME    "LF Nedap simulator"

void ModInfo(void) {
    DbpString("  " MODULE_LONG_NAME);
}

void RunMod(void) {
    lf_nedap_sim_t request = {0};
    int ret;

    StandAloneMode();
    Dbprintf("[=] " MODULE_LONG_NAME " -- started");
    if (!NedapSimGetConfig(&request)) {
        request.id_len = sizeof(request.id);
        nedap_identity_generate(5, 0x123, 42424, true, request.id);
    }
    ret = NedapSimulate(&request, true);
    if ((ret != PM3_SUCCESS) && (ret != PM3_EOPABORTED)) {
        Dbprintf("Simulation error (%d)", ret);
    }
    Dbprintf("[=] " MODULE_LONG_NAME " -- exiting");
    LEDsoff();
}
