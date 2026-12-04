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
// Proxmark5 CC controller (TUSB320) of the CEP (Type-C Extended Port)
//-----------------------------------------------------------------------------

#include "pm5_cep_cc.h"
#include "i2c_apis.h"
#include "ticks_apis.h"

#define CEP_CC_CONTROLLER_ADDR   0x47
#define CEP_CC_STATUS_REG        0x09
#define CEP_CC_INT_LATCH         0x10
#define CEP_CC_POLL_MS           50

static bool cep_cc_status(uint8_t *status) {
    // I2C_init() must be preceded by StartTicks(), like everywhere else -
    // LF/HF code calls StopTicks() when done, and this poll can land after
    // that (see bwm_lowbatt_poll() for the same pattern).
    StartTicks();
    I2C_init(true);
    return I2C_BufferRead(status, 1, CEP_CC_STATUS_REG, CEP_CC_CONTROLLER_ADDR << 1) > 0;
}

int cep_cc_read(void) {
    uint8_t status;
    return cep_cc_status(&status) ? ((status >> 6) & 0x03) : -1;
}

int cep_cc_poll(void) {
    static uint32_t last_tick;
    static int attach = -1;

    if ((last_tick != 0) && (GetTickCountDelta(last_tick) < CEP_CC_POLL_MS)) {
        return attach;
    }
    last_tick = GetTickCount();

    uint8_t status;
    if (cep_cc_status(&status) == false) {
        attach = -1;
        return attach;
    }
    attach = (status >> 6) & 0x03;

    // writing the latch bit back clears it
    if (status & CEP_CC_INT_LATCH) {
        I2C_BufferWrite(&status, 1, CEP_CC_STATUS_REG, CEP_CC_CONTROLLER_ADDR << 1);
    }
    return attach;
}
