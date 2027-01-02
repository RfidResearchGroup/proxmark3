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
// PM5 antenna controller: LF band follows the FPGA divisor
//-----------------------------------------------------------------------------
#include "ant_apis.h"

#include <string.h>
#include "i2c_apis.h"
#include "ticks_apis.h"

#define ANT_I2C_ADDR8   (PM5_ANT_I2C_ADDR << 1) // 8-bit form for the I2C_* API
#define ANT_MAX_FAILS   3
#define ANT_DIV_MIN     19  // 600 kHz, lower values are not LF divisors

typedef enum {
    ANT_UNKNOWN,    // ant_init not run yet
    ANT_ABSENT,     // no controller, hook stays off the bus
    ANT_OK,         // s_map matches the chip
    ANT_DIRTY,      // s_map may not match, next band set writes
} ant_state_t;

static ant_state_t s_state = ANT_UNKNOWN;
static uint8_t s_map = PM5_ANT_MAP_125K;
static uint8_t s_fails = 0;
static bool s_hold = false;

// band the chip applies: 125k bit first, none set means 125k
static uint8_t ant_band(uint8_t map) {
    for (uint8_t b = PM5_ANT_MAP_125K; b >= PM5_ANT_MAP_500K; b >>= 1) {
        if (map & b) {
            return b;
        }
    }
    return PM5_ANT_MAP_125K;
}

// Best band for a carrier, below 125 kHz either low tank will do.
// Upper cuts are the measured tank crossovers on a PM5 std antenna.
static uint8_t ant_band_for_divisor(uint8_t divisor, uint8_t cur) {
    uint32_t f = 120000 / (divisor + 1); // carrier in 0.1 kHz
    if (f < 1250) {
        return (cur == PM5_ANT_MAP_134K) ? cur : PM5_ANT_MAP_125K;
    }
    if (f < 1296) {
        return PM5_ANT_MAP_125K;
    }
    if (f < 1600) {
        return PM5_ANT_MAP_134K;
    }
    if (f < 2920) {
        return PM5_ANT_MAP_250K;
    }
    if (f < 4250) {
        return PM5_ANT_MAP_375K;
    }
    return PM5_ANT_MAP_500K;
}

void ant_init(void) {
    uint8_t id[8] = {0};
    uint8_t map = 0;

    StartTicks();
    I2C_init(true);

    if ((I2C_BufferRead(id, sizeof(id), PM5_ANT_REG_ID, ANT_I2C_ADDR8) != sizeof(id)) ||
            (memcmp(id, PM5_ANT_ID, sizeof(id)) != 0) ||
            (I2C_BufferRead(&map, 1, PM5_ANT_REG_MAP, ANT_I2C_ADDR8) != 1)) {
        s_state = ANT_ABSENT;
        return;
    }
    ant_map_sync(map);
}

// Called with every LF divisor. Must not read: reads need the ticks timer.
void ant_lf_divisor(uint8_t divisor) {
    if ((s_state == ANT_UNKNOWN) || (s_state == ANT_ABSENT) || s_hold || (divisor < ANT_DIV_MIN)) {
        return;
    }

    uint8_t map = (s_map & ~PM5_ANT_MAP_FREQ_MASK) | ant_band_for_divisor(divisor, ant_band(s_map));
    if ((map == s_map) && (s_state == ANT_OK)) {
        return;
    }

    if (I2C_BufferWrite(&map, 1, PM5_ANT_REG_MAP, ANT_I2C_ADDR8)) {
        ant_map_sync(map);
        return;
    }

    s_fails++;
    s_state = (s_fails >= ANT_MAX_FAILS) ? ANT_ABSENT : ANT_DIRTY;
}

void ant_set_rf_leds(bool lf_on, bool hf_on) {
    if ((s_state == ANT_UNKNOWN) || (s_state == ANT_ABSENT)) {
        return;
    }

    uint8_t map = s_map & ~(PM5_ANT_MAP_LF_LED | PM5_ANT_MAP_HF_LED);
    if (lf_on) {
        map |= PM5_ANT_MAP_LF_LED;
    }
    if (hf_on) {
        map |= PM5_ANT_MAP_HF_LED;
    }

    if ((map == s_map) && (s_state == ANT_OK)) {
        return;
    }

    if (I2C_BufferWrite(&map, 1, PM5_ANT_REG_MAP, ANT_I2C_ADDR8)) {
        ant_map_sync(map);
        return;
    }

    s_fails++;
    s_state = (s_fails >= ANT_MAX_FAILS) ? ANT_ABSENT : ANT_DIRTY;
}

void ant_map_sync(uint8_t map) {
    s_map = map;
    s_state = ANT_OK;
    s_fails = 0;
}

void ant_lf_hold(bool hold) {
    s_hold = hold;
}

void ant_io_written(void) {
    if (s_state == ANT_OK) {
        s_state = ANT_DIRTY;
    }
}
