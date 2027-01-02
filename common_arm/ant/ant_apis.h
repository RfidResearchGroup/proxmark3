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
// PM5 antenna controller (I2C), see doc/md/PM5_Start_Here/PM5_Controllers/PM5_ANT_Controller_RM.md
//-----------------------------------------------------------------------------

#ifndef ANT_APIS_H_
#define ANT_APIS_H_

#include "common.h"

#define PM5_ANT_I2C_ADDR        0x51    // 7-bit
#define PM5_ANT_REG_IO          0x01    // raw control lines, does not update REG_MAP
#define PM5_ANT_REG_MAP         0x02
#define PM5_ANT_REG_ID          0xFE    // 8 bytes, PM5_ANT_ID
#define PM5_ANT_REG_VER         0xFF    // 2 bytes, major.minor

#define PM5_ANT_ID              "pm5_antx"

// REG_MAP bits. One frequency bit at a time, 125k wins if several are set.
#define PM5_ANT_MAP_125K        0x80
#define PM5_ANT_MAP_134K        0x40
#define PM5_ANT_MAP_250K        0x20
#define PM5_ANT_MAP_375K        0x10
#define PM5_ANT_MAP_500K        0x08
#define PM5_ANT_MAP_FREQ_MASK   0xF8
#define PM5_ANT_MAP_HF_LED      0x04
#define PM5_ANT_MAP_LF_LED      0x02
#define PM5_ANT_MAP_HIGH_Q      0x01    // only effective at 125k / 134k

// Only built on PM5
void ant_init(void);                    // probe controller and cache REG_MAP, needs ticks
void ant_lf_divisor(uint8_t divisor);   // switch band to match an LF divisor
void ant_map_sync(uint8_t map);         // REG_MAP was read or written elsewhere
void ant_set_rf_leds(bool lf_on, bool hf_on); // set LF/HF indicator LEDs in REG_MAP
void ant_io_written(void);              // REG_IO was written elsewhere
void ant_lf_hold(bool hold);            // true: keep the current band whatever the divisor

#endif // ANT_APIS_H_
