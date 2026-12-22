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
// EZ-Link / NETS FlashPay (Singapore) parser for CEPAS purses
//
// Layout from Metrodroid (GPLv3) transit/ezlink.
//-----------------------------------------------------------------------------

#ifndef PARSEEZLINK_H__
#define PARSEEZLINK_H__

#include "common.h"

// purse id the transit issuers use
#define EZLINK_PURSE_ID         3
#define EZLINK_PURSE_MIN_LEN    62
#define EZLINK_RECORD_LEN       16

// True when the purse is long enough to hold the fixed fields
bool is_valid_ezlink_purse(const uint8_t *purse, size_t purse_len);

// Prints purse 3 and its history; history may be NULL
int ezlink_parser_parse(const uint8_t *purse, size_t purse_len, const uint8_t *history, size_t history_len);
int ezlink_selftest(void);

#endif
