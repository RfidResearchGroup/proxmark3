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
// KS X 6924 trip log parser: T-money (Seoul), Snapper (Wellington) and Cashbee
//
// Layout from Metrodroid (GPLv3) transit/tmoney and transit/snapper.
// Cashbee layout worked out from one card.
//-----------------------------------------------------------------------------

#ifndef PARSEKSX6924_H__
#define PARSEKSX6924_H__

#include "common.h"

#define KSX6924_SFI_TRIPS       3
#define KSX6924_SFI_BALANCES    4
#define KSX6924_MAX_RECORDS     20
#define KSX6924_RECORD_MAX      64

// records of one SFI, as read; len 0 marks an unread slot
typedef struct {
    uint8_t data[KSX6924_MAX_RECORDS][KSX6924_RECORD_MAX];
    uint8_t len[KSX6924_MAX_RECORDS];
    uint8_t count;
} ksx6924_records_t;

// Snapper keeps 46 byte balance records with bytes 26..45 unused
bool ksx6924_is_snapper(const ksx6924_records_t *balances);

// Cashbee keeps 26 byte balance records, without a time
bool ksx6924_is_cashbee(const ksx6924_records_t *balances);

// Prints the trip log; trips (SFI 3) is only used by Snapper and Cashbee and may be NULL
int ksx6924_print_history(const ksx6924_records_t *trips, const ksx6924_records_t *balances);
int ksx6924_selftest(void);

#endif
