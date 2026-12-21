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
// OV-chipkaart (Netherlands) parser for MIFARE Classic 4K dumps, and the
// OV-chip structures Gautrain shares
//
// Layout from Metrodroid transit/ovc (GPLv3), operators from ovc-tools.
//-----------------------------------------------------------------------------

#ifndef PARSEOVC_H__
#define PARSEOVC_H__

#include "common.h"
#include "parsetransit.h"
#include "parsecalypso.h"

#define OVC_DUMP_LEN            4096
#define OVC_INFO_SECTOR         39
#define OVC_SUB_LEN             (3 * 16)
#define OVC_TRIP_LEN            (2 * 16)
#define OVC_SUB_SLOTS           12
#define OVC_TRIP_SECTOR         35
#define OVC_TRIPS_PER_SECTOR    7
#define OVC_TRIPS               28

// which of two slots is current, from the index in sector 39 blocks 11..14
typedef struct {
    bool recent_txn_slot;
    bool recent_info_slot;
    bool recent_sub_slot;
    bool recent_travel_slot;
    bool recent_credit_slot;
    uint8_t sub_index[OVC_SUB_SLOTS];
} ovc_index_t;

typedef struct {
    uint8_t data[OVC_SUB_LEN];
    uint8_t type1;              // 0 inactive
    bool used;
} ovc_sub_t;

// trip and contract layouts, Gautrain reads its bitmaps the other way round
extern const en1545_field_t ovc_trip;
extern const en1545_field_t ovc_trip_rev;
extern const en1545_field_t ovc_contract;
extern const en1545_field_t ovc_contract_rev;

// consecutive blocks of one sector
bool ovc_read_blocks(const uint8_t *dump, size_t dumplen, uint8_t sector, uint8_t blk, uint8_t n, uint8_t *out);
bool ovc_read_index(const uint8_t *dump, size_t dumplen, ovc_index_t *idx);

// subscriptions the index points at, returns the count
uint8_t ovc_read_subscriptions(const uint8_t *dump, size_t dumplen, const ovc_index_t *idx, ovc_sub_t *subs, uint8_t max);

// 16 bit stored value, offset by 0x8000
int32_t ovc_value(const uint8_t *blk, uint16_t bit);

bool is_valid_ovc_card(const uint8_t *dump, size_t dumplen);
int ovc_parser_parse(const uint8_t *dump, size_t dumplen);
int ovc_selftest(void);
transit_id_t ovc_identify(const transit_mfc_info_t *info);

// single-use Ultralight tickets, first record byte C0 or C8
bool is_valid_ovc_ul_card(const uint8_t *data, size_t datalen);
int ovc_ul_parser_parse(const uint8_t *data, size_t datalen);
int ovc_ul_selftest(void);

#endif
