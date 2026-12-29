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
// EasyCard (Taipei, Taiwan) parser for MIFARE Classic dumps
//
// Layout from Metrodroid transit/easycard (GPLv3).
// CPU chip layout worked out from two SuperCards.
//-----------------------------------------------------------------------------

#ifndef PARSEEASYCARD_H__
#define PARSEEASYCARD_H__

#include "common.h"
#include "parsetransit.h"

#define EASYCARD_CHIP_LOGS          12
#define EASYCARD_CHIP_LOG_LEN       32
#define EASYCARD_CHIP_NUMBER        1       // offset in the card info, BCD
#define EASYCARD_CHIP_NUMBER_LEN    8

typedef struct {
    size_t len;                 // 0 when not read
    uint8_t data[EASYCARD_CHIP_LOG_LEN];
} easycard_chip_log_t;

typedef struct {
    size_t info_len;
    uint8_t info[256];          // reply to 80 30
    easycard_chip_log_t log[EASYCARD_CHIP_LOGS];    // SFI 1E, newest first
} easycard_chip_t;

bool is_valid_easycard_chip(const easycard_chip_t *card);
int easycard_chip_parse(const easycard_chip_t *card);
int easycard_chip_selftest(void);

bool is_valid_easycard_card(const uint8_t *dump, size_t dumplen);
int easycard_parser_parse(const uint8_t *dump, size_t dumplen);
int easycard_selftest(void);
transit_id_t easycard_identify(const transit_mfc_info_t *info);

#endif
