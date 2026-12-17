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
// Russian suburban rail (PPK) ticket parser for MIFARE Classic dumps:
// SevPPK, SKPPK and SZPPK
//
// Layout and keys from the Momentum / Unleashed Flipper Zero sevppk_tk,
// sk_tk and szppk_so plugins (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEPPK_H__
#define PARSEPPK_H__

#include "common.h"
#include "parsetransit.h"       // transit_mfc_keyset_t

// Sector 19 key A of each company, identifying for info commands
extern const transit_mfc_keyset_t sevppk_keyset;
extern const transit_mfc_keyset_t skppk_keyset;
extern const transit_mfc_keyset_t szppk_keyset;

bool is_valid_sevppk_card(const uint8_t *dump, size_t dumplen);
int sevppk_parser_parse(const uint8_t *dump, size_t dumplen);
int sevppk_selftest(void);

bool is_valid_skppk_card(const uint8_t *dump, size_t dumplen);
int skppk_parser_parse(const uint8_t *dump, size_t dumplen);
int skppk_selftest(void);

bool is_valid_szppk_card(const uint8_t *dump, size_t dumplen);
int szppk_parser_parse(const uint8_t *dump, size_t dumplen);
int szppk_selftest(void);

#endif
