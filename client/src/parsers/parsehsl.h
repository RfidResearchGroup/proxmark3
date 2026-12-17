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
// HSL (Helsinki) and Waltti (Finland) parser for MIFARE DESFire dumps
//
// Layout from Metrodroid (GPLv3) transit/hsl.
//-----------------------------------------------------------------------------

#ifndef PARSEHSL_H__
#define PARSEHSL_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AIDs as pm3 holds them, wire order 11 20 EF, 14 20 EF and 00 10 AB
#define HSL_AID_V1              0xEF2011
#define HSL_AID_V2              0xEF2014
#define HSL_AID_WALTTI          0xAB1000
#define HSL_FID_KAUSI           0x01
#define HSL_FID_PURSE           0x02
#define HSL_FID_ARVO            0x03
#define HSL_FID_LOG             0x04
#define HSL_FID_INFO            0x08

bool is_valid_hsl_card(const desfire_dump_t *dump);
transit_id_t hsl_identify(const transit_mfdes_info_t *info);
int hsl_parser_parse(const desfire_dump_t *dump);
int hsl_selftest(void);

// HSL and Tampere Ultralight tickets, page 4 reads v? 92 46 21
bool is_valid_hsl_ul_card(const uint8_t *data, size_t datalen);
int hsl_ul_parser_parse(const uint8_t *data, size_t datalen);
int hsl_ul_selftest(void);

#endif
