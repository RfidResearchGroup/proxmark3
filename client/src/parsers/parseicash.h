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
// iCash 2.0 (Taiwan) parser for MIFARE DESFire dumps
//
// Layout from TransitICScanner (AGPL-3.0) twICash. Files read without keys.
//-----------------------------------------------------------------------------

#ifndef PARSEICASH_H__
#define PARSEICASH_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order 11 87 16
#define ICASH_AID               0x168711
#define ICASH_FID_NUMBER        0x03
#define ICASH_FID_BALANCE       0x06
#define ICASH_FID_HISTORY       0x0D
#define ICASH_RECORD_LEN        51

bool is_valid_icash_card(const desfire_dump_t *dump);
transit_id_t icash_identify(const transit_mfdes_info_t *info);
int icash_parser_parse(const desfire_dump_t *dump);
int icash_selftest(void);

#endif
