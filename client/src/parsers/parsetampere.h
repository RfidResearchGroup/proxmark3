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
// Tampere travel card parser for MIFARE DESFire dumps
//
// Layout from Metrodroid (GPLv3) transit/tampere.
//-----------------------------------------------------------------------------

#ifndef PARSETAMPERE_H__
#define PARSETAMPERE_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order 01 21 EF
#define TAMPERE_AID             0xEF2101
#define TAMPERE_FID_VALUE       0x01
#define TAMPERE_FID_CONTRACTS   0x02
#define TAMPERE_FID_TRIPS       0x03
#define TAMPERE_FID_HOLDER      0x04
#define TAMPERE_FID_SERIAL      0x07

bool is_valid_tampere_card(const desfire_dump_t *dump);
transit_id_t tampere_identify(const transit_mfdes_info_t *info);
int tampere_parser_parse(const desfire_dump_t *dump);
int tampere_selftest(void);

#endif
