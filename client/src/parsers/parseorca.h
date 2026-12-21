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
// ORCA (Seattle) parser for MIFARE DESFire dumps
//
// Layout and stations from Metrodroid (GPLv3) transit/orca.
//-----------------------------------------------------------------------------

#ifndef PARSEORCA_H__
#define PARSEORCA_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AIDs as pm3 holds them, wire order 30 10 F2; FF FF FF holds the card number
#define ORCA_AID                0xF21030
#define ORCA_AID_INFO           0xFFFFFF
#define ORCA_FID_TRIPS          0x02
#define ORCA_FID_TOPUPS         0x03
#define ORCA_FID_BALANCE        0x04
#define ORCA_FID_SERIAL         0x0F

bool is_valid_orca_card(const desfire_dump_t *dump);
transit_id_t orca_identify(const transit_mfdes_info_t *info);
int orca_parser_parse(const desfire_dump_t *dump);
int orca_selftest(void);

#endif
