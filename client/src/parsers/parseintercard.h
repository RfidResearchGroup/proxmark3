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
// Intercard (Germany / Switzerland) parser for MIFARE DESFire dumps
//
// Layout from Metrodroid (GPLv3) transit/intercard.
//-----------------------------------------------------------------------------

#ifndef PARSEINTERCARD_H__
#define PARSEINTERCARD_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order 5F 84 15
#define INTERCARD_AID           0x15845F
#define INTERCARD_FID_BALANCE   0x01

bool is_valid_intercard_card(const desfire_dump_t *dump);
transit_id_t intercard_identify(const transit_mfdes_info_t *info);
int intercard_parser_parse(const desfire_dump_t *dump);
int intercard_selftest(void);

#endif
