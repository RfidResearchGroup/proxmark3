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
// MagnaCarta (Germany) parser for MIFARE DESFire dumps
//
// Layout from Metrodroid (GPLv3) transit/magnacarta.
//-----------------------------------------------------------------------------

#ifndef PARSEMAGNACARTA_H__
#define PARSEMAGNACARTA_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order F0 80 F3
#define MAGNACARTA_AID          0xF380F0
#define MAGNACARTA_FID_BALANCE  0x02

bool is_valid_magnacarta_card(const desfire_dump_t *dump);
transit_id_t magnacarta_identify(const transit_mfdes_info_t *info);
int magnacarta_parser_parse(const desfire_dump_t *dump);
int magnacarta_selftest(void);

#endif
