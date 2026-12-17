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
// Intercode style MIFARE DESFire cards: Adelaide metroCARD and Abu Dhabi Hafilat
//
// Layouts from Metrodroid transit/adelaide and transit/hafilat (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEINTERCODEMFDES_H__
#define PARSEINTERCODEMFDES_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AIDs as pm3 holds them, wire order B0 06 F2 and 01 07 F2
#define ADELAIDE_AID            0xF206B0
#define HAFILAT_AID             0xF20701
#define INTERCODE_MFDES_FID_ENV 0x00

bool is_valid_adelaide_card(const desfire_dump_t *dump);
transit_id_t adelaide_identify(const transit_mfdes_info_t *info);
int adelaide_parser_parse(const desfire_dump_t *dump);
int adelaide_selftest(void);

bool is_valid_hafilat_card(const desfire_dump_t *dump);
transit_id_t hafilat_identify(const transit_mfdes_info_t *info);
int hafilat_parser_parse(const desfire_dump_t *dump);
int hafilat_selftest(void);

#endif
