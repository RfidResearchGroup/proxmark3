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
// HOLO (Honolulu, City and County of Honolulu via INIT) parser for MIFARE
// DESFire dumps
//
// HOLO is account based: the card holds no balance, only a signed ID record
// in file 00.  The issuer's public key was recovered from the signatures of
// four cards; see parseholo.c.
//-----------------------------------------------------------------------------

#ifndef PARSEHOLO_H__
#define PARSEHOLO_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order 60 13 F2
#define HOLO_AID                0xF21360

#define HOLO_FID_ID             0x00    // signed ID record, read free
#define HOLO_FID_TIME           0x01    // timestamp, read free, written with key 1

bool is_valid_holo_card(const desfire_dump_t *dump);

// HOLO AID in the application list
transit_id_t holo_identify(const transit_mfdes_info_t *info);

int holo_parser_parse(const desfire_dump_t *dump);
int holo_selftest(void);

#endif
