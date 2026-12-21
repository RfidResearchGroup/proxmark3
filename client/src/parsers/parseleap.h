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
// Leap (Dublin, TFI) parser for MIFARE DESFire dumps
//
// Layout from Metrodroid (GPLv3) transit/tfi_leap. The card files are
// locked, Metrodroid reads them through TFI's online authentication.
//-----------------------------------------------------------------------------

#ifndef PARSELEAP_H__
#define PARSELEAP_H__

#include "common.h"
#include "fileutils.h"          // desfire_dump_t
#include "parsetransit.h"       // transit_mfdes_info_t

// AID as pm3 holds it, wire order AF 11 22
#define LEAP_AID                0x2211AF
#define LEAP_FID_ISSUER         0x02
#define LEAP_FID_ISSUE          0x04
#define LEAP_FID_PURSE          0x06
#define LEAP_FID_TRIPS          0x09

bool is_valid_leap_card(const desfire_dump_t *dump);
transit_id_t leap_identify(const transit_mfdes_info_t *info);
int leap_parser_parse(const desfire_dump_t *dump);
int leap_selftest(void);

#endif
