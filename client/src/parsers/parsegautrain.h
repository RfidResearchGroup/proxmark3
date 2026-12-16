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
// Gautrain (Gauteng, South Africa) parser for MIFARE Classic 4K dumps
//
// OV-chipkaart style layout, from Metrodroid transit/gautrain and transit/ovc (GPLv3).
//-----------------------------------------------------------------------------

#ifndef PARSEGAUTRAIN_H__
#define PARSEGAUTRAIN_H__

#include "common.h"
#include "parsetransit.h"

bool is_valid_gautrain_card(const uint8_t *dump, size_t dumplen);
int gautrain_parser_parse(const uint8_t *dump, size_t dumplen);
int gautrain_selftest(void);
transit_id_t gautrain_identify(const transit_mfc_info_t *info);

#endif
