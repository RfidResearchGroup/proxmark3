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
// Low frequency HITAG3 (ID52) support
//-----------------------------------------------------------------------------

#ifndef CMDLFHITAG3_H__
#define CMDLFHITAG3_H__

#include "common.h"

int CmdLFHitag3(const char *Cmd);
int read_ht3_uid(uint8_t *uid);      // uid: 4 bytes
int hitag3_view_file(const char *fn, const char *ftype);   // ftype: json FileType, "hitag3" or "hitagaes"

#endif //CMDLFHITAG3_H__
