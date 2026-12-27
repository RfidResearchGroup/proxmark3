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
// High frequency NTT IC telephone card commands (ISO14443-A timeslot)
//-----------------------------------------------------------------------------

#ifndef CMDHFICTEL_H__
#define CMDHFICTEL_H__

#include "common.h"

int CmdHFIctel(const char *Cmd);
bool detect_ictel(void);
// prints info only for a positively identified card
int info_ictel(bool verbose);

#endif
