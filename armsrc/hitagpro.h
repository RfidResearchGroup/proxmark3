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
// Hitag PRO raw exchange
//-----------------------------------------------------------------------------

#ifndef _HITAGPRO_H_
#define _HITAGPRO_H_

#include "common.h"
#include "hitag.h"

void htpro_xchg(const lf_htpro_xchg_t *payload, bool ledcontrol);

#endif
