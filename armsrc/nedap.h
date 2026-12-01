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
#ifndef NEDAP_H
#define NEDAP_H
#include "pm3_cmd.h"
void NedapAuth(const lf_nedap_auth_t *request);
int NedapSimulate(const lf_nedap_sim_t *request, bool ledcontrol);
bool NedapSimGetConfig(lf_nedap_sim_t *request);
#endif
