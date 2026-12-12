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
// BWM (battery/wireless module) commands
//-----------------------------------------------------------------------------

#ifndef CMDBWM_H__
#define CMDBWM_H__

#include "common.h"

int CmdBwm(const char *Cmd);

// Flash a BWM image over the BWM link. *reset (may be NULL) is set when it reset the PM5
int pm5_bwm_upgrade(const char *fn, uint32_t write_delay_ms, bool *reset);
// Upgrade to the image in client/resources when the running BWM fw is an older release
int pm5_bwm_upgrade_if_outdated(bool *reset);
// After that reset: is the running BWM fw the image in client/resources?
int pm5_bwm_verify_bundled(void);

#endif
