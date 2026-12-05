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
// USB CCID reader mode: the card in the SIM slot answers PC/SC applications
//-----------------------------------------------------------------------------
#ifndef SMARTCARD_CCID_H
#define SMARTCARD_CCID_H

#include "common.h"
#include "pm3_cmd.h"

// Acknowledges the command, re-enumerates as a CCID reader and serves it until
// the button is pressed, then comes back as the usual CDC device.
void SmartCardCCID(const smart_card_ccid_t *cfg);

#endif // SMARTCARD_CCID_H
