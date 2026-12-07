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
// Proxmark5 CC controller (TUSB320) of the CEP (Type-C Extended Port)
//-----------------------------------------------------------------------------

#ifndef __PM5_CEP_CC_H
#define __PM5_CEP_CC_H

#include "common.h"

#define CEP_CC_POLL_MS           50

// TUSB320 status register bits 7:6 - attach role as seen by the PM5 port.
#define CEP_ATTACH_UNATTACHED    0x00
#define CEP_ATTACH_SRC           0x01    // PM5 sources VBUS -> act as USB host (ICS/ICSD device)
#define CEP_ATTACH_SNK           0x02    // partner sources VBUS -> Flipper Zero (USART1 handshake)
#define CEP_ATTACH_PEER          0x03    // PD peer -> Flipper Zero

// Both return the attach state, bits 7:6 of the status register, or -1 when the I2C read fails.
// For the CEP link and the USB host: read at most every 50 ms, the interrupt latch cleared.
int cep_cc_poll(void);
// read now, the interrupt latch left as it is
int cep_cc_read(void);

#endif
