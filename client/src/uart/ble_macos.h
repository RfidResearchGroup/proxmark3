//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------

#ifndef BLE_MACOS_H__
#define BLE_MACOS_H__

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ble_macos ble_macos_t;

// Connect by full name or CoreBluetooth UUID. The connection owns the fd.
ble_macos_t *ble_macos_open(const char *target, int *fd, bool silent);
void ble_macos_close(ble_macos_t *conn);

#ifdef __cplusplus
}
#endif

#endif // BLE_MACOS_H__
