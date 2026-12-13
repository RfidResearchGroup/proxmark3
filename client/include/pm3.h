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
#ifndef LIBPM3_H
#define LIBPM3_H

#include <stdbool.h>

typedef struct pm3_device pm3;

// Opens the Proxmark3 on `port`, such as "/dev/ttyACM0" or "tcp:192.168.1.77:18888".
// Returns NULL if the port can't be opened or the device doesn't answer.
// With port NULL, starts offline and never fails; `hw connect -p <port>` connects later.
pm3 *pm3_open(const char *port);
int pm3_console(pm3 *dev, const char *cmd, bool capture, bool quiet);
// Runs cmd as pm3_console(), handing its output to cb while it is printed, as grabbed output:
// usually one line ending in '\n'; progress updates start with '\r' and have no '\n'.
// cb may run on the comms thread, under the print lock: it must not call pm3_* functions.
typedef void (*pm3_output_cb_t)(const char *text, void *ctx);
int pm3_console_stream(pm3 *dev, const char *cmd, pm3_output_cb_t cb, void *ctx, bool quiet);
const char *pm3_grabbed_output_get(pm3 *dev);
const char *pm3_name_get(pm3 *dev);
void pm3_close(pm3 *dev);
pm3 *pm3_get_current_dev(void);
int pm3_flash(const char *port, const char *const *images, int nimages,
              bool unlock_bootloader, bool force);
#endif // LIBPM3_H
