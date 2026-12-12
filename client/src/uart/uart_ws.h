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
// WebSocket client link for ws:// ports (PM5 BWM WebSocket server)
//-----------------------------------------------------------------------------

#ifndef UART_WS_H__
#define UART_WS_H__

#include "common.h"

// BWM defaults
#define UART_WS_DEFAULT_PORT "81"
#define UART_WS_DEFAULT_PATH "pm5"

// hex login key, 16..64 bytes
#define UART_WS_KEY_ENV "PM3_WS_KEY"

typedef struct ws_link ws_link_t;

// HTTP upgrade and BWM login on a connected TCP socket (int / SOCKET *).
// NULL on failure, printed unless slient.
ws_link_t *ws_link_open(const void *socket, const char *pcPortName, bool slient);

// Sends len bytes as binary frames
int ws_link_send(ws_link_t *ws, const uint8_t *data, uint32_t len);

// Reads what the socket has. Call only when it is readable. < 0: link gone
int ws_link_fill(ws_link_t *ws);

// Payload bytes already received, up to maxlen. PM3_ENOTTY once the link is gone
int ws_link_read(ws_link_t *ws, uint8_t *out, uint32_t maxlen, uint32_t *outlen);

// Sends a close frame and frees ws. The caller closes the socket
void ws_link_close(ws_link_t *ws);

#endif
