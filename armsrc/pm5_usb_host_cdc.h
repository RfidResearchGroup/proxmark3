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
// Proxmark5 USB host CDC (ACM) driver - minimal.
//
// A device driver of the CEP USB host (pm5_cep_usb_host.c): takes a CDC-ACM
// device, applies the ACM line coding, and offers blocking bulk IN/OUT
// wrappers. It also takes the Nikola T. Lab iCS Decoder, which has a CH341
// serial chip in place of a CDC-ACM one.
//-----------------------------------------------------------------------------

#ifndef PM5_USB_HOST_CDC_H__
#define PM5_USB_HOST_CDC_H__

#include "common.h"
#include "pm5_cep_usb_host.h"

// The driver, for the table of the CEP USB host.
extern const cep_usb_host_driver_t pm5_icsd_driver;

// True once a CDC device has been enumerated and class-configured.
bool pm5_icsd_is_connected(void);

// Send a NUL-terminated command line (e.g. "Who\r\n", "RD\r\n") over the
// bulk OUT endpoint. Returns 0 on success, negative on error.
int pm5_icsd_send_cmd(const char *cmd);

// Send a command line that comes from the client. The Nikola T. Lab iCS
// Decoder (CH341, 1A86:5523) only knows Who and RD, and it takes one RD per
// power-up: any other line is not sent to it. Returns 0 on success, -1 on
// error, -2 when the connected device does not have the command.
int pm5_icsd_send_client_cmd(const char *cmd);

// Read a response from the bulk IN endpoint into buf. Returns the number of
// bytes read (>= 0), or a negative value on error / timeout.
int pm5_icsd_read_response(char *buf, size_t max_len, uint32_t timeout_ms);

// Read a card frame: sends "RD\r\n" and reads the reply into buf. The Nikola
// T. Lab iCS Decoder gets RD once, then the call waits for a card record.
// Returns the number of bytes read, 0 when nothing came, a negative value when
// the command could not be sent.
int pm5_icsd_read_card(char *buf, size_t max_len);

#endif // PM5_USB_HOST_CDC_H__
