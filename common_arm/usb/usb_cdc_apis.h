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
// 20250814: Abstract definition, without any platform related information.
//-----------------------------------------------------------------------------

#ifndef USB_CDC_H_
#define USB_CDC_H_

#include "common.h"

// How many times the async write helpers spin on the IN endpoint before they give up on the host.
// usb_check() stays true for as long as the device is enumerated
#define ASYNC_WRITE_SPIN_LIMIT  0x00020000

void usb_disable(void);
void usb_enable(void);
bool usb_check(void);
bool usb_poll(void);
uint16_t usb_available_length(void);
bool usb_poll_validate_length(void);
uint32_t usb_read(uint8_t *data, size_t len);
int usb_write(const uint8_t *data, size_t len);

int async_usb_write_start(void);
void async_usb_write_pushByte(uint8_t data);
bool async_usb_write_requestWrite(void);
void async_usb_write_discard(void);
int async_usb_write_stop(void);

void usb_update_serial(uint64_t newSerialNumber);
void usb_get_ep_size(uint32_t *epCtl, uint32_t *epIn, uint32_t *epOut);

#ifndef AS_BOOTROM
// Leave the bus and enumerate again with the descriptors now selected.
void usb_reenumerate(void);
// Queue one packet on the interrupt IN endpoint. Does not wait for the host.
int usb_write_int(const uint8_t *data, size_t len);
#endif

#endif // USB_CDC_H_
