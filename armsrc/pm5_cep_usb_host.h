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
// Proxmark5 USB host on the CEP (Type-C Extended Port), OTGFS1
//-----------------------------------------------------------------------------

#ifndef __PM5_CEP_USB_HOST_H
#define __PM5_CEP_USB_HOST_H

#include "common.h"
#include "usbh_core.h"

// A device driver of the host. The first one of the table in pm5_cep_usb_host.c
// that takes the enumerated device gets it.
typedef struct {
    // USB_OK: the device is one of its own. USB_NOT_SUPPORT: it is not.
    usb_sts_type(*init_handler)(void *host);
    // the class requests, USB_WAIT until they are done
    usb_sts_type(*request_handler)(void *host);
    usb_sts_type(*process_handler)(void *host);
    // the device is gone or the host stopped
    usb_sts_type(*reset_handler)(void *host);
    bool (*ready)(void);
    // The next four may be NULL.
    // a transfer runs outside a command, the host keeps the full clock for it
    bool (*busy)(void);
    // why it gave the device up, 0 when it did not
    uint8_t (*error)(void);
    // the device itself is not one the driver can use
    bool (*error_is_final)(uint8_t error);
    const char *(*error_text)(uint8_t error);
} cep_usb_host_driver_t;

// main loop: reads who powers the port, then runs the host
void cep_usb_host_poll(void);
// the host alone, for the loops that wait on it
void cep_usb_host_task(void);
// starts again a host that an error stopped, not one whose device no driver takes. false: nothing is plugged in
bool cep_usb_host_restart(void);
bool cep_usb_host_ready(void);
bool cep_usb_host_connected(void);
// the driver that took the device, NULL when none did
const cep_usb_host_driver_t *cep_usb_host_driver(void);
uint16_t cep_usb_host_vid(void);
uint16_t cep_usb_host_pid(void);
// bcdDevice of the device
uint16_t cep_usb_host_release(void);
// product string of the device, empty when it has none
const char *cep_usb_host_product(void);
bool cep_usb_host_failed(void);
// why the host gave up on the device
const char *cep_usb_host_failure(void);

// For the drivers. A channel for a bulk endpoint of the device, it starts from DATA0.
bool cep_usb_host_bulk_open(usbh_core_type *host, uint8_t ept_addr, uint16_t size, uint8_t *channel);
// Stops a transfer that is still pending: a NAKed IN stays armed otherwise.
void cep_usb_host_bulk_halt(usbh_core_type *host, uint8_t channel);

// State of the host library and OTGFS1 interrupts served since boot, for diagnostics.
void cep_usb_host_get_state(uint8_t *started, uint8_t *global_state, uint8_t *enum_state,
                            uint8_t *req_state, uint8_t *conn_sts, uint8_t *port_enable);
uint32_t cep_usb_host_irq_count(void);

#endif
