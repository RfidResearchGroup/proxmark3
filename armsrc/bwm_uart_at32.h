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

#ifndef __BWM_UART_AT32_H
#define __BWM_UART_AT32_H

#include "common.h"

// Boot/default baud. Must match UART_BAUD_RATE_DEFAULT in the ESP firmware
// (Proxmark5_BWM_esp32). The link comes up here, then the ARM negotiates up to
// BWM_UART_BAUD_TARGET at runtime via app_com cmd 1011 - the ESP is designed to
// be told, not reflashed (the SET command is explicitly non-persistent).
#define BWM_UART_BAUD          460800

// Target baud to negotiate after link-up. 0 disables negotiation (stay at
// BWM_UART_BAUD). Bounded by the ESP's CONFIG_SOC_UART_BITRATE_MAX and PA0/PA1
// signal integrity; validate on hardware before raising further.
#ifndef BWM_UART_BAUD_TARGET
#define BWM_UART_BAUD_TARGET   921600
#endif

// Faster rate, only once the ESP accepted per-host forwarding (its fw drains the RX
// FIFO early enough for it and falls back to 921600 on its own when a host such as
// the bootrom talks slower). 0 disables. ESP side: 26 MHz XTAL / 17.3 = 1.5018 Mbaud.
#ifndef BWM_UART_BAUD_FAST
#define BWM_UART_BAUD_FAST     1500000
#endif

void bwm_uart_init(void);

// Re-init UART4 + RX DMA at a new baud (used by the runtime baud negotiation).
// Discards any bytes already in the RX ring.
void bwm_uart_set_baud(uint32_t baud);

// Baud the link is currently running at (updated by bwm_uart_set_baud).
uint32_t bwm_uart_get_baud(void);

// Re-derive the baud divider for the current APB1 clock. Called on every core
// clock switch (pm5_power.c); the divider set at 288 MHz is 6x off at 48 MHz.
void bwm_uart_clock_update(void);

// The ESP holds the UART sleep lock for 2 s after link traffic.
#define BWM_UART_IDLE_WAKE_MS 1000
#define BWM_UART_WAKE_SETTLE_MS 10

// True if the next write leads with the wake preamble: the ESP may be asleep.
bool bwm_uart_idle(void);

// Blocking write of one whole frame, preceded by a wake preamble after idle.
int bwm_uart_write(const uint8_t *data, size_t len);

// Lead the next write with the wake preamble, whatever the quiet time.
void bwm_uart_wake_next(void);

uint16_t bwm_uart_rx_available(void);

uint32_t bwm_uart_read(uint8_t *data, size_t len);
// True once nothing is waiting and no byte has been read for ms (the forward pump reads every main loop pass).
bool bwm_uart_rx_quiet(uint32_t ms);

#endif
