//-----------------------------------------------------------------------------
// Copyright (C) Jonathan Westhues, Sept 2005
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
// Utility functions used in many places, not specific to any piece of code.
//-----------------------------------------------------------------------------
#include "util.h"

#include "proxmark3_arm.h"
#include "ticks_apis.h"
#include "fpga_apis.h"
#include "commonutil.h"
#include "dbprint.h"
#include "string.h"
#include "usb_cdc_apis.h"
#include "usart.h"
#ifdef WITH_BWM_FORWARD
#include "bwm_forward.h"
#endif
#ifdef WITH_CEP
#include "pm5_cep.h"
#endif
#include "BigBuf.h"        // trace_restart_timeline
#ifdef WITH_SMARTCARD
#include "smartcard.h"      // sc_log_trace_reset
#endif
#include "parity.h"

// the firmware's only copy, parity.h declares it extern on the device
const uint8_t g_odd_byte_parity[256] = ODD_BYTE_PARITY_TABLE;

size_t nbytes(size_t nbits) {
    return (nbits >> 3) + ((nbits % 8) > 0);
}

//convert hex digit to integer
// non-hex chars give 0
uint8_t hex2int(char x) {
    int v = hexchar_to_dec(x);
    return (v < 0) ? 0 : (uint8_t)v;
}

/*
The following methods comes from Rfidler sourcecode.
https://github.com/ApertureLabsLtd/RFIDler/blob/master/firmware/Pic32/RFIDler.X/src/
*/
// convert hex to sequence of 0/1 bit values
// returns number of bits converted
int hex2binarray(char *target, const char *source) {
    return hex2binarray_n(target, source, strlen(source));
}

int hex2binarray_n(char *target, const char *source, int sourcelen) {
    int count = 0;

    // process 4 bits (1 hex digit) at a time
    while (sourcelen--) {

        char x = *(source++);

        *(target++) = (x >> 7) & 1;
        *(target++) = (x >> 6) & 1;
        *(target++) = (x >> 5) & 1;
        *(target++) = (x >> 4) & 1;
        *(target++) = (x >> 3) & 1;
        *(target++) = (x >> 2) & 1;
        *(target++) = (x >> 1) & 1;
        *(target++) = (x & 1);

        count += 8;
    }
    return count;
}

int binarray2hex(const uint8_t *bs, int bs_len, uint8_t *hex) {

    int count = 0;
    int byte_index = 0;

    // Clear output buffer
    memset(hex, 0, bs_len >> 3);

    for (int i = 0; i < bs_len; i++) {

        // Set the appropriate bit in hex
        if (bs[i] == 1) {
            hex[byte_index] |= (1 << (7 - (count % 8)));
        }

        count++;

        // Move to the next byte if 8 bits have been filled
        if (count % 8 == 0) {
            byte_index++;
        }
    }

    return count;
}


void LEDsoff(void) {
    LED_A_OFF();
    LED_B_OFF();
    LED_C_OFF();
    LED_D_OFF();
}

//ICEMAN:   LED went from 1,2,3,4 -> 1,2,4,8
void LED(int led, int ms) {
    if (led & LED_A) // Proxmark3 historical mapping: LED_ORANGE
        LED_A_ON();
    if (led & LED_B) // Proxmark3 historical mapping: LED_GREEN
        LED_B_ON();
    if (led & LED_C) // Proxmark3 historical mapping: LED_RED
        LED_C_ON();
    if (led & LED_D) // Proxmark3 historical mapping: LED_RED2
        LED_D_ON();

    if (!ms)
        return;

    SpinDelay(ms);

    if (led & LED_A)
        LED_A_OFF();
    if (led & LED_B)
        LED_B_OFF();
    if (led & LED_C)
        LED_C_OFF();
    if (led & LED_D)
        LED_D_OFF();
}

void SpinOff(uint32_t pause) {
    LED_A_OFF();
    LED_B_OFF();
    LED_C_OFF();
    LED_D_OFF();
    SpinDelay(pause);
}

// Blinks..
// A = 1, B = 2, C = 4, D = 8
void SpinErr(uint8_t led, uint32_t speed, uint8_t times) {
    SpinOff(speed);
    NTIME(times) {

        if (led & LED_A) // Proxmark3 historical mapping: LED_ORANGE
            LED_A_INV();
        if (led & LED_B) // Proxmark3 historical mapping: LED_GREEN
            LED_B_INV();
        if (led & LED_C) // Proxmark3 historical mapping: LED_RED
            LED_C_INV();
        if (led & LED_D) // Proxmark3 historical mapping: LED_RED2
            LED_D_INV();

        SpinDelay(speed);
    }
    LED_A_OFF();
    LED_B_OFF();
    LED_C_OFF();
    LED_D_OFF();
}

void SpinDown(uint32_t speed) {
    SpinOff(speed);
    LED_D_ON();
    SpinDelay(speed);
    LED_D_OFF();
    LED_C_ON();
    SpinDelay(speed);
    LED_C_OFF();
    LED_B_ON();
    SpinDelay(speed);
    LED_B_OFF();
    LED_A_ON();
    SpinDelay(speed);
    LED_A_OFF();
}

void SpinUp(uint32_t speed) {
    SpinOff(speed);
    LED_A_ON();
    SpinDelay(speed);
    LED_A_OFF();
    LED_B_ON();
    SpinDelay(speed);
    LED_B_OFF();
    LED_C_ON();
    SpinDelay(speed);
    LED_C_OFF();
    LED_D_ON();
    SpinDelay(speed);
    LED_D_OFF();
}

#ifdef PM5
// On battery a standalone mode is left only by power-off: a 3 s hold
#define PM5_STANDALONE_POWEROFF_MS  3000

static bool s_standalone_active = false;
static uint16_t s_standalone_hold_ms = 0;
#endif

void standalone_set_active(bool active) {
#ifdef PM5
    s_standalone_active = active;
    s_standalone_hold_ms = 0;
#else
    (void)active;
#endif
}

static void standalone_hold_reset(void) {
#ifdef PM5
    s_standalone_hold_ms = 0;
#endif
}

// once per ms of a press seen by the button helpers
static void standalone_hold_tick(void) {
#ifdef PM5
    if ((s_standalone_active == false) || Gpio_VUSB_Read()) {
        return;
    }

    if (++s_standalone_hold_ms < PM5_STANDALONE_POWEROFF_MS) {
        return;
    }

    // same LED run as the double-click power-off in AppMain
    LEDsoff();
    while (BUTTON_PRESS()) {
        SpinDelay(50);
        LED_A_INV();
        SpinDelay(50);
        LED_B_INV();
        SpinDelay(50);
        LED_C_INV();
        SpinDelay(50);
        LED_D_INV();
        WDT_HIT();
    }
    LEDsoff();
    Gpio_ARM_Power_ON_Low();
    for (;;) {} // wait for the hardware power-off
#endif
}

#ifdef PM5
void button_wait_released(void) {
    while (BUTTON_PRESS()) {
        WDT_HIT();
        if (s_standalone_active) {
            SpinDelay(1);
            standalone_hold_tick();
        }
    }
    standalone_hold_reset();
}
#endif

// a press or release shorter than this is contact bounce
#define BUTTON_DEBOUNCE_MS  10

// Determine if a button is double clicked, single clicked,
// not clicked, or held down (for ms || 1sec)
// In general, don't use this function unless you expect a
// double click, otherwise it will waste 500ms -- use BUTTON_HELD instead
// Note: StartTickCount required.
int BUTTON_CLICKED(int ms) {
    // If we're not even pressed, forget about it!
    if (BUTTON_PRESS() == false) {
        standalone_hold_reset();
        return BUTTON_NO_CLICK;
    }

    ms = ms ? ms : 1000; // use ms param if valid.

    int letoff = 0;
    int stable = 0; // ms the button has been in its new state
    for (;;) {

        // Using a very short delay period to count how long has passed is much safer than using other methods,
        // as other timers may be stopped/reset
        SpinDelay(1);
        --ms;

        // We haven't let off the button yet
        if (!letoff) {
            // We just let it off!
            if (BUTTON_PRESS() == false) {
                if (++stable >= BUTTON_DEBOUNCE_MS) {
                    letoff = 1;
                    stable = 0;
                    standalone_hold_reset();

                    // reset our timer for 500ms next press waiting
                    ms = 500;
                }
            }

            // Still haven't let it off
            else {
                stable = 0;
                standalone_hold_tick();
                // Have we held down a full second?
                if (ms <= 0)
                    return BUTTON_HOLD;
            }
        }

        // We already let off, did we click again?
        else if (BUTTON_PRESS()) {
            // Sweet, double click!
            if (++stable >= BUTTON_DEBOUNCE_MS)
                return BUTTON_DOUBLE_CLICK;
        }

        // Have we ran out of time to double click?
        else {
            stable = 0;
            if (ms <= 0)
                // At least we did a single click
                return BUTTON_SINGLE_CLICK;
        }

        WDT_HIT();
    }

    // We should never get here
    return BUTTON_ERROR;
}

// Determine if a button is held down
// Note: StartTickCount required.
int BUTTON_HELD(int ms) {
    // If we're not even pressed, forget about it!
    if (BUTTON_PRESS() == false) {
        standalone_hold_reset();
        return BUTTON_NO_CLICK;
    }

    ms = ms ? ms : 1000; // use ms param if valid.

    for (;;) {

        // As soon as our button let go, we didn't hold long enough
        if (BUTTON_PRESS() == false) {
            standalone_hold_reset();
            return BUTTON_SINGLE_CLICK;
        }

        // Using a very short delay period to count how long has passed is much safer than using other methods,
        // as other timers may be stopped/reset
        SpinDelay(1);
        --ms;
        standalone_hold_tick();

        // Have we waited the full second?
        if (ms <= 0) {
            return BUTTON_HOLD;
        }

        WDT_HIT();
    }

    // We should never get here
    return BUTTON_ERROR;
}

// This function returns false if no data is available or
// the USB connection is invalid.
bool data_available(void) {
    bool avail;
#if defined(WITH_BWM_FORWARD)
    // The BWM (BLE / WiFi) link is the host connection on a Proxmark5, so it
    // has to be polled here too or CMD_BREAK_LOOP is never seen over it.
    avail = usb_poll_validate_length() || (bwm_fwd_rxdata_available() > 0);
#elif defined(WITH_FPC_USART_HOST)
    avail = usb_poll_validate_length() || (usart_rxdata_available() > 0);
#else
    avail = usb_poll_validate_length();
#endif
#if defined(WITH_CEP)
    // CEP is independent of BWM/FPC (both may be live at once) - a Flipper
    // sending CMD_BREAK_LOOP into a running reader loop is otherwise
    // invisible here, leaving the loop (and its RF field) running until an
    // unrelated USB command happens to arrive.
    avail = avail || cep_spi_rx_pending();
#endif
    return avail;
}

// This function doesn't check if the USB connection is valid.
// In most of the cases, you should use data_available() unless
// the timing is critical.
bool data_available_fast(void) {
    bool avail;
#if defined(WITH_BWM_FORWARD)
    avail = usb_available_length() || (bwm_fwd_rxdata_available() > 0);
#elif defined(WITH_FPC_USART_HOST)
    avail = usb_available_length() || (usart_rxdata_available() > 0);
#else
    avail = usb_available_length();
#endif
#if defined(WITH_CEP)
    avail = avail || cep_spi_rx_pending();
#endif
    return avail;
}

// Combined function to convert an unsigned int to an array of hex values corresponding to the last three bits of k1
void convertToHexArray(uint32_t num, uint8_t *partialkey) {
    char binaryStr[25];  // 24 bits for binary representation + 1 for null terminator
    binaryStr[24] = '\0';  // Null-terminate the string

    // Convert the number to binary string
    for (int i = 23; i >= 0; i--) {
        binaryStr[i] = (num % 2) ? '1' : '0';
        num /= 2;
    }

    // Split the binary string into groups of 3 and convert to hex
    for (int i = 0; i < 8 ; i++) {
        char group[4] = {'0', '0', '0', '\0'};  // Ensure group is initialized correctly
        memcpy(group, binaryStr + i * 3, 3); // Use memcpy to copy exactly 3 characters
        group[3] = '\0';  // Null-terminate the group string
        partialkey[i] = (uint8_t)strtoul(group, NULL, 2);
    }
}

void switch_clock_to_ticks(void) {
    StopTicks();
    StartTicks();
#ifdef WITH_SMARTCARD
    sc_log_trace_reset();
#endif
    trace_restart_timeline();
}

void switch_clock_to_countsspclk(void) {
    StopTicks();
    StartCountSspClk();
    trace_restart_timeline();
}

// For a field kept on between commands. On AT91 the flash and smartcard code take over
// the timers of GetCountSspClk(), a client start does that too.
// bits = size of an SSC frame, one tick each. Returns true if the counter was restarted.
bool restore_countsspclk(uint8_t bits) {
#ifdef PM5
    (void)bits;
    return false;
#else
    (void)FPGA_SSC_RX_Value();
    FPGA_SSC_RX_READY_WAIT();
    (void)FPGA_SSC_RX_Value();
    uint32_t start = GetCountSspClk();

    for (uint8_t i = 0; i < 4; i++) {
        FPGA_SSC_RX_READY_WAIT();
        (void)FPGA_SSC_RX_Value();
    }
    uint32_t ticks = GetCountSspClk() - start;

    // four frames, one frame off is reading jitter
    if ((ticks >= bits * 3) && (ticks <= bits * 5)) {
        return false;
    }

    switch_clock_to_countsspclk();
    return true;
#endif
}
