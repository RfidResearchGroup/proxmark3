//-----------------------------------------------------------------------------
// Copyright (C) Jonathan Westhues, Mar 2006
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
// Just vector to AppMain(). This is in its own file so that I can place it
// with the linker script.
//-----------------------------------------------------------------------------

#include "proxmark3_arm.h"
#include "appmain.h"
#ifdef WITH_COMPRESSION
#include "lz4.h"
#endif
#include "BigBuf.h"
#include "string.h"
#include "ticks_apis.h"
#include "gpio_apis.h"
#include "sys_apis.h"

extern common_area_t g_common_area;
// export by ldscript, is a fixed space in ram, the data from rom will copy and decompress(optional) to ram.
extern uint32_t __data_src_start__[], __data_start__[], __data_end__[], __bss_start__[], __bss_end__[];

// Define an empty unit test main program entry,
// and if the developer compiles the source file that implements the UnitTestMain function,
// this empty function will be automatically overwritten.
void __attribute__((weak)) UnitTestMain(void);
void UnitTestMain(void) {
    // Nothing to do...
    // In general, this function will be overridden.
}

#ifdef WITH_COMPRESSION
static void uncompress_data_section(void) {
    int avail_in;
    memcpy(&avail_in, __data_src_start__, sizeof(int));
    // if compressed, the head 4byte of '.data' section will be uncompressed size.
    int avail_out = (uint32_t) __data_end__ - (uint32_t) __data_start__; // uncompressed size. Correct.
    // uncompress data segment to RAM
    char *p = (char *) __data_src_start__;
    int res = LZ4_decompress_safe(p + 4, (char *) __data_start__, avail_in, avail_out);
    if (res < 0) {
        while (true) {
            LED_A_INV();
            LED_B_INV();
            LED_C_INV();
            LED_D_INV();
            SpinDelay(200);
        }
    }
    // save the size of the compressed data section
    g_common_area.arg1 = avail_in;
}
#endif

#ifdef PM5
#ifndef PM5_DBLCLICK_POWERON
#define PM5_DBLCLICK_POWERON    1      // 0 = a single click powers on, as before
#endif
#define PM5_DBLCLICK_WINDOW_MS  600    // second press must start within this

// First start after power-up on battery: the board was powered by the button, so
// a second click is needed, else power is released again. Not on USB power.
bool g_pm5_button_ignore = false;

static void pm5_dblclick_poweron(void) {
#if PM5_DBLCLICK_POWERON
    gpio_vusb_setup();
    if (Gpio_VUSB_Read()) {
        return;
    }
    // the bootrom has already seen the first press end, so look for the second one
    for (int i = 0; i < PM5_DBLCLICK_WINDOW_MS; i++) {
        if (BUTTON_PRESS()) {
            SpinDelayUs(10000); // debounce
            if (BUTTON_PRESS()) {
                for (int j = 0; j < 1000 && BUTTON_PRESS(); j++) {
                    SpinDelayUs(1000);
                }
                // still held: hide it from the app until released once
                g_pm5_button_ignore = BUTTON_PRESS();
                return;
            }
        }
        SpinDelayUs(1000);
    }
    // USB may have been plugged in while waiting
    if (Gpio_VUSB_Read()) {
        return;
    }
    Gpio_ARM_Power_ON_Low();
    for (;;) {}
#endif
}
#endif

void __attribute__((section(".startos"))) Vector(void);
void Vector(void) {
    /* Stack should have been set up by the bootloader */

    if (g_common_area.magic != COMMON_AREA_MAGIC || g_common_area.version != 1) {
        /* Initialize common area */
        memset(&g_common_area, 0, sizeof(g_common_area));
        g_common_area.magic = COMMON_AREA_MAGIC;
        g_common_area.version = 1;
    }
#ifdef PM5
    // osimage_present is cleared by the bootrom at power-up, kept across its resets
    bool cold_start = (g_common_area.flags.osimage_present == 0);
#endif
    g_common_area.flags.osimage_present = 1;

    /* Set up data segment: Copy from flash to ram */
#ifndef WITH_COMPRESSION
    uint32_t *data_src = __data_src_start__;
    uint32_t *data_dst = __data_start__;
    while (data_dst < __data_end__) *data_dst++ = *data_src++;
#else
    uncompress_data_section();
#endif

    /* Set up (that is: clear) BSS. */
    uint32_t *bss_dst = __bss_start__;
    while (bss_dst < __bss_end__) *bss_dst++ = 0;

    // For some platforms (such as AT32), it is best to init the system clock after jump to app,
    // otherwise the USB may not work.
    // Because after jumping from boot to app, some variables in RAM will be lost.
    ConfigSystemClocks();
#ifdef PM5
    if (cold_start) {
        pm5_dblclick_poweron();
    }
#endif
    // Run the unit test(If enable)
    UnitTestMain();
    // Run App main loop
    AppMain();
}
