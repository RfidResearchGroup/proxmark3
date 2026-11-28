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

#include "pm5_cep_usb_host.h"
#ifdef WITH_ICSD
#include "pm5_usb_host_cdc.h"
#endif
#include "at32f435_437_crm.h"
#include "at32f435_437_gpio.h"
#include "at32f435_437_misc.h"
#include "usbh_int.h"
#include "i2c_apis.h"
#include "ticks_apis.h"
#include "pm5_power.h"
#include "string.h"

#define CEP_USB_HOST_START_DELAY_MS 150   // VBUS on the port settles
#define CEP_USB_HOST_NAME_MAX       32

// TUSB320, the CC controller of the port
#define CEP_CC_CONTROLLER_ADDR      0x47
#define CEP_CC_STATUS_REG           0x09
#define CEP_CC_ATTACHED_SRC         0x01  // attach state: the PM5 powers the port
#define CEP_CC_INT_LATCH            0x10
#define CEP_CC_POLL_MS              50
#define CEP_CC_READ_FAILS_MAX       3     // consecutive failed CC reads that count as a detach

static otg_core_type s_otg;
static usbh_class_handler_type s_class_handler;
static usbh_user_handler_type s_user_handler;
static bool s_started;
static bool s_failed;
static uint8_t s_fail_error;    // class driver error that stopped the host
static bool s_fail_unsupported; // the class driver did not take the device
static bool s_source_attached;
static uint32_t s_source_since;
static uint32_t s_sync_tick;    // GetTickCount() at the last host timer sync
static uint32_t s_sync_timer;   // host timer at the last sync
static bool s_clock_held;       // this host keeps the core at full speed
static char s_product[CEP_USB_HOST_NAME_MAX];
static volatile uint32_t s_irq_count;

// The device drivers that are built in.
static const cep_usb_host_driver_t *const s_drivers[] = {
#ifdef WITH_ICSD
    &pm5_icsd_driver,
#endif
    NULL
};
static const cep_usb_host_driver_t *s_driver;   // the one that took the device

static usb_sts_type class_init(void *host) {
    s_driver = NULL;
    for (uint8_t i = 0; s_drivers[i] != NULL; i++) {
        if (s_drivers[i]->init_handler(host) == USB_OK) {
            s_driver = s_drivers[i];
            return USB_OK;
        }
    }
    return USB_NOT_SUPPORT;
}

static usb_sts_type class_request(void *host) {
    return (s_driver != NULL) ? s_driver->request_handler(host) : USB_NOT_SUPPORT;
}

static usb_sts_type class_process(void *host) {
    return (s_driver != NULL) ? s_driver->process_handler(host) : USB_OK;
}

static usb_sts_type class_reset(void *host) {
    return (s_driver != NULL) ? s_driver->reset_handler(host) : USB_OK;
}

static usb_sts_type user_init(void) {
    return USB_OK;
}

static usb_sts_type user_reset(void) {
    return USB_OK;
}

static usb_sts_type user_attached(void) {
    return USB_OK;
}

static usb_sts_type user_disconnect(void) {
    class_reset(&s_otg.host);
    return USB_OK;
}

static usb_sts_type user_speed(uint8_t speed) {
    (void)speed;
    return USB_OK;
}

static usb_sts_type user_string(void *data) {
    (void)data;
    return USB_OK;
}

// The host library hands the product string over as ASCII: keep its printable start.
static usb_sts_type user_product(void *data) {
    const uint8_t *text = data;
    uint8_t n = 0;
    if (s_otg.host.dev.dev_desc.iProduct) {
        while (n < sizeof(s_product) - 1 && text[n] >= 0x20 && text[n] < 0x7F) {
            s_product[n] = (char)text[n];
            n++;
        }
    }
    s_product[n] = '\0';
    return USB_OK;
}

static usb_sts_type user_enumeration_done(void) {
    return USB_OK;
}

static usb_sts_type user_application(void) {
    return USB_OK;
}

static usb_sts_type user_active_vbus(void *data, confirm_state state) {
    (void)data;
    (void)state;
    return USB_OK;
}

static usb_sts_type user_not_support(void) {
    return USB_NOT_SUPPORT;
}

// The IRQ handler only serves a started host: mask it before s_started drops,
// or a pending OTG IRQ re-enters forever.
static void host_irq_disable(void) {
    nvic_irq_disable(OTGFS1_IRQn);
    NVIC_ClearPendingIRQ(OTGFS1_IRQn);
}

static void host_init(void) {
    host_irq_disable();
    s_started = false;

    crm_periph_clock_enable(CRM_GPIOA_PERIPH_CLOCK, TRUE);
    crm_periph_clock_enable(CRM_OTGFS1_PERIPH_CLOCK, TRUE);

    gpio_init_type gpio;
    gpio_default_para_init(&gpio);
    gpio.gpio_drive_strength = GPIO_DRIVE_STRENGTH_STRONGER;
    gpio.gpio_out_type = GPIO_OUTPUT_PUSH_PULL;
    gpio.gpio_mode = GPIO_MODE_MUX;
    gpio.gpio_pull = GPIO_PULL_NONE;
    gpio.gpio_pins = GPIO_PINS_11 | GPIO_PINS_12;
    gpio_init(GPIOA, &gpio);
    gpio_pin_mux_config(GPIOA, GPIO_PINS_SOURCE11, GPIO_MUX_10);
    gpio_pin_mux_config(GPIOA, GPIO_PINS_SOURCE12, GPIO_MUX_10);

    s_class_handler.init_handler = class_init;
    s_class_handler.request_handler = class_request;
    s_class_handler.process_handler = class_process;
    s_class_handler.reset_handler = class_reset;
    s_class_handler.pdata = NULL;
    s_user_handler.user_init = user_init;
    s_user_handler.user_reset = user_reset;
    s_user_handler.user_attached = user_attached;
    s_user_handler.user_disconnect = user_disconnect;
    s_user_handler.user_speed = user_speed;
    s_user_handler.user_mfc_string = user_string;
    s_user_handler.user_product_string = user_product;
    s_user_handler.user_serial_string = user_string;
    s_user_handler.user_enumeration_done = user_enumeration_done;
    s_user_handler.user_application = user_application;
    s_user_handler.user_active_vbus = user_active_vbus;
    s_user_handler.user_not_support = user_not_support;

    memset(&s_otg, 0, sizeof(s_otg));
    s_product[0] = '\0';
    // usbh_init() also applies usb_conf.h: the core must not watch its VBUS pin, PA9 is the CEP UART line
    usbh_init(&s_otg, USB_FULL_SPEED_CORE_ID, USB_OTG1_ID, &s_class_handler, &s_user_handler);
    // cep_usb_host_task() keeps the host timer running before the port is enabled
    s_otg.host.port_reset_timed = 1;
    // The host IRQ handler does not clear the suspend flag.
    s_otg.usb_reg->gintmsk &= ~USB_OTG_USBSUSP_INT;
    usb_global_clear_interrupt(s_otg.usb_reg, USB_OTG_USBSUSP_FLAG);
    // The SOF interrupt, 1 kHz, only counts the host timer: cep_usb_host_task() does it.
    s_otg.usb_reg->gintmsk &= ~USB_OTG_SOF_INT;
    s_sync_tick = GetTickCount();
    s_sync_timer = s_otg.host.timer;
    s_started = true;
    nvic_irq_enable(OTGFS1_IRQn, 5, 0);
}

// enumeration and transfers need the full clock
static bool host_busy(void) {
    if (!s_started || !s_otg.host.conn_sts) {
        return false;
    }
    return s_otg.host.global_state != USBH_CLASS ||
           (s_driver != NULL && s_driver->busy != NULL && s_driver->busy());
}

static void host_clock_hold(bool hold) {
    if (hold && !s_clock_held) {
        pm5_power_boost();
        s_clock_held = true;
    } else if (!hold && s_clock_held) {
        pm5_power_unboost();
        s_clock_held = false;
    }
}

// Common part of a stop: the core is quiet, the class driver forgets the device.
static void host_halt(void) {
    host_irq_disable();
    s_started = false;
    usb_interrupt_disable(s_otg.usb_reg);
    usb_port_power_on(s_otg.usb_reg, FALSE);
    class_reset(&s_otg.host);
    host_clock_hold(false);
}

static void host_stop(void) {
    // a host stopped by an error still holds the core and stale device state
    if (!s_started && !s_failed) {
        return;
    }
    host_halt();
    usb_host_disable(s_otg.usb_reg);
    usb_global_reset(s_otg.usb_reg);
    s_failed = false;
    memset(&s_otg.host, 0, sizeof(s_otg.host));
    s_driver = NULL;
    s_product[0] = '\0';
    crm_periph_clock_enable(CRM_OTGFS1_PERIPH_CLOCK, FALSE);
}

static void host_source_update(bool source) {
    if (source != s_source_attached) {
        if (!source) {
            host_stop();
        }
        s_source_attached = source;
        s_source_since = GetTickCount();
        s_failed = false;
    }
}

// The CC controller says who powers the port: the host runs only while the PM5 does.
static void cc_poll(void) {
    static uint32_t last_tick;
    static uint8_t read_fails;

    if ((last_tick != 0) && (GetTickCountDelta(last_tick) < CEP_CC_POLL_MS)) {
        return;
    }
    last_tick = GetTickCount();

    // LF/HF code stops the ticks timer that I2C needs
    StartTicks();
    I2C_init(true);

    uint8_t status;
    if (I2C_BufferRead(&status, 1, CEP_CC_STATUS_REG, CEP_CC_CONTROLLER_ADDR << 1) <= 0) {
        // one failed read is bus noise, not a detach
        if (read_fails < CEP_CC_READ_FAILS_MAX) {
            read_fails++;
        }
        if (read_fails == CEP_CC_READ_FAILS_MAX) {
            host_source_update(false);
        }
        return;
    }
    read_fails = 0;

    host_source_update(((status >> 6) & 0x03) == CEP_CC_ATTACHED_SRC);

    // writing the latch bit back clears it
    if (status & CEP_CC_INT_LATCH) {
        I2C_BufferWrite(&status, 1, CEP_CC_STATUS_REG, CEP_CC_CONTROLLER_ADDR << 1);
    }
}

void cep_usb_host_poll(void) {
    cc_poll();
    cep_usb_host_task();
}

bool cep_usb_host_restart(void) {
    // a device the class driver turned down stays turned down until it is unplugged
    if (s_failed && s_fail_unsupported == false &&
            (s_driver == NULL || s_driver->error_is_final == NULL ||
             s_driver->error_is_final(s_fail_error) == false)) {
        // cep_usb_host_task() starts the host again
        usb_host_disable(s_otg.usb_reg);
        usb_global_reset(s_otg.usb_reg);
        s_failed = false;
        s_source_since = GetTickCount();
    }
    return s_source_attached;
}

void cep_usb_host_task(void) {
    if (!s_source_attached) {
        return;
    }
    if (s_failed) {
        return;
    }
    if (!s_started) {
        if (GetTickCountDelta(s_source_since) < CEP_USB_HOST_START_DELAY_MS) {
            return;
        }
        host_init();
    }
    // Keep host timeouts moving: the SOF interrupt that counted the timer is masked.
    // Add only the ms the timer has not counted since the last call.
    uint32_t now = GetTickCount();
    uint32_t elapsed = now - s_sync_tick;
    uint32_t counted = s_otg.host.timer - s_sync_timer;
    if (elapsed > counted) {
        s_otg.host.timer += elapsed - counted;
    }
    s_sync_tick = now;
    s_sync_timer = s_otg.host.timer;
    host_clock_hold(host_busy());
    usbh_loop_handler(&s_otg.host);
    if (s_otg.host.global_state == USBH_ERROR_STATE ||
            s_otg.host.global_state == USBH_UNSUPPORT) {
        s_failed = true;
        s_fail_error = (s_driver != NULL && s_driver->error != NULL) ? s_driver->error() : 0;
        s_fail_unsupported = s_otg.host.global_state == USBH_UNSUPPORT;
        host_halt();
    }
}

bool cep_usb_host_ready(void) {
    return s_started && s_driver != NULL && s_driver->ready();
}

bool cep_usb_host_connected(void) {
    return s_otg.host.conn_sts != 0;
}

const cep_usb_host_driver_t *cep_usb_host_driver(void) {
    return s_driver;
}

uint16_t cep_usb_host_vid(void) {
    return s_otg.host.dev.dev_desc.idVendor;
}

uint16_t cep_usb_host_pid(void) {
    return s_otg.host.dev.dev_desc.idProduct;
}

uint16_t cep_usb_host_release(void) {
    return s_otg.host.dev.dev_desc.bcdDevice;
}

const char *cep_usb_host_product(void) {
    return s_product;
}

bool cep_usb_host_failed(void) {
    return s_failed;
}

const char *cep_usb_host_failure(void) {
    if (s_fail_unsupported) {
        return "no driver for this device";
    }
    if (s_fail_error != 0 && s_driver != NULL && s_driver->error_text != NULL) {
        return s_driver->error_text(s_fail_error);
    }
    return "enumeration failed";
}

bool cep_usb_host_bulk_open(usbh_core_type *host, uint8_t ept_addr, uint16_t size, uint8_t *channel) {
    // usbh_alloc_channel() returns USB_FAIL, a valid channel number, when none is free
    if (usbh_get_free_channel(host) == HCH_ERROR) {
        return false;
    }
    uint16_t ch = usbh_alloc_channel(host, ept_addr);
    if (ch >= USB_HOST_CHANNEL_NUM) {
        return false;
    }
    usbh_hc_open(host, (uint8_t)ch, ept_addr, host->dev.address, EPT_BULK_TYPE, size, host->dev.speed);
    // the host library keeps the toggle the channel had with the last device
    usbh_set_toggle(host, (uint8_t)ch, 0);
    *channel = (uint8_t)ch;
    return true;
}

void cep_usb_host_bulk_halt(usbh_core_type *host, uint8_t channel) {
    if (!s_started) {
        return;
    }
    otg_hchannel_type *usb_chh = USB_CHL(host->usb_reg, channel);

    nvic_irq_disable(OTGFS1_IRQn);

    // leave HCH_NAK unseen by the ISR, else its CHHLTD branch re-arms the channel
    host->hch[channel].state = HCH_IDLE;
    uint32_t msk = usb_chh->hcintmsk;
    usb_chh->hcintmsk = msk & ~(USB_OTG_HC_NAKM_INT | USB_OTG_HC_CHHLTDM_INT);

    usb_hch_halt(host->usb_reg, channel);

    uint32_t timeout = 10000;
    while ((usb_chh->hcchar & USB_OTG_HCCHAR_CHENA) && --timeout) {
        __NOP();
    }

    usb_chh->hcint = 0xFFFFFFFF;
    usb_chh->hcintmsk = msk;

    nvic_irq_enable(OTGFS1_IRQn, 5, 0);
}

void cep_usb_host_get_state(uint8_t *started, uint8_t *global_state, uint8_t *enum_state,
                            uint8_t *req_state, uint8_t *conn_sts, uint8_t *port_enable) {
    *started = s_started ? 1 : 0;
    *global_state = s_otg.host.global_state;
    *enum_state = s_otg.host.enum_state;
    *req_state = s_otg.host.req_state;
    *conn_sts = (uint8_t)s_otg.host.conn_sts;
    *port_enable = (uint8_t)s_otg.host.port_enable;
}

uint32_t cep_usb_host_irq_count(void) {
    return s_irq_count;
}

void OTGFS1_IRQHandler(void) {
    s_irq_count++;
    if (s_started) {
        usbh_irq_handler(&s_otg);
    }
}
