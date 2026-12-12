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
// Proxmark5 USB host CDC (ACM) driver - see pm5_usb_host_cdc.h.
// Also sets up the CH341 serial chip of the Nikola T. Lab iCS Decoder.
// A device driver of the CEP USB host, pm5_cep_usb_host.c.
//-----------------------------------------------------------------------------

#include "pm5_usb_host_cdc.h"

#include <string.h>

#include "pm5_cep_usb_host.h"
#include "ticks_apis.h"

#include "usb_conf.h"
#include "usb_core.h"
#include "usb_std.h"
#include "usbh_core.h"
#include "usbh_ctrl.h"
#include "usbh_int.h"

#include "at32f435_437_usb.h"

// CDC-ACM class request not exposed by usb_std.h.
#define CDC_SET_CONTROL_LINE_STATE 0x22
// DTR | RTS, per the ACM SET_CONTROL_LINE_STATE wValue.
#define CDC_CTRL_LINE_DTR_RTS 0x0003
// 115200 baud, 1 stop bit, no parity, 8 data bits.
#define CDC_LINE_CODING_115200 115200
#define CDC_LINE_CODING_BITS 8

// CH341 USB serial chip of the Nikola T. Lab iCS Decoder. It is not a CDC
// device: requests and values as in the Linux ch341 driver.
#define CH341_VID 0x1A86
#define CH341_PID 0x5523
#define CH341_REQ_READ_VERSION 0x5F
#define CH341_REQ_WRITE_REG 0x9A
#define CH341_REQ_SERIAL_INIT 0xA1
#define CH341_REQ_MODEM_CTRL 0xA4
// Divisor (0x13) and prescaler (0x12) registers.
#define CH341_REG_BAUD 0x1312
// 115200 baud: 48 MHz / 8 / 52.
#define CH341_BAUD_115200 0xCC03
// Prescaler bit 7: RX data is not held back until a packet is full.
#define CH341_BAUD_NO_WAIT 0x0080
// Line control registers (0x25, 0x18): RX and TX on, 8 data bits, no parity, 1 stop bit.
#define CH341_REG_LCR 0x2518
#define CH341_LCR_8N1 0x00C3
// Modem control lines, active low.
#define CH341_BIT_DTR (1 << 5)
#define CH341_BIT_RTS (1 << 6)
// A read ends with the record or after this long with no data, as the iCopy-X reads it.
#define CH341_READ_SILENCE_MS 1000
// Longest read, shorter than the wait of the client.
#define CH341_RECORD_TIMEOUT_MS 3000
// Who exchanges that bring the data toggles of the two ends together.
#define CH341_SYNC_TRIES 3
#define CH341_SYNC_TIMEOUT_MS 500

// Wall-clock timeout for a blocking bulk transfer. Long enough that a real
// device answers, short enough not to hang the main loop on a dead link.
#define CDC_XFER_TIMEOUT_MS 1000
// Once a reply has started, no new byte for this long marks the end of the
// stream. The ICSD device emits its answer as several short CDC packets, so a
// single short packet is not the end.
#define CDC_IDLE_GAP_MS 200
// Timeout for draining stale bulk IN data before a new command.
#define CDC_DRAIN_TIMEOUT_MS 20

typedef enum {
    CDC_REQ_LINE_CODING = 0,
    CDC_REQ_LINE_CODING_WAIT,
    CDC_REQ_CTRL_STATE,
    CDC_REQ_CTRL_STATE_WAIT,
    CDC_REQ_DONE,
    CDC_REQ_FAIL
} cdc_req_state_type;

typedef enum {
    CH341_STEP_VERSION = 0,
    CH341_STEP_SERIAL_INIT,
    CH341_STEP_BAUD,
    CH341_STEP_LCR,
    CH341_STEP_MODEM,
    CH341_STEP_DONE,
    CH341_STEP_FAIL
} ch341_step_type;

typedef struct {
    uint8_t ctrl_if;          // communication interface number (SET_LINE_CODING wIndex)
    uint8_t bulk_in;          // bulk IN endpoint address (0x8x)
    uint8_t bulk_out;         // bulk OUT endpoint address (0x0x)
    uint16_t bulk_in_mp;      // bulk IN max packet size
    uint16_t bulk_out_mp;     // bulk OUT max packet size
    linecoding_type line;     // active line coding
    cdc_req_state_type req_state;
    bool ch341;               // the device is a CH341, not a CDC one
    bool ch341_pending;       // a CH341 request is on its way
    uint8_t ch341_version;    // chip version, read from the device
    bool ch341_rd_sent;       // the Nikola T. Lab decoder got its RD, it takes one per power-up
    bool ch341_synced;        // its data toggles and ours agree
    ch341_step_type ch341_step;
} cdc_ctx_type;

static usbh_core_type *g_host;   // the host, from the class init
static cdc_ctx_type g_cdc;
static bool g_connected = false;

static uint8_t g_ch_in;
static uint8_t g_ch_out;
static bool g_channels_open = false;
static uint8_t s_rx_staging[64] __attribute__((aligned(4)));
// The host stack stores a control IN packet in whole words.
static uint8_t s_ch341_version[USB_MAX_EP0_SIZE] __attribute__((aligned(4)));

typedef enum { ICSD_MODE_UNSET = 0, ICSD_MODE_BLOCKING, ICSD_MODE_BUFFER } icsd_mode_t;
static icsd_mode_t s_mode = ICSD_MODE_UNSET;
static uint8_t s_raw_buf[1024];
static size_t s_raw_len = 0;
static uint8_t s_poll_staging[64] __attribute__((aligned(4)));
static uint8_t s_cmd_depth = 0;
static bool s_poll_armed = false;

// ---------------------------------------------------------------------------
// CDC class callbacks
// ---------------------------------------------------------------------------

static void cdc_setup_line_coding(usbh_core_type *uhost) {
    g_cdc.line.bitrate = CDC_LINE_CODING_115200;
    g_cdc.line.format = 0;               // 1 stop bit
    g_cdc.line.parity = 0;               // none
    g_cdc.line.data = CDC_LINE_CODING_BITS;

    uhost->ctrl.setup.bmRequestType = USB_DIR_H2D | USB_REQ_TYPE_CLASS | USB_REQ_RECIPIENT_INTERFACE;
    uhost->ctrl.setup.bRequest = SET_LINE_CODING;
    uhost->ctrl.setup.wValue = 0;
    uhost->ctrl.setup.wIndex = g_cdc.ctrl_if;
    uhost->ctrl.setup.wLength = (uint16_t)sizeof(linecoding_type);

    // usbh_ctrl_request only queues when req_state == CMD_SEND; reset it first.
    uhost->req_state = CMD_SEND;
    usbh_ctrl_request(uhost, (uint8_t *)&g_cdc.line, (uint16_t)sizeof(linecoding_type));
}

static void cdc_setup_control_line_state(usbh_core_type *uhost) {
    uhost->ctrl.setup.bmRequestType = USB_DIR_H2D | USB_REQ_TYPE_CLASS | USB_REQ_RECIPIENT_INTERFACE;
    uhost->ctrl.setup.bRequest = CDC_SET_CONTROL_LINE_STATE;
    uhost->ctrl.setup.wValue = CDC_CTRL_LINE_DTR_RTS;
    uhost->ctrl.setup.wIndex = g_cdc.ctrl_if;
    uhost->ctrl.setup.wLength = 0;

    // Reset req_state (left at CMD_WAIT by the previous transfer) or this
    // request is dropped and DTR/RTS is never asserted.
    uhost->req_state = CMD_SEND;
    usbh_ctrl_request(uhost, NULL, 0);
}

static void ch341_request(usbh_core_type *uhost, uint8_t dir, uint8_t request,
                          uint16_t value, uint16_t index, uint8_t *data, uint16_t len) {
    uhost->ctrl.setup.bmRequestType = dir | USB_REQ_TYPE_VENDOR | USB_REQ_RECIPIENT_DEVICE;
    uhost->ctrl.setup.bRequest = request;
    uhost->ctrl.setup.wValue = value;
    uhost->ctrl.setup.wIndex = index;
    uhost->ctrl.setup.wLength = len;

    // usbh_ctrl_request only queues when req_state == CMD_SEND; reset it first.
    uhost->req_state = CMD_SEND;
    usbh_ctrl_request(uhost, data, len);
}

// Sets the CH341 up as a host does when it opens the port: 115200 8N1, DTR and
// RTS on. Returns USB_WAIT until the last request is done.
static usb_sts_type ch341_class_request(usbh_core_type *uhost) {
    if (g_cdc.ch341_step == CH341_STEP_DONE) {
        return USB_OK;
    }
    if (g_cdc.ch341_step == CH341_STEP_FAIL) {
        return USB_ERROR;
    }

    if (g_cdc.ch341_pending == false) {
        switch (g_cdc.ch341_step) {
            case CH341_STEP_VERSION:
                ch341_request(uhost, USB_DIR_D2H, CH341_REQ_READ_VERSION, 0, 0, s_ch341_version, 2);
                break;
            case CH341_STEP_SERIAL_INIT:
                ch341_request(uhost, USB_DIR_H2D, CH341_REQ_SERIAL_INIT, 0, 0, NULL, 0);
                break;
            case CH341_STEP_BAUD: {
                uint16_t baud = CH341_BAUD_115200;
                // version 0x27 has the bit inverted
                if (g_cdc.ch341_version > 0x27) {
                    baud |= CH341_BAUD_NO_WAIT;
                }
                ch341_request(uhost, USB_DIR_H2D, CH341_REQ_WRITE_REG, CH341_REG_BAUD, baud, NULL, 0);
                break;
            }
            case CH341_STEP_LCR:
                ch341_request(uhost, USB_DIR_H2D, CH341_REQ_WRITE_REG, CH341_REG_LCR, CH341_LCR_8N1, NULL, 0);
                break;
            case CH341_STEP_MODEM:
            default:
                ch341_request(uhost, USB_DIR_H2D, CH341_REQ_MODEM_CTRL,
                              (uint16_t)~(CH341_BIT_DTR | CH341_BIT_RTS), 0, NULL, 0);
                break;
        }
        g_cdc.ch341_pending = true;
        return USB_WAIT;
    }

    usb_sts_type status = usbh_ctrl_transfer_loop(uhost);
    if (status == USB_WAIT) {
        return USB_WAIT;
    }
    if (status != USB_OK) {
        g_cdc.ch341_step = CH341_STEP_FAIL;
        return USB_ERROR;
    }
    g_cdc.ch341_pending = false;

    if (g_cdc.ch341_step == CH341_STEP_VERSION) {
        g_cdc.ch341_version = s_ch341_version[0];
    }
    // versions before 0x30 have other line control registers, left at their reset 8N1
    if (g_cdc.ch341_step == CH341_STEP_BAUD && g_cdc.ch341_version < 0x30) {
        g_cdc.ch341_step = CH341_STEP_MODEM;
    } else {
        g_cdc.ch341_step++;
    }
    return (g_cdc.ch341_step == CH341_STEP_DONE) ? USB_OK : USB_WAIT;
}

static usb_sts_type cdc_class_init(void *phost) {
    usbh_core_type *uhost = (usbh_core_type *)phost;
    usb_cfg_desc_type *cfg = &uhost->dev.cfg_desc;
    uint8_t i, e;
    bool have_in = false, have_out = false, have_cdc = false;

    g_host = uhost;
    g_connected = false;
    g_channels_open = false;
    g_cdc.ctrl_if = 0;
    g_cdc.bulk_in = 0;
    g_cdc.bulk_out = 0;
    g_cdc.bulk_in_mp = USB_MAX_EP0_SIZE;
    g_cdc.bulk_out_mp = USB_MAX_EP0_SIZE;
    g_cdc.req_state = CDC_REQ_LINE_CODING;
    g_cdc.ch341 = (uhost->dev.dev_desc.idVendor == CH341_VID &&
                   uhost->dev.dev_desc.idProduct == CH341_PID);
    g_cdc.ch341_pending = false;
    g_cdc.ch341_version = 0;
    g_cdc.ch341_rd_sent = false;
    g_cdc.ch341_synced = false;
    g_cdc.ch341_step = CH341_STEP_VERSION;

    for (i = 0; i < cfg->cfg.bNumInterfaces && i < USBH_MAX_INTERFACE; i++) {
        usb_itf_desc_type *itf = &cfg->interface[i];
        if (itf->interface.bInterfaceClass == USB_CLASS_CODE_CDC) {
            g_cdc.ctrl_if = itf->interface.bInterfaceNumber;
            have_cdc = true;
        }
        for (e = 0; e < itf->interface.bNumEndpoints && e < USBH_MAX_ENDPOINT; e++) {
            usb_endpoint_desc_type *ep = &itf->endpoint[e];
            if ((ep->bmAttributes & 0x03) != USB_EPT_DESC_BULK) {
                continue;
            }
            if (ep->bEndpointAddress & 0x80) {
                g_cdc.bulk_in = ep->bEndpointAddress;
                g_cdc.bulk_in_mp = ep->wMaxPacketSize;
                have_in = true;
            } else {
                g_cdc.bulk_out = ep->bEndpointAddress;
                g_cdc.bulk_out_mp = ep->wMaxPacketSize;
                have_out = true;
            }
        }
    }

    // Full-speed bulk endpoints never exceed 64 bytes; clamp so the bounce
    // buffer in pm5_icsd_read_response() can never overflow.
    if (g_cdc.bulk_in_mp == 0 || g_cdc.bulk_in_mp > USB_MAX_EP0_SIZE) {
        g_cdc.bulk_in_mp = USB_MAX_EP0_SIZE;
    }
    if (g_cdc.bulk_out_mp == 0 || g_cdc.bulk_out_mp > USB_MAX_EP0_SIZE) {
        g_cdc.bulk_out_mp = USB_MAX_EP0_SIZE;
    }

    if (!have_in || !have_out || g_cdc.bulk_in == 0 || g_cdc.bulk_out == 0) {
        return USB_NOT_SUPPORT;
    }
    // another driver of the host may want a device that is neither
    if (!have_cdc && !g_cdc.ch341) {
        return USB_NOT_SUPPORT;
    }
    return USB_OK;
}

static usb_sts_type cdc_class_reset(void *phost) {
    (void)phost;
    g_connected = false;
    g_channels_open = false;
    g_cdc.req_state = CDC_REQ_LINE_CODING;
    g_cdc.ch341_pending = false;
    g_cdc.ch341_rd_sent = false;
    g_cdc.ch341_synced = false;
    g_cdc.ch341_step = CH341_STEP_VERSION;
    s_mode = ICSD_MODE_UNSET;
    s_raw_len = 0;
    s_poll_armed = false;
    s_cmd_depth = 0;
    return USB_OK;
}

static usb_sts_type cdc_class_request(void *phost) {
    usbh_core_type *uhost = (usbh_core_type *)phost;
    usb_sts_type status;

    if (g_cdc.ch341) {
        return ch341_class_request(uhost);
    }

    switch (g_cdc.req_state) {
        case CDC_REQ_LINE_CODING:
            cdc_setup_line_coding(uhost);
            g_cdc.req_state = CDC_REQ_LINE_CODING_WAIT;
            return USB_WAIT;

        case CDC_REQ_LINE_CODING_WAIT:
            status = usbh_ctrl_transfer_loop(uhost);
            if (status == USB_WAIT) {
                return USB_WAIT;
            }
            if (status == USB_ERROR) {
                g_cdc.req_state = CDC_REQ_FAIL;
                return USB_ERROR;
            }
            // OK or NOT_SUPPORT (device without ACM): proceed to DTR/RTS.
            g_cdc.req_state = CDC_REQ_CTRL_STATE;
            return USB_WAIT;

        case CDC_REQ_CTRL_STATE:
            cdc_setup_control_line_state(uhost);
            g_cdc.req_state = CDC_REQ_CTRL_STATE_WAIT;
            return USB_WAIT;

        case CDC_REQ_CTRL_STATE_WAIT:
            status = usbh_ctrl_transfer_loop(uhost);
            if (status == USB_WAIT) {
                return USB_WAIT;
            }
            if (status == USB_OK) {
                g_cdc.req_state = CDC_REQ_DONE;
                return USB_OK;
            }
            g_cdc.req_state = CDC_REQ_FAIL;
            return USB_ERROR;

        case CDC_REQ_DONE:
            return USB_OK;

        case CDC_REQ_FAIL:
        default:
            return USB_ERROR;
    }
}

static bool cdc_ensure_channels(usbh_core_type *uhost);

static usb_sts_type cdc_class_process(void *phost) {
    usbh_core_type *uhost = (usbh_core_type *)phost;
    g_connected = true;
    if (g_connected && g_cdc.ch341 && s_mode == ICSD_MODE_BUFFER && g_cdc.ch341_rd_sent && s_cmd_depth == 0) {
        if (!cdc_ensure_channels(uhost)) {
            return USB_OK;
        }
        if (!s_poll_armed) {
            usbh_bulk_recv(uhost, g_ch_in, s_poll_staging, sizeof(s_poll_staging));
            s_poll_armed = true;
            return USB_OK;
        }
        urb_sts_type st = usbh_get_urb_status(uhost, g_ch_in);
        if (st == URB_DONE) {
            uint32_t got = uhost->hch[g_ch_in].trans_count;
            if (got > sizeof(s_poll_staging)) {
                got = sizeof(s_poll_staging);
            }
            size_t n = (size_t)got;
            if (n > sizeof(s_raw_buf) - s_raw_len) {
                n = sizeof(s_raw_buf) - s_raw_len;
            }
            memcpy(s_raw_buf + s_raw_len, s_poll_staging, n);
            s_raw_len += n;
            usbh_bulk_recv(uhost, g_ch_in, s_poll_staging, sizeof(s_poll_staging));
            s_poll_armed = true;
        } else if (st == URB_STALL || st == URB_ERROR) {
            cep_usb_host_bulk_halt(uhost, g_ch_in);
            s_poll_armed = false;
        }
    }
    return USB_OK;
}

// ---------------------------------------------------------------------------
// bulk transfer helpers
// ---------------------------------------------------------------------------

static bool cdc_ensure_channels(usbh_core_type *uhost) {
    if (!g_connected) {
        return false;
    }
    if (g_channels_open) {
        return true;
    }

    if (!cep_usb_host_bulk_open(uhost, g_cdc.bulk_in, g_cdc.bulk_in_mp, &g_ch_in)) {
        return false;
    }
    if (!cep_usb_host_bulk_open(uhost, g_cdc.bulk_out, g_cdc.bulk_out_mp, &g_ch_out)) {
        usbh_free_channel(uhost, g_ch_in);
        return false;
    }

    g_channels_open = true;
    return true;
}

// Wait for a channel to reach a terminal URB state. Returns 0 when URB_DONE,
// -1 on error/stall/timeout.
static int cdc_wait_channel(usbh_core_type *uhost, uint8_t ch, uint32_t timeout_ms) {
    uint32_t start = GetTickCount();
    while (GetTickCountDelta(start) < timeout_ms) {
        cep_usb_host_task();
        if (!g_connected) {
            return -1;
        }
        urb_sts_type st = usbh_get_urb_status(uhost, ch);
        if (st == URB_DONE) {
            return 0;
        }
        if (st == URB_STALL || st == URB_ERROR) {
            return -1;
        }
    }
    return -1;
}

static int cdc_bulk_out(usbh_core_type *uhost, const uint8_t *buf, uint16_t len, uint32_t timeout_ms) {
    if (!cdc_ensure_channels(uhost)) {
        return -1;
    }
    usbh_bulk_send(uhost, g_ch_out, (uint8_t *)buf, len);
    return cdc_wait_channel(uhost, g_ch_out, timeout_ms);
}

// Received bytes are tracked by the RX-FIFO ISR in hch[].trans_count, the
// authoritative count; HCTSIZ's remaining-size field can lag the FIFO drain.
static int cdc_bulk_in(usbh_core_type *uhost, uint8_t *buf, uint16_t len, uint32_t timeout_ms) {
    uint32_t got;

    if (!cdc_ensure_channels(uhost)) {
        return -1;
    }
    usbh_bulk_recv(uhost, g_ch_in, s_rx_staging, len);
    if (cdc_wait_channel(uhost, g_ch_in, timeout_ms) != 0) {
        cep_usb_host_bulk_halt(uhost, g_ch_in);
        return -1;
    }

    got = uhost->hch[g_ch_in].trans_count;
    if (got > len) {
        got = len;
    }
    if (got > 0 && buf != NULL) {
        memcpy(buf, s_rx_staging, got);
    }
    return (int)got;
}

// Discard stale bulk IN data so a previous, partially-read reply cannot leak
// into the next command's response.
static void cdc_drain_rx(usbh_core_type *uhost) {
    int i;

    if (!g_connected || !g_channels_open) {
        return;
    }
    for (i = 0; i < 8; i++) {
        if (cdc_bulk_in(uhost, NULL, sizeof(s_rx_staging), CDC_DRAIN_TIMEOUT_MS) <= 0) {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// public API
// ---------------------------------------------------------------------------

bool pm5_icsd_is_connected(void) {
    return g_connected;
}

static void cdc_wait_connected(uint32_t timeout_ms) {
    uint32_t start = GetTickCount();
    while (!g_connected) {
        cep_usb_host_poll();
        if (GetTickCountDelta(start) >= timeout_ms) {
            break;
        }
        SpinDelayUs(1000);
    }
}

// The Nikola T. Lab iCS Decoder keeps its data toggles when it is enumerated
// again, as after a PM5 restart, and an exchange is lost until the two ends
// agree. Who is harmless: it goes out until an answer comes.
static void ch341_sync(void) {
    if (g_cdc.ch341 == false || g_cdc.ch341_synced) {
        return;
    }
    g_cdc.ch341_synced = true;
    for (uint8_t i = 0; i < CH341_SYNC_TRIES; i++) {
        if (pm5_icsd_send_cmd("Who") == 0 &&
                cdc_bulk_in(g_host, NULL, sizeof(s_rx_staging), CH341_SYNC_TIMEOUT_MS) > 0) {
            break;
        }
    }
}

int pm5_icsd_send_cmd(const char *cmd) {
    if (cmd == NULL) {
        return -1;
    }
    if (!g_connected) {
        cdc_wait_connected(500);
    }
    if (!g_connected) {
        return -1;
    }
    s_cmd_depth++;
    int ret = -1;
    ch341_sync();

    // Discard stale bulk IN data from a previous, partially-read reply.
    if (!(g_cdc.ch341 && s_mode == ICSD_MODE_BUFFER)) {
        cdc_drain_rx(g_host);
    }

    char tx_buf[64];
    size_t len = strlen(cmd);
    if (len == 0 || len > sizeof(tx_buf) - 3) {
        goto done;
    }
    memcpy(tx_buf, cmd, len);
    if (tx_buf[len - 1] != '\n') {
        if (tx_buf[len - 1] == '\r') {
            tx_buf[len++] = '\n';
        } else {
            tx_buf[len++] = '\r';
            tx_buf[len++] = '\n';
        }
    }
    tx_buf[len] = '\0';

    ret = (cdc_bulk_out(g_host, (const uint8_t *)tx_buf, (uint16_t)len, CDC_XFER_TIMEOUT_MS) == 0) ? 0 : -1;
done:
    s_cmd_depth--;
    return ret;
}

static bool ch341_is_rd(const char *cmd) {
    size_t len = strlen(cmd);
    while (len > 0 && (cmd[len - 1] == '\r' || cmd[len - 1] == '\n')) {
        len--;
    }
    return (len == 2 && memcmp(cmd, "RD", 2) == 0);
}

int pm5_icsd_send_client_cmd(const char *cmd) {
    if (pm5_icsd_send_cmd(cmd) < 0) {
        return -1;
    }
    // the one RD of the Nikola T. Lab decoder, pm5_icsd_read_card() does not send another
    if (g_cdc.ch341 && ch341_is_rd(cmd)) {
        g_cdc.ch341_rd_sent = true;
    }
    return 0;
}

int pm5_icsd_read_response(char *buf, size_t max_len, uint32_t timeout_ms) {
    uint8_t chunk_buf[USB_MAX_EP0_SIZE];
    size_t total = 0;
    bool got_any = false;

    if (buf == NULL) {
        return -1;
    }
    if (g_cdc.ch341 && s_mode == ICSD_MODE_BUFFER && s_poll_armed) {
        cep_usb_host_bulk_halt(g_host, g_ch_in);
        s_poll_armed = false;
    }
    s_cmd_depth++;
    if (max_len == 0) {
        s_cmd_depth--;
        return 0;
    }
    if (!g_connected) {
        cdc_wait_connected(500);
    }
    if (!g_connected) {
        s_cmd_depth--;
        return -1;
    }
    // Keep one byte for the NUL terminator.
    while (total + 1 < max_len) {
        size_t room = max_len - 1 - total;
        uint16_t chunk = (uint16_t)((room >= (size_t)g_cdc.bulk_in_mp) ? g_cdc.bulk_in_mp : room);
        // First byte: generous timeout; afterwards a short idle gap ends the stream.
        uint32_t wait = got_any ? CDC_IDLE_GAP_MS : timeout_ms;
        int got = cdc_bulk_in(g_host, chunk_buf, chunk, wait);
        size_t n;

        // No (more) data: end of stream. Return what we have, if any.
        if (got <= 0) {
            break;
        }
        n = (size_t)got;
        if (n > (size_t)chunk) {
            n = (size_t)chunk;
        }
        memcpy(buf + total, chunk_buf, n);
        total += n;
        got_any = true;
        // A short packet is not the end for this device; keep reading until
        // the idle gap expires.
    }
    buf[total] = '\0';
    s_cmd_depth--;
    return got_any ? (int)total : -1;
}

// Offset of the last text in buf, -1 when it is not there. The Nikola T. Lab
// decoder sends NUL bytes, so this is no string search.
static int icsd_find_last(const char *buf, size_t len, const char *text, size_t text_len) {
    int found = -1;
    for (size_t i = 0; i + text_len <= len; i++) {
        if (memcmp(buf + i, text, text_len) == 0) {
            found = (int)i;
        }
    }
    return found;
}

// Waits for a record of the Nikola T. Lab iCS Decoder, "$A_CARD_START$" to
// "$A_CARD_STOP$", and returns its length. What comes before it (the OK of the
// RD, the tail of a record that was not fetched) is left out. Returns 0 when
// none came in time, -1 when the decoder went away.
static int ch341_read_record(char *buf, size_t max_len) {
    static const char start[] = "$A_CARD_START$";
    static const char stop[] = "$A_CARD_STOP$";
    uint8_t chunk[USB_MAX_EP0_SIZE];
    size_t total = 0;
    uint32_t t0 = GetTickCount();
    uint32_t last = t0;

    while (g_connected) {
        uint32_t silence = GetTickCountDelta(last);
        if (silence >= CH341_READ_SILENCE_MS || GetTickCountDelta(t0) >= CH341_RECORD_TIMEOUT_MS) {
            break;
        }
        int got = cdc_bulk_in(g_host, chunk, g_cdc.bulk_in_mp, CH341_READ_SILENCE_MS - silence);
        if (got <= 0) {
            continue;
        }
        last = GetTickCount();
        // longer than any record: start again
        if ((size_t)got > max_len - total) {
            total = 0;
        }
        if ((size_t)got > max_len) {
            continue;
        }
        memcpy(buf + total, chunk, (size_t)got);
        total += (size_t)got;

        int end = icsd_find_last(buf, total, stop, sizeof(stop) - 1);
        if (end < 0) {
            continue;
        }
        end += (int)(sizeof(stop) - 1);
        int begin = icsd_find_last(buf, (size_t)end, start, sizeof(start) - 1);
        if (begin < 0) {
            // the head of this record was lost
            memmove(buf, buf + end, total - (size_t)end);
            total -= (size_t)end;
            continue;
        }
        memmove(buf, buf + begin, (size_t)(end - begin));
        return end - begin;
    }
    return g_connected ? 0 : -1;
}

int pm5_icsd_read_card(char *buf, size_t max_len, bool buffered) {
    if (buf == NULL || max_len == 0) {
        return 0;
    }
    if (!g_connected) {
        cdc_wait_connected(500);
        if (!g_connected) {
            return -1;
        }
    }
    if (!g_cdc.ch341) {
        if (pm5_icsd_send_cmd("RD\r\n") < 0) {
            return -1;
        }
        int n = pm5_icsd_read_response(buf, max_len, 500);
        return (n > 0) ? n : 0;
    }
    if (s_mode == ICSD_MODE_UNSET) {
        s_mode = buffered ? ICSD_MODE_BUFFER : ICSD_MODE_BLOCKING;
    }
    if (s_mode == ICSD_MODE_BLOCKING) {
        if (!g_cdc.ch341_rd_sent) {
            if (pm5_icsd_send_cmd("RD\r\n") < 0) {
                return -1;
            }
            g_cdc.ch341_rd_sent = true;
        }
        return ch341_read_record(buf, max_len);
    }
    if (!g_cdc.ch341_rd_sent) {
        if (pm5_icsd_send_cmd("RD\r\n") < 0) {
            return -1;
        }
        g_cdc.ch341_rd_sent = true;
    }
    size_t n = (s_raw_len < max_len) ? s_raw_len : max_len;
    memcpy(buf, s_raw_buf, n);
    return (int)n;
}

static bool icsd_ready(void) {
    return g_connected;
}

const cep_usb_host_driver_t pm5_icsd_driver = {
    .init_handler = cdc_class_init,
    .request_handler = cdc_class_request,
    .process_handler = cdc_class_process,
    .reset_handler = cdc_class_reset,
    .ready = icsd_ready,
};
