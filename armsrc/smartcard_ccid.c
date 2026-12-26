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
// USB CCID reader mode: the device re-enumerates as a CCID contact reader at
// short and extended APDU level, and the card in the SIM slot (usually a HID
// SAM) is the card in slot 0.
//-----------------------------------------------------------------------------
#include "smartcard_ccid.h"

#include "smartcard.h"
#include "usb_cdc_apis.h"
#include "usb_cdc_desc.h"
#include "usb_read_ng.h"
#include "BigBuf.h"
#include "cmd.h"
#include "proxmark3_arm.h"
#include "protocols.h"
#include "util.h"
#include "ticks_apis.h"
#include "string.h"

// CCID 1.1 message types
#define PC_TO_RDR_SETPARAMETERS         0x61
#define PC_TO_RDR_ICCPOWERON            0x62
#define PC_TO_RDR_ICCPOWEROFF           0x63
#define PC_TO_RDR_GETSLOTSTATUS         0x65
#define PC_TO_RDR_SECURE                0x69
#define PC_TO_RDR_ESCAPE                0x6B
#define PC_TO_RDR_GETPARAMETERS         0x6C
#define PC_TO_RDR_RESETPARAMETERS       0x6D
#define PC_TO_RDR_XFRBLOCK              0x6F
#define PC_TO_RDR_ABORT                 0x72
#define PC_TO_RDR_SETDATARATEANDCLOCK   0x73

#define RDR_TO_PC_NOTIFYSLOTCHANGE      0x50
#define RDR_TO_PC_DATABLOCK             0x80
#define RDR_TO_PC_SLOTSTATUS            0x81
#define RDR_TO_PC_PARAMETERS            0x82
#define RDR_TO_PC_ESCAPE                0x83
#define RDR_TO_PC_DATARATEANDCLOCK      0x84

// bStatus is bmICCStatus | bmCommandStatus
#define CCID_ICC_ACTIVE                 0x00
#define CCID_ICC_INACTIVE               0x01
#define CCID_ICC_ABSENT                 0x02
#define CCID_CMD_FAILED                 0x40
#define CCID_CMD_TIME_EXT               0x80

// bError
#define CCID_ERR_NOT_SUPPORTED          0x00
#define CCID_ERR_BAD_LENGTH             0x01
#define CCID_ERR_BAD_SLOT               0x05
#define CCID_ERR_BAD_PROTOCOL           0x07    // offset of bProtocolNum
#define CCID_ERR_BAD_LEVEL              0x08    // offset of wLevelParameter
#define CCID_ERR_ICC_MUTE               0xFE

#define CCID_HDR_LEN                    10

// extra reads after a missed first answer, SIM_WAIT_MS each
#define CCID_SLOW_REPLY_POLLS           3
// GET RESPONSE rounds collected for one command
#define CCID_GETRESP_MAX                16

static uint8_t *s_msg;          // message from the host
static uint8_t *s_out;          // message to the host, data at CCID_HDR_LEN
static uint8_t *s_cmd;          // command as it goes to the card
static bool s_powered;
static bool s_sam;
static uint8_t s_proto;         // what the host last set, if s_params_len
static uint8_t s_params[7];
static uint8_t s_params_len;

static void ccid_send(uint8_t type, uint8_t seq, uint8_t status, uint8_t error, uint8_t spec, uint16_t len) {
    s_out[0] = type;
    s_out[1] = (uint8_t)len;
    s_out[2] = (uint8_t)(len >> 8);
    s_out[3] = 0;
    s_out[4] = 0;
    s_out[5] = 0;                       // bSlot
    s_out[6] = seq;
    s_out[7] = status;
    s_out[8] = error;
    s_out[9] = spec;
    usb_write(s_out, CCID_HDR_LEN + len);
}

static uint8_t ccid_reply_type(uint8_t cmd) {
    switch (cmd) {
        case PC_TO_RDR_ICCPOWERON:
        case PC_TO_RDR_XFRBLOCK:
        case PC_TO_RDR_SECURE:
            return RDR_TO_PC_DATABLOCK;
        case PC_TO_RDR_SETPARAMETERS:
        case PC_TO_RDR_GETPARAMETERS:
        case PC_TO_RDR_RESETPARAMETERS:
            return RDR_TO_PC_PARAMETERS;
        case PC_TO_RDR_ESCAPE:
            return RDR_TO_PC_ESCAPE;
        case PC_TO_RDR_SETDATARATEANDCLOCK:
            return RDR_TO_PC_DATARATEANDCLOCK;
        default:
            return RDR_TO_PC_SLOTSTATUS;
    }
}

static uint8_t ccid_icc_status(void) {
    if (s_powered) {
        return CCID_ICC_ACTIVE;
    }
    return (SmartCard_HwGetPresent() == SC_CHK_NONE) ? CCID_ICC_ABSENT : CCID_ICC_INACTIVE;
}

static void ccid_fail(uint8_t cmd, uint8_t seq, uint8_t icc, uint8_t error) {
    ccid_send(ccid_reply_type(cmd), seq, CCID_CMD_FAILED | icc, error, 0, 0);
}

static smartcard_mode_t ccid_mode(void) {
    smartcard_mode_t mode = SmartCard_ActiveMode();
    // nothing negotiated still means T=1 for a card that offers only that
    if (mode == SC_MODE_T0) {
        mode = SmartCard_ModeForFlags(SC_RAW_T0);
    }
    return mode;
}

// One command to the card. 61xx is followed up here, as a reader at APDU level
// does. Returns the answer length in resp, 0 when the card did not answer.
static uint16_t ccid_exchange(const uint8_t *cmd, uint16_t cmd_len, uint8_t *resp, uint16_t resp_max, uint8_t seq) {

    const smartcard_mode_t mode = ccid_mode();
    const bool t1 = (mode == SC_MODE_T1);

    uint32_t start = GetTicks();
    if (SmartCard_HwSend(mode, cmd, cmd_len) == false) {
        return 0;
    }
    sc_log_trace_span(cmd, cmd_len, true, start);

    uint16_t len = resp_max;
    bool ok = SmartCard_HwRecv(resp, &len, SIM_WAIT_DELAY);

    // the first answer after a reset can be late, keep the host waiting
    for (uint8_t i = 0; (ok == false) && (i < CCID_SLOW_REPLY_POLLS); i++) {
        ccid_send(RDR_TO_PC_DATABLOCK, seq, CCID_CMD_TIME_EXT, 1, 0, 0);
        SpinDelay(200);
        len = resp_max;
        ok = SmartCard_HwRecv(resp, &len, SIM_WAIT_DELAY);
    }

    if ((ok == false) || (len < 2)) {
        return 0;
    }
    sc_log_trace(resp, len, false);

    for (uint8_t round = 0; round < CCID_GETRESP_MAX; round++) {

        if ((len < 2) || (resp[len - 2] != 0x61)) {
            break;
        }

        const uint8_t sw2 = resp[len - 1];
        const uint16_t keep = len - 2;
        uint16_t room = resp_max - keep;
        if (room < 3) {
            break;                      // the host can ask for the rest itself
        }

        // Grace on T=1 takes an extended Le, as in sam_rxtx()
        uint16_t want = sw2 ? sw2 : 256;
        uint8_t getresp[7] = {0x00, ISO7816_GET_RESPONSE, 0x00, 0x00, sw2, 0x00, 0x00};
        uint16_t getresp_len = 5;
        if (t1) {
            getresp[4] = 0x00;
            getresp[5] = (uint8_t)(want >> 8);
            getresp[6] = (uint8_t)want;
            getresp_len = 7;
        }

        start = GetTicks();
        if (SmartCard_HwSend(mode, getresp, getresp_len) == false) {
            break;
        }
        sc_log_trace_span(getresp, getresp_len, true, start);

        if ((SmartCard_HwRecv(resp + keep, &room, SIM_WAIT_DELAY) == false) || (room < 2)) {
            // hand back the 61xx the card gave
            resp[keep] = 0x61;
            resp[keep + 1] = sw2;
            break;
        }
        sc_log_trace(resp + keep, room, false);
        len = keep + room;
    }

    return len;
}

// Windows' usbccid has been seen to rewrite an extended APDU's class byte to
// 00 and its length to short form; the SAM refuses both (6E00, 6700). Put
// CLA A0 back on Grace PUT DATA and, on T=1, the extended form of the 0263
// single shot. Returns the new length.
static uint16_t ccid_sam_fixup(uint8_t *apdu, uint16_t len, bool t1) {

    if ((len < 5) || (apdu[1] != 0xDA)) {
        return len;
    }

    if (apdu[0] == 0x00) {
        apdu[0] = 0xA0;
    }

    if ((t1 == false) || (apdu[4] == 0x00) || (apdu[2] != 0x02) || (apdu[3] != 0x63)) {
        return len;
    }

    const uint8_t lc = apdu[4];
    if ((uint16_t)(5 + lc) > len) {
        return len;
    }
    const bool case4 = (len > (uint16_t)(5 + lc));

    memmove(apdu + 7, apdu + 5, lc);
    apdu[4] = 0x00;
    apdu[5] = 0x00;
    apdu[6] = lc;
    if (case4) {
        apdu[7 + lc] = 0x00;
        apdu[8 + lc] = 0x00;
    }
    return (uint16_t)(7 + lc + (case4 ? 2 : 0));
}

// Grace getVersion, answer thrown away: the first exchange after a reset can
// be lost while the module <-> SAM link settles.
static void ccid_sam_warmup(uint8_t seq) {
    static const uint8_t get_version[] = {
        0x44, 0x0A, 0x44, 0x00, 0x00, 0x00,     // from, to, reply-to
        0xA0, 0x02, 0x82, 0x00
    };
    const bool t1 = (ccid_mode() == SC_MODE_T1);

    uint16_t n = 0;
    s_cmd[n++] = 0xA0;
    s_cmd[n++] = 0xDA;
    s_cmd[n++] = 0x02;
    s_cmd[n++] = 0x63;
    if (t1) {
        s_cmd[n++] = 0x00;
        s_cmd[n++] = 0x00;
    }
    s_cmd[n++] = sizeof(get_version);
    memcpy(s_cmd + n, get_version, sizeof(get_version));
    n += sizeof(get_version);
    if (t1) {
        s_cmd[n++] = 0x00;
        s_cmd[n++] = 0x00;
    }

    ccid_exchange(s_cmd, n, s_out + CCID_HDR_LEN, USB_CCID_MAX_APDU, seq);
}

static void ccid_power_on(uint8_t seq) {

    s_powered = false;
    s_params_len = 0;

    SmartCard_ResetAdapter();
    if (s_sam) {
        sc_request_sam_t1_profile();
    }

    smart_card_atr_t card;
    if (GetATR(&card, true) == false) {
        ccid_fail(PC_TO_RDR_ICCPOWERON, seq, ccid_icc_status(), CCID_ERR_ICC_MUTE);
        return;
    }
    s_powered = true;

    if (s_sam) {
        ccid_sam_warmup(seq);
    }

    memcpy(s_out + CCID_HDR_LEN, card.atr, card.atr_len);
    ccid_send(RDR_TO_PC_DATABLOCK, seq, CCID_ICC_ACTIVE, 0, 0, card.atr_len);
}

static void ccid_xfr(uint8_t seq, uint16_t len) {

    if (s_powered == false) {
        ccid_fail(PC_TO_RDR_XFRBLOCK, seq, ccid_icc_status(), CCID_ERR_ICC_MUTE);
        return;
    }

    // APDUs that need chaining don't fit in s_cmd, and answers are never chained
    if ((s_msg[8] != 0) || (s_msg[9] != 0)) {
        ccid_fail(PC_TO_RDR_XFRBLOCK, seq, CCID_ICC_ACTIVE, CCID_ERR_BAD_LEVEL);
        return;
    }

    if (len < 4) {
        ccid_fail(PC_TO_RDR_XFRBLOCK, seq, CCID_ICC_ACTIVE, CCID_ERR_BAD_LENGTH);
        return;
    }

    memcpy(s_cmd, s_msg + CCID_HDR_LEN, len);
    if (s_sam) {
        len = ccid_sam_fixup(s_cmd, len, (ccid_mode() == SC_MODE_T1));
    }

    LED_B_ON();
    uint8_t *resp = s_out + CCID_HDR_LEN;
    uint16_t resp_len = ccid_exchange(s_cmd, len, resp, USB_CCID_MAX_APDU, seq);
    LED_B_OFF();

    // no answer: a status word keeps the card connected for the host to retry
    if (resp_len == 0) {
        resp[0] = 0x6F;
        resp[1] = 0x00;
        resp_len = 2;
    }

    ccid_send(RDR_TO_PC_DATABLOCK, seq, CCID_ICC_ACTIVE, 0, 0, resp_len);
}

static void ccid_send_params(uint8_t seq) {
    static const uint8_t t0[5] = {0x11, 0x00, 0x00, 0x0A, 0x00};
    static const uint8_t t1[7] = {0x11, 0x10, 0x00, 0x45, 0x00, 0xFE, 0x00};

    uint8_t proto = 0;
    const uint8_t *p = t0;
    uint8_t n = sizeof(t0);

    if (s_params_len) {
        proto = s_proto;
        p = s_params;
        n = s_params_len;
    } else if (ccid_mode() == SC_MODE_T1) {
        proto = 1;
        p = t1;
        n = sizeof(t1);
    }

    memcpy(s_out + CCID_HDR_LEN, p, n);
    ccid_send(RDR_TO_PC_PARAMETERS, seq, ccid_icc_status(), 0, proto, n);
}

// Protocol and rate are negotiated here from the ATR, so the host's choice is
// only remembered and echoed back.
static void ccid_set_params(uint8_t seq, uint16_t len) {
    const uint8_t proto = s_msg[7];

    if (proto > 1) {
        ccid_fail(PC_TO_RDR_SETPARAMETERS, seq, ccid_icc_status(), CCID_ERR_BAD_PROTOCOL);
        return;
    }
    if (len != ((proto == 1) ? 7 : 5)) {
        ccid_fail(PC_TO_RDR_SETPARAMETERS, seq, ccid_icc_status(), CCID_ERR_BAD_LENGTH);
        return;
    }

    s_proto = proto;
    memcpy(s_params, s_msg + CCID_HDR_LEN, len);
    s_params_len = (uint8_t)len;
    ccid_send_params(seq);
}

static void ccid_process(uint16_t len) {
    const uint8_t type = s_msg[0];
    const uint8_t seq = s_msg[6];

    if (s_msg[5] != 0) {
        ccid_fail(type, seq, CCID_ICC_ABSENT, CCID_ERR_BAD_SLOT);
        return;
    }

    switch (type) {
        case PC_TO_RDR_ICCPOWERON:
            ccid_power_on(seq);
            break;
        case PC_TO_RDR_ICCPOWEROFF:
            SmartCard_HwClose();
            s_powered = false;
            ccid_send(RDR_TO_PC_SLOTSTATUS, seq, ccid_icc_status(), 0, 0, 0);
            break;
        case PC_TO_RDR_GETSLOTSTATUS:
        case PC_TO_RDR_ABORT:
            ccid_send(RDR_TO_PC_SLOTSTATUS, seq, ccid_icc_status(), 0, 0, 0);
            break;
        case PC_TO_RDR_XFRBLOCK:
            ccid_xfr(seq, len);
            break;
        case PC_TO_RDR_GETPARAMETERS:
            ccid_send_params(seq);
            break;
        case PC_TO_RDR_RESETPARAMETERS:
            s_params_len = 0;
            ccid_send_params(seq);
            break;
        case PC_TO_RDR_SETPARAMETERS:
            ccid_set_params(seq, len);
            break;
        default:
            ccid_fail(type, seq, ccid_icc_status(), CCID_ERR_NOT_SUPPORTED);
            break;
    }
}

// Throw away the body of a message too long to hold.
static void ccid_drain(uint32_t len) {
    while (len) {
        uint32_t got = usb_read_ng(s_msg, MIN(len, USB_CCID_MSG_MAX));
        if (got == 0) {
            break;
        }
        len -= got;
        WDT_HIT();
    }
}

// Drop the rest of a cut short message. The host sends nothing new until this
// one is answered or timed out, so everything up to its first pause belongs to it.
// The button still ends the session if the host never pauses.
static void ccid_resync(void) {
    while ((BUTTON_PRESS() == false) && (usb_read_ng(s_msg, USB_CCID_MSG_MAX) > 0)) {
        WDT_HIT();
    }
}

static void ccid_serve(void) {

    bool notified = false;

    for (;;) {
        WDT_HIT();

        if (BUTTON_PRESS()) {
            break;
        }

        if (usb_check() == false) {
            notified = false;
            continue;
        }

        if (notified == false) {
            const bool present = (SmartCard_HwGetPresent() != SC_CHK_NONE);
            // slot 0 changed, and whether a card is in it
            uint8_t note[2] = {RDR_TO_PC_NOTIFYSLOTCHANGE, (uint8_t)(present ? 0x03 : 0x02)};
            notified = (usb_write_int(note, sizeof(note)) == PM3_SUCCESS);
        }

        if (usb_poll_validate_length() == false) {
            continue;
        }

        // no complete header means no bSeq to answer to
        if (usb_read_ng(s_msg, CCID_HDR_LEN) != CCID_HDR_LEN) {
            ccid_resync();
            continue;
        }

        const uint32_t len = (uint32_t)s_msg[1] | ((uint32_t)s_msg[2] << 8) |
                             ((uint32_t)s_msg[3] << 16) | ((uint32_t)s_msg[4] << 24);

        if (len > USB_CCID_MAX_APDU) {
            const uint8_t type = s_msg[0];
            const uint8_t seq = s_msg[6];
            ccid_drain(len);
            ccid_fail(type, seq, ccid_icc_status(), CCID_ERR_BAD_LENGTH);
            continue;
        }

        if ((len > 0) && (usb_read_ng(s_msg + CCID_HDR_LEN, len) != len)) {
            const uint8_t type = s_msg[0];
            const uint8_t seq = s_msg[6];
            ccid_resync();
            ccid_fail(type, seq, ccid_icc_status(), CCID_ERR_BAD_LENGTH);
            continue;
        }

        ccid_process((uint16_t)len);
    }
}

void SmartCardCCID(const smart_card_ccid_t *cfg) {

    char manuf[SC_CCID_NAME_MAX];
    char product[SC_CCID_NAME_MAX];
    memcpy(manuf, cfg->manufacturer, sizeof(manuf));
    memcpy(product, cfg->product, sizeof(product));
    manuf[sizeof(manuf) - 1] = 0;
    product[sizeof(product) - 1] = 0;

    // Windows names an unnamed reader after its driver and PC/SC apps lose it
    if ((manuf[0] == 0) || (product[0] == 0) || (cfg->vid == 0)) {
        reply_ng(CMD_SMART_CCID, PM3_EINVARG, NULL, 0);
        return;
    }

    BigBuf_free();
    s_msg = BigBuf_calloc(USB_CCID_MSG_MAX);
    s_out = BigBuf_calloc(USB_CCID_MSG_MAX);
    s_cmd = BigBuf_calloc(USB_CCID_MAX_APDU + 4);    // room for ccid_sam_fixup()
    if ((s_msg == NULL) || (s_out == NULL) || (s_cmd == NULL)) {
        BigBuf_free();
        reply_ng(CMD_SMART_CCID, PM3_EMALLOC, NULL, 0);
        return;
    }

    reply_ng(CMD_SMART_CCID, PM3_SUCCESS, NULL, 0);

    s_sam = ((cfg->flags & SC_CCID_FLAG_SAM) == SC_CCID_FLAG_SAM);
    s_powered = false;
    s_params_len = 0;

    // `smart list` shows the session afterwards
    clear_trace();
    set_tracing(true);

    // From here the bulk pipe carries CCID; a PM3 frame on it would be garbage.
    const bool via_usb = g_reply_via_usb;
    g_reply_via_usb = false;

    LED_A_ON();
    // let the client pick up the reply before its port goes away
    SpinDelay(100);
    usb_desc_select_ccid(cfg->vid, cfg->pid, manuf, product);
    usb_reenumerate();

    ccid_serve();

    SmartCard_HwClose();
    usb_desc_select_cdc();
    usb_reenumerate();
    g_reply_via_usb = via_usb;

    // the press that ended this must not reach the standalone check
    WAIT_BUTTON_RELEASED();

    set_tracing(false);
    BigBuf_free();
    LEDsoff();
}
