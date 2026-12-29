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
// PM5 commands, the top-level `pm5` table.
// PM5 ICSD commands - talk to an ICS/ICSD device attached to the PM5's
// OTGFS1 port as a USB host CDC (ACM) device. The firmware side lives in
// armsrc/pm5_usb_host_cdc.c and is driven by CMD_PM5_ICSD_RAW / _RD.
// PM5 factory data lives in the 24C02 I2C EEPROM.
//-----------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>

#include "cmdparser.h" // command_t
#include "cliparser.h"
#include "comms.h"
#include "ui.h"
#include "cmdpm5.h"
#include "pm3_cmd.h"
#include "util.h"       // kbd_enter_pressed
#include "commonutil.h" // bytes_to_num
#include "wiegand_formats.h"
#include "cmdhficlass.h" // iclass_write_block
#include "fileutils.h"   // pm3_save_dump, loadFile_safe
#include "pm3line.h"     // pm3line_read
#include "util_posix.h" // msclock
#include "rtttl.h"
#include "cmdbwm.h"
#include "cmdhwcep.h"
#include "cmdfpga.h"

// How long to wait for the device to answer a single command line.
#define PM5_ICSD_TIMEOUT_MS 5000

// Commands quicker than this give no beep
#define PM5_BEEP_MIN_MS 5000

// USB ID of the Nikola T. Lab iCS Decoder, its CH341 serial chip
#define PM5_ICSD_NIKOLA_VID 0x1A86
#define PM5_ICSD_NIKOLA_PID 0x5523

// Chars of the decimal and of the hex fields of a decoder record
#define PM5_ICSD_DEC "0123456789"
#define PM5_ICSD_HEX "0123456789abcdefABCDEF"

static int CmdHelpPm5(const char *Cmd);
static int CmdHelpPm5Icsd(const char *Cmd);

static void pm5_icsd_print(const PacketResponseNG *resp) {
    if (resp->length == 0) {
        PrintAndLogEx(NORMAL, "(no response)");
        return;
    }
    uint16_t n = resp->length;
    if (n > PM3_CMD_DATA_SIZE) {
        n = PM3_CMD_DATA_SIZE;
    }
    char buf[PM3_CMD_DATA_SIZE + 1] = {0};
    memcpy(buf, resp->data.asBytes, n);
    buf[n] = '\0';
    PrintAndLogEx(SUCCESS, "%s", buf);
}

// True, with a message, when the firmware was built without ICSD (PM3_ENOTIMPL).
static bool pm5_icsd_not_built(const PacketResponseNG *resp) {
    if (resp->status != PM3_ENOTIMPL) {
        return false;
    }
    PrintAndLogEx(FAILED, "firmware not built with " _YELLOW_("PLATFORM_EXTRAS=ICSD") " (see Makefile.platform.sample)");
    return true;
}

// Send an arbitrary command line via CMD_PM5_ICSD_RAW and print the reply.
static int pm5_icsd_send_raw(const char *cmdline) {
    if (cmdline == NULL || strlen(cmdline) > 61) {
        PrintAndLogEx(FAILED, "ICSD command too long (max 61 bytes)");
        return PM3_EINVARG;
    }
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_RAW, (uint8_t *)cmdline, (uint16_t)strlen(cmdline));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_ICSD_RAW, &resp, PM5_ICSD_TIMEOUT_MS) == false) {
        PrintAndLogEx(WARNING, "timeout waiting for the ICSD device (is one attached as USB host?)");
        return PM3_ETIMEOUT;
    }
    if (pm5_icsd_not_built(&resp)) {
        return PM3_ENOTIMPL;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "ICSD device did not respond");
        return resp.status;
    }
    pm5_icsd_print(&resp);
    return PM3_SUCCESS;
}

// True when the device on the CEP USB host is a Nikola T. Lab iCS Decoder.
static bool pm5_icsd_is_nikola(void) {
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_STATUS, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_ICSD_STATUS, &resp, PM5_ICSD_TIMEOUT_MS) == false ||
            resp.status != PM3_SUCCESS || resp.length < 15) {
        return false;
    }
    const uint8_t *d = resp.data.asBytes;
    uint16_t vid = (uint16_t)(d[11] | (d[12] << 8));
    uint16_t pid = (uint16_t)(d[13] | (d[14] << 8));
    return (d[1] && vid == PM5_ICSD_NIKOLA_VID && pid == PM5_ICSD_NIKOLA_PID);
}

// A command of the Dysonian-Lab iCS D4 sketch, not sent to a Nikola T. Lab decoder.
static int pm5_icsd_send_d4(const char *cmdline) {
    if (pm5_icsd_is_nikola()) {
        PrintAndLogEx(FAILED, "the Nikola T. Lab iCS Decoder does not have this command, it has `" _YELLOW_("who") "` and `" _YELLOW_("rd") "`");
        return PM3_ENOTIMPL;
    }
    return pm5_icsd_send_raw(cmdline);
}

// Copies the value of a field of a decoder record, as "Blk7#:", up to the first char not in accept.
// Returns its length, 0 when the field is missing or longer than out.
static size_t pm5_icsd_field(const uint8_t *rec, size_t len, const char *tag, const char *accept, char *out, size_t out_size) {
    size_t tag_len = strlen(tag);
    for (size_t i = 0; i + tag_len <= len; i++) {
        if (memcmp(rec + i, tag, tag_len) != 0) {
            continue;
        }
        size_t n = 0;
        while (i + tag_len + n < len && rec[i + tag_len + n] != '\0' && strchr(accept, rec[i + tag_len + n]) != NULL) {
            n++;
        }
        if (n == 0 || n >= out_size) {
            return 0;
        }
        memcpy(out, rec + i + tag_len, n);
        out[n] = '\0';
        return n;
    }
    return 0;
}

// Why a decoder record is not taken
#define PM5_ICSD_NO_FIELD (-1)
#define PM5_ICSD_NO_BLK7  (-2)
#define PM5_ICSD_NO_MATCH (-3)

// Blk7# of one decoder record, when it is the block 7 of a Bit#-bit credential, sentinel at bit Bit# and
// nothing above, and Hex#, Bits# and wiedata# hold the same bits. The wiedata# of a Nikola T. Lab decoder
// can be wrong after its 32nd bit: only its first 32 are compared. Returns Bit# or a PM5_ICSD_NO_ value.
static int pm5_icsd_record_blk7(const uint8_t *rec, size_t len, uint64_t *blk7_out) {
    char nbits[4] = {0};
    char blk7[(PICOPASS_BLOCK_SIZE * 2) + 1] = {0};
    if (pm5_icsd_field(rec, len, "Bit#:", PM5_ICSD_DEC, nbits, sizeof(nbits)) == 0 ||
            pm5_icsd_field(rec, len, "Blk7#:", PM5_ICSD_HEX, blk7, sizeof(blk7)) != PICOPASS_BLOCK_SIZE * 2) {
        return PM5_ICSD_NO_FIELD;
    }
    int n = atoi(nbits);
    uint8_t b[PICOPASS_BLOCK_SIZE] = {0};
    hex_to_bytes(blk7, b, sizeof(b));
    uint64_t v = bytes_to_num(b, sizeof(b));
    if (n < 1 || n > 63 || (v >> n) != 1) {
        return PM5_ICSD_NO_BLK7;
    }
    uint64_t data = v & ((1ULL << n) - 1);
    char binstr[64 + 1] = {0};
    for (int k = 0; k < n; k++) {
        binstr[k] = ((data >> (n - 1 - k)) & 1) ? '1' : '0';
    }
    char hexval[32] = {0};
    char allbits[128] = {0};
    char wie[128] = {0};
    size_t hex_len = pm5_icsd_field(rec, len, "Hex#:", PM5_ICSD_HEX, hexval, sizeof(hexval));
    size_t bits_len = pm5_icsd_field(rec, len, "Bits#:", "01", allbits, sizeof(allbits));
    size_t wie_len = pm5_icsd_field(rec, len, "wiedata#:", "01", wie, sizeof(wie));
    if (hex_len == 0 || bits_len == 0 || wie_len == 0) {
        return PM5_ICSD_NO_FIELD;
    }
    if (hex_len > 16 || (strtoull(hexval, NULL, 16) & ((1ULL << n) - 1)) != data ||
            bits_len < (size_t)n || strcmp(allbits + bits_len - n, binstr) != 0 ||
            wie_len != (size_t)n || strncmp(wie, binstr, MIN((size_t)n, 32)) != 0) {
        return PM5_ICSD_NO_MATCH;
    }
    *blk7_out = v;
    return n;
}

// Wiegand formats of n bits, with the clone commands too when verbose, as `hf seos sam -v` prints them.
static void pm5_icsd_dump_bits(uint64_t bits, int n, bool verbose) {
    // PACS: count of pad bits, then the bits left aligned in whole bytes
    uint8_t pad = (uint8_t)((8 - (n % 8)) % 8);
    char binstr[64 + 7 + 1] = {0};
    for (int k = 0; k < n; k++) {
        binstr[k] = ((bits >> (n - 1 - k)) & 1) ? '1' : '0';
    }
    memset(binstr + n, '0', pad);
    uint8_t pacs[1 + 8] = {0};
    size_t pacs_len = 0;
    binstr_2_bytes(pacs + 1, &pacs_len, binstr);
    pacs[0] = pad;
    HIDDumpPACSBits(pacs, (uint8_t)(pacs_len + 1), verbose);
}

// The bits of a block 7 under its start sentinel and their Wiegand formats, then the y/n of the user.
// Returns 1 on y, 0 on another answer, -1 when the input ends, PM5_ICSD_NO_BLK7 without a sentinel.
static int pm5_icsd_confirm_blk7(const uint8_t *blk7) {
    uint64_t v = bytes_to_num(blk7, PICOPASS_BLOCK_SIZE);
    int n = 63;
    while (n > 0 && ((v >> n) & 1) == 0) {
        n--;
    }
    if (n == 0) {
        return PM5_ICSD_NO_BLK7;
    }
    PrintAndLogEx(SUCCESS, "Block 7 to write: " _GREEN_("%d") " bits", n);
    pm5_icsd_dump_bits(v & ((1ULL << n) - 1), n, false);
    char *answer = pm3line_read("Is this the data of your card? y(es)/n(o) : ");
    if (answer == NULL) {
        return -1;
    }
    bool yes = (answer[0] == 'y' || answer[0] == 'Y');
    pm3line_free(answer);
    return yes ? 1 : 0;
}

// Wiegand formats and clone commands of each record in a decoder reply, as `hf seos sam -v` prints them.
static void pm5_icsd_print_wiegand(const uint8_t *rec, size_t len) {
    static const char start[] = "$A_CARD_START$";
    static const char stop[] = "$A_CARD_STOP$";
    const size_t start_len = sizeof(start) - 1;
    const size_t stop_len = sizeof(stop) - 1;
    for (size_t i = 0; i + start_len <= len; i++) {
        if (memcmp(rec + i, start, start_len) != 0) {
            continue;
        }
        size_t end = i + start_len;
        while (end + stop_len <= len && memcmp(rec + end, stop, stop_len) != 0) {
            end++;
        }
        if (end + stop_len > len) {
            break;
        }
        uint64_t blk7 = 0;
        int n = pm5_icsd_record_blk7(rec + i, end - i, &blk7);
        i = end;
        if (n <= 0) {
            PrintAndLogEx(NORMAL, "");
            if (n == PM5_ICSD_NO_BLK7) {
                PrintAndLogEx(WARNING, "Blk7# is not the block 7 of a Bit#-bit credential, no Wiegand formats for this record");
            } else if (n == PM5_ICSD_NO_MATCH) {
                PrintAndLogEx(WARNING, "Blk7#, Hex#, Bits# and wiedata# do not hold the same bits, no Wiegand formats for this record");
            } else {
                PrintAndLogEx(WARNING, "a field of the record is missing, no Wiegand formats for this record");
            }
            continue;
        }
        PrintAndLogEx(NORMAL, "");
        pm5_icsd_dump_bits(blk7 & ((1ULL << n) - 1), n, true);

        // only for a record that `pm5 icsd clone` takes from the decoder: 26 to 36 bits
        if (n >= 26 && n <= 36) {
            uint8_t b7[PICOPASS_BLOCK_SIZE] = {0};
            num_to_bytes(blk7, sizeof(b7), b7);
            PrintAndLogEx(INFO, "Clone to " _YELLOW_("iCS card") ", as the iCopy-X");
            PrintAndLogEx(SUCCESS, "    pm5 icsd clone --blk7 %s", sprint_hex_inrow(b7, sizeof(b7)));
            PrintAndLogEx(NORMAL, "");
        }
    }
}

// True when the reply holds a card record. The Nikola T. Lab decoder sends NUL bytes, no string search.
static bool pm5_icsd_has_record(const uint8_t *buf, size_t len) {
    static const char start[] = "$A_CARD_START$";
    for (size_t i = 0; i + sizeof(start) - 1 <= len; i++) {
        if (memcmp(buf + i, start, sizeof(start) - 1) == 0) {
            return true;
        }
    }
    return false;
}

// Read a card frame via CMD_PM5_ICSD_RD (firmware sends "RD\r\n") and print it.
// In continuous mode an empty read is silent, a record gets its number and a missing device is told once.
static int pm5_icsd_send_rd(bool cm, bool verbose, uint32_t *reads, bool *missing) {
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_RD, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_ICSD_RD, &resp, PM5_ICSD_TIMEOUT_MS) == false) {
        PrintAndLogEx(WARNING, "timeout waiting for the ICSD device (is one attached as USB host?)");
        return PM3_ETIMEOUT;
    }
    if (pm5_icsd_not_built(&resp)) {
        return PM3_ENOTIMPL;
    }
    if (resp.status != PM3_SUCCESS) {
        if (*missing == false) {
            PrintAndLogEx(FAILED, "ICSD device did not respond");
        }
        *missing = true;
        return resp.status;
    }
    *missing = false;
    size_t len = MIN(resp.length, PM3_CMD_DATA_SIZE);
    if (cm && pm5_icsd_has_record(resp.data.asBytes, len)) {
        (*reads)++;
        PrintAndLogEx(INFO, "======== " _CYAN_("READ #%u") " ========", *reads);
    }
    if (cm == false || resp.length > 0) {
        pm5_icsd_print(&resp);
    }
    if (verbose && resp.length > 0) {
        pm5_icsd_print_wiegand(resp.data.asBytes, len);
    }
    return PM3_SUCCESS;
}

// Shared body for the no-argument subcommands.
static int pm5_icsd_noarg(const char *Cmd, const char *name, const char *cmdline, bool d4) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, name, "Send a command to the attached ICSD device over USB host CDC.", name);
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return d4 ? pm5_icsd_send_d4(cmdline) : pm5_icsd_send_raw(cmdline);
}

static int CmdPm5IcsdWho(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "pm5 icsd who", "Who\r\n", false);
}

static int CmdPm5IcsdStatus(const char *Cmd) {
    static const char *gstate_names[] = {
        "USBH_IDLE", "USBH_PORT_EN", "USBH_ATTACHED", "USBH_DISCONNECT",
        "USBH_DEV_SPEED", "USBH_ENUMERATION", "USBH_CLASS_REQUEST", "USBH_CLASS",
        "USBH_CTRL_XFER", "USBH_USER_HANDLER", "USBH_SUSPEND", "USBH_SUSPENDED",
        "USBH_WAKEUP", "USBH_UNSUPPORT", "USBH_ERROR_STATE"
    };
    static const char *enum_names[] = {
        "ENUM_IDLE", "ENUM_GET_MIN_DESC", "ENUM_GET_FULL_DESC", "ENUM_SET_ADDR",
        "ENUM_GET_CFG", "ENUM_GET_FULL_CFG", "ENUM_GET_MFC_STRING",
        "ENUM_GET_PRODUCT_STRING", "ENUM_GET_SERIALNUM_STRING",
        "ENUM_SET_CONFIG", "ENUM_COMPLETE"
    };
    static const char *req_names[] = {
        "CONTROL_IDLE", "CONTROL_SETUP", "CONTROL_SETUP_WAIT",
        "CONTROL_DATA_IN", "CONTROL_DATA_IN_WAIT", "CONTROL_DATA_OUT",
        "CONTROL_DATA_OUT_WAIT", "CONTROL_STATUS_IN", "CONTROL_STATUS_IN_WAIT",
        "CONTROL_STATUS_OUT", "CONTROL_STATUS_OUT_WAIT", "CONTROL_ERROR",
        "CONTROL_STALL", "CONTROL_COMPLETE"
    };

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd status",
                  "Show the state of the CEP USB host and the USB ID of the device on it.",
                  "pm5 icsd status");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_STATUS, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_ICSD_STATUS, &resp, PM5_ICSD_TIMEOUT_MS) == false) {
        PrintAndLogEx(WARNING, "timeout waiting for ICSD host telemetry (is one attached as USB host?)");
        return PM3_ETIMEOUT;
    }
    if (pm5_icsd_not_built(&resp)) {
        return PM3_ENOTIMPL;
    }
    if (resp.status != PM3_SUCCESS || resp.length < 11) {
        PrintAndLogEx(FAILED, "ICSD host telemetry unavailable");
        return resp.status;
    }

    const uint8_t *d = resp.data.asBytes;
    uint8_t initialized = d[0];
    uint8_t connected   = d[1];
    uint8_t global_state = d[2];
    uint8_t enum_state   = d[3];
    uint8_t req_state    = d[4];
    uint8_t conn_sts     = d[5];
    uint8_t port_enable  = d[6];
    uint32_t irq_count = (uint32_t)d[7] | ((uint32_t)d[8] << 8) | ((uint32_t)d[9] << 16) | ((uint32_t)d[10] << 24);

    PrintAndLogEx(SUCCESS, "ICSD USB host telemetry:");
    PrintAndLogEx(NORMAL, "  initialized : %s", initialized ? "yes" : "no");
    PrintAndLogEx(NORMAL, "  connected   : %s", connected ? "yes" : "no");
    PrintAndLogEx(NORMAL, "  global_state: %s (%u)",
                  global_state < 15 ? gstate_names[global_state] : "UNKNOWN", global_state);
    PrintAndLogEx(NORMAL, "  enum_state  : %s (%u)",
                  enum_state < 11 ? enum_names[enum_state] : "UNKNOWN", enum_state);
    PrintAndLogEx(NORMAL, "  req_state   : %s (%u)",
                  req_state < 14 ? req_names[req_state] : "UNKNOWN", req_state);
    PrintAndLogEx(NORMAL, "  conn_sts    : %u", conn_sts);
    PrintAndLogEx(NORMAL, "  port_enable : %u", port_enable);
    PrintAndLogEx(NORMAL, "  irq_count   : %u", (unsigned int)irq_count);
    if (resp.length >= 15 && connected) {
        uint16_t vid = (uint16_t)(d[11] | (d[12] << 8));
        uint16_t pid = (uint16_t)(d[13] | (d[14] << 8));
        // the Nikola T. Lab decoder is known by its CH341 serial chip, a CDC device has the ID of its board
        bool nikola = (vid == PM5_ICSD_NIKOLA_VID && pid == PM5_ICSD_NIKOLA_PID);
        PrintAndLogEx(NORMAL, "  device      : %04x:%04x ( %s )", vid, pid, nikola ? "Nikola T. Lab iCS Decoder" : "CDC-ACM device");
    }
    return PM3_SUCCESS;
}

static int CmdPm5IcsdClear(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "pm5 icsd clear", "CLEAR\r\n", true);
}

static int CmdPm5IcsdBits(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "pm5 icsd bits", "BITS\r\n", true);
}

static int CmdPm5IcsdBrute(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "pm5 icsd brute", "BRUTE\r\n", true);
}

static int CmdPm5IcsdRd(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd rd",
                  "Read a card frame from the ICSD device (sends \"RD\").\n"
                  "A Nikola T. Lab iCS Decoder gets RD once per connection, then rd listens for one second.",
                  "pm5 icsd rd\n"
                  "pm5 icsd rd -v   -> Wiegand formats and clone commands of the card\n"
                  "pm5 icsd rd -@   -> continuous mode, present the cards");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("@", NULL, "continuous reader mode"),
        arg_lit0("v", "verbose", "Wiegand formats and clone commands of each record"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool cm = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }
    bool missing = false;
    uint32_t reads = 0;
    int res;
    // no pause between two reads: the Nikola T. Lab decoder drops what it sends while nobody reads
    do {
        res = pm5_icsd_send_rd(cm, verbose, &reads, &missing);
        if (res == PM3_ETIMEOUT || res == PM3_ENOTIMPL) {
            break;
        }
    } while (cm && (kbd_enter_pressed() == false));
    return res;
}

// Listens to the decoder until a card record comes. Returns its length, 0 on <Enter>, a PM3 error below 0.
// As `rd -@`, a decoder that does not respond is told once and listened to again.
static int pm5_icsd_wait_record(uint8_t *rec, size_t max_len) {
    bool missing = false;
    do {
        clearCommandBuffer();
        SendCommandNG(CMD_PM5_ICSD_RD, NULL, 0);
        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_PM5_ICSD_RD, &resp, PM5_ICSD_TIMEOUT_MS) == false) {
            PrintAndLogEx(WARNING, "timeout waiting for the ICSD device (is one attached as USB host?)");
            return PM3_ETIMEOUT;
        }
        if (pm5_icsd_not_built(&resp)) {
            return PM3_ENOTIMPL;
        }
        if (resp.status != PM3_SUCCESS) {
            if (missing == false) {
                PrintAndLogEx(FAILED, "ICSD device did not respond");
            }
            missing = true;
            continue;
        }
        missing = false;
        size_t len = MIN(resp.length, max_len);
        if (pm5_icsd_has_record(resp.data.asBytes, len)) {
            pm5_icsd_print(&resp);
            memcpy(rec, resp.data.asBytes, len);
            return (int)len;
        }
    } while (kbd_enter_pressed() == false);
    return 0;
}

// 1 while the CEP USB host has a device on the port, 0 when it has none, a PM3 error below 0.
static int pm5_icsd_port_in_use(void) {
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_STATUS, NULL, 0);
    PacketResponseNG resp;
    bool answered = WaitForResponseTimeout(CMD_PM5_ICSD_STATUS, &resp, PM5_ICSD_TIMEOUT_MS);
    if (answered && pm5_icsd_not_built(&resp)) {
        return PM3_ENOTIMPL;
    }
    if (answered == false || resp.status != PM3_SUCCESS || resp.length < 11) {
        PrintAndLogEx(WARNING, "timeout waiting for the PM5");
        return PM3_ETIMEOUT;
    }
    // connected, conn_sts
    return (resp.data.asBytes[1] || resp.data.asBytes[5]) ? 1 : 0;
}

// Key of an iCS card and the key the iCopy-X leaves on it, see iclass_default_keys.dic
static uint8_t s_ics_key[PICOPASS_BLOCK_SIZE] = {0x66, 0x66, 0x20, 0x20, 0x66, 0x66, 0x88, 0x88};
static uint8_t s_std_key[PICOPASS_BLOCK_SIZE] = {0xAF, 0xA7, 0x85, 0xA7, 0xDA, 0xB3, 0x33, 0x78};

// Blocks kept in the backup of an iCS card: 0 to 18, the configuration and its application area
#define PM5_ICSD_CARD_BLOCKS 19
// The iCopy-X writes blocks 6 to 9
#define PM5_ICSD_CARD_FIRST  6
#define PM5_ICSD_CARD_COUNT  4

// A block whose answer is lost is tried again: the same read or write changes nothing on the card
#define PM5_ICSD_CARD_TRIES 3

static int pm5_icsd_card_read(uint8_t *key, uint8_t blockno, uint8_t *out) {
    int res = PM3_ESOFT;
    for (uint8_t i = 0; i < PM5_ICSD_CARD_TRIES && res != PM3_SUCCESS; i++) {
        res = iclass_read_block_ex(key, blockno, ICLASS_DEBIT_KEYTYPE, false, false, false, false, true, false, out, false, false);
    }
    return res;
}

static int pm5_icsd_card_write(uint8_t *key, uint8_t blockno, uint8_t *data) {
    // block 3 takes the XOR of the keys: a second write would undo the first.
    // The firmware still sends it again when the answer is lost, so the new key is verified after.
    uint8_t tries = (blockno == 3) ? 1 : PM5_ICSD_CARD_TRIES;
    int res = PM3_ESOFT;
    for (uint8_t i = 0; i < tries && res != PM3_SUCCESS; i++) {
        res = iclass_write_block(blockno, data, NULL, key, false, false, false, false, false, true, false);
    }
    return res;
}

// Block 3 takes one diversified key XOR the other, in both directions.
static int pm5_icsd_card_swap_key(uint8_t *csn, uint8_t *key_now) {
    uint8_t ics_div[PICOPASS_BLOCK_SIZE] = {0};
    uint8_t std_div[PICOPASS_BLOCK_SIZE] = {0};
    HFiClassCalcDivKey(csn, s_ics_key, ics_div, false);
    HFiClassCalcDivKey(csn, s_std_key, std_div, false);
    for (uint8_t i = 0; i < PICOPASS_BLOCK_SIZE; i++) {
        ics_div[i] ^= std_div[i];
    }
    return pm5_icsd_card_write(key_now, 3, ics_div);
}

// Brings an iCS card back to its backup: its own key when it has the standard one, then blocks 6 to 9.
static int pm5_icsd_card_restore(uint8_t *dump) {
    uint8_t csn[PICOPASS_BLOCK_SIZE] = {0};
    bool std = (pm5_icsd_card_read(s_std_key, 0, csn) == PM3_SUCCESS);
    if (std == false && pm5_icsd_card_read(s_ics_key, 0, csn) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "no card on the antenna with the iCS key or the standard key");
        return PM3_ESOFT;
    }
    if (memcmp(csn, dump, PICOPASS_BLOCK_SIZE) != 0) {
        PrintAndLogEx(FAILED, "the backup is of another card, this one has CSN " _YELLOW_("%s"), sprint_hex_inrow(csn, sizeof(csn)));
        return PM3_ESOFT;
    }
    if (std && pm5_icsd_card_swap_key(csn, s_std_key) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Restore of the iCS key ( " _RED_("fail") " )");
        return PM3_ESOFT;
    }
    for (uint8_t i = PM5_ICSD_CARD_FIRST; i < PM5_ICSD_CARD_FIRST + PM5_ICSD_CARD_COUNT; i++) {
        uint8_t data[PICOPASS_BLOCK_SIZE] = {0};
        uint8_t *want = dump + (i * PICOPASS_BLOCK_SIZE);
        if (pm5_icsd_card_write(s_ics_key, i, want) != PM3_SUCCESS ||
                pm5_icsd_card_read(s_ics_key, i, data) != PM3_SUCCESS ||
                memcmp(data, want, PICOPASS_BLOCK_SIZE) != 0) {
            PrintAndLogEx(FAILED, "Restore block %d/0x%02x ( " _RED_("fail") " )", i, i);
            return PM3_ESOFT;
        }
    }
    PrintAndLogEx(SUCCESS, "Card restored to its backup ( " _GREEN_("ok") " )");
    return PM3_SUCCESS;
}

static int CmdPm5IcsdClone(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd clone",
                  "Read a card of 26 to 36 bits with the iCS Decoder and write it to an iCS card, as the iCopy-X does.",
                  "pm5 icsd clone\n"
                  "pm5 icsd clone --blk7 00000000063E02A3   -> no read with the decoder, block 7 as `pm5 icsd rd -v` gives it");
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "blk7", "<hex>", "block 7 to write, 8 hex bytes, in place of the read with the iCS Decoder"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int blk7_len = 0;
    uint8_t blk7_arg[PICOPASS_BLOCK_SIZE] = {0};
    CLIGetHexWithReturn(ctx, 1, blk7_arg, &blk7_len);
    CLIParserFree(ctx);

    if (blk7_len != 0 && blk7_len != PICOPASS_BLOCK_SIZE) {
        PrintAndLogEx(FAILED, "--blk7 takes 8 hex bytes");
        return PM3_EINVARG;
    }

    if (IfPm3Iclass() == false) {
        PrintAndLogEx(FAILED, "this firmware has no iCLASS support");
        return PM3_ENOTIMPL;
    }

    // blocks 6 to 9 as the iCopy-X writes them: credential not encrypted, block 7 from the decoder
    uint8_t blocks[PM5_ICSD_CARD_COUNT][PICOPASS_BLOCK_SIZE] = {
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x14},
    };

    if (blk7_len) {
        memcpy(blocks[1], blk7_arg, PICOPASS_BLOCK_SIZE);
        // --blk7 is not a read: it is confirmed first
        int ok = pm5_icsd_confirm_blk7(blocks[1]);
        if (ok == PM5_ICSD_NO_BLK7) {
            PrintAndLogEx(FAILED, "--blk7 has no start sentinel above the bits of a credential, nothing written");
            return PM3_EINVARG;
        }
        if (ok != 1) {
            PrintAndLogEx(INFO, "nothing written");
            return PM3_EOPABORTED;
        }
    } else {
        PrintAndLogEx(INFO, "Present the card to the iCS Decoder, " _GREEN_("<Enter>") " to exit");
    }
    uint8_t rec[PM3_CMD_DATA_SIZE];
    while (blk7_len == 0) {
        int len = pm5_icsd_wait_record(rec, sizeof(rec));
        if (len < 0) {
            return len;
        }
        if (len == 0) {
            return PM3_EOPABORTED;
        }
        // the iCopy-X takes a record with its seven fields and 26 to 37 bits; at 37 the tested decoder
        // sends Blk7# without its sentinel, so 26 to 36
        size_t rlen = (size_t)len;
        char wiedata[128] = {0};
        char bits[8] = {0};
        char fc[16] = {0};
        char id[16] = {0};
        char hexval[32] = {0};
        char blk7[(PICOPASS_BLOCK_SIZE * 2) + 1] = {0};
        char allbits[128] = {0};
        bool whole = pm5_icsd_field(rec, rlen, "Blk7#:", PM5_ICSD_HEX, blk7, sizeof(blk7)) == PICOPASS_BLOCK_SIZE * 2;
        whole = whole && pm5_icsd_field(rec, rlen, "wiedata#:", "01", wiedata, sizeof(wiedata)) > 0;
        whole = whole && pm5_icsd_field(rec, rlen, "Bit#:", PM5_ICSD_DEC, bits, sizeof(bits)) > 0;
        whole = whole && pm5_icsd_field(rec, rlen, "FC#:", PM5_ICSD_DEC, fc, sizeof(fc)) > 0;
        whole = whole && pm5_icsd_field(rec, rlen, "ID#:", PM5_ICSD_DEC, id, sizeof(id)) > 0;
        whole = whole && pm5_icsd_field(rec, rlen, "Hex#:", PM5_ICSD_HEX, hexval, sizeof(hexval)) > 0;
        whole = whole && pm5_icsd_field(rec, rlen, "Bits#:", "01", allbits, sizeof(allbits)) > 0;
        int n = atoi(bits);
        uint64_t blk7_rec = 0;
        if (whole == false || n < 26 || n > 36 || pm5_icsd_record_blk7(rec, rlen, &blk7_rec) != n ||
                hex_to_bytes(blk7, blocks[1], PICOPASS_BLOCK_SIZE) != PICOPASS_BLOCK_SIZE) {
            PrintAndLogEx(WARNING, "record not usable ( it takes the seven fields, 26 to 36 bits, a Blk7# that is the block 7 of a Bit#-bit credential and the same bits in Hex#, Bits# and wiedata# ), present the card again");
            continue;
        }
        int ok = pm5_icsd_confirm_blk7(blocks[1]);
        if (ok < 0) {
            return PM3_EOPABORTED;
        }
        if (ok == 1) {
            break;
        }
        PrintAndLogEx(INFO, "Present the card to the iCS Decoder again, " _GREEN_("<Enter>") " to exit");
    }

    // the iCopy-X has the decoder unplugged before it writes, with --blk7 too
    int in_use = pm5_icsd_port_in_use();
    if (in_use < 0) {
        return in_use;
    }
    if (in_use) {
        PrintAndLogEx(INFO, "%sUnplug the iCS Decoder from the PM5, " _GREEN_("<Enter>") " to exit", blk7_len ? "" : "Card read. ");
    }
    // a decoder that restarts is away for a moment: five checks in a row
    uint8_t gone = 0;
    while (gone < 5) {
        int used = pm5_icsd_port_in_use();
        if (used < 0) {
            return used;
        }
        if (kbd_enter_pressed()) {
            return PM3_EOPABORTED;
        }
        gone = used ? 0 : gone + 1;
        msleep(200);
    }

    PrintAndLogEx(INFO, "Now the new card that gets the copy: a blank " _YELLOW_("iCS") " card, sold with the iCS Decoder ( `iCS` on its label )");
    PrintAndLogEx(INFO, "Put it on the PM5 antenna, then " _GREEN_("<Enter>") " to write");
    for (;;) {
        int key = kbd_enter_pressed();
        if (key < 0) {
            return PM3_EOPABORTED;
        }
        if (key) {
            break;
        }
        msleep(100);
    }

    // nothing is written to a card that is not saved first
    uint8_t dump[PM5_ICSD_CARD_BLOCKS * PICOPASS_BLOCK_SIZE];
    memset(dump, 0xFF, sizeof(dump));
    for (uint8_t i = 0; i < PM5_ICSD_CARD_BLOCKS; i++) {
        // blocks 3 and 4 are the keys, the card does not give them
        if (i == 3 || i == 4) {
            continue;
        }
        if (pm5_icsd_card_read(s_ics_key, i, dump + (i * PICOPASS_BLOCK_SIZE)) != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Read block %d/0x%02x ( " _RED_("fail") " ), nothing written", i, i);
            PrintAndLogEx(HINT, "Hint: the card on the antenna must be an iCS one");
            return PM3_ESOFT;
        }
    }
    // as in a `hf iclass dump`: the diversified key in block 3, FF in block 4
    HFiClassCalcDivKey(dump, s_ics_key, dump + (3 * PICOPASS_BLOCK_SIZE), false);
    char filename[FILE_PATH_SIZE] = {0};
    char *fptr = filename;
    fptr += snprintf(fptr, sizeof(filename), "hf-iclass-");
    FillFileNameByUID(fptr, dump, "-dump", PICOPASS_BLOCK_SIZE);
    if (pm3_save_dump(filename, dump, sizeof(dump), jsfIclass) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "the dump of the iCS card was not saved, nothing written");
        return PM3_EFILE;
    }

    int res = PM3_SUCCESS;
    uint8_t data[PICOPASS_BLOCK_SIZE] = {0};
    for (uint8_t i = 0; i < PM5_ICSD_CARD_COUNT && res == PM3_SUCCESS; i++) {
        uint8_t blockno = PM5_ICSD_CARD_FIRST + i;
        res = pm5_icsd_card_write(s_ics_key, blockno, blocks[i]);
        // each block is read back before the next one is written
        if (res == PM3_SUCCESS) {
            res = pm5_icsd_card_read(s_ics_key, blockno, data);
        }
        if (res == PM3_SUCCESS && memcmp(data, blocks[i], PICOPASS_BLOCK_SIZE) != 0) {
            res = PM3_ESOFT;
        }
        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Write block %d/0x%02x, read back ( " _GREEN_("ok") " )  --> " _YELLOW_("%s"), blockno, blockno, sprint_hex_inrow(blocks[i], PICOPASS_BLOCK_SIZE));
        } else {
            PrintAndLogEx(FAILED, "Write block %d/0x%02x, read back ( " _RED_("fail") " )", blockno, blockno);
        }
    }
    if (res == PM3_SUCCESS) {
        res = pm5_icsd_card_swap_key(dump, s_ics_key);
        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Key change ( " _GREEN_("ok") " )  --> " _YELLOW_("%s"), sprint_hex_inrow(s_std_key, PICOPASS_BLOCK_SIZE));
        } else {
            PrintAndLogEx(FAILED, "Key change ( " _RED_("fail") " )");
        }
    }
    if (res == PM3_SUCCESS) {
        res = pm5_icsd_card_read(s_std_key, 1, data);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Verify of the new key ( " _RED_("fail") " )");
        }
    }
    for (uint8_t i = 0; i < PM5_ICSD_CARD_COUNT && res == PM3_SUCCESS; i++) {
        uint8_t blockno = PM5_ICSD_CARD_FIRST + i;
        res = pm5_icsd_card_read(s_std_key, blockno, data);
        if (res == PM3_SUCCESS && memcmp(data, blocks[i], PICOPASS_BLOCK_SIZE) != 0) {
            res = PM3_ESOFT;
        }
        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Verify block %d/0x%02x ( " _GREEN_("ok") " )", blockno, blockno);
        } else {
            PrintAndLogEx(FAILED, "Verify block %d/0x%02x ( " _RED_("fail") " )", blockno, blockno);
        }
    }
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Bringing the iCS card back to its dump...");
        if (pm5_icsd_card_restore(dump) != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "the iCS card is not back to its dump, the dump file saved above has its content");
        }
        return PM3_ESOFT;
    }
    PrintAndLogEx(SUCCESS, "Write and verify ( " _GREEN_("ok") " )");
    return PM3_SUCCESS;
}

static int CmdPm5IcsdDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd dump",
                  "Dump a slot from the ICSD device (sends \"DUMP <slot>\").",
                  "pm5 icsd dump 1");
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, NULL, "<slot>", "slot number to dump (0-7)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    struct arg_str *slot = arg_get_str(ctx, 1);

    char cmd[64];
    if (slot->count > 0) {
        snprintf(cmd, sizeof(cmd), "DUMP %s\r\n", slot->sval[0]);
    } else {
        snprintf(cmd, sizeof(cmd), "DUMP\r\n");
    }
    CLIParserFree(ctx);
    return pm5_icsd_send_d4(cmd);
}

static int CmdPm5IcsdMode(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd mode",
                  "Set the ICSD device mode (sends \"MODE <bridge|sniff>\").",
                  "pm5 icsd mode --mode bridge");
    void *argtable[] = {
        arg_param_begin,
        arg_str1("m", "mode", "<bridge|sniff>", "operating mode"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    const char *mode = arg_get_str(ctx, 1)->sval[0];
    CLIParserFree(ctx);

    char cmd[64];
    snprintf(cmd, sizeof(cmd), "MODE %s\r\n", mode);
    return pm5_icsd_send_d4(cmd);
}

static int CmdPm5IcsdTimeout(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd timeout",
                  "Set the ICSD device response timeout (sends \"TIMEOUT <ms>\").",
                  "pm5 icsd timeout --ms 500");
    void *argtable[] = {
        arg_param_begin,
        arg_str1("t", "ms", "<ms>", "timeout in milliseconds"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    const char *ms = arg_get_str(ctx, 1)->sval[0];
    CLIParserFree(ctx);

    char cmd[64];
    snprintf(cmd, sizeof(cmd), "TIMEOUT %s\r\n", ms);
    return pm5_icsd_send_d4(cmd);
}

static int CmdPm5IcsdInit(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd init",
                  "Start the USB host of the CEP port again after an error stopped it.\n"
                  "The host starts by itself when a device is plugged in.",
                  "pm5 icsd init");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_ICSD_INIT, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_ICSD_INIT, &resp, PM5_ICSD_TIMEOUT_MS) == false) {
        PrintAndLogEx(WARNING, "timeout waiting for ICSD host init");
        return PM3_ETIMEOUT;
    }
    if (pm5_icsd_not_built(&resp)) {
        return PM3_ENOTIMPL;
    }
    if (resp.status == PM3_ENODATA) {
        PrintAndLogEx(FAILED, "no device powered on the side port");
        return resp.status;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "ICSD host init failed");
        return resp.status;
    }
    PrintAndLogEx(SUCCESS, "CEP USB host started again");
    return PM3_SUCCESS;
}

static int CmdPm5IcsdRaw(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 icsd raw",
                  "Send an arbitrary command string to the ICSD device.\n"
                  "An RD to a Nikola T. Lab iCS Decoder is the one it takes per power-up: rd then only listens.",
                  "pm5 icsd raw \"Who\"");

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, NULL, "<cmd>", "raw command string (e.g. \"Who\")"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    const char *line = arg_get_str(ctx, 1)->sval[0];
    CLIParserFree(ctx);
    return pm5_icsd_send_raw(line);
}

static command_t IcsdCommandTable[] = {
    {"help",    CmdHelpPm5Icsd,    AlwaysAvailable, "This help"},
    {"bits",    CmdPm5IcsdBits,    IfPm5,           "Query bit config (sends \"BITS\")"},
    {"brute",   CmdPm5IcsdBrute,   IfPm5,           "Start brute force (sends \"BRUTE\")"},
    {"clear",   CmdPm5IcsdClear,   IfPm5,           "Clear device state (sends \"CLEAR\")"},
    {"clone",   CmdPm5IcsdClone,   IfPm5,           "Read a card and write it to an iCS card, as the iCopy-X"},
    {"dump",    CmdPm5IcsdDump,    IfPm5,           "Dump a slot (sends \"DUMP <slot>\")"},
    {"init",    CmdPm5IcsdInit,    IfPm5,           "Start the CEP USB host again after an error"},
    {"mode",    CmdPm5IcsdMode,    IfPm5,           "Set mode (sends \"MODE <bridge|sniff>\")"},
    {"raw",     CmdPm5IcsdRaw,     IfPm5,           "Send an arbitrary command string"},
    {"rd",      CmdPm5IcsdRd,      IfPm5,           "Read a card frame (sends \"RD\")"},
    {"status",  CmdPm5IcsdStatus,  IfPm5,           "State of the USB host and USB ID of the device"},
    {"timeout", CmdPm5IcsdTimeout, IfPm5,           "Set device timeout (sends \"TIMEOUT <ms>\")"},
    {"who",     CmdPm5IcsdWho,     IfPm5,           "Identify the device (sends \"Who\")"},
    {NULL, NULL, NULL, NULL}
};

static int CmdPm5Icsd(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(IcsdCommandTable, Cmd);
}

static int CmdHelpPm5Icsd(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(IcsdCommandTable);
    return PM3_SUCCESS;
}

static int CmdPm5Factory(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 factory",
                  "Get/Set the factory data for Device",
                  "pm5 factory --load <file>           -> Write the factory data to device from file\n"
                  "pm5 factory                         -> Read and parse the factory data from device\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "load", "<fn>", "Load factory data from file to device"),
        arg_param_end
    };

    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    CLIParserFree(ctx);

    // Read the factory data from device
    clearCommandBuffer();
    SendCommandNG(CMD_EEPROM_FACTORY_INFO_READ, NULL, 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_EEPROM_FACTORY_INFO_READ, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "failed to read factory data, maybe eeprom unavailable.");
        return resp.status;
    }
    // Parse the factory data
    if (resp.length) {
        proxmark5_factory_info_v1_t *factory = (proxmark5_factory_info_v1_t *)resp.data.asBytes;
        PrintAndLogEx(INFO, "Factory data read from device:");
        for (uint16_t i = 0; i < resp.length; i += 32) {
            PrintAndLogEx(INFO, "%s %s",
                          (i == 0) ? "Raw................" : "                   ",
                          sprint_hex_inrow(resp.data.asBytes + i, MIN(32, resp.length - i)));
        }
        PrintAndLogEx(INFO, "Version............ %d", factory->factory_info_version);
        PrintAndLogEx(INFO, "Signature.......... %s",
                      sprint_hex_inrow(factory->ecdsa_secp256k1_signature, sizeof(factory->ecdsa_secp256k1_signature)));

        char ts[20] = "n/a";
        time_t t = (time_t)factory->info.unix_timestamp;
        const struct tm *tm = gmtime(&t);
        if (tm != NULL) {
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);
        }
        PrintAndLogEx(INFO, "Timestamp.......... " _YELLOW_("%s") " ( %" PRIu64 " )", ts, factory->info.unix_timestamp);
        PrintAndLogEx(INFO, "Chip Unique ID..... %s",
                      sprint_hex_inrow(factory->info.chip_unique_id, sizeof(factory->info.chip_unique_id)));
        PrintAndLogEx(INFO, "Production ID...... %" PRIu32, factory->info.production_id);
        PrintAndLogEx(INFO, "Hardware Version... %" PRIu32, factory->info.hardware_version);
        PrintAndLogEx(INFO, "AES key............ %s",
                      sprint_hex_inrow(factory->info.aes_key, sizeof(factory->info.aes_key)));
    }

    // If data is provided, it needs to be written
    if (fnlen) {
        // Load the file content into data buffer
        uint8_t *data = NULL;
        size_t datalen = 0;
        int res = loadFile_safe(filename, ".bin", (void **)&data, &datalen);
        if (res != PM3_SUCCESS) {
            free(data);
            return PM3_EFILE;
        }

        if (datalen != resp.length) {
            PrintAndLogEx(WARNING, _RED_("The length of the data to write (%zu) does not match the length "
                                         "of the factory data read from device (%u)."), datalen, (unsigned int)resp.length);
            free(data);
            return PM3_EINVARG;
        }
        // Write the data to the device
        clearCommandBuffer();
        SendCommandNG(CMD_EEPROM_FACTORY_INFO_WRITE, data, datalen);
        PacketResponseNG resp_write;
        if (WaitForResponseTimeout(CMD_EEPROM_FACTORY_INFO_WRITE, &resp_write, 1000) == false) {
            PrintAndLogEx(WARNING, "command execution time out");
            free(data);
            return PM3_ETIMEOUT;
        }
        if (resp_write.status != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "failed to write factory data, maybe eeprom unavailable.");
            free(data);
            return resp_write.status;
        }
        // Verify the data write
        clearCommandBuffer();
        SendCommandNG(CMD_EEPROM_FACTORY_INFO_READ, NULL, 0);
        if (WaitForResponseTimeout(CMD_EEPROM_FACTORY_INFO_READ, &resp, 1000) == false) {
            PrintAndLogEx(WARNING, "command execution time out");
            free(data);
            return PM3_ETIMEOUT;
        }
        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "failed to read factory data after write, maybe eeprom unavailable.");
            free(data);
            return resp.status;
        }
        bool verify_result = false;
        if (resp.length == datalen) {
            verify_result = memcmp(resp.data.asBytes, data, datalen) == 0;
        }
        if (verify_result) {
            PrintAndLogEx(SUCCESS, "Factory data written and verified successfully.");
        } else {
            PrintAndLogEx(ERR, "Factory data verification failed after write.");
            free(data);
            return PM3_EFAILED;
        }
        free(data);
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdPM5Ant(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 ant",
                  "Control the antennal of pm5",
                  "pm5 ant --set <u8_data>         -> Write the data of IO data register\n"
                  "pm5 ant -m --set <u8_data>      -> Write the data of IO map register\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("m", "map", "Write the IO map register"),
        arg_u64_0("s", "set", "<u8_data>", "Set PM5 antenna"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool rw_map = arg_get_lit(ctx, 1);
    uint64_t io = arg_get_u64_def(ctx, 2, -1);
    CLIParserFree(ctx);

    PacketResponseNG resp;

    // Read the current value of the register before writing
    ant_control_read_t payload_read = {
        .reg_type = rw_map ? 1 : 0,
    };
    clearCommandBuffer();
    SendCommandNG(CMD_ANT_CONTROL_READ, (uint8_t *)&payload_read, sizeof(payload_read));
    if (WaitForResponseTimeout(CMD_ANT_CONTROL_READ, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "failed to read PM5 antenna register");
        return resp.status;
    }
    PrintAndLogEx(INFO, "PM5 antenna register read: 0x%02X", resp.data.asBytes[0]);

    // Write the new value to the register(If need)
    if (io != (uint64_t) -1) {
        ant_control_write_t payload_write = {
            .reg_type = rw_map ? 1 : 0,
            .data = io & 0xFF,
        };
        clearCommandBuffer();
        SendCommandNG(CMD_ANT_CONTROL_WRITE, (uint8_t *)&payload_write, sizeof(payload_write));
        if (WaitForResponseTimeout(CMD_ANT_CONTROL_WRITE, &resp, 1000) == false) {
            PrintAndLogEx(WARNING, "command execution time out");
            return PM3_ETIMEOUT;
        }
        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "failed to write PM5 antenna register");
            return resp.status;
        }
        PrintAndLogEx(INFO, "PM5 antenna register written: 0x%02X", payload_write.data);
    }

    return PM3_SUCCESS;
}

static int CmdPM5QCTest(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 qc", "QC Test for the PM5",
                  "pm5 qc                  -> run hardware QC test with default 20 second timeout\n"
                  "pm5 qc -t 3             -> run hardware QC test with a 3 second timeout\n"
                  "pm5 qc --iolow <index> --pwd <hex>   -> drive PM5 test IO <index> low\n"
                  "pm5 qc --iohigh <index> --pwd <hex>  -> drive PM5 test IO <index> high\n"
                  "pm5 qc --ioreset <index> --pwd <hex> -> reset PM5 test IO <index> to default");

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("t", "timeout", "<s>", "test sequence timeout in seconds (default 20)"),
        arg_u64_0(NULL, "iolow", "<index>", "drive PM5 test IO <index> low"),
        arg_u64_0(NULL, "iohigh", "<index>", "drive PM5 test IO <index> high"),
        arg_u64_0(NULL, "ioreset", "<index>", "reset PM5 test IO <index> to default"),
        arg_str0(NULL, "pwd", "<hex>", "QC test password in hex (required for IO tests)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint32_t timeout_ms = arg_get_u32_def(ctx, 1, 20);
    timeout_ms *= 1000;

    bool io_low = arg_get_u64_count(ctx, 2) > 0;
    bool io_high = arg_get_u64_count(ctx, 3) > 0;
    bool io_reset = arg_get_u64_count(ctx, 4) > 0;
    int io_count = (io_low ? 1 : 0) + (io_high ? 1 : 0) + (io_reset ? 1 : 0);

    uint16_t io_index = 0;
    uint8_t io_status = 0;
    if (io_low) {
        io_index = (uint16_t)arg_get_u32(ctx, 2);
        io_status = 0;
    } else if (io_high) {
        io_index = (uint16_t)arg_get_u32(ctx, 3);
        io_status = 1;
    } else if (io_reset) {
        io_index = (uint16_t)arg_get_u32(ctx, 4);
        io_status = 2;
    }

    uint8_t pwd[4];
    int dlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 5),  pwd, sizeof(pwd), &dlen);
    CLIParserFree(ctx);

    if (io_count > 1) {
        PrintAndLogEx(ERR, "only one of --iolow, --iohigh, --ioreset may be specified");
        return PM3_EINVARG;
    }

    if (io_count == 1) {
        if (res || dlen != sizeof(pwd)) {
            PrintAndLogEx(ERR, "invalid password format, must be hex(8 chars)");
            return PM3_EINVARG;
        }

        PrintAndLogEx(WARNING, _RED_("!!! WARNING: PM5 IO QC test drives the test IO pins directly !!!"));
        PrintAndLogEx(WARNING, _RED_("!!! This can damage the device if used incorrectly !!!"));
        PrintAndLogEx(WARNING, _RED_("!!! Only proceed if you know exactly what you are doing !!!"));
        PrintAndLogEx(INFO, "PM5 IO QC test password: 0x%02X%02X%02X%02X", pwd[0], pwd[1], pwd[2], pwd[3]);

        pm5_qc_test_io_t payload = {
            .pwd = BYTES2UINT32_BE(pwd),
            .index = io_index,
            .status = io_status,
        };

        PrintAndLogEx(INFO, "Performing PM5 IO QC test (index %u, status %u)...", io_index, io_status);

        clearCommandBuffer();
        SendCommandNG(CMD_PM5_QC_TEST_IO, (uint8_t *)&payload, sizeof(payload));

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_PM5_QC_TEST_IO, &resp, 1000) == false) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(WARNING, "command execution time out");
            return PM3_ETIMEOUT;
        }

        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "failed to perform IO QC test on PM5 (wrong password?)");
            return resp.status;
        }
        PrintAndLogEx(INFO, "PM5 IO QC test successful.");
        return PM3_SUCCESS;
    }

    if (timeout_ms == 0) {
        PrintAndLogEx(ERR, "timeout must be greater than zero");
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Performing QC test for the PM5...");

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_QC_TEST_HW, (uint8_t *)&timeout_ms, sizeof(timeout_ms));

    PacketResponseNG resp;
    // wait a bit longer than the device side sequence timeout, with headroom for RTC drift
    if (WaitForResponseTimeout(CMD_PM5_QC_TEST_HW, &resp, timeout_ms + (timeout_ms / 5) + 1000) == false) {
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        PrintAndLogEx(WARNING, "command execution time out");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "failed to perform QC test on PM5, failed item: %d", resp.data.asBytes[0]);
        return resp.status;
    }
    PrintAndLogEx(INFO, "PM5 QC test successful.");
    return PM3_SUCCESS;
}


static const char *rtttl_error_string(rtttl_status_t status) {
    switch (status) {
        case RTTTL_OK:
            return "success";
        case RTTTL_DONE:
            return "unexpected end of melody";
        case RTTTL_ERROR_ARGUMENT:
            return "invalid argument";
        case RTTTL_ERROR_SIZE:
            return "text must contain 1..2047 bytes";
        case RTTTL_ERROR_SYNTAX:
            return "invalid syntax";
        case RTTTL_ERROR_RANGE:
            return "value out of range";
        case RTTTL_ERROR_OVERFLOW:
            return "numeric overflow";
        case RTTTL_ABORTED:
            return "playback stopped";
        default:
            return "unexpected parser status";
    }
}

static int read_rtttl_input(const char *filename, const struct arg_str *data, uint8_t *text, size_t *length) {
    bool use_file = (filename[0] != '\0');
    bool use_data = (data->count != 0);

    if (use_file == use_data) {
        PrintAndLogEx(WARNING, "Specify exactly one of --file or --data");
        return PM3_EINVARG;
    }

    if (use_file) {
        uint8_t *file_data = NULL;
        size_t file_len = 0;
        int res = loadFile_safe(filename, "", (void **)&file_data, &file_len);
        if (res != PM3_SUCCESS) {
            return res;
        }

        *length = file_len;
        if (file_len <= RTTTL_MAX_TEXT_SIZE) {
            memcpy(text, file_data, file_len);
        }
        free(file_data);
    } else {
        *length = strlen(data->sval[0]);
        if (*length <= RTTTL_MAX_TEXT_SIZE) {
            memcpy(text, data->sval[0], *length);
        }
    }

    if (*length > RTTTL_MAX_TEXT_SIZE) {
        PrintAndLogEx(WARNING, "RTTTL text exceeds the 2047-byte limit, nothing sent");
        return PM3_EINVARG;
    }
    text[*length] = 0U;
    return PM3_SUCCESS;
}

static int CmdRtttl(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 rtttl",
                  "Play an RTTTL melody on the PM5 buzzer. Maximum 2047 text bytes.\n"
                  "Playback blocks the device until completion, press the pm5 button or <Enter> to abort it.",
                  "pm5 rtttl --data \"Cancan:d=16,o=5,b=200:c6,8g,8g,a,g,f,e,8d,8d,8e,8f,g,g,8c6,8a,g,f,e,8d,8c\"\n"
                  "pm5 rtttl --file melody.rtttl");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<path>", "RTTTL text file"),
        arg_str0("d", "data", "<text>", "RTTTL string (quote it)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    char filename[FILE_PATH_SIZE] = {0};
    int fnlen = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t text[RTTTL_MAX_TEXT_SIZE + 1U];
    size_t length = 0;
    int result = read_rtttl_input(filename, arg_get_str(ctx, 2), text, &length);
    CLIParserFree(ctx);
    if (result != PM3_SUCCESS) {
        return result;
    }
    rtttl_parser_t parser;
    rtttl_status_t status = rtttl_init(&parser, (const char *)text, length);
    if (status != RTTTL_OK) {
        PrintAndLogEx(WARNING, "RTTTL at byte %zu: %s; nothing sent",
                      parser.error_offset, rtttl_error_string(status));
        return PM3_EINVARG;
    }

    if (length + 1U > g_conn.max_cmd_data_size) {
        PrintAndLogEx(WARNING, "RTTTL payload exceeds this link's negotiated limit; nothing sent");
        return PM3_EINVARG;
    }
    PrintAndLogEx(INFO, "Playing %u notes/pauses, %u ms (%zu text bytes)",
                  (unsigned int)parser.event_count,
                  (unsigned int)parser.total_duration_ms, length);
    PrintAndLogEx(INFO, "Press " _GREEN_("pm5 button") " or " _GREEN_("<Enter>") " to abort playback");
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_RTTTL, text, length + 1U);

    // The firmware answers once the melody has finished or has been stopped.
    PacketResponseNG response;
    uint64_t deadline = msclock() + parser.total_duration_ms + 5000U;
    bool got_reply = false;
    bool keypress = kbd_enter_pressed();
    while (keypress == false) {
        if (WaitForResponseTimeoutW(CMD_PM5_RTTTL, &response, 500, false)) {
            got_reply = true;
            break;
        }

        if (msclock() > deadline) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(WARNING, "RTTTL completion timeout, stop request sent");
            return PM3_ETIMEOUT;
        }

        keypress = kbd_enter_pressed();
    }

    if (got_reply == false) {
        // inform device to stop playback, it then sends its reply
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        if (WaitForResponseTimeoutW(CMD_PM5_RTTTL, &response, 2000, false) == false) {
            PrintAndLogEx(WARNING, "No reply from the device after the stop request");
            return PM3_ETIMEOUT;
        }
    }

    if (response.length != 1U) {
        PrintAndLogEx(FAILED, "Invalid RTTTL firmware reply");
        return PM3_EIO;
    }

    if (response.status == PM3_EOPABORTED) {
        PrintAndLogEx(INFO, "RTTTL playback stopped");
        return PM3_SUCCESS;
    }

    if (response.status != PM3_SUCCESS || response.data.asBytes[0] != RTTTL_OK) {
        PrintAndLogEx(FAILED, "RTTTL firmware rejected playback: %s",
                      rtttl_error_string((rtttl_status_t)response.data.asBytes[0]));
        if (response.status != PM3_SUCCESS) {
            return response.status;
        }
        return PM3_EIO;
    }
    PrintAndLogEx(SUCCESS, "RTTTL playback complete");
    return PM3_SUCCESS;
}

void pm5_beep_done(int result, uint64_t elapsed_ms) {
    if (g_session.beep == false || elapsed_ms < PM5_BEEP_MIN_MS) {
        return;
    }

    // the user stopped it, no need to call for attention
    if (result == PM3_EOPABORTED) {
        return;
    }

    if (g_session.pm3_present == false || IfPm5() == false || IsCommunicationThreadDead()) {
        return;
    }

    const char *filename = (result == PM3_SUCCESS) ? "beep_done.rtttl" : "beep_fail.rtttl";
    uint8_t *data = NULL;
    size_t length = 0;
    if (loadFile_safeEx(filename, "", (void **)&data, &length, false) != PM3_SUCCESS) {
        return;
    }

    rtttl_parser_t parser;
    if (rtttl_init(&parser, (const char *)data, length) != RTTTL_OK || length + 1U > g_conn.max_cmd_data_size) {
        PrintAndLogEx(WARNING, "Can't play `" _YELLOW_("%s") "`", filename);
        free(data);
        return;
    }

    uint8_t text[RTTTL_MAX_TEXT_SIZE + 1U] = {0};
    memcpy(text, data, length);
    free(data);

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_RTTTL, text, length + 1U);

    // no kbd_enter_pressed here, it would eat typed ahead commands
    PacketResponseNG resp;
    WaitForResponseTimeoutW(CMD_PM5_RTTTL, &resp, parser.total_duration_ms + 2000U, false);
}

static int CmdPowerSave(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 powersave",
                  "Show or set the PM5 power-save idle. Default is " _GREEN_("on") ": between commands the\n"
                  "core drops from 288 to 48 MHz with the PLL off, the FPGA clock stopped and the\n"
                  "CPU halted (WFI) until the next interrupt or the 1 ms wake tick. Commands run\n"
                  "at full speed; turn it off to keep the core at 288 MHz and spinning.\n"
                  _YELLOW_("Runtime only:") " resets to on at each boot. See `hw status` for the idle stats.",
                  "pm5 powersave          --> show the current state\n"
                  "pm5 powersave --off    --> stay at 288 MHz, no idle sleep\n"
                  "pm5 powersave --on     --> re-enable the power-save idle");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "enable the power-save idle"),
        arg_lit0(NULL, "off", "disable the power-save idle"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool on = arg_get_lit(ctx, 1);
    bool off = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (on && off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") " or " _YELLOW_("--off") ", not both");
        return PM3_EINVARG;
    }

    // no payload = get
    uint8_t payload = on ? 1 : 0;

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_POWERSAVE, &payload, (on || off) ? sizeof(payload) : 0);
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_POWERSAVE, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "command timeout (is this a PM5?)");
        return PM3_ETIMEOUT;
    }
    if ((resp.status != PM3_SUCCESS) || (resp.length < 1)) {
        PrintAndLogEx(FAILED, "failed to %s power-save idle", (on || off) ? "set" : "get");
        return (resp.status != PM3_SUCCESS) ? resp.status : PM3_EFAILED;
    }
    PrintAndLogEx(SUCCESS, "Power save.......... %s", resp.data.asBytes[0] ? _GREEN_("on") : _YELLOW_("off"));
    return PM3_SUCCESS;
}

static command_t Pm5CommandTable[] = {
    {"help",          CmdHelpPm5,    AlwaysAvailable, "This help"},
    {"-------------", CmdHelpPm5,    AlwaysAvailable, "----------------------- " _CYAN_("General") " -----------------------"},
    {"ant",           CmdPM5Ant,     IfPm5StdAnt,     "Control the antennal of pm5"},
    {"factory",       CmdPm5Factory, IfI2cEeprom,     "Get/Set the PM5 factory data"},
    {"fpga",          CmdFPGA,       IfPm5,           "{ FPGA commands... }"},
    {"powersave",     CmdPowerSave,  IfPm5,           "Show/set the PM5 power-save idle (runtime only)"},
    {"qc",            CmdPM5QCTest,  IfPm5,           "Perform QC test (hardware or IO) for the PM5"},
    {"rtttl",         CmdRtttl,      IfPm5,           "Play an RTTTL string or file on the PM5 buzzer"},
    {"-------------", CmdHelpPm5,    AlwaysAvailable, "------------------------ " _CYAN_("Addon") " ------------------------"},
    {"cep",           CmdCep,        IfCep,           "{ CEP (Type-C Extended Port) commands... }"},
    {"icsd",          CmdPm5Icsd,    IfPm5,           "{ ICSD (USB host CDC) commands... }"},
    {"-------------", CmdHelpPm5,    AlwaysAvailable, "------------------- " _CYAN_("Battery module") " --------------------"},
    {"bwm",           CmdBwm,        IfBwm,           "{ BWM (battery/wireless module) commands... }"},
    {NULL, NULL, NULL, NULL}
};

int CmdPm5(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(Pm5CommandTable, Cmd);
}

static int CmdHelpPm5(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(Pm5CommandTable);
    return PM3_SUCCESS;
}
