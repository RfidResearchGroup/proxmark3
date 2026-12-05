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
// PM5 ICSD commands - talk to an ICS/ICSD device attached to the PM5's
// OTGFS1 port as a USB host CDC (ACM) device. The firmware side lives in
// armsrc/pm5_usb_host_cdc.c and is driven by CMD_PM5_ICSD_RAW / _RD.
//-----------------------------------------------------------------------------

#include <stdio.h>
#include <string.h>

#include "cmdparser.h" // command_t
#include "cliparser.h"
#include "comms.h"
#include "ui.h"
#include "cmdpm5.h"
#include "pm3_cmd.h"

// How long to wait for the device to answer a single command line.
#define PM5_ICSD_TIMEOUT_MS 5000

// USB ID of the Nikola T. Lab iCS Decoder, its CH341 serial chip
#define PM5_ICSD_NIKOLA_VID 0x1A86
#define PM5_ICSD_NIKOLA_PID 0x5523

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

// Read a card frame via CMD_PM5_ICSD_RD (firmware sends "RD\r\n") and print it.
static int pm5_icsd_send_rd(void) {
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
        PrintAndLogEx(FAILED, "ICSD device did not respond");
        return resp.status;
    }
    pm5_icsd_print(&resp);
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
    return pm5_icsd_noarg(Cmd, "hw pm5 icsd who", "Who\r\n", false);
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
    CLIParserInit(&ctx, "hw pm5 icsd status",
                  "Show the state of the CEP USB host and the USB ID of the device on it.",
                  "hw pm5 icsd status");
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
    return pm5_icsd_noarg(Cmd, "hw pm5 icsd clear", "CLEAR\r\n", true);
}

static int CmdPm5IcsdBits(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "hw pm5 icsd bits", "BITS\r\n", true);
}

static int CmdPm5IcsdBrute(const char *Cmd) {
    return pm5_icsd_noarg(Cmd, "hw pm5 icsd brute", "BRUTE\r\n", true);
}

static int CmdPm5IcsdRd(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hw pm5 icsd rd",
                  "Read a card frame from the ICSD device (sends \"RD\").\n"
                  "A Nikola T. Lab iCS Decoder gets RD once per connection, then rd listens for one second.",
                  "hw pm5 icsd rd");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return pm5_icsd_send_rd();
}

static int CmdPm5IcsdDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hw pm5 icsd dump",
                  "Dump a slot from the ICSD device (sends \"DUMP <slot>\").",
                  "hw pm5 icsd dump 1");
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
    CLIParserInit(&ctx, "hw pm5 icsd mode",
                  "Set the ICSD device mode (sends \"MODE <bridge|sniff>\").",
                  "hw pm5 icsd mode --mode bridge");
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
    CLIParserInit(&ctx, "hw pm5 icsd timeout",
                  "Set the ICSD device response timeout (sends \"TIMEOUT <ms>\").",
                  "hw pm5 icsd timeout --ms 500");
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
    CLIParserInit(&ctx, "hw pm5 icsd init",
                  "Start the USB host of the CEP port again after an error stopped it.\n"
                  "The host starts by itself when a device is plugged in.",
                  "hw pm5 icsd init");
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
    CLIParserInit(&ctx, "hw pm5 icsd raw",
                  "Send an arbitrary command string to the ICSD device.\n"
                  "An RD to a Nikola T. Lab iCS Decoder is the one it takes per power-up: rd then only listens.",
                  "hw pm5 icsd raw \"Who\"");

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
    {"init",    CmdPm5IcsdInit,    IfPm5,           "Start the CEP USB host again after an error"},
    {"who",     CmdPm5IcsdWho,     IfPm5,           "Identify the device (sends \"Who\")"},
    {"rd",      CmdPm5IcsdRd,      IfPm5,           "Read a card frame (sends \"RD\")"},
    {"status",  CmdPm5IcsdStatus,  IfPm5,           "State of the USB host and USB ID of the device"},
    {"dump",    CmdPm5IcsdDump,    IfPm5,           "Dump a slot (sends \"DUMP <slot>\")"},
    {"clear",   CmdPm5IcsdClear,   IfPm5,           "Clear device state (sends \"CLEAR\")"},
    {"mode",    CmdPm5IcsdMode,    IfPm5,           "Set mode (sends \"MODE <bridge|sniff>\")"},
    {"timeout", CmdPm5IcsdTimeout, IfPm5,           "Set device timeout (sends \"TIMEOUT <ms>\")"},
    {"bits",    CmdPm5IcsdBits,    IfPm5,           "Query bit config (sends \"BITS\")"},
    {"brute",   CmdPm5IcsdBrute,   IfPm5,           "Start brute force (sends \"BRUTE\")"},
    {"raw",     CmdPm5IcsdRaw,     IfPm5,           "Send an arbitrary command string"},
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

static command_t Pm5CommandTable[] = {
    {"help", CmdHelpPm5, AlwaysAvailable, "This help"},
    {"icsd", CmdPm5Icsd, IfPm5,           "{ ICSD (USB host CDC) commands... }"},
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
