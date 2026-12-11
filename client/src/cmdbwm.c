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
// BWM (battery/wireless module) commands
//-----------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "cmdparser.h" // command_t
#include "cliparser.h"
#include "comms.h"
#include "usart_defs.h"
#include "ui.h"
#include "cmdbwm.h"
#include "cmdhw.h"
#include "commonutil.h"
#include "pm3_cmd.h"
#include "cmdflashmem.h" // get_signature..
#include "fileutils.h"   // loadFile_safe
#include "util_posix.h"
#include "util.h"        // g_debugMode
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"

static const CLIParserOption bwm_onoff_opts[] = {
    {0, "off"},
    {1, "on"},
    {0, NULL},
};

static int CmdBwmAutoOff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm autooff",
                  "Show or set automatic power-off (PM5 only). Two triggers:\n"
                  " - USB was present and the cable is pulled: off at once, so a BWM-equipped\n"
                  "   PM5 doesn't silently drain the battery; --unplug off only restarts the\n"
                  "   idle clock instead;\n"
                  " - on battery with no command, button press or BLE/WiFi client for --idle\n"
                  "   seconds: off (0 = never, the default).\n"
                  "Button power-on is unaffected. Stored on the BWM; without a module, defaults.",
                  "pm5 bwm autooff                         --> show the current state\n"
                  "pm5 bwm autooff --off                   --> disable both triggers\n"
                  "pm5 bwm autooff --on                    --> re-enable\n"
                  "pm5 bwm autooff --idle 300              --> also off after 5 min idle on battery\n"
                  "pm5 bwm autooff --idle 0                --> USB-unplug trigger only (default)\n"
                  "pm5 bwm autooff --unplug off --idle 300 --> survive the unplug, off 5 min idle later");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "enable auto power-off"),
        arg_lit0(NULL, "off", "disable auto power-off"),
        arg_int0("i", "idle", "<sec>", "idle timeout on battery in seconds, 0 = never"),
        arg_str0("u", "unplug", "<on|off>", "power off when USB is pulled (default on)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool on = arg_get_lit(ctx, 1);
    bool off = arg_get_lit(ctx, 2);
    int idle = arg_get_int_def(ctx, 3, -1);
    int u = -1;
    if (CLIGetOptionList(arg_get_str(ctx, 4), bwm_onoff_opts, &u)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    CLIParserFree(ctx);

    if (on && off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") " or " _YELLOW_("--off") ", not both");
        return PM3_EINVARG;
    }

    uint8_t unplug = (u < 0) ? BWM_AUTOOFF_KEEP_U8 : (uint8_t)u;

    if ((idle < -1) || (idle > (int)BWM_AUTOOFF_IDLE_MAX_S)) {
        PrintAndLogEx(WARNING, "idle must be 0 to %lu seconds", (unsigned long)BWM_AUTOOFF_IDLE_MAX_S);
        return PM3_EINVARG;
    }

    struct {
        uint8_t action;
        uint8_t enabled;
        uint32_t idle_s;
        uint8_t unplug;
    } PACKED payload = {
        .action = (on || off || (idle >= 0) || (u >= 0)) ? BWM_AUTOOFF_ACTION_SET : BWM_AUTOOFF_ACTION_GET,
        .enabled = on ? 1 : (off ? 0 : BWM_AUTOOFF_KEEP_U8),
        .idle_s = (idle >= 0) ? (uint32_t)idle : BWM_AUTOOFF_KEEP_U32,
        .unplug = unplug,
    };

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_AUTOOFF, (uint8_t *)&payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_BWM_AUTOOFF, &resp, 5000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "firmware built without auto power-off support");
        return resp.status;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "failed to set auto power-off");
        return resp.status;
    }

    bool enabled = (resp.length >= 1) && (resp.data.asBytes[0] != 0);
    PrintAndLogEx(INFO, "--- " _CYAN_("BWM auto power-off") " ----------------");
    PrintAndLogEx(SUCCESS, "Auto power-off...... %s", enabled ? _GREEN_("on") : _YELLOW_("off"));
    if (resp.length < 5) {
        // firmware before the idle timeout: it only reports the switch
        return PM3_SUCCESS;
    }

    uint32_t idle_s;
    memcpy(&idle_s, &resp.data.asBytes[1], sizeof(idle_s));

    if (resp.length < sizeof(bwm_autooff_status_t)) {
        if (idle_s) {
            PrintAndLogEx(INFO, "Idle timeout........ " _YELLOW_("%u s") " on battery", idle_s);
        } else {
            PrintAndLogEx(INFO, "Idle timeout........ off");
        }
        return PM3_SUCCESS;
    }

    const bwm_autooff_status_t *st = (const bwm_autooff_status_t *)resp.data.asBytes;

    // a connected BLE / WiFi client holds the idle timer off
    if (idle_s == 0) {
        PrintAndLogEx(INFO, "Idle timeout........ off");
    } else if (st->link) {
        PrintAndLogEx(INFO, "Idle timeout........ " _YELLOW_("%u s") " on battery, " _YELLOW_("paused") " while a client is connected", idle_s);
    } else {
        PrintAndLogEx(INFO, "Idle timeout........ " _YELLOW_("%u s") " on battery, idle now %u s", idle_s, st->idle_now_s);
    }

    if (st->unplug == 0) {
        PrintAndLogEx(INFO, "Unplug power-off.... off");
    } else if (enabled && st->usb_seen) {
        PrintAndLogEx(INFO, "Unplug power-off.... on, " _GREEN_("armed"));
    } else if (enabled) {
        PrintAndLogEx(INFO, "Unplug power-off.... on, " _YELLOW_("not armed") " until USB power is seen");
    } else {
        PrintAndLogEx(INFO, "Unplug power-off.... on, " _YELLOW_("not armed"));
    }

    PrintAndLogEx(INFO, "Stored on module.... %s", st->persisted ? _GREEN_("yes") : _YELLOW_("no"));

    if (g_debugMode) {
        const char *live = (st->ble_live == 2) ? "client connected" : (st->ble_live == 1) ? "advertising, no client" : (st->ble_live == 0) ? "off" : "no answer";
        PrintAndLogEx(DEBUG, "USB power........... %s, %sseen since boot", st->usb ? "present" : "absent", st->usb_seen ? "" : "not ");
        PrintAndLogEx(DEBUG, "Tracked client...... %s", st->link ? "connected (BLE or WiFi)" : "none");
        PrintAndLogEx(DEBUG, "Module BLE state.... %s", live);
    }

    if (st->persisted == 0) {
        PrintAndLogEx(HINT, "Hint: Not persisted, default values at the next boot");
    }
    return PM3_SUCCESS;
}

// One "WiFi" line, shared by `wifi status`, `wifi sleep` and `wifi on`
static void bwm_print_wifi_state(uint8_t state, uint32_t ip, bool have_ip) {
    switch (state) {
        case BWM_WIFI_STATE_OFF:
            PrintAndLogEx(SUCCESS, "WiFi................ " _YELLOW_("off") " (BLE only)");
            break;
        case 2: // connected
            if (have_ip == false) {
                PrintAndLogEx(SUCCESS, "WiFi................ " _GREEN_("connected"));
            } else if (ip) {
                PrintAndLogEx(SUCCESS, "WiFi................ " _GREEN_("connected") ", IP " _YELLOW_("%u.%u.%u.%u"),
                              ip & 0xFF,
                              (ip >> 8) & 0xFF,
                              (ip >> 16) & 0xFF,
                              (ip >> 24) & 0xFF
                             );
            } else {
                PrintAndLogEx(SUCCESS, "WiFi................ " _YELLOW_("associated") ", waiting for a DHCP lease");
            }
            break;
        case 1: // connecting
            PrintAndLogEx(SUCCESS, "WiFi................ " _YELLOW_("connecting"));
            break;
        case 3: // reconnect wait
            PrintAndLogEx(SUCCESS, "WiFi................ " _YELLOW_("reconnecting"));
            break;
        case 4: // task stopped
            PrintAndLogEx(SUCCESS, "WiFi................ " _RED_("connect task stopped"));
            break;
        case 0: // disconnected
        default:
            PrintAndLogEx(SUCCESS, "WiFi................ " _RED_("not connected") " (configured)");
            break;
    }
}

static int bwm_wifi_stop(void) {
    uint8_t off[1] = { BWM_WIFI_ACTION_STOP };
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_WIFI, off, sizeof(off));
    PacketResponseNG r;
    if (WaitForResponseTimeout(CMD_PM5_BWM_WIFI, &r, 5000) == false) {
        PrintAndLogEx(WARNING, "command timeout (is this a PM5 with a BWM fitted?)");
        return PM3_ETIMEOUT;
    }

    if (r.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "failed to disable BWM WiFi");
        return r.status;
    }

    PrintAndLogEx(SUCCESS, "WiFi................ " _YELLOW_("off") ", back to BLE only");
    return PM3_SUCCESS;
}

static int CmdBwmCharge(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm charge",
                  "Enable or disable BWM battery charging by clearing/setting the AW32001E charge-enable bit (CEB, REG01[3]).\n"
                  _RED_("One-shot:") _WHITE_(" The charger watchdog reverts this after ~160 s unless serviced.\n")
                  "Charging may stop on its own. Use to nudge a top-up.",
                  "pm5 bwm charge --off    --> disable charging\n"
                  "pm5 bwm charge --on     --> enable charging");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "enable charging"),
        arg_lit0(NULL, "off", "disable charging"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool on = arg_get_lit(ctx, 1);
    bool off = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (on == off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") " or " _YELLOW_("--off"));
        return PM3_EINVARG;
    }

    uint8_t payload = off ? 0 : 1;   // on -> 1 (enable), off -> 0 (disable)
    PrintAndLogEx(INFO, "%s BWM battery charging...", off ? "Disabling" : "Enabling");

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_CHARGE_EN, &payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_BWM_CHARGE_EN, &resp, 2500) == false) {
        PrintAndLogEx(WARNING, "command timeout (is this a PM5 with a BWM fitted?)");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "charger did not respond (check BWM present)");
        return resp.status;
    }
    PrintAndLogEx(SUCCESS, "Charging............ %s", (off) ? _YELLOW_("disabled") : _GREEN_("enabled"));
    PrintAndLogEx(HINT, "Hint: Verify with `" _YELLOW_("hw status") "`");

    if (off == false) {
        PrintAndLogEx(HINT, "Hint: Reverts on the charger watchdog (~160 s) if not serviced.");
    }
    return PM3_SUCCESS;
}

static int CmdBwmVchg(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm vchg",
                  "Set the BWM charger (AW32001E) charge-voltage regulation target.\n"
                  "Lowering it below 4.2 V reduces top-of-charge stress and extends cell life.\n"
                  "Snaps to the nearest 15 mV step; clamped to 3600..4200 mV. \n"
                  "This is a runtime register write (reverts on the charger watchdog / POR);\n"
                  "the firmware re-applies the " _YELLOW_("4200 mV") " default at every boot.",
                  "pm5 bwm vchg              --> set charge voltage to default 4200 mV\n"
                  "pm5 bwm vchg --mv 4100    --> set charge voltage to 4100 mV (->4.095 V)");

    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "mv", "<mV>", "charge voltage in mV (default 4200, clamped 3600..4200)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int mv = arg_get_int_def(ctx, 1, 4200);
    CLIParserFree(ctx);

    if (mv < 3600 || mv > 4200) {
        PrintAndLogEx(WARNING, "charge voltage out of range (3600..4200 mV): %d", mv);
        return PM3_EINVARG;
    }

    uint8_t payload[2] = { (uint8_t)(mv & 0xFF), (uint8_t)((mv >> 8) & 0xFF) };
    PrintAndLogEx(INFO, "Setting BWM charge voltage to " _YELLOW_("%d mV") "...", mv);

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_SET_VCHG, payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_BWM_SET_VCHG, &resp, 5000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "failed to set charge voltage - check BWM present");
        return resp.status;
    }
    uint16_t applied = (resp.length >= 2) ? (resp.data.asBytes[0] | (resp.data.asBytes[1] << 8)) : 0;
    PrintAndLogEx(SUCCESS, "Charge voltage...... " _YELLOW_("%u.%03u V") " ( nearest 15 mV step )", applied / 1000, applied % 1000);
    return PM3_SUCCESS;
}

static int CmdBwmSetCap(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm setcap",
                  "Program the BWM fuel gauge (BQ27427) Design Capacity for the fitted cell,\n"
                  "select its 4.2 V chemistry profile and set 0 % to the 3300 mV shutdown floor\n"
                  "(the firmware also does this at boot after a gauge reset).\n"
                  "Run ONCE after fitting or replacing the battery. This triggers a gauge\n"
                  "config-update; do not run it repeatedly, as that disrupts the Impedance\n"
                  "Track learning cycle. PM5 only.",
                  "pm5 bwm setcap             --> set design capacity to default 500 mAh\n"
                  "pm5 bwm setcap --cap 500   --> set design capacity to 500 mAh");

    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "cap", "<mAh>", "design capacity in mAh (default 500)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int cap = arg_get_int_def(ctx, 1, 500);
    CLIParserFree(ctx);

    if (cap <= 0 || cap > 32000) {
        PrintAndLogEx(WARNING, "capacity out of range: %d mAh", cap);
        return PM3_EINVARG;
    }

    uint8_t payload[2] = { (uint8_t)(cap & 0xFF), (uint8_t)((cap >> 8) & 0xFF) };
    PrintAndLogEx(INFO, "Programming BWM gauge design capacity to " _YELLOW_("%d mAh") "...", cap);
    PrintAndLogEx(INFO, "Run " _YELLOW_("once") "; then perform a full charge/discharge learning cycle.");

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_SET_CAP, payload, sizeof(payload));
    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_PM5_BWM_SET_CAP, &resp, 5000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "gauge provisioning failed - check BWM present and gauge unsealed");
        return resp.status;
    }

    PrintAndLogEx(SUCCESS, "Design capacity..... " _YELLOW_("%d mAh") " programmed", cap);
    PrintAndLogEx(HINT, "Hint: Verify with `" _YELLOW_("hw status") "`");
    return PM3_SUCCESS;
}


// One OTA attempt: BEGIN -> WRITE... -> END. There is no resume (DEV.md 8.4).
// A timeout after END leaves the result unknown.
static int bwm_ota_once(const uint8_t *fw, size_t fwlen, uint32_t write_delay_ms) {
    PacketResponseNG resp;

    // BEGIN: tell the BWM how many bytes are coming. The ESP erases the idle
    // OTA slot here; that can take 20-40 s on a 4 MB ESP32-C2, so wait longer
    // than the device-side 60 s timeout plus USB round-trip.
    uint8_t beg[5] = { BWM_OTA_ACTION_BEGIN,
                       (uint8_t)(fwlen & 0xFF),
                       (uint8_t)((fwlen >> 8) & 0xFF),
                       (uint8_t)((fwlen >> 16) & 0xFF),
                       (uint8_t)((fwlen >> 24) & 0xFF)
                     };

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_ESP_OTA, beg, sizeof(beg));
    if (WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &resp, 75000) == false) {
        PrintAndLogEx(FAILED, "OTA begin timed out (ESP is likely still erasing the OTA slot)");
        PrintAndLogEx(HINT, "Hint: Wait a few seconds and retry. Do not power-cycle mid-erase");
        return PM3_EFAILED;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "OTA begin failed (status %d)%s",
                      resp.status,
                      (resp.status == PM3_ETIMEOUT) ? " - UART timeout waiting for ESP" : ""
                     );
        return PM3_EFAILED;
    }

    PrintAndLogEx(INFO, "Uploading " _YELLOW_("%zu") " bytes of ESP firmware over the BWM link...", fwlen);

    // WRITE chunks. Bounded by BWM_OTA_CHUNK_MAX (the PM5 forwards each WRITE in
    // one app_com UART frame - see bwm_wifi.c), not just the USB frame.
    size_t maxchunk = MIN((size_t)g_conn.max_cmd_data_size - 1, (size_t)BWM_OTA_CHUNK_MAX);
    uint8_t *buf = calloc(1, maxchunk + 1);
    if (buf == NULL) {
        return PM3_EMALLOC;
    }

    size_t sent = 0;
    while (sent < fwlen) {
        size_t n = MIN(maxchunk, fwlen - sent);
        buf[0] = BWM_OTA_ACTION_WRITE;
        memcpy(buf + 1, fw + sent, n);
        clearCommandBuffer();
        SendCommandNG(CMD_PM5_BWM_ESP_OTA, buf, (uint16_t)(n + 1));
        bool got = WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &resp, 25000);

        // Older PM5 firmware takes BWM_OTA_CHUNK_MAX_OLD and rejects more before the ESP sees it
        if (got && (resp.status == PM3_EOVFLOW) && (sent == 0) && (maxchunk > BWM_OTA_CHUNK_MAX_OLD)) {
            maxchunk = BWM_OTA_CHUNK_MAX_OLD;
            continue;
        }

        if (!got || resp.status != PM3_SUCCESS) {
            PrintAndLogEx(NORMAL, "");

            if (got == false) {
                PrintAndLogEx(WARNING, "OTA write stalled at offset %zu (no response)", sent);
            } else if (resp.status == PM3_ETIMEOUT) {
                PrintAndLogEx(WARNING, "OTA write timed out at offset %zu (ESP did not ACK that chunk)", sent);
            } else {
                PrintAndLogEx(WARNING, "OTA write rejected at offset %zu (status %d)", sent, resp.status);
            }

            free(buf);
            return PM3_EFAILED;
        }

        sent += n;
        PrintAndLogEx(INPLACE, "Sent " _YELLOW_("%zu") " / " _YELLOW_("%zu") " bytes  (" _YELLOW_("%u") "%%)"
                      , sent
                      , fwlen
                      , (uint32_t)((sent * 100) / fwlen)
                     );

        // Optional pacing. Not needed by default: the PM5 replies only once the
        // ESP has acked the chunk, so writes cannot outrun the UART.
        if (write_delay_ms) {
            msleep(write_delay_ms);
        }

    }
    free(buf);
    PrintAndLogEx(NORMAL, "");

    // END: finalize + set the new boot partition
    uint8_t end[1] = { BWM_OTA_ACTION_END };
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_ESP_OTA, end, sizeof(end));
    bool got_end = WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &resp, 30000);
    if (!got_end || resp.status == PM3_ETIMEOUT) {
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "OTA finalize rejected (status %d)", resp.status);
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("pm5 bwm upgrade --delay 20 -f <fw>") "`");
        return PM3_EFAILED;
    }
    return PM3_SUCCESS;
}

// Query the BWM's running firmware version string (APP_CMD_GET_VERSION_INFO).
static int bwm_get_version(char *out, size_t outlen) {
    uint8_t a[1] = { BWM_OTA_ACTION_VERSION };
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_ESP_OTA, a, sizeof(a));
    PacketResponseNG r;
    if ((WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &r, 5000) == false) || (r.status != PM3_SUCCESS)) {
        return PM3_EFAILED;
    }

    uint16_t n = (r.length < (uint16_t)(outlen - 1)) ? r.length : (uint16_t)(outlen - 1);
    memcpy(out, r.data.asBytes, n);
    out[n] = 0;
    return PM3_SUCCESS;
}

// Does the running BWM fw match the image? ESP reports only the git hash,
// the image app descriptor holds the full describe string (e.g. V1-12-g<hash>).
static const char *bwm_ver_tag(const char *running, const uint8_t *fw, size_t fwlen) {
    // esp_app_desc_t.version[32] at 0x30
    if (running == NULL || running[0] == 0 || fwlen < 0x50 || fw[0x30] == 0) {
        return " ( " _CYAN_("n/a") " )";
    }

    char img[33] = {0};
    memcpy(img, fw + 0x30, 32);

    size_t rl = strlen(running);
    size_t il = strlen(img);
    bool match = (strcmp(img, running) == 0);
    if (match == false && il > rl + 2) {
        match = (strncmp(img + il - rl - 2, "-g", 2) == 0) && (strcmp(img + il - rl, running) == 0);
    }

    return match ? " ( " _GREEN_("ok") " )" : " ( " _RED_("outdated") " )";
}

static int CmdBWMUpgrade(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm upgrade",
                  "Reflash the BWM (ESP32) firmware over the BWM link - no header, no soldering.\n"
                  "Requires a BWM that still responds; this updates a wrong-version ESP, it cannot\n"
                  "recover a fully bricked one (that still needs the 5-pin header + esptool).",
                  "pm5 bwm upgrade -f proxmark5_ble_wifi_module.bin   -> needs proxmark5_ble_wifi_module.sha512.txt next to it");
    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "ESP32 firmware image (.bin)"),
        arg_int0(NULL, "delay", "<ms>", "per-chunk delay (default 0)"),
        arg_param_end,
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char fn[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)fn, sizeof(fn), &fnlen);
    uint32_t write_delay_ms = (uint32_t)arg_get_int_def(ctx, 2, 0);
    CLIParserFree(ctx);

    if (fnlen == 0) {
        PrintAndLogEx(FAILED, "no filename given");
        return PM3_EINVARG;
    }

    uint8_t *fw = NULL;
    size_t fwlen = 0;
    if ((loadFile_safe(fn, "", (void **)&fw, &fwlen) != PM3_SUCCESS) || (fwlen == 0)) {
        PrintAndLogEx(FAILED, "could not read " _YELLOW_("%s"), fn);
        return PM3_EFILE;
    }

    char sha512filename[FILE_PATH_SIZE] = {'\0'};
    if (getFileSHA512Path(fn, sha512filename, sizeof(sha512filename)) == false) {
        free(fw);
        return PM3_EFILE;
    }

    int sha_res = checkFileSHA512(sha512filename, fw, fwlen);
    if (sha_res != PM3_SUCCESS) {
        free(fw);
        return sha_res;
    }

    // Safeguard: refuse to flash anything that is not an ESP32-C2 app image. The
    // BWM ESP is an ESP32-C2; a wrong/other-chip image would brick it.
    //   [0x00]       == 0xE9   -> ESP image magic
    //   [0x0C..0x0D] == 0x000C -> chip_id ESP32-C2 (LE uint16)
    //   [0xABCD5432..0x20] == 0xABCD5432 -> app descriptor (LE uint32)
    if (fwlen < 16) {
        PrintAndLogEx(FAILED, "file is too small to be an ESP firmware image (%zu bytes)", fwlen);
        free(fw);
        return PM3_EFILE;
    }

    if (fw[0] != 0xE9) {
        PrintAndLogEx(FAILED, "refusing to flash: not an ESP image (magic " _YELLOW_("0x%02X") ", expected 0xE9)", fw[0]);
        free(fw);
        return PM3_EFILE;
    }

    // Check Chip ID at offset 0x0C (2 bytes, little-endian)
    uint16_t chip_id = MemLeToUint2byte(fw + 0x0C);
    if (chip_id != 0x000C) {
        PrintAndLogEx(FAILED, "refusing to flash: image chip_id " _YELLOW_("0x%04X") " is not ESP32-C2 (0x000C)", chip_id);
        free(fw);
        return PM3_EFILE;
    }

    // Check Application Signature at offset 0x20 (4 bytes, little-endian)
    uint32_t app_sign = MemLeToUint4byte(fw + 0x20);
    if (app_sign != 0xABCD5432) {
        PrintAndLogEx(FAILED, "refusing to flash: image app_sign " _YELLOW_("0x%08X") " is invalid (expected 0xABCD5432)", app_sign);
        free(fw);
        return PM3_EFILE;
    }

    // Show the running version before the upload.
    char ver_before[64] = {0};
    if (bwm_get_version(ver_before, sizeof(ver_before)) == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "Current BWM firmware..... " _YELLOW_("%s") "%s", ver_before, bwm_ver_tag(ver_before, fw, fwlen));
    } else {
        PrintAndLogEx(INFO, "Current BWM firmware..... unknown%s", bwm_ver_tag(NULL, fw, fwlen));
    }

    // No resume (DEV.md 8.4): a chunk lost mid-transfer restarts the whole upload.
    // a single dropped chunk restarts the whole upload;
    const int max_attempts = 6;

    // more attempts make an all-fail run rare until per-chunk
    // retry (offset-idempotent ESP write) lands.
    for (int attempt = 1; attempt <= max_attempts; attempt++) {

        if (IsCommunicationThreadDead()) {
            free(fw);
            PrintAndLogEx(FAILED, "Lost the link to the Proxmark3, BWM firmware update aborted");
            return PM3_EIO;
        }

        if (attempt > 1) {
            // Abort the in-flight ESP OTA (if any) and give a slow erase a chance
            // to finish before we BEGIN again. Otherwise attempt N's BEGIN races
            // attempt N-1's still-running erase and times out.
            PrintAndLogEx(INFO, "restarting OTA from the beginning (attempt " _YELLOW_("%d") "/%d)", attempt, max_attempts);
            uint8_t ab[1] = { BWM_OTA_ACTION_ABORT };
            clearCommandBuffer();
            SendCommandNG(CMD_PM5_BWM_ESP_OTA, ab, sizeof(ab));
            PacketResponseNG abortr;
            (void)WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &abortr, 8000);
            msleep(3000);
        }

        int res = bwm_ota_once(fw, fwlen, write_delay_ms);

        // Failed during BEGIN/WRITE: image incomplete, restart the whole thing.
        if ((res != PM3_SUCCESS) && (res != PM3_ETIMEOUT)) {
            continue;
        }

        if (res == PM3_ETIMEOUT) {
            PrintAndLogEx(WARNING, "No confirmation from BWM after the upload. The update result is unknown.");
        } else {
            PrintAndLogEx(SUCCESS, "BWM firmware upload finalized.");
        }

        // Activate the finalized BWM image and resync the UART.
        free(fw);
        clearCommandBuffer();
        SendCommandNG(CMD_HARDWARE_RESET, NULL, 0);
        PrintAndLogEx(INFO, "PM5 reset requested. Reconnect, then run " _YELLOW_("hw status") " to check the running BWM version.");
        return res;
    }
    free(fw);

    // Exhausted retries without a confirmed update - restore the link and report.
    PacketResponseNG resp;
    uint8_t ab[1] = { BWM_OTA_ACTION_ABORT };
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_ESP_OTA, ab, sizeof(ab));
    (void)WaitForResponseTimeout(CMD_PM5_BWM_ESP_OTA, &resp, 8000);
    PrintAndLogEx(FAILED, "BWM firmware update could not be confirmed after %d attempts", max_attempts);
    return PM3_EFAILED;
}

static int CmdHelpBwm(const char *Cmd);

static int CmdBwmName(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm name",
                  "Get or set the BWM BLE advertising name (stored on the BWM, in NVS).\n"
                  "With no --set, prints the current name. Setting a name stores it and reboots\n"
                  "the BWM to apply it - this briefly drops a BLE/WiFi connection; reconnect after\n"
                  "a few seconds. Over USB the reboot is not noticeable.",
                  "pm5 bwm name                 --> show current BLE name\n"
                  "pm5 bwm name --set MyPM5     --> set BLE name to 'MyPM5'");
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "set", "<name>", "new BLE name (1-15 chars); omit to read current name"),
        arg_param_end,
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t name[64] = {0};
    int nlen = sizeof(name) - 1; // CLIGetStrWithReturn does not guarantee NUL-termination
    CLIGetStrWithReturn(ctx, 1, name, &nlen);
    CLIParserFree(ctx);

    if (nlen == 0) {
        // GET
        uint8_t a[1] = { BWM_BLE_NAME_ACTION_GET };
        clearCommandBuffer();
        SendCommandNG(CMD_PM5_BWM_BLE_NAME, a, sizeof(a));
        PacketResponseNG r;
        if ((WaitForResponseTimeout(CMD_PM5_BWM_BLE_NAME, &r, 5000) == false) || (r.status != PM3_SUCCESS)) {
            PrintAndLogEx(FAILED, "failed to read BWM BLE name (is a responsive BWM fitted?)");
            return PM3_EFAILED;
        }
        char out[BWM_BLE_NAME_MAX_LEN + 1] = {0};
        uint16_t n = (r.length < sizeof(out) - 1) ? r.length : (uint16_t)(sizeof(out) - 1);
        memcpy(out, r.data.asBytes, n);
        PrintAndLogEx(SUCCESS, "BLE name............ " _YELLOW_("%s"), out);
        return PM3_SUCCESS;
    }

    // SET
    if (nlen > BWM_BLE_NAME_MAX_LEN) {
        PrintAndLogEx(FAILED, "name too long: %d chars (max " _YELLOW_("%d") ")", nlen, BWM_BLE_NAME_MAX_LEN);
        return PM3_EINVARG;
    }
    uint8_t payload[1 + BWM_BLE_NAME_MAX_LEN];
    payload[0] = BWM_BLE_NAME_ACTION_SET;
    memcpy(payload + 1, name, nlen);
    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_BLE_NAME, payload, (uint16_t)(1 + nlen));
    PacketResponseNG r;
    if ((WaitForResponseTimeout(CMD_PM5_BWM_BLE_NAME, &r, 5000) == false) || (r.status != PM3_SUCCESS)) {
        PrintAndLogEx(FAILED, "failed to set BWM BLE name (is a responsive BWM fitted?)");
        return PM3_EFAILED;
    }
    PrintAndLogEx(SUCCESS, "BLE name............ " _YELLOW_("%s") " ( stored )", name);

    // The ESP applies the name at BLE start-up, so it reboots (device-side) to pick
    // it up. That reboot leaves the AT32<->ESP link desynced (the ESP comes back at
    // its boot-default baud, and the AT32 only re-negotiates on its own reset), so
    // reset the PM5 to re-sync. This drops the client link - reconnect afterwards.
    PrintAndLogEx(INFO, "Resetting the PM5 to apply the new name and re-sync the BWM link...");
    clearCommandBuffer();
    SendCommandNG(CMD_HARDWARE_RESET, NULL, 0);
    PrintAndLogEx(INFO, "PM5 has been reset - reconnect after a few seconds.");
    return PM3_SUCCESS;
}

// Round trip for the BWM u8 settings (`pm5 bwm powersave`, `pm5 bwm wifi sleep`):
// send [action][value] (value only when has_value) and wait for the ESP's answer.
// Prints the generic failure messages; on PM3_SUCCESS resp holds >= 1 byte.
static int bwm_setting_txn(uint16_t cmd, uint8_t action, uint8_t value, bool has_value,
                           PacketResponseNG *resp, const char *what) {
    uint8_t payload[2] = { action, value };
    clearCommandBuffer();
    SendCommandNG(cmd, payload, has_value ? 2 : 1);
    if (WaitForResponseTimeout(cmd, resp, 8000) == false) {
        PrintAndLogEx(WARNING, "command timeout (is this a PM5 with a responsive BWM?)");
        return PM3_ETIMEOUT;
    }

    if (resp->status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "firmware built without BWM link support");
        return resp->status;
    }

    if (resp->status != PM3_SUCCESS || resp->length < 1) {
        PrintAndLogEx(FAILED, "BWM did not answer the %s command (BWM firmware too old?)", what);
        return (resp->status != PM3_SUCCESS) ? resp->status : PM3_EFAILED;
    }
    return PM3_SUCCESS;
}

static int CmdBwmPowerSave(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm powersave",
                  "Show or set the BWM (ESP32) power-save switch, stored on the BWM in NVS.\n"
                  "Default is " _GREEN_("on") ": the ESP scales its clock down, light-sleeps between\n"
                  "link traffic, and after 30 s of fast advertising (boot, disconnect) advertises\n"
                  "once a second. " _YELLOW_("off") " pins it at full clock, no sleep, fast advertising\n"
                  "throughout. Applies at once and survives reboots. PM5 only.",
                  "pm5 bwm powersave          --> show the current state\n"
                  "pm5 bwm powersave --off    --> stock always-on behaviour\n"
                  "pm5 bwm powersave --on     --> re-enable power saving");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "enable power saving"),
        arg_lit0(NULL, "off", "disable power saving"),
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
    bool show = (on == false) && (off == false);

    PacketResponseNG resp;
    int res = bwm_setting_txn(CMD_PM5_BWM_POWERSAVE, show ? BWM_POWERSAVE_ACTION_GET : BWM_POWERSAVE_ACTION_SET,
                              on ? 1 : 0, !show, &resp, "power-save");
    if (res != PM3_SUCCESS) {
        return res;
    }
    bool state = (resp.data.asBytes[0] != 0);
    PrintAndLogEx(SUCCESS, "Power save.......... %s", state ? _GREEN_("on") : _YELLOW_("off"));
    return PM3_SUCCESS;
}

static const char *bwm_wifi_ps_name(uint8_t mode) {
    switch (mode) {
        case BWM_WIFI_PS_NONE:
            return "none";
        case BWM_WIFI_PS_MIN:
            return "min";
        case BWM_WIFI_PS_MAX:
            return "max";
        default:
            return "?";
    }
}

static const CLIParserOption bwm_wifi_ps_opts[] = {
    {BWM_WIFI_PS_NONE, "none"},
    {BWM_WIFI_PS_MIN, "min"},
    {BWM_WIFI_PS_MAX, "max"},
    {0, NULL},
};

// ---------------------------------------------------------------------------
// pm5 bwm wifi: STA + TCP server (CMD_PM5_BWM_WIFI), modem sleep (CMD_PM5_BWM_WIFI_PS)
// ---------------------------------------------------------------------------

static int CmdBwmWifiStatus(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm wifi status",
                  "Show the BWM WiFi state, its IP address and the modem sleep type.",
                  "pm5 bwm wifi status");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    uint8_t q[1] = { BWM_WIFI_ACTION_STATUS };

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_WIFI, q, sizeof(q));
    PacketResponseNG r;
    if (WaitForResponseTimeout(CMD_PM5_BWM_WIFI, &r, 5000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (r.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "could not query BWM WiFi status");
        return r.status;
    }

    uint8_t state = (r.length >= 1) ? r.data.asBytes[0] : 0xFF;
    uint32_t ip = 0;
    if (r.length >= 5) {
        ip = r.data.asBytes[1] | (r.data.asBytes[2] << 8) | (r.data.asBytes[3] << 16) | ((uint32_t)r.data.asBytes[4] << 24);
    }

    bwm_print_wifi_state(state, ip, true);

    PacketResponseNG ps;
    if (bwm_setting_txn(CMD_PM5_BWM_WIFI_PS, BWM_WIFI_PS_ACTION_GET, 0, false, &ps, "WiFi sleep") == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "WiFi sleep.......... " _YELLOW_("%s"), bwm_wifi_ps_name(ps.data.asBytes[0]));
    }

    if (state == BWM_WIFI_STATE_OFF) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("pm5 bwm wifi on --ssid <ssid> --pwd <pwd>") "`");
    } else if ((state == 2) && ip) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("pm3 -p tcp:%u.%u.%u.%u:<port>") "`",
                      ip & 0xFF,
                      (ip >> 8) & 0xFF,
                      (ip >> 16) & 0xFF,
                      (ip >> 24) & 0xFF
                     );
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdBwmWifiOn(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm wifi on",
                  "Bring up the BWM in STA + TCP-server mode: join a WiFi network and\n"
                  "start a TCP server so the client can connect over WiFi.",
                  "pm5 bwm wifi on --ssid Home --pwd secret                  --> bring up, port 18888\n"
                  "pm5 bwm wifi on --ssid \"My Home\" --pwd secret --port 9000 --> quote an SSID with spaces, port 9000");

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "ssid", "<ssid>", "WiFi SSID to join"),
        arg_str0(NULL, "pwd",  "<pwd>",  "WiFi password (omit for open network)"),
        arg_int0(NULL, "port", "<dec>",  "TCP server listen port (default 18888)"),
        arg_str0(NULL, "hostname", "<name>", "DHCP hostname (default Proxmark5)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t ssid[64] = {0};
    int ssid_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 1), ssid, sizeof(ssid), &ssid_len);

    uint8_t pwd[64] = {0};
    int pwd_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 2), pwd, sizeof(pwd), &pwd_len);

    int port = arg_get_int_def(ctx, 3, 18888);

    uint8_t host[33] = {0};
    int host_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 4), host, sizeof(host), &host_len);
    if (host_len == 0) {
        strcpy((char *)host, "Proxmark5");
        host_len = 9;
    }
    CLIParserFree(ctx);

    if (ssid_len == 0) {
        PrintAndLogEx(FAILED, "an SSID is required");
        return PM3_EINVARG;
    }

    if (port < 1 || port > 65535) {
        PrintAndLogEx(FAILED, "port must be 1..65535");
        return PM3_EINVARG;
    }

    // payload: [action:u8][port:u16 LE][ssid\0][pwd\0][hostname\0]
    uint8_t data[200] = {0};
    int n = 0;
    data[n++] = BWM_WIFI_ACTION_START;
    data[n++] = (uint8_t)(port & 0xFF);
    data[n++] = (uint8_t)((port >> 8) & 0xFF);
    memcpy(&data[n], ssid, ssid_len);
    n += ssid_len;
    data[n++] = 0;
    memcpy(&data[n], pwd,  pwd_len);
    n += pwd_len;
    data[n++] = 0;
    memcpy(&data[n], host, host_len);
    n += host_len;
    data[n++] = 0;

    PrintAndLogEx(INFO, "Bringing up BWM WiFi (SSID \"%s\", port %d)... this can take ~15s", ssid, port);

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_WIFI, data, n);
    PacketResponseNG resp;
    // ARM blocks during join + DHCP wait, so allow a long client timeout
    if (WaitForResponseTimeout(CMD_PM5_BWM_WIFI, &resp, 60000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "BWM WiFi bring-up failed (check SSID/password and signal)");
        // PM3_ENODATA: no IP yet, but not refused either
        if (resp.status == PM3_ENODATA) {
            PrintAndLogEx(HINT, "Hint: Check `" _YELLOW_("pm5 bwm wifi status") "`");
        }
        return resp.status;
    }

    uint32_t ip = resp.data.asDwords[0];
    bwm_print_wifi_state(2, ip, true);

    if (resp.length > sizeof(uint32_t) && resp.data.asBytes[4] == BWM_WIFI_FORWARD_TYPE_WS) {
        PrintAndLogEx(INFO, "Link................ WebSocket server, kept from `" _YELLOW_("pm5 bwm ws on") "`");
        PrintAndLogEx(HINT, "Hint: `" _YELLOW_("pm5 bwm ws status") "` shows the URL, `" _YELLOW_("pm5 bwm ws off") "` switches to the TCP server");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("pm3 -p tcp:%u.%u.%u.%u:%d") "`",
                  ip & 0xFF,
                  (ip >> 8) & 0xFF,
                  (ip >> 16) & 0xFF,
                  (ip >> 24) & 0xFF,
                  port
                 );
    PrintAndLogEx(HINT, "      by name: `" _YELLOW_("pm3 -p tcp:%s:%d") "`", host, port);
    PrintAndLogEx(HINT, "      by mDNS: `" _YELLOW_("pm3 -p tcp:%s.local:%d") "`", host, port);
    return PM3_SUCCESS;
}

static int CmdBwmWifiOff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm wifi off",
                  "Turn BWM WiFi fully off, back to BLE only. Persisted; the default state.\n"
                  _YELLOW_("Over WiFi, `off` cuts your own connection."),
                  "pm5 bwm wifi off");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return bwm_wifi_stop();
}

static int CmdBwmWifiSleep(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm wifi sleep",
                  "Show or set the WiFi modem sleep type, used while WiFi is up and stored on the\n"
                  "BWM: " _GREEN_("min") " (default) sleeps between DTIM beacons, " _YELLOW_("max") " for the whole\n"
                  "listen interval, " _YELLOW_("none") " never. Independent of " _YELLOW_("pm5 bwm powersave") ".",
                  "pm5 bwm wifi sleep            --> show whether WiFi is up and the sleep type\n"
                  "pm5 bwm wifi sleep -m none    --> modem always on while WiFi is up\n"
                  "pm5 bwm wifi sleep -m min     --> ESP-IDF default (DTIM sleep)\n"
                  "pm5 bwm wifi sleep -m max     --> deepest modem sleep");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("m", "mode", "<none|min|max>", "modem sleep type"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int mode = -1;
    if (CLIGetOptionList(arg_get_str(ctx, 1), bwm_wifi_ps_opts, &mode)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    PacketResponseNG resp;
    int res = bwm_setting_txn(CMD_PM5_BWM_WIFI_PS, (mode < 0) ? BWM_WIFI_PS_ACTION_GET : BWM_WIFI_PS_ACTION_SET,
                              (mode < 0) ? 0 : (uint8_t)mode, mode >= 0, &resp, "WiFi sleep");
    if (res != PM3_SUCCESS) {
        return res;
    }
    uint8_t wifi_state = (resp.length >= 2) ? resp.data.asBytes[1] : BWM_WIFI_STATE_OFF;
    bwm_print_wifi_state(wifi_state, 0, false);
    PrintAndLogEx(SUCCESS, "WiFi sleep.......... " _YELLOW_("%s"), bwm_wifi_ps_name(resp.data.asBytes[0]));
    return PM3_SUCCESS;
}

static int CmdHelpBwmWifi(const char *Cmd);
static command_t BwmWifiCommandTable[] = {
    {"help",   CmdHelpBwmWifi,   AlwaysAvailable, "This help"},
    {"off",    CmdBwmWifiOff,    IfBwm, "Turn WiFi fully off, back to BLE only (persisted)"},
    {"on",     CmdBwmWifiOn,     IfBwm, "Join a network and start the TCP server for a tcp: connection"},
    {"sleep",  CmdBwmWifiSleep,  IfBwm, "Show/set the modem sleep type (none/min/max)"},
    {"status", CmdBwmWifiStatus, IfBwm, "Show WiFi state, IP and modem sleep type"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelpBwmWifi(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(BwmWifiCommandTable);
    return PM3_SUCCESS;
}

static int CmdBwmWifi(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(BwmWifiCommandTable, Cmd);
}

// ---------------------------------------------------------------------------
// pm5 bwm ble: the module's BLE settings (CMD_PM5_BWM_BLE)
// ---------------------------------------------------------------------------

static const char *ble_state_str(uint8_t state) {
    switch (state) {
        case 0:
            return "off";
        case 1:
            return "advertising, no client";
        case 2:
            return "client connected";
        default:
            return "unknown";
    }
}

// esp_power_level_t index <-> dBm: -24 dBm + 3 dB per step, index 15 = +20 dBm
static int ble_level_to_dbm(uint8_t level) {
    if (level == 15) return 20;
    return -24 + 3 * (int)level;
}

static int ble_dbm_to_level(int dbm) {
    if (dbm == 20) return 15;
    if (dbm < -24 || dbm > 18 || ((dbm + 24) % 3) != 0) return -1;
    return (dbm + 24) / 3;
}

static void ble_print_status(const bwm_ble_status_t *st) {

    PrintAndLogEx(INFO, "--- " _CYAN_("BWM BLE") " ---------------------------");

    if (st->enabled == 0xFF) {
        PrintAndLogEx(INFO, "BLE................. " _YELLOW_("%s") " ( BWM firmware w/o the on/off switch )", ble_state_str(st->state));
    } else if (st->enabled == 0) {
        PrintAndLogEx(INFO, "BLE................. " _YELLOW_("off") " ( USB/WiFi only )");
    } else if (st->state == 2) {
        PrintAndLogEx(INFO, "BLE................. " _GREEN_("on") ", " _GREEN_("%s"), ble_state_str(st->state));
    } else {
        PrintAndLogEx(INFO, "BLE................. " _GREEN_("on") ", %s", ble_state_str(st->state));
    }

    if (st->name[0]) {
        PrintAndLogEx(INFO, "Name................ " _YELLOW_("%s"), st->name);
    }

    if (st->addr[0] != 0xFF || st->addr[5] != 0xFF) {
        PrintAndLogEx(INFO, "Address............. %02X:%02X:%02X:%02X:%02X:%02X",
                      st->addr[0],
                      st->addr[1],
                      st->addr[2],
                      st->addr[3],
                      st->addr[4],
                      st->addr[5]
                     );
    }

    // 123456 is the factory passkey
    bool default_key = (memcmp(st->passkey, "123456", 6) == 0);
    if (st->bonding == 1) {
        if (default_key) {
            PrintAndLogEx(INFO, "Pairing............. " _GREEN_("required") ", passkey " _RED_("%.6s") " ( default )", st->passkey);
        } else {
            PrintAndLogEx(INFO, "Pairing............. " _GREEN_("required") ", passkey " _YELLOW_("%.6s"), st->passkey);
        }
    } else if (st->bonding == 0) {
        PrintAndLogEx(INFO, "Pairing............. " _RED_("not required") "%s", (st->enabled != 0) ? ", anyone in range can connect" : "");
    }

    if (st->bonded_count != 0xFF) {
        PrintAndLogEx(INFO, "Bonded devices...... " _YELLOW_("%u") "%s", st->bonded_count, (st->bonded_count == BWM_BLE_BONDED_MAX) ? " (or more)" : "");
        for (uint8_t i = 0; i < st->bonded_count; i++) {
            const uint8_t *a = st->bonded[i];
            PrintAndLogEx(INFO, "  [%u] %02X:%02X:%02X:%02X:%02X:%02X (%s)", i,
                          a[0], a[1], a[2], a[3], a[4], a[5], (a[6] == 0) ? "public" : "random");
        }
    }

    if (st->txp_adv != 0xFF && st->txp_conn != 0xFF) {
        PrintAndLogEx(INFO, "TX power............ advertising %d dBm, connection %d dBm", ble_level_to_dbm(st->txp_adv), ble_level_to_dbm(st->txp_conn));
    }

    if ((st->enabled != 0) && (st->bonding == 0)) {
        PrintAndLogEx(HINT, "Hint: To require pairing, use `" _YELLOW_("pm5 bwm ble pairing --on") "`");
    } else if ((st->bonding == 1) && default_key) {
        PrintAndLogEx(HINT, "Hint: To change the passkey, use `" _YELLOW_("pm5 bwm ble pairing -k <6 digits>") "`");
    }
}

// One CMD_PM5_BWM_BLE round trip. Prints the status on success unless quiet.
static int ble_action(uint8_t action, const uint8_t *arg, size_t alen, bool quiet) {
    uint8_t payload[1 + 8] = { action };
    if (alen > sizeof(payload) - 1) {
        return PM3_EINVARG;
    }

    if (alen) {
        memcpy(&payload[1], arg, alen);
    }

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_BLE, payload, 1 + alen);
    PacketResponseNG resp;
    // Up to a dozen module round trips behind one reply, plus a light-sleep wake.
    if (WaitForResponseTimeout(CMD_PM5_BWM_BLE, &resp, 8000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "firmware built without the BWM link");
        return resp.status;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "module refused or did not answer (%s)", (resp.status == PM3_ETIMEOUT) ? "timeout" : "error");
        return resp.status;
    }

    if (resp.length < sizeof(bwm_ble_status_t)) {
        PrintAndLogEx(FAILED, "short reply (%u bytes)", resp.length);
        return PM3_EFAILED;
    }

    if (quiet == false) {
        ble_print_status((const bwm_ble_status_t *)resp.data.asBytes);
    }
    return PM3_SUCCESS;
}

static int CmdBwmBleStatus(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ble status",
                  "Show the module's BLE settings: on/off, name, address, pairing and passkey,\n"
                  "bonded devices, TX power.",
                  "pm5 bwm ble status");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return ble_action(BWM_BLE_ACTION_STATUS, NULL, 0, false);
}

static int ble_set_enable(const char *Cmd, bool on) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, on ? "pm5 bwm ble on" : "pm5 bwm ble off",
                  "Switch the module's BLE radio on or off. Persisted on the module, applied at\n"
                  "once. Off means nothing can connect over BLE at all; the PM5 stays reachable\n"
                  "over USB (and WiFi if configured). Needs a BWM firmware with the BLE switch.\n"
                  _YELLOW_("Over BLE, `off` cuts your own connection."),
                  on ? "pm5 bwm ble on" : "pm5 bwm ble off");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    uint8_t v = on ? 1 : 0;
    return ble_action(BWM_BLE_ACTION_ENABLE, &v, 1, false);
}

static int CmdBwmBleOn(const char *Cmd) {
    return ble_set_enable(Cmd, true);
}

static int CmdBwmBleOff(const char *Cmd) {
    return ble_set_enable(Cmd, false);
}

static int CmdBwmBlePairing(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ble pairing",
                  "Require pairing before a BLE client can use the device. The module ships with\n"
                  "pairing " _RED_("off") ": anyone in range can connect and run commands. With it on, a\n"
                  "client must pair once with the 6-digit passkey (LE Secure Connections, MITM)\n"
                  "and the data characteristic only works over the encrypted link; paired\n"
                  "(bonded) devices reconnect without the key until you forget them.\n"
                  "Both settings persist on the module. A change of on/off restarts the BLE\n"
                  "stack, which " _YELLOW_("drops a connected client - reconnect (and pair) afterwards.") "\n"
                  "The factory passkey is 123456; set your own.",
                  "pm5 bwm ble pairing --on                --> require pairing\n"
                  "pm5 bwm ble pairing --on -k 482913      --> require pairing with this passkey\n"
                  "pm5 bwm ble pairing -k 482913           --> change the passkey only\n"
                  "pm5 bwm ble pairing --off               --> open access again");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "require pairing"),
        arg_lit0(NULL, "off", "don't require pairing"),
        arg_str0("k", "key", "<6 digits>", "passkey a client must enter"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool on = arg_get_lit(ctx, 1);
    bool off = arg_get_lit(ctx, 2);
    uint8_t key[8] = {0};
    int keylen = 0;
    int kres = CLIParamStrToBuf(arg_get_str(ctx, 3), key, sizeof(key), &keylen);
    CLIParserFree(ctx);

    if (on && off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") " or " _YELLOW_("--off") ", not both");
        return PM3_EINVARG;
    }

    if (kres) {
        PrintAndLogEx(WARNING, "the passkey must be exactly 6 digits");
        return PM3_EINVARG;
    }

    if (keylen) {
        bool ok = (keylen == 6);
        for (int i = 0; ok && i < 6; i++) {
            ok = isdigit(key[i]);
        }

        if (ok == false) {
            PrintAndLogEx(WARNING, "the passkey must be exactly 6 digits");
            return PM3_EINVARG;
        }
        int res = ble_action(BWM_BLE_ACTION_KEY, key, 6, (on || off));
        if (res != PM3_SUCCESS) {
            return res;
        }

        if (!on && !off) {
            PrintAndLogEx(SUCCESS, "Passkey set");
            return PM3_SUCCESS;
        }
    } else if (!on && !off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") ", " _YELLOW_("--off") " and/or " _YELLOW_("-k <6 digits>"));
        return PM3_EINVARG;
    }
    uint8_t v = on ? 1 : 0;
    int res = ble_action(BWM_BLE_ACTION_PAIRING, &v, 1, false);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "The BLE stack is restarting, a connected client is dropped");
    }
    return res;
}

static int CmdBwmBleForget(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ble forget",
                  "Remove bonded (paired) devices from the module, so they must pair again with\n"
                  "the passkey. Indexes are the ones `pm5 bwm ble status` lists.",
                  "pm5 bwm ble forget --all\n"
                  "pm5 bwm ble forget -i 0");
    void *argtable[] = {
        arg_param_begin,
        arg_int0("i", "idx", "<dec>", "index of the bonded device to remove"),
        arg_lit0(NULL, "all", "remove all bonded devices"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int idx = arg_get_int_def(ctx, 1, -1);
    bool all = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    if ((all && idx >= 0) || (!all && idx < 0)) {
        PrintAndLogEx(WARNING, "specify either " _YELLOW_("-i <idx>") " or " _YELLOW_("--all"));
        return PM3_EINVARG;
    }

    if (idx > 254) {
        PrintAndLogEx(WARNING, "index out of range");
        return PM3_EINVARG;
    }
    uint8_t v = all ? 0xFF : (uint8_t)idx;
    return ble_action(BWM_BLE_ACTION_FORGET, &v, 1, false);
}

static int CmdBwmBleTxPower(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ble txpower",
                  "Set the module's BLE transmit power for advertising and/or connections.\n"
                  "Steps of 3 dB from -24 to 18 dBm, plus 20. Lower saves a little battery and\n"
                  "shrinks the range at which the device can be found. Persisted on the module.",
                  "pm5 bwm ble txpower -a 0 -c 0        --> 0 dBm for both\n"
                  "pm5 bwm ble txpower -a -6            --> quieter advertising only");
    void *argtable[] = {
        arg_param_begin,
        arg_int0("a", "adv", "<dBm>", "advertising power"),
        arg_int0("c", "conn", "<dBm>", "connection power"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool has_adv = (arg_get_int_count(ctx, 1) > 0);
    bool has_conn = (arg_get_int_count(ctx, 2) > 0);
    int adv = arg_get_int_def(ctx, 1, 0);
    int conn = arg_get_int_def(ctx, 2, 0);
    CLIParserFree(ctx);
    if ((has_adv == false) && (has_conn == false)) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("-a <dBm>") " and/or " _YELLOW_("-c <dBm>"));
        return PM3_EINVARG;
    }
    int la = has_adv ? ble_dbm_to_level(adv) : 0;
    int lc = has_conn ? ble_dbm_to_level(conn) : 0;
    if (la < 0 || lc < 0) {
        PrintAndLogEx(WARNING, "valid values: -24, -21, ... 15, 18, 20 dBm");
        return PM3_EINVARG;
    }
    int res = PM3_SUCCESS;
    if (has_adv) {
        uint8_t v[2] = { 0, (uint8_t)la };
        res = ble_action(BWM_BLE_ACTION_TXPOWER, v, 2, has_conn);
    }

    if (res == PM3_SUCCESS && has_conn) {
        uint8_t v[2] = { 1, (uint8_t)lc };
        res = ble_action(BWM_BLE_ACTION_TXPOWER, v, 2, false);
    }
    return res;
}

static int CmdHelpBwmBle(const char *Cmd);
static command_t BwmBleCommandTable[] = {
    {"help",    CmdHelpBwmBle,     AlwaysAvailable, "This help"},
    {"forget",  CmdBwmBleForget,   IfBwm, "Remove bonded devices"},
    {"off",     CmdBwmBleOff,      IfBwm, "Switch BLE off (persisted) - nothing can connect"},
    {"on",      CmdBwmBleOn,       IfBwm, "Switch BLE on (persisted)"},
    {"pairing", CmdBwmBlePairing,  IfBwm, "Require pairing with a passkey, set the passkey"},
    {"status",  CmdBwmBleStatus,   IfBwm, "Show BLE settings: on/off, pairing, bonded devices, TX power"},
    {"txpower", CmdBwmBleTxPower,  IfBwm, "Set advertising / connection TX power"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelpBwmBle(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(BwmBleCommandTable);
    return PM3_SUCCESS;
}

static int CmdBwmBle(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(BwmBleCommandTable, Cmd);
}

// ---------------------------------------------------------------------------
// pm5 bwm ws: the module's WebSocket server (CMD_PM5_BWM_WS)
// ---------------------------------------------------------------------------

static const char *ws_state_str(uint8_t state) {
    switch (state) {
        case 0:
            return "stopped";
        case 1:
            return "listening, no client";
        case 2:
            return "client logging in";
        case 3:
            return "client logged in";
        default:
            return "unknown";
    }
}

static void ws_print_status(const bwm_ws_status_t *st) {

    PrintAndLogEx(INFO, "--- " _CYAN_("BWM WebSocket") " ---------------------");
    bwm_print_wifi_state(st->wifi_state, st->ip, true);

    if (st->state == BWM_WS_STATE_INACTIVE) {
        PrintAndLogEx(INFO, "WebSocket........... " _YELLOW_("off") " ( TCP server mode, or WiFi off )");
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("pm5 bwm ws on") "` once WiFi is set up with `" _YELLOW_("pm5 bwm wifi on") "`");
        return;
    }

    if (st->state == 3) {
        PrintAndLogEx(INFO, "WebSocket........... " _GREEN_("%s"), ws_state_str(st->state));
    } else {
        PrintAndLogEx(INFO, "WebSocket........... %s", ws_state_str(st->state));
    }

    if (st->ip) {
        PrintAndLogEx(INFO, "URL................. " _YELLOW_("ws://%u.%u.%u.%u:%u%s"),
                      st->ip & 0xFF, (st->ip >> 8) & 0xFF, (st->ip >> 16) & 0xFF, (st->ip >> 24) & 0xFF,
                      st->port, st->path);
    } else {
        PrintAndLogEx(INFO, "Port, path.......... %u, %s", st->port, st->path);
    }

    if (st->login) {
        PrintAndLogEx(INFO, "Login............... " _GREEN_("required") " ( HMAC-SHA256 )");
    } else {
        PrintAndLogEx(INFO, "Login............... " _RED_("off") ", anyone on the network can connect");
    }
    PrintAndLogEx(INFO, "Key................. %s", st->key_set ? _GREEN_("set") : _RED_("not set"));

    if (st->login && st->key_set == 0) {
        PrintAndLogEx(HINT, "Hint: The server stays stopped until a key is set: `" _YELLOW_("pm5 bwm ws key --gen") "`");
    } else if (st->state == 0 && st->ip == 0) {
        PrintAndLogEx(HINT, "Hint: The server starts once WiFi has an IP address");
    }
}

static int ws_action(uint8_t action, const uint8_t *arg, size_t alen) {
    uint8_t payload[1 + BWM_WS_KEY_MAX] = { action };
    if (alen > sizeof(payload) - 1) {
        return PM3_EINVARG;
    }
    if (alen) {
        memcpy(&payload[1], arg, alen);
    }

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_BWM_WS, payload, 1 + alen);
    PacketResponseNG resp;
    // A forward type switch re-initialises the module's WiFi side.
    // Device worst case is ~29 s: 15 s for the action, 14 s for the status reads
    if (WaitForResponseTimeout(CMD_PM5_BWM_WS, &resp, 35000) == false) {
        PrintAndLogEx(WARNING, "command timeout");
        return PM3_ETIMEOUT;
    }

    if (resp.status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "firmware built without the BWM link");
        return resp.status;
    }

    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "module refused or did not answer (%s)", (resp.status == PM3_ETIMEOUT) ? "timeout" : "error");
        return resp.status;
    }

    if (resp.length < sizeof(bwm_ws_status_t)) {
        PrintAndLogEx(FAILED, "short reply (%u bytes)", resp.length);
        return PM3_EFAILED;
    }

    ws_print_status((const bwm_ws_status_t *)resp.data.asBytes);
    return PM3_SUCCESS;
}

static int CmdBwmWsStatus(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws status",
                  "Show the module's WebSocket server: state, URL, login and key.",
                  "pm5 bwm ws status");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return ws_action(BWM_WS_ACTION_STATUS, NULL, 0);
}

static int CmdBwmWsOn(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws on",
                  "Serve the WiFi link as a WebSocket instead of a TCP socket, for browser and\n"
                  "app clients. Persisted on the module. Set up WiFi first with `pm5 bwm wifi`.\n"
                  "With login on (the default) the server only starts once a key is set.\n"
                  "`pm5 bwm wifi on` keeps it; after `pm5 bwm wifi off`, run `pm5 bwm ws on` again.",
                  "pm5 bwm ws on");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return ws_action(BWM_WS_ACTION_ON, NULL, 0);
}

static int CmdBwmWsOff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws off",
                  "Back to the TCP server for the WiFi link (`pm3 -p tcp:<ip>:<port>`).",
                  "pm5 bwm ws off");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return ws_action(BWM_WS_ACTION_OFF, NULL, 0);
}

static int CmdBwmWsConfig(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws config",
                  "Set the WebSocket server's port and path. Saved on the module; a running\n"
                  "server restarts, which drops a connected client.",
                  "pm5 bwm ws config --port 81\n"
                  "pm5 bwm ws config --path /pm5");
    void *argtable[] = {
        arg_param_begin,
        arg_int0(NULL, "port", "<dec>", "listen port, 1..32767 (default 81)"),
        arg_str0(NULL, "path", "<str>", "URI path, starts with / (default /pm5)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool has_port = (arg_get_int_count(ctx, 1) > 0);
    int port = arg_get_int_def(ctx, 1, 0);
    uint8_t path[BWM_WS_PATH_MAX + 1] = {0};
    int path_len = 0;
    int res = CLIParamStrToBuf(arg_get_str(ctx, 2), path, sizeof(path), &path_len);
    CLIParserFree(ctx);
    if (res) {
        PrintAndLogEx(FAILED, "path is longer than %u characters", BWM_WS_PATH_MAX);
        return PM3_EINVARG;
    }

    if (has_port == false && path_len == 0) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--port") " and/or " _YELLOW_("--path"));
        return PM3_EINVARG;
    }
    if (has_port && (port < 1 || port > 32767)) {
        PrintAndLogEx(FAILED, "port must be 1..32767");
        return PM3_EINVARG;
    }
    if (path_len && path[0] != '/') {
        PrintAndLogEx(FAILED, "path must start with /");
        return PM3_EINVARG;
    }

    res = PM3_SUCCESS;
    if (has_port) {
        uint8_t p[2] = { (uint8_t)(port & 0xFF), (uint8_t)(port >> 8) };
        res = ws_action(BWM_WS_ACTION_PORT, p, 2);
    }
    if (res == PM3_SUCCESS && path_len) {
        res = ws_action(BWM_WS_ACTION_PATH, path, path_len);
    }
    return res;
}

static int CmdBwmWsLogin(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws login",
                  "Require a client to log in with the key (HMAC-SHA256 challenge) before any\n"
                  "data moves. On by default. " _RED_("Off lets any web page in a browser on the same\n"
                  "network use the device.") " Applies to the next client.",
                  "pm5 bwm ws login --on\n"
                  "pm5 bwm ws login --off");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "on", "require login"),
        arg_lit0(NULL, "off", "don't require login"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    bool on = arg_get_lit(ctx, 1);
    bool off = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    if (on == off) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("--on") " or " _YELLOW_("--off"));
        return PM3_EINVARG;
    }
    uint8_t v = on ? 1 : 0;
    int res = ws_action(BWM_WS_ACTION_LOGIN, &v, 1);
    if (res != PM3_SUCCESS && on) {
        PrintAndLogEx(HINT, "Hint: Set a key first with `" _YELLOW_("pm5 bwm ws key --gen") "`");
    }
    return res;
}

static int CmdBwmWsKey(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 bwm ws key",
                  "Set the login key, 16..64 bytes. The module never returns it, so keep a copy:\n"
                  "clients need it to log in. --gen makes a random 32-byte key and prints it.",
                  "pm5 bwm ws key --gen\n"
                  "pm5 bwm ws key -k 00112233445566778899AABBCCDDEEFF");
    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key", "<hex>", "key, 16..64 bytes"),
        arg_lit0(NULL, "gen", "generate a random 32-byte key"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    uint8_t key[BWM_WS_KEY_MAX] = {0};
    int key_len = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), key, sizeof(key), &key_len);
    bool gen = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);
    if (res) {
        PrintAndLogEx(FAILED, "key must be hex, at most %u bytes", BWM_WS_KEY_MAX);
        return PM3_EINVARG;
    }

    if (gen == (key_len > 0)) {
        PrintAndLogEx(WARNING, "specify " _YELLOW_("-k") " or " _YELLOW_("--gen"));
        return PM3_EINVARG;
    }

    if (gen) {
        mbedtls_entropy_context entropy;
        mbedtls_ctr_drbg_context drbg;
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        key_len = 32;
        int r = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0);
        if (r == 0) {
            r = mbedtls_ctr_drbg_random(&drbg, key, key_len);
        }
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
        if (r != 0) {
            PrintAndLogEx(FAILED, "could not generate a key");
            return PM3_ESOFT;
        }
    } else if (key_len < BWM_WS_KEY_MIN) {
        PrintAndLogEx(FAILED, "key must be %u..%u bytes", BWM_WS_KEY_MIN, BWM_WS_KEY_MAX);
        return PM3_EINVARG;
    }

    res = ws_action(BWM_WS_ACTION_KEY, key, key_len);
    if (res == PM3_SUCCESS && gen) {
        // screen only, keep the key out of the session log
        uint8_t old_printAndLog = g_printAndLog;
        g_printAndLog &= PRINTANDLOG_PRINT;
        PrintAndLogEx(SUCCESS, "Key................. " _YELLOW_("%s"), sprint_hex_inrow(key, key_len));
        g_printAndLog = old_printAndLog;
        PrintAndLogEx(HINT, "Hint: Store it now, the module never returns it");
    }
    memset(key, 0, sizeof(key));
    return res;
}

static int CmdHelpBwmWs(const char *Cmd);
static command_t BwmWsCommandTable[] = {
    {"help",   CmdHelpBwmWs,   AlwaysAvailable, "This help"},
    {"config", CmdBwmWsConfig, IfBwm, "Set port and path"},
    {"key",    CmdBwmWsKey,    IfBwm, "Set or generate the login key"},
    {"login",  CmdBwmWsLogin,  IfBwm, "Require login with the key, or not"},
    {"off",    CmdBwmWsOff,    IfBwm, "Back to the TCP server"},
    {"on",     CmdBwmWsOn,     IfBwm, "Serve the WiFi link as a WebSocket (persisted)"},
    {"status", CmdBwmWsStatus, IfBwm, "Show the WebSocket server: state, URL, login"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelpBwmWs(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(BwmWsCommandTable);
    return PM3_SUCCESS;
}

static int CmdBwmWs(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(BwmWsCommandTable, Cmd);
}

static command_t BwmCommandTable[] = {
    {"help",     CmdHelpBwm,    AlwaysAvailable, "This help"},
    {"autooff",  CmdBwmAutoOff, IfBwm, "Show/set auto power-off (USB unplug, idle on battery)"},
    {"ble",      CmdBwmBle,     IfBwm, "{ BLE: on/off, pairing, bonded devices, TX power... }"},
    {"charge",   CmdBwmCharge,  IfBwm, "Enable/disable battery charging (one-shot)"},
    {"name",     CmdBwmName,    IfBwm, "Get/set the BWM BLE advertising name"},
    {"powersave", CmdBwmPowerSave, IfBwm, "Show/set the BWM power-save switch (DFS, light sleep, slow adv)"},
    {"setcap",   CmdBwmSetCap,  IfBwm, "Set fuel-gauge design capacity (run once after battery change)"},
    {"upgrade",  CmdBWMUpgrade, IfBwm, "Reflash BWM (ESP32) firmware over the BWM link, no header"},
    {"vchg",     CmdBwmVchg,    IfBwm, "Set charger charge-voltage target (default 4200 mV)"},
    {"wifi",     CmdBwmWifi,    IfBwm, "{ WiFi: on/off, status, modem sleep... }"},
    {"ws",       CmdBwmWs,      IfBwm, "{ WebSocket server for browser/app clients: on/off, login, key... }"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelpBwm(const char *Cmd) {
    (void)Cmd;
    CmdsHelp(BwmCommandTable);
    return PM3_SUCCESS;
}

int CmdBwm(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(BwmCommandTable, Cmd);
}
