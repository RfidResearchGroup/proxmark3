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
// High frequency commands
//-----------------------------------------------------------------------------
#include "cmdhf.h"

#include <ctype.h>          // tolower
#include "cmdparser.h"      // command_t
#include "cliparser.h"      // parse
#include "comms.h"          // clearCommandBuffer
#include "cmdmain.h"        // CommandReceived
#include "util.h"           // set_rgb, tune_rgb_update
#include "lfdemod.h"        // computeSignalProperties
#include "cmdhf14a.h"       // ISO14443-A
#include "cmdhf14b.h"       // ISO14443-B
#include "cmdhf15.h"        // ISO15693
#include "cmdhfaliro.h"     // ALIRO digital keys
#include "cmdhfcalypso.h"   // Calypso transport cards
#include "cmdhfcipurse.h"   // CIPURSE transport cards
#include "cmdhfcryptorf.h"  // CryptoRF
#include "cmdhfepa.h"       // German Identification Card
#include "cmdhfemrtd.h"     // eMRTD
#include "cmdhffelica.h"    // ISO18092 / FeliCa
#include "cmdhffido.h"      // FIDO authenticators
#include "cmdhffmcos.h"     // FMCOS CPU cards
#include "cmdhfsecc.h"      // iClass SE Config Card
#include "cmdhffudan.h"     // Fudan cards
#include "cmdhfgallagher.h" // Gallagher DESFire cards
#include "cmdhfgp.h"        // GlobalPlatform
#include "cmdhfgst.h"       // Google Smart Tap
#include "cmdhficlass.h"    // ICLASS
#include "cmdhfict.h"       // ICT MFC / DESfire cards
#include "cmdhfictel.h"     // NTT IC telephone card
#include "cmdhfjooki.h"     // MFU based Jooki
#include "cmdhfksx6924.h"   // KS X 6924
#include "cmdhflegic.h"     // LEGIC
#include "cmdhflto.h"       // LTO-CM
#include "cmdhfmf.h"        // CLASSIC
#include "cmdhfmfp.h"       // Mifare Plus
#include "cmdhfmfu.h"       // ULTRALIGHT/NTAG etc
#include "cmdhfmfdes.h"     // DESFIRE
#include "cmdhfntag424.h"   // NTAG 424 DNA
#include "cmdhfsaflok.h"    // Saflok
#include "cmdhfseos.h"      // SEOS
#include "cmdhfst25ta.h"    // ST25TA
#include "cmdhftesla.h"     // Tesla
#include "cmdhftexkom.h"    // Texkom
#include "cmdhfthinfilm.h"  // Thinfilm
#include "cmdhftopaz.h"     // TOPAZ
#include "cmdhfvas.h"       // Value added services
#include "cmdhfwaveshare.h" // Waveshare
#include "cmdhfgoodisplay.h" // Goodisplay
#include "cmdhfxerox.h"     // Xerox
#include "cmdtrace.h"       // trace list
#include "crc16.h"          // check_crc
#include "protocols.h"      // poll command codes
#include "iso15693tools.h"  // ISO15_REQ_INVENTORY
#include "commonutil.h"     // ARRAYLEN
#include "util_posix.h"     // msclock
#include "ui.h"
#include "proxgui.h"
#include "cmddata.h"
#include "graph.h"
#include "fpga.h"

static int CmdHelp(const char *Cmd);

static const char *gs_search_info_cmd = NULL;  // info command the last hf search ran, or NULL

const char *hf_search_last_info_cmd(void) {
    return gs_search_info_cmd;
}

int CmdHFSearch(const char *Cmd) {

    gs_search_info_cmd = NULL;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf search",
                  "Will try to find a HF read out of the unknown tag.\n"
                  "Continues to search for all different HF protocols.",
                  "hf search"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool verbose = arg_get_lit(ctx, 1);

    CLIParserFree(ctx);

    int res = PM3_ESOFT;

    // PM5 verbose: a single found tag gets its info command run
    bool pm5_info = (verbose && IfPm5());

    uint8_t success[COUNT_OF_PROTOCOLS] = {0};

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ThinFilm tag...");
    if (IfPm3NfcBarcode()) {
        if (infoThinFilm(false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Thinfilm tag") " found\n");
            success[THINFILM] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for Topaz tag...");
    if (IfPm3Iso14443a()) {
        if (readTopazUid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Topaz tag") " found\n");
            success[TOPAZ] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for LTO-CM tag...");
    if (IfPm3Iso14443a()) {
        if (reader_lto(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("LTO-CM tag") " found\n");
            success[LTO] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO14443-A tag...");
    if (IfPm3Iso14443a()) {
        int sel_state = infoHF14A(false, false, false, (pm5_info == false));
        if (sel_state > 0) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-A tag") " found\n");
            success[ISO_14443A] = true;
            res = PM3_SUCCESS;

            if (sel_state == 1)
                infoHF14A4Applications(verbose);

            // ISO14443-A timeslot, the NTT IC telephone card
            if (sel_state == 5 && info_ictel(false) == PM3_SUCCESS) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf ictel") "` commands\n");
            }
        }
    }

    /*
        // ICT
    if (IfPm3Iso14443a()) {
        int sel_state = infoHF14A(false, false, false);
        if (sel_state > 0) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-A tag") " found\n");
            success[ISO_14443A] = true;
            res = PM3_SUCCESS;

            if (sel_state == 1)
                infoHF14A4Applications(verbose);
        }
    }
    */

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for LEGIC tag...");
    if (IfPm3Legicrf()) {
        if (readLegicUid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("LEGIC Prime tag") " found\n");
            success[LEGIC] = true;
            res = PM3_SUCCESS;
        }
    }

    // texkom
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for TEXKOM tag...");
    if (read_texkom_uid(false, false) == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("TEXKOM tag") " found\n");
        success[PROTO_TEXKOM] = true;
        res = PM3_SUCCESS;
    }

    // xerox
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for Fuji/Xerox tag...");
    if (IfPm3Iso14443b()) {
        if (read_xerox_uid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Fuji/Xerox tag") " found\n");
            success[PROTO_XEROX] = true;
            res = PM3_SUCCESS;
        }
    }

    // 14b is the longest test
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO14443-B tag...");
    if (IfPm3Iso14443b()) {
        if (readHF14B(false, false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-B tag") " found\n");
            success[ISO_14443B] = true;
            res = PM3_SUCCESS;
        }
    }

    // OBS!  This triggers a swap to FPGA_BITSTREAM_HF_15, about 130 ms on a RDV4

    // ISO15693 keeps its field on for the iCLASS probe, saves a 250 ms tag power up
    bool hf15_field = false;

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO15693 tag...");
    if (IfPm3Iso15693()) {
        if (readHF15Uid(false, true, true)) {
            PrintAndLogEx(SUCCESS, "Valid " _GREEN_("ISO 15693 tag") " found\n");
            success[ISO_15693] = true;
            res = PM3_SUCCESS;
        }
        hf15_field = true;
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for iCLASS / PicoPass tag...");
    if (IfPm3Iclass()) {
        if (read_iclass_csn(false, false, false, (hf15_field == false)) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("iCLASS tag / PicoPass tag") " found\n");
            success[ICLASS] = true;
            res = PM3_SUCCESS;
        }
    } else if (hf15_field) {
        DropField();
    }

    // OBS!  This triggers a swap to FPGA_BITSTREAM_HF_FELICA, about 130 ms on a RDV4

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for FeliCa tag...");
    if (IfPm3Felica()) {
        if (read_felica_uid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 18092 / FeliCa tag") " found\n");
            success[FELICA] = true;
            res = PM3_SUCCESS;
        } else if (info_felica_seac(1) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Valid " _GREEN_("FeliCa SEAC tag") " found\n");
            success[FELICA] = true;
            res = PM3_SUCCESS;
        }
    }

    /*
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for CryptoRF tag...");
    if (IfPm3Iso14443b()) {
        if (readHFCryptoRF(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("CryptoRF tag") " found\n");
            success[CRYPTORF] = true;
            res = PM3_SUCCESS;
        }
    }
    */

    DropField();

    PROMPT_CLEARLINE;
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, _RED_("No known/supported 13.56 MHz tags found"));
        return res;
    }

    const char *info_cmd = NULL;
    if (pm5_info) {
        int found = 0;
        for (int i = 0; i < COUNT_OF_PROTOCOLS; i++) {
            found += success[i] ? 1 : 0;
        }

        if (found == 1) {
            int types = hf14a_last_info_types();
            if (success[ISO_14443A] && types == MTCLASSIC) {
                info_cmd = "hf mf info";
            } else if (success[ISO_14443A] && types == MTULTRALIGHT) {
                info_cmd = "hf mfu info";
            } else if (success[ISO_14443A] && types == MTDESFIRE) {
                info_cmd = "hf mfdes info";
            } else if (success[ISO_14443B]) {
                info_cmd = "hf 14b info";
            } else if (success[ISO_15693]) {
                info_cmd = "hf 15 info";
            } else if (success[ICLASS]) {
                info_cmd = "hf iclass info";
            }
        }
    }

    // 14A info hints held back for the info run
    if (pm5_info && success[ISO_14443A] && info_cmd == NULL) {
        int types = hf14a_last_info_types();
        if ((types & MTULTRALIGHT) == MTULTRALIGHT) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfu info") "`");
        }

        if ((types & MTDESFIRE) == MTDESFIRE) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfdes info") "`");
        }

        if ((types & MTCLASSIC) == MTCLASSIC) {
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf info`"));
        }
    }

    // no need to print 14A hints,  since it will print itself

    if (success[THINFILM]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf thinfilm") "` commands\n");
    }

    if (success[LTO]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf lto") "` commands\n");
    }

    if (success[LEGIC]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf legic") "` commands\n");
    }

    if (success[TOPAZ]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf topaz") "` commands\n");
    }

    if (success[PROTO_TEXKOM]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf texkom") "` commands\n");
    }

    if (success[PROTO_XEROX]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf xerox") "` commands\n");
    }

    if (success[ISO_14443B] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf 14b") "` commands\n");
    }

    if (success[ISO_15693] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf 15") "` commands\n");
    }

    if (success[ICLASS] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf iclass") "` commands\n");
    }

    if (success[FELICA]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf felica") "` commands\n");
    }

    if (success[PROTO_CRYPTORF]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf cryptorf") "` commands\n");
    }

    if (info_cmd) {
        PrintAndLogEx(INFO, "Running `" _YELLOW_("%s") "`...", info_cmd);
        CommandReceived(info_cmd);
        gs_search_info_cmd = info_cmd;
    }

    return res;
}

int CmdHFTune(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf tune",
                  "Continuously measure HF antenna tuning.\n"
                  "Press pm3 button or <Enter> to interrupt.",
                  "hf tune\n"
                  "hf tune --mix"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("n", "iter", "<dec>", "number of iterations (default: 0=infinite)"),
        arg_lit0(NULL, "bar", "bar style"),
        arg_lit0(NULL, "mix", "mixed style"),
        arg_lit0(NULL, "value", "values style"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "rgb", "(PM5) mirror the tuning level on the antenna RGB LED"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint32_t iter = arg_get_u32_def(ctx, 1, 0);
    bool is_bar = arg_get_lit(ctx, 2);
    bool is_mix = arg_get_lit(ctx, 3);
    bool is_value = arg_get_lit(ctx, 4);
    bool verbose = arg_get_lit(ctx, 5);
    bool use_rgb = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (use_rgb && (IfPm5() == false)) {
        PrintAndLogEx(WARNING, "`--rgb` is only supported on Proxmark5; ignoring");
        use_rgb = false;
    }

    if ((is_bar + is_mix + is_value) > 1) {
        PrintAndLogEx(ERR, "Select only one output style");
        return PM3_EINVARG;
    }

    barMode_t style = g_session.bar_mode;
    if (is_bar)
        style = STYLE_BAR;
    if (is_mix)
        style = STYLE_MIXED;
    if (is_value)
        style = STYLE_VALUE;

    PrintAndLogEx(INFO, "Measuring HF antenna");
    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to exit");
    PacketResponseNG resp;
    clearCommandBuffer();

    uint8_t mode[] = {1};
    SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
    if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF initialization, aborting");
        return PM3_ETIMEOUT;
    }

    // All three modes of this command answer under the same command id
    // and there is no sequence number
    if ((resp.status != PM3_SUCCESS) || (resp.length != 0)) {
        PrintAndLogEx(WARNING, "unexpected reply to HF initialization (status %d, %u bytes)",
                      resp.status,
                      (unsigned)resp.length
                     );
    }

    mode[0] = 2;

    uint32_t v_max = 0xFFFF;
    uint32_t v_min = 0xFFFF;
    uint64_t v_sum = 0;
    uint64_t v_count = 0;
    bool first = true;

    print_progress(0, v_max, style);

    // loop forever (till button pressed) if iter = 0 (default)
    for (uint32_t i = 0; iter == 0 || i < iter; i++) {
        if (kbd_enter_pressed()) {
            break;
        }

        // Anything still queued is a leftover
        clearCommandBuffer();

        SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
        if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF measure, aborting");
            break;
        }

        if ((resp.status == PM3_EOPABORTED) || (resp.length != sizeof(uint16_t) && resp.length != sizeof(uint32_t))) {
            PrintAndLogEx(NORMAL, "");
            break;
        }

        uint32_t volt;
        if (resp.length == sizeof(uint16_t)) {
            volt = resp.data.asDwords[0] & 0xFFFF;
        } else {
            volt = resp.data.asDwords[0]; // U32. It can exceed 65.535V.
        }

        if (first) {
            v_max = volt;
            v_min = volt;
            first = false;
        }
        v_max = (volt > v_max) ? volt : v_max;
        if (verbose) {
            v_min = (volt < v_min) ? volt : v_min;
            v_sum += volt;
            v_count++;
        }
        print_progress(volt, v_max, style);
        if (use_rgb) {
            tune_rgb_update(volt, v_max);
        }
    }
    if (use_rgb) {
        set_rgb(0, 0, 0); // turn the LED off on exit
    }
    mode[0] = 3;

    clearCommandBuffer();
    SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
    if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF shutdown, aborting");
        return PM3_ETIMEOUT;
    }
    PrintAndLogEx(NORMAL, _CLR_LINE_ "\r");

    if (verbose) {
        PrintAndLogEx(INFO, "Min....... %u mV", v_min);
        PrintAndLogEx(INFO, "Max....... %u mV", v_max);
        PrintAndLogEx(INFO, "Average... %.3lf mV", v_sum / (double)v_count);
    }

    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

typedef enum {
    HF_SNOOP_SKIP_NONE = 0x00,
    HF_SNOOP_SKIP_DROP = 0x01,
    HF_SNOOP_SKIP_MAX = 0x02,
    HF_SNOOP_SKIP_MIN = 0x03,
    HF_SNOOP_SKIP_AVG = 0x04
} HFSnoopSkipMode;

const CLIParserOption HFSnoopSkipModeOpts[] = {
    {HF_SNOOP_SKIP_NONE, "none"},
    {HF_SNOOP_SKIP_DROP, "drop"},
    {HF_SNOOP_SKIP_MIN,  "min"},
    {HF_SNOOP_SKIP_MAX,  "max"},
    {HF_SNOOP_SKIP_AVG,  "avg"},
    {0,    NULL},
};

// Collects pars of u8,
// uses 16bit transfers from FPGA for speed
// Takes all available bigbuff memory
// data sample to download?   Not sure what we can do with the data.
int CmdHFSniff(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf sniff",
                  "The high frequency sniffer will assign all available memory on device for sniffed data.\n"
                  "Use `data samples` to download from device and `data plot` to visualize it.\n"
                  "Press button to quit the sniffing.",
                  "hf sniff\n"
                  "hf sniff --sp 1000 --st 0   -> skip 1000 pairs, skip 0 triggers"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "sp",    "<dec>", "skip sample pairs"),
        arg_u64_0(NULL, "st",    "<dec>", "skip number of triggers"),
        arg_str0(NULL,  "smode", "[none|drop|min|max|avg]", "Skip mode. It switches on the function that applies to several samples before they saved to memory"),
        arg_int0(NULL,  "sratio",  "<dec, ms>", "Skip ratio. It applied the function above to (ratio * 2) samples. For ratio = 1 it 2 samples."),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    hf_sniff_t params;

    params.samplesToSkip = arg_get_u32_def(ctx, 1, 0);
    params.triggersToSkip = arg_get_u32_def(ctx, 2, 0);

    int smode = 0;
    if (CLIGetOptionList(arg_get_str(ctx, 3), HFSnoopSkipModeOpts, &smode)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    params.skipMode = smode;
    int sratio = arg_get_int_def(ctx, 4, (smode == HF_SNOOP_SKIP_NONE) ? 0 : 1);
    if (smode != HF_SNOOP_SKIP_NONE && (sratio < 1 || sratio > UINT8_MAX)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Skip ratio must be between 1 and 255");
        return PM3_EINVARG;
    }
    params.skipRatio = sratio;

    CLIParserFree(ctx);

    if (params.skipMode != HF_SNOOP_SKIP_NONE) {
        PrintAndLogEx(INFO, "Skip mode. Function: %s, each: %d sample",
                      CLIGetOptionListStr(HFSnoopSkipModeOpts, params.skipMode),
                      params.skipRatio * 2
                     );
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_SNIFF, (uint8_t *)&params, sizeof(params));

    for (;;) {

        if (kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(WARNING, "\naborted via keyboard!");
            break;
        }

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_SNIFF, &resp, 1000)) {

            if (resp.status == PM3_EOPABORTED) {
                PrintAndLogEx(INFO, "Button pressed, user aborted");
                break;
            }

            if (resp.status != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "HF sniff failed (status %d)", resp.status);
                return resp.status;
            }

            uint32_t len;
            if (resp.length == sizeof(uint16_t)) {
                len = resp.data.asDwords[0] & 0xFFFF;
            } else if (resp.length == sizeof(uint32_t)) {
                len = resp.data.asDwords[0];
            } else {
                PrintAndLogEx(WARNING, "Invalid HF sniff response length");
                return PM3_ESOFT;
            }

            if (len == 0 || len > g_pm3_capabilities.bigbuf_size) {
                PrintAndLogEx(WARNING, "Invalid HF sniff sample count");
                return PM3_ESOFT;
            }

            PrintAndLogEx(INFO, "HF sniff (%u samples)", len);

            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data hpf") "` to remove offset");
            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data plot") "` to view");
            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data save") "` to save");

            // download bigbuf_calloc:d.
            // it reserve memory from the higher end.
            // At the moment, sniff takes all free memory in bigbuff. If this changes,
            // we can't start from beginning idx 0 but from that hi-to-start-of-allocated.
            uint32_t start = g_pm3_capabilities.bigbuf_size - len;
            uint8_t *samples = calloc(len, sizeof(uint8_t));
            if (samples == NULL) {
                return PM3_EMALLOC;
            }

            if (GetFromDevice(BIG_BUF, samples, len, start, NULL, 0, NULL, 10000, true) == false) {
                PrintAndLogEx(WARNING, "failed to download samples to client");
                free(samples);
                return PM3_ETIMEOUT;
            }
            int res = getSamplesFromBufEx(samples, len, 8, false);
            free(samples);
            if (res != PM3_SUCCESS) {
                return res;
            }
            break;
        }
    }
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

int handle_hf_plot(bool show_plot) {

    uint8_t buf[FPGA_TRACE_SIZE] = {0};

    PacketResponseNG resp;
    if (GetFromDevice(FPGA_MEM, buf, FPGA_TRACE_SIZE, 0, NULL, 0, &resp, 4000, true) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }

    for (size_t i = 0; i < FPGA_TRACE_SIZE; i++) {
        g_GraphBuffer[i] = ((int)buf[i]) - 128;
    }

    g_GraphTraceLen = FPGA_TRACE_SIZE;

    if (show_plot) {
        ShowGraphWindow();
    }

    // remove signal offset
    CmdHpf("");

    setClockGrid(0, 0);
    g_DemodBufferLen = 0;
    RepaintGraphWindow();
    return PM3_SUCCESS;
}

typedef enum {
    HF_RID_REQA,
    HF_RID_WUPA,
    HF_RID_REQB,
    HF_RID_WUPB,
    HF_RID_INITIATE,
    HF_RID_INVENTORY15,
    HF_RID_ACTALL,
    HF_RID_FELICA_POLL,
    HF_RID_POLL_COUNT,
} hf_rid_poll_t;

static const char *const hf_rid_poll_names[HF_RID_POLL_COUNT] = {
    "REQA", "WUPA", "REQB", "WUPB", "SRx INITIATE", "INVENTORY", "ACTALL", "POLLING",
};

typedef struct {
    const char *name;
    uint16_t cmd;
    uint8_t payload_len;
} hf_rid_pass_t;

static const hf_rid_pass_t hf_rid_passes[] = {
    {"ISO14443-A",        CMD_HF_ISO14443A_SNIFF, 1},
    {"ISO14443-B",        CMD_HF_ISO14443B_SNIFF, 0},
    {"ISO15693 / iCLASS", CMD_HF_ISO15693_SNIFF,  0},
    {"FeliCa",            CMD_HF_FELICA_SNIFF,    4},
};

typedef struct {
    uint32_t polls[HF_RID_POLL_COUNT];
    uint32_t reader_frames;
    uint32_t tag_frames;
} hf_rid_stats_t;

static int hf_rid_classify(uint16_t cmd, const uint8_t *f, uint16_t len) {
    switch (cmd) {
        case CMD_HF_ISO14443A_SNIFF:
            if (len == 1 && f[0] == ISO14443A_CMD_REQA) return HF_RID_REQA;
            if (len == 1 && f[0] == ISO14443A_CMD_WUPA) return HF_RID_WUPA;
            break;
        case CMD_HF_ISO14443B_SNIFF:
            if (len == 5 && f[0] == ISO14443B_REQB && check_crc(CRC_14443_B, f, len)) {
                return (f[2] & 0x08) ? HF_RID_WUPB : HF_RID_REQB;
            }
            if (len == 4 && f[0] == ISO14443B_INITIATE && f[1] == 0x00 && check_crc(CRC_14443_B, f, len)) {
                return HF_RID_INITIATE;
            }
            break;
        case CMD_HF_ISO15693_SNIFF:
            if (len == 1 && f[0] == ICLASS_CMD_ACTALL) return HF_RID_ACTALL;
            if (len >= 5 && (f[0] & ISO15_REQ_INVENTORY) && f[1] == ISO15693_INVENTORY && check_crc(CRC_15693, f, len)) {
                return HF_RID_INVENTORY15;
            }
            break;
        case CMD_HF_FELICA_SNIFF:
            if (len >= 10 && f[0] == 0xB2 && f[1] == 0x4D && f[3] == FELICA_POLLING_REQ && check_crc(CRC_FELICA, f + 2, len - 2)) {
                return HF_RID_FELICA_POLL;
            }
            break;
        default:
            break;
    }
    return -1;
}

static int hf_rid_run_pass(const hf_rid_pass_t *p, uint32_t window_ms, hf_rid_stats_t *st) {

    uint8_t payload[4] = {0};
    PacketResponseNG resp;

    clearCommandBuffer();
    SendCommandNG(p->cmd, payload, p->payload_len);

    bool done = false;
    bool aborted = false;
    uint64_t t0 = msclock();
    while (msclock() - t0 < window_ms) {
        if (kbd_enter_pressed()) {
            aborted = true;
            break;
        }
        if (WaitForResponseTimeout(p->cmd, &resp, 100)) {
            done = true;
            break;
        }
    }

    if (done == false) {
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        if (WaitForResponseTimeout(p->cmd, &resp, 2500) == false) {
            PrintAndLogEx(WARNING, "%s sniff did not stop", p->name);
            return PM3_ETIMEOUT;
        }
    } else if (resp.status == PM3_EOPABORTED) {
        aborted = true;
    } else if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "%s sniff failed (%d)", p->name, resp.status);
        return resp.status;
    }

    if (aborted) {
        return PM3_EOPABORTED;
    }

    uint8_t *trace = NULL;
    uint32_t trace_len = 0;
    int res = download_trace_ex(&trace, &trace_len);
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint32_t pos = 0;
    while (pos + TRACELOG_HDR_LEN <= trace_len) {
        const tracelog_hdr_t *hdr = (const tracelog_hdr_t *)(trace + pos);
        uint32_t next = pos + TRACELOG_HDR_LEN + hdr->data_len + TRACELOG_PARITY_LEN(hdr);
        if (next > trace_len) {
            break;
        }

        if (hdr->data_len > 0) {
            if (hdr->isResponse) {
                st->tag_frames++;
            } else {
                st->reader_frames++;
                int poll = hf_rid_classify(p->cmd, hdr->frame, hdr->data_len);
                if (poll >= 0) {
                    st->polls[poll]++;
                }
            }
        }
        pos = next;
    }

    free(trace);
    return PM3_SUCCESS;
}

static int CmdHFReaderId(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf readerid",
                  "Identify which HF protocols a reader polls for.\n"
                  "Listens passively to ISO14443-A, ISO14443-B, ISO15693 / iCLASS and FeliCa in turn\n"
                  "and reports the poll commands it recognizes.\n"
                  "Place the Proxmark3 antenna on the reader, with no card in the field.",
                  "hf readerid\n"
                  "hf readerid -t 5000    -> listen 5 s per protocol"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("t", "time", "<ms>", "listen time per protocol (default 2000)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint32_t window_ms = arg_get_u32_def(ctx, 1, 2000);
    CLIParserFree(ctx);

    if (window_ms < 100) {
        PrintAndLogEx(WARNING, "Listen time must be at least 100 ms");
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Listening %u ms per protocol. Press " _GREEN_("<Enter>") " to abort", window_ms);
    PrintAndLogEx(NORMAL, "");

    bool found = false;
    for (size_t i = 0; i < ARRAYLEN(hf_rid_passes); i++) {
        const hf_rid_pass_t *p = &hf_rid_passes[i];
        hf_rid_stats_t st = {0};

        int res = hf_rid_run_pass(p, window_ms, &st);
        if (res == PM3_EOPABORTED) {
            PrintAndLogEx(WARNING, "\naborted by user");
            return res;
        }
        if (res != PM3_SUCCESS) {
            return res;
        }

        char polls[128] = {0};
        size_t off = 0;
        for (int j = 0; j < HF_RID_POLL_COUNT; j++) {
            if (st.polls[j] && off < sizeof(polls)) {
                off += snprintf(polls + off, sizeof(polls) - off, "%s%s x%u", off ? ", " : "", hf_rid_poll_names[j], st.polls[j]);
            }
        }

        if (off) {
            found = true;
            PrintAndLogEx(SUCCESS, "%-18s " _GREEN_("%s") "  ( %u reader / %u tag frames )", p->name, polls, st.reader_frames, st.tag_frames);
        } else if (st.reader_frames) {
            PrintAndLogEx(INFO, "%-18s no poll command recognized  ( %u reader / %u tag frames )", p->name, st.reader_frames, st.tag_frames);
        } else {
            PrintAndLogEx(INFO, "%-18s " _YELLOW_("no reader frames"), p->name);
        }
    }

    PrintAndLogEx(NORMAL, "");
    if (found == false) {
        PrintAndLogEx(HINT, "Hint: No polling detected. Check the reader field with `" _YELLOW_("hf tune") "` or listen longer with `" _YELLOW_("-t") "`");
    }
    return PM3_SUCCESS;
}

int CmdHFPlot(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf plot",
                  "Plots HF signal after RF signal path and A/D conversion.",
                  "This can be used after any hf command and will show the last few milliseconds of the HF signal.\n"
                  "Note: If the last hf command terminated because of a timeout you will most probably see nothing.\n");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    return handle_hf_plot(true);
}

static int CmdHFList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf", "raw");
}

static command_t CommandTable[] = {

    {"--------",    CmdHelp,          AlwaysAvailable, "----------------------- " _CYAN_("High Frequency") " -----------------------"},
    {"14a",         CmdHF14A,         AlwaysAvailable, "{ ISO14443A RFIDs...                  }"},
    {"14b",         CmdHF14B,         AlwaysAvailable, "{ ISO14443B RFIDs...                  }"},
    {"15",          CmdHF15,          AlwaysAvailable, "{ ISO15693 RFIDs...                   }"},
    {"aliro",       CmdHFAliro,       AlwaysAvailable, "{ ALIRO digital access credentials... }"},
    {"calypso",     CmdHFCalypso,     AlwaysAvailable, "{ Calypso transport cards...          }"},
//    {"cryptorf",    CmdHFCryptoRF,    AlwaysAvailable, "{ CryptoRF RFIDs...                   }"},
    {"cipurse",     CmdHFCipurse,     AlwaysAvailable, "{ Cipurse transport Cards...          }"},
    {"epa",         CmdHFEPA,         AlwaysAvailable, "{ German Identification Card...       }"},
    {"emrtd",       CmdHFeMRTD,       AlwaysAvailable, "{ Machine Readable Travel Document... }"},
    {"felica",      CmdHFFelica,      AlwaysAvailable, "{ ISO18092 / FeliCa RFIDs...          }"},
    {"fido",        CmdHFFido,        AlwaysAvailable, "{ FIDO and FIDO2 authenticators...    }"},
    {"fmcos",       CmdHFFmcos,       AlwaysAvailable, "{ FMCOS CPU cards...                  }"},
    {"fudan",       CmdHFFudan,       AlwaysAvailable, "{ Fudan RFIDs...                      }"},
    {"gallagher",   CmdHFGallagher,   AlwaysAvailable, "{ Gallagher DESFire RFIDs...          }"},
    {"goodisplay",  CmdHFGoodisplay,  AlwaysAvailable, "{ Goodisplay NFC ePaper...            }"},
    {"gp",          CmdHFGP,          AlwaysAvailable, "{ GlobalPlatform secure elements...   }"},
    {"gst",         CmdHFGST,         AlwaysAvailable, "{ Google Smart Tap passes...          }"},
    {"secc",        CmdHFHIDConfig,   AlwaysAvailable, "{ iClass SE Config Card Emulator...   }"},
    {"iclass",      CmdHFiClass,      AlwaysAvailable, "{ ICLASS RFIDs...                     }"},
    {"ict",         CmdHFICT,         AlwaysAvailable, "{ ICT MFC/DESfire RFIDs...            }"},
    {"ictel",       CmdHFIctel,       AlwaysAvailable, "{ NTT IC telephone cards...           }"},
    {"jooki",       CmdHF_Jooki,      AlwaysAvailable, "{ Jooki RFIDs...                      }"},
    {"ksx6924",     CmdHFKSX6924,     AlwaysAvailable, "{ KS X 6924 (T-Money, Snapper+) RFIDs }"},
    {"legic",       CmdHFLegic,       AlwaysAvailable, "{ LEGIC RFIDs...                      }"},
    {"lto",         CmdHFLTO,         AlwaysAvailable, "{ LTO Cartridge Memory RFIDs...       }"},
    {"mf",          CmdHFMF,          AlwaysAvailable, "{ MIFARE RFIDs...                     }"},
    {"mfp",         CmdHFMFP,         AlwaysAvailable, "{ MIFARE Plus RFIDs...                }"},
    {"mfu",         CmdHFMFUltra,     AlwaysAvailable, "{ MIFARE Ultralight RFIDs...          }"},
    {"mfdes",       CmdHFMFDes,       AlwaysAvailable, "{ MIFARE Desfire RFIDs...             }"},
    {"ntag424",     CmdHF_ntag424,    AlwaysAvailable, "{ NXP NTAG 4242 DNA RFIDs...          }"},
    {"saflok",      CmdHFSaflok,      AlwaysAvailable, "{ Saflok MFC RFIDs...                 }"},
    {"seos",        CmdHFSeos,        AlwaysAvailable, "{ SEOS RFIDs...                       }"},
    {"st25ta",      CmdHFST25TA,      AlwaysAvailable, "{ ST25TA RFIDs...                     }"},
    {"tesla",       CmdHFTESLA,       AlwaysAvailable, "{ TESLA Cards...                      }"},
    {"texkom",      CmdHFTexkom,      AlwaysAvailable, "{ Texkom RFIDs...                     }"},
    {"thinfilm",    CmdHFThinfilm,    AlwaysAvailable, "{ Thinfilm RFIDs...                   }"},
    {"topaz",       CmdHFTopaz,       AlwaysAvailable, "{ TOPAZ (NFC Type 1) RFIDs...         }"},
    {"vas",         CmdHFVAS,         AlwaysAvailable, "{ Apple Value Added Service...        }"},
    {"waveshare",   CmdHFWaveshare,   AlwaysAvailable, "{ Waveshare NFC ePaper...             }"},
    {"xerox",       CmdHFXerox,       AlwaysAvailable, "{ Fuji/Xerox cartridge RFIDs...       }"},
    {"-----------", CmdHelp,          AlwaysAvailable, "--------------------- " _CYAN_("General") " ---------------------"},
    {"help",        CmdHelp,          AlwaysAvailable, "This help"},
    {"list",        CmdHFList,        AlwaysAvailable, "List protocol data in trace buffer"},
    {"plot",        CmdHFPlot,        IfPm3Hfplot,     "Plot signal"},
    {"readerid",    CmdHFReaderId,    IfPm3Present,    "Identify the protocols a reader polls for"},
    {"tune",        CmdHFTune,        IfPm3Present,    "Continuously measure HF antenna tuning"},
    {"search",      CmdHFSearch,      AlwaysAvailable, "Search for known HF tags"},
    {"sniff",       CmdHFSniff,       IfPm3Hfsniff,    "Generic HF Sniff"},
    {NULL, NULL, NULL, NULL}
};

int CmdHF(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}
