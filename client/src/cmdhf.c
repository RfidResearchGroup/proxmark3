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
#include <math.h>           // fabs, round
#include <stdlib.h>         // qsort, abs, rand
#include <time.h>           // time
#include "cmdparser.h"      // command_t
#include "cliparser.h"      // parse
#include "comms.h"          // clearCommandBuffer
#include "cmdmain.h"        // CommandReceived
#include "util.h"           // set_rgb, tune_rgb_update
#include "util_posix.h"     // msleep
#include "lfdemod.h"        // computeSignalProperties
#include "cmdhf14a.h"       // ISO14443-A
#include "cmdhf14b.h"       // ISO14443-B
#include "cmdhf15.h"        // ISO15693
#include "cmdhfaliro.h"     // ALIRO digital keys
#include "cmdhfcalypso.h"   // Calypso transport cards
#include "cmdhfcepas.h"     // CEPAS e-purse cards
#include "cmdhfcipurse.h"   // CIPURSE transport cards
#include "cmdhfcryptorf.h"  // CryptoRF
#include "cmdhfeasycard.h"  // EasyCard
#include "cmdhfepa.h"       // German Identification Card
#include "cmdhfemrtd.h"     // eMRTD
#include "cmdhffelica.h"    // ISO18092 / FeliCa
#include "cmdhffido.h"      // FIDO authenticators
#include "cmdhffmcos.h"     // FMCOS CPU cards
#include "cmdhfsecc.h"      // iClass SE Config Card
#include "cmdhffudan.h"     // Fudan cards
#include "cmdhfgallagher.h" // Gallagher DESFire cards
#include "cmdhfgeldkarte.h" // GeldKarte / girogo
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
#include "cmdhfprotectimus.h"  // Protectimus SLIM NFC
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
    bool is_ictel = false;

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
        int sel_state = infoHF14A(false, false, false, (pm5_info == false), false);
        if (sel_state > 0) {
            PrintAndLogEx(SUCCESS, "Valid " _GREEN_("ISO 14443-A tag") " found\n");
            success[ISO_14443A] = true;
            res = PM3_SUCCESS;

            // the AID search knows better than the ATQA / SAK guess
            if (sel_state == 1 && infoHF14A4Applications(verbose) == 0) {
                hf14a_print_held_hints();
            }

            // ISO14443-A timeslot, the NTT IC telephone card
            if (sel_state == 5) {
                if (pm5_info) {
                    is_ictel = detect_ictel();
                } else if (info_ictel(false) == PM3_SUCCESS) {
                    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf ictel") "` commands\n");
                }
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
            } else if (success[ISO_14443A] && types == MTPIV) {
                info_cmd = "piv info";
            } else if (is_ictel) {
                info_cmd = "hf ictel info";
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

        if (is_ictel) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf ictel info") "`");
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
        arg_u64_0("n", "iter", "<dec>", "number of iterations ( default: 0=infinite )"),
        arg_lit0(NULL, "bar", "bar style"),
        arg_lit0(NULL, "mix", "mixed style"),
        arg_lit0(NULL, "value", "values style"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "rgb", "( PM5 ) mirror the tuning level on the antenna RGB LED"),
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
        PrintAndLogEx(WARNING, "unexpected reply to HF initialization ( status %d, %u bytes )",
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

// Run one `hf sniff` and download the samples. Caller frees *samples.
static int hf_sniff_capture(const hf_sniff_t *params, uint8_t **samples, uint32_t *len) {
    *samples = NULL;
    *len = 0;

    clearCommandBuffer();
    SendCommandNG(CMD_HF_SNIFF, (uint8_t *)params, sizeof(*params));

    for (;;) {

        if (kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(WARNING, "\naborted via keyboard!");
            return PM3_EOPABORTED;
        }

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_SNIFF, &resp, 1000) == false) {
            continue;
        }

        if (resp.status == PM3_EOPABORTED) {
            PrintAndLogEx(INFO, "Button pressed, user aborted");
            return PM3_EOPABORTED;
        }

        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "HF sniff failed ( status %d )", resp.status);
            return resp.status;
        }

        uint32_t n;
        if (resp.length == sizeof(uint16_t)) {
            n = resp.data.asDwords[0] & 0xFFFF;
        } else if (resp.length == sizeof(uint32_t)) {
            n = resp.data.asDwords[0];
        } else {
            PrintAndLogEx(WARNING, "Invalid HF sniff response length");
            return PM3_ESOFT;
        }

        if (n == 0 || n > g_pm3_capabilities.bigbuf_size) {
            PrintAndLogEx(WARNING, "Invalid HF sniff sample count");
            return PM3_ESOFT;
        }

        PrintAndLogEx(INFO, "HF sniff ( %u samples )", n);

        // download bigbuf_calloc:d.
        // it reserve memory from the higher end.
        // At the moment, sniff takes all free memory in bigbuff. If this changes,
        // we can't start from beginning idx 0 but from that hi-to-start-of-allocated.
        uint32_t start = g_pm3_capabilities.bigbuf_size - n;
        uint8_t *buf = calloc(n, sizeof(uint8_t));
        if (buf == NULL) {
            return PM3_EMALLOC;
        }

        if (GetFromDevice(BIG_BUF, buf, n, start, NULL, 0, NULL, 10000, true) == false) {
            PrintAndLogEx(WARNING, "failed to download samples to client");
            free(buf);
            return PM3_ETIMEOUT;
        }

        *samples = buf;
        *len = n;
        return PM3_SUCCESS;
    }
}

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
        arg_int0(NULL,  "sratio",  "<dec, ms>", "Skip ratio. It applied the function above to ( ratio * 2 ) samples. For ratio = 1 it 2 samples."),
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

    uint8_t *samples = NULL;
    uint32_t len = 0;
    int res = hf_sniff_capture(&params, &samples, &len);
    if (res == PM3_EOPABORTED) {
        PrintAndLogEx(INFO, "Done!");
        return PM3_SUCCESS;
    }
    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data hpf") "` to remove offset");
    PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data plot") "` to view");
    PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data save") "` to save");

    res = getSamplesFromBufEx(samples, len, 8, false);
    free(samples);
    if (res != PM3_SUCCESS) {
        return res;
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

// hf readerid: find reader frames in a raw `hf sniff` capture.
// The sniff path shows each field step as a spike away from the idle level,
// one sign for a field drop and the other for a field rise.
#define RID_ETU_US          (128.0 / 13.56)  // 9.44 us
#define RID_SAMPLE_US       (8.0 / 13.56)    // hf sniff samples at fc/8
#define RID_SPIKE           12               // deviation from idle that counts as a step. FeliCa steps measured 18-53, noise +-1
#define RID_REARM           6                // back near idle, ready for the next step
#define RID_FRAME_GAP_US    300.0
#define RID_MIN_EDGES       4
#define RID_SHORT_MS        100.0            // captures below this rarely span a full poll cycle
#define RID_MAX_WAIT_MS     250              // random wait between short captures
#define RID_LATE_US         15000            // FeliCa polls start about 20 ms after field on
#define RID_MAX_LOST        3                // lost downloads before the run gives up

enum { RID_14A, RID_14B, RID_15, RID_FELICA, RID_COUNT };
static const char *const rid_labels[RID_COUNT] = {"ISO14443-A...", "ISO14443-B...", "ISO15693.....", "FeliCa......."};

typedef struct {
    double t;    // etu
    int8_t sign;
} rid_edge_t;

static int rid_cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static size_t rid_find_edges(const uint8_t *x, uint32_t len, rid_edge_t *edges) {
    uint32_t hist[256] = {0};
    for (uint32_t i = 0; i < len; i++) {
        hist[x[i]]++;
    }
    int idle = 0;
    for (uint32_t acc = 0; idle < 255; idle++) {
        acc += hist[idle];
        if (acc > len / 2) {
            break;
        }
    }

    size_t n = 0;
    bool armed = true;
    for (uint32_t i = 0; i < len; i++) {
        int v = (int)x[i] - idle;
        int8_t sign = (v > 0) ? 1 : -1;
        if (abs(v) > RID_SPIKE && (armed || sign != edges[n - 1].sign)) {
            edges[n].t = i * RID_SAMPLE_US / RID_ETU_US;
            edges[n].sign = sign;
            n++;
            armed = false;
        } else if (abs(v) < RID_REARM) {
            armed = true;
        }
    }
    return n;
}

// pol: sign of a field drop
static int rid_classify_frame(const rid_edge_t *e, size_t n, int pol, double *buf) {

    size_t fast = 0;
    for (size_t i = 1; i < n; i++) {
        if (fabs(e[i].t - e[i - 1].t - 0.25) <= 0.08) {
            fast++;
        }
    }
    if (fast >= 16) {
        return RID_FELICA;
    }

    // lows: field drop to field rise. 14B SOF is 10-11 etu low, then 2-3 etu high
    size_t nlow = 0;
    double min_high = 1e9;
    for (size_t i = 0; i + 1 < n; i++) {
        double w = e[i + 1].t - e[i].t;
        if (e[i].sign == pol && e[i + 1].sign != pol) {
            if (w >= 9.5 && w <= 11.5 && i + 2 < n && e[i + 2].sign == pol) {
                double h = e[i + 2].t - e[i + 1].t;
                if (h >= 1.5 && h <= 3.5) {
                    return RID_14B;
                }
            }
            buf[nlow++] = w;
        } else if (e[i].sign != pol && e[i + 1].sign == pol) {
            min_high = MIN(min_high, w);
        }
    }
    if (nlow < 3) {
        return -1;
    }
    qsort(buf, nlow, sizeof(double), rid_cmp_double);
    double median = buf[nlow / 2];

    if (median >= 0.15 && median <= 0.5) {
        // Modified Miller: pauses start on a half-etu grid
        size_t on_grid = 0, total = 0;
        double last = -1;
        for (size_t i = 0; i < n; i++) {
            if (e[i].sign != pol) {
                continue;
            }
            if (last >= 0) {
                double g = (e[i].t - last) * 2;
                if (fabs(g - round(g)) < 0.15) {
                    on_grid++;
                }
                total++;
            }
            last = e[i].t;
        }
        if (total && on_grid * 5 > total * 4) {
            return RID_14A;
        }
    }

    // every pause is 1 etu. 14B read with the wrong polarity has mixed widths
    if (buf[0] >= 0.8 && buf[nlow - 1] <= 1.2 && min_high >= 0.8) {
        return RID_15;
    }
    return -1;
}

static void rid_classify(const rid_edge_t *e, size_t n, uint32_t counts[RID_COUNT], bool verbose) {
    double *buf = calloc(n + 1, sizeof(double));
    if (buf == NULL) {
        return;
    }

    uint32_t c[2][RID_COUNT] = {{0}};
    for (int p = 0; p < 2; p++) {
        int pol = p ? -1 : 1;
        size_t start = 0;
        for (size_t i = 1; i <= n; i++) {
            if (i < n && (e[i].t - e[i - 1].t) * RID_ETU_US <= RID_FRAME_GAP_US) {
                continue;
            }
            if (i - start >= RID_MIN_EDGES) {
                int r = rid_classify_frame(&e[start], i - start, pol, buf);
                if (r >= 0) {
                    c[p][r]++;
                }
            }
            start = i;
        }
    }

    // the polarity that explains more frames wins
    uint32_t sum[2] = {0};
    for (int r = 0; r < RID_COUNT; r++) {
        sum[0] += c[0][r];
        sum[1] += c[1][r];
    }
    int p = (sum[1] > sum[0]) ? 1 : 0;
    for (int r = 0; r < RID_COUNT; r++) {
        counts[r] += c[p][r];
        if (verbose && c[p][r]) {
            PrintAndLogEx(INFO, "  %s %u frame%s", rid_labels[r], c[p][r], (c[p][r] == 1) ? "" : "s");
        }
    }
    free(buf);
}

static int CmdHFReaderId(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf readerid",
                  "Identify which HF protocols a reader polls for.\n"
                  "Takes raw `hf sniff` captures and classifies the reader frames\n"
                  "by their modulation timing: ISO14443-A, ISO14443-B, ISO15693 and FeliCa.\n"
                  "ISO14443-A is only recognized at 106 kbit/s. iCLASS readers show up as ISO15693.\n"
                  "Devices with little sample memory, such as RDV4, only see about 20 ms per capture.\n"
                  "They take more captures, with a random wait in between.\n"
                  "Place the antenna on the reader, with no card in the field.",
                  "hf readerid\n"
                  "hf readerid -n 60    -> take 60 captures"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("n", NULL, "<dec>", "number of captures ( default 3, or 30 with little sample memory )"),
        arg_lit0("v", "verbose", "show results per capture"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool is_short = (g_pm3_capabilities.bigbuf_size * RID_SAMPLE_US / 1000) < RID_SHORT_MS;
    uint32_t captures = arg_get_u32_def(ctx, 1, is_short ? 30 : 3);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (captures == 0 || captures > 100) {
        PrintAndLogEx(WARNING, "Number of captures must be between 1 and 100");
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Waiting for a reader field. Press " _GREEN_("<Enter>") " to abort");

    hf_sniff_t params = {0};
    uint32_t counts[RID_COUNT] = {0};
    uint32_t done = 0;
    uint32_t lost = 0;
    uint64_t total = 0;

    if (is_short) {
        srand(time(NULL));
    }

    while (done < captures) {
        // avoid running in step with the poll cycle of the reader
        if (is_short && done) {
            msleep(rand() % RID_MAX_WAIT_MS);
        }
        // every third short capture starts late. The device skips sample pairs
        params.samplesToSkip = (is_short && done % 3 == 2) ? (uint32_t)(RID_LATE_US / (2 * RID_SAMPLE_US)) : 0;

        uint8_t *samples = NULL;
        uint32_t len = 0;
        int res = hf_sniff_capture(&params, &samples, &len);
        if (res == PM3_EOPABORTED) {
            break;
        }

        // a failed download costs one capture, not the run
        if (res == PM3_ETIMEOUT) {
            if (++lost < RID_MAX_LOST) {
                continue;
            }
            PrintAndLogEx(WARNING, "%u downloads failed, stopping", lost);
            break;
        }

        if (res != PM3_SUCCESS) {
            return res;
        }
        total += len;

        rid_edge_t *edges = calloc(len, sizeof(rid_edge_t));
        if (edges == NULL) {
            free(samples);
            return PM3_EMALLOC;
        }
        size_t n = rid_find_edges(samples, len, edges);
        free(samples);

        if (verbose) {
            PrintAndLogEx(INFO, "Capture %u: %zu edges", done + 1, n);
        }
        rid_classify(edges, n, counts, verbose);
        free(edges);
        done++;
    }

    if (done == 0) {
        return (lost >= RID_MAX_LOST) ? PM3_ETIMEOUT : PM3_EOPABORTED;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "Captures..... %u of %u ( %.0f ms )", done, captures, total * RID_SAMPLE_US / 1000);
    bool found = false;
    for (int r = 0; r < RID_COUNT; r++) {
        if (counts[r]) {
            PrintAndLogEx(SUCCESS, "%s " _GREEN_("yes") " ( %u frame%s )", rid_labels[r], counts[r], (counts[r] == 1) ? "" : "s");
            found = true;
        }
    }
    if (found == false) {
        PrintAndLogEx(WARNING, "No reader frames recognized");
        PrintAndLogEx(HINT, "Hint: Try more captures with `" _YELLOW_("hf readerid -n 100") "`");
    }
    if (is_short) {
        PrintAndLogEx(WARNING, "Short captures, the reader may poll for more protocols than shown");
    }
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static command_t CommandTable[] = {

    {"--------",    CmdHelp,          AlwaysAvailable, "----------------------- " _CYAN_("High Frequency") " -----------------------"},
    {"14a",         CmdHF14A,         AlwaysAvailable, "{ ISO14443A RFIDs...                  }"},
    {"14b",         CmdHF14B,         AlwaysAvailable, "{ ISO14443B RFIDs...                  }"},
    {"15",          CmdHF15,          AlwaysAvailable, "{ ISO15693 RFIDs...                   }"},
    {"aliro",       CmdHFAliro,       AlwaysAvailable, "{ ALIRO digital access credentials... }"},
    {"calypso",     CmdHFCalypso,     AlwaysAvailable, "{ Calypso transport cards...          }"},
    {"cepas",       CmdHFCepas,       AlwaysAvailable, "{ CEPAS e-purse cards ( EZ-Link )...    }"},
//    {"cryptorf",    CmdHFCryptoRF,    AlwaysAvailable, "{ CryptoRF RFIDs...                   }"},
    {"cipurse",     CmdHFCipurse,     AlwaysAvailable, "{ Cipurse transport Cards...          }"},
    {"easycard",    CmdHFEasycard,    AlwaysAvailable, "{ EasyCard e-purse cards ( Taiwan )... }"},
    {"epa",         CmdHFEPA,         AlwaysAvailable, "{ German Identification Card...       }"},
    {"emrtd",       CmdHFeMRTD,       AlwaysAvailable, "{ Machine Readable Travel Document... }"},
    {"felica",      CmdHFFelica,      AlwaysAvailable, "{ ISO18092 / FeliCa RFIDs...          }"},
    {"fido",        CmdHFFido,        AlwaysAvailable, "{ FIDO and FIDO2 authenticators...    }"},
    {"fmcos",       CmdHFFmcos,       AlwaysAvailable, "{ FMCOS CPU cards...                  }"},
    {"fudan",       CmdHFFudan,       AlwaysAvailable, "{ Fudan RFIDs...                      }"},
    {"gallagher",   CmdHFGallagher,   AlwaysAvailable, "{ Gallagher DESFire RFIDs...          }"},
    {"geldkarte",   CmdHFGeldkarte,   AlwaysAvailable, "{ German GeldKarte / girogo e-purse... }"},
    {"goodisplay",  CmdHFGoodisplay,  AlwaysAvailable, "{ Goodisplay NFC ePaper...            }"},
    {"gp",          CmdHFGP,          AlwaysAvailable, "{ GlobalPlatform secure elements...   }"},
    {"gst",         CmdHFGST,         AlwaysAvailable, "{ Google Smart Tap passes...          }"},
    {"secc",        CmdHFHIDConfig,   AlwaysAvailable, "{ iClass SE Config Card Emulator...   }"},
    {"iclass",      CmdHFiClass,      AlwaysAvailable, "{ ICLASS RFIDs...                     }"},
    {"ict",         CmdHFICT,         AlwaysAvailable, "{ ICT MFC/DESfire RFIDs...            }"},
    {"ictel",       CmdHFIctel,       AlwaysAvailable, "{ NTT IC telephone cards...           }"},
    {"jooki",       CmdHF_Jooki,      AlwaysAvailable, "{ Jooki RFIDs...                      }"},
    {"ksx6924",     CmdHFKSX6924,     AlwaysAvailable, "{ KS X 6924 ( T-Money, Snapper+ ) RFIDs }"},
    {"legic",       CmdHFLegic,       AlwaysAvailable, "{ LEGIC RFIDs...                      }"},
    {"lto",         CmdHFLTO,         AlwaysAvailable, "{ LTO Cartridge Memory RFIDs...       }"},
    {"mf",          CmdHFMF,          AlwaysAvailable, "{ MIFARE RFIDs...                     }"},
    {"mfp",         CmdHFMFP,         AlwaysAvailable, "{ MIFARE Plus RFIDs...                }"},
    {"mfu",         CmdHFMFUltra,     AlwaysAvailable, "{ MIFARE Ultralight RFIDs...          }"},
    {"mfdes",       CmdHFMFDes,       AlwaysAvailable, "{ MIFARE Desfire RFIDs...             }"},
    {"ntag424",     CmdHF_ntag424,    AlwaysAvailable, "{ NXP NTAG 4242 DNA RFIDs...          }"},
    {"protectimus", CmdHFProtectimus, AlwaysAvailable, "{ Protectimus SLIM NFC TOTP tokens... }"},
    {"saflok",      CmdHFSaflok,      AlwaysAvailable, "{ Saflok MFC RFIDs...                 }"},
    {"seos",        CmdHFSeos,        AlwaysAvailable, "{ SEOS RFIDs...                       }"},
    {"st25ta",      CmdHFST25TA,      AlwaysAvailable, "{ ST25TA RFIDs...                     }"},
    {"tesla",       CmdHFTESLA,       AlwaysAvailable, "{ TESLA Cards...                      }"},
    {"texkom",      CmdHFTexkom,      AlwaysAvailable, "{ Texkom RFIDs...                     }"},
    {"thinfilm",    CmdHFThinfilm,    AlwaysAvailable, "{ Thinfilm RFIDs...                   }"},
    {"topaz",       CmdHFTopaz,       AlwaysAvailable, "{ TOPAZ ( NFC Type 1 ) RFIDs...         }"},
    {"vas",         CmdHFVAS,         AlwaysAvailable, "{ Apple Value Added Service...        }"},
    {"waveshare",   CmdHFWaveshare,   AlwaysAvailable, "{ Waveshare NFC ePaper...             }"},
    {"xerox",       CmdHFXerox,       AlwaysAvailable, "{ Fuji/Xerox cartridge RFIDs...       }"},
    {"-----------", CmdHelp,          AlwaysAvailable, "--------------------- " _CYAN_("General") " ---------------------"},
    {"help",        CmdHelp,          AlwaysAvailable, "This help"},
    {"list",        CmdHFList,        AlwaysAvailable, "List protocol data in trace buffer"},
    {"plot",        CmdHFPlot,        IfPm3Hfplot,     "Plot signal"},
    {"tune",        CmdHFTune,        IfPm3Present,    "Continuously measure HF antenna tuning"},
    {"search",      CmdHFSearch,      AlwaysAvailable, "Search for known HF tags"},
    {"readerid",    CmdHFReaderId,    IfPm3Hfsniff,    "Identify the protocols a reader polls for"},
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
