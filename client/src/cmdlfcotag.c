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
// Low frequency COTAG commands
//-----------------------------------------------------------------------------
#include "cmdlfcotag.h"  // COTAG function declarations
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <math.h>
#include <float.h>
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "lfdemod.h"
#include "cmddata.h"    // getSamples
#include "ui.h"         // PrintAndLog
#include "ctype.h"      // tolower
#include "cliparser.h"
#include "commonutil.h" // reflect32, ARRAYLEN
#include "cmdlf.h"      // lf_getconfig, lf_setconfig, lf_read_cotag, lf_use_realtime
#include "graph.h"      // g_GraphTraceLen

#define XSTR(x) #x
#define STR(x)  XSTR(x)

#define LF_COTAG_CLOCK            768
#define LF_COTAG_DATA_LEN         128

#define LF_COTAG_DEF_SAMPLES_READ 500000

#define LF_COTAG_SIM_FLOOR        128
#define LF_COTAG_SIM_MIN_BYTES    8
#define LF_COTAG_SIM_MAX_REPEATS  16

static int CmdHelp(const char *Cmd);

static int demod_cotag(int32_t *samples, int num_samples, int clock, int clock_start, double threshold, bool verbose);
static int detect_edge(const int32_t *samples, int num_samples,
                       int index_start, double threshold);
static void find_avg_high_low(const int32_t *samples, int num_samples,
                              int clock,
                              double *out_high_level, double *out_low_level);
static double trimmed_mean_abs(const int32_t *samples, int start, int count);

/**
 * Demodulate COTAG samples.
 *
 * @param clock        Number of samples per clock cycle.
 * @param clock_start  Sample index where the first clock cycle starts.
 *                     Use -1 for auto clock-start detection.
 * @param threshold    Amplitude threshold that defines a "high" sample. Use -1 for auto-threshold detection.
 */
static int demod_cotag(int32_t *samples, int num_samples, int clock, int clock_start, double threshold, bool verbose) {
    int       clock_half = clock / 2;
    int32_t   min, max;
    double    avg;
    int       rv = PM3_EFAILED;
    uint8_t  *high_low_demod_01 = NULL;

    uint8_t  *manchester_demod = NULL;
    uint8_t  *manchester_demod_reversed = NULL;

    int manchester_count = 0;
    const char *fail = NULL;

    int64_t sum = 0;
    min = max = samples[0];

    for (int i = 0; i < num_samples; i++) {
        sum += samples[i];
        if (samples[i] < min) {
            min = samples[i];
        }

        if (samples[i] > max) {
            max = samples[i];
        }
    }

    avg = (double)sum / (double)num_samples;

    if (verbose) {
        PrintAndLogEx(INFO, "  Clock: %d", clock);
        if (threshold < 0) {
            PrintAndLogEx(INFO, "  Threshold: auto");
        } else {
            PrintAndLogEx(INFO, "  Threshold: %.2f", threshold);
        }
        PrintAndLogEx(INFO, "  Min : %" PRId32, min);
        PrintAndLogEx(INFO, "  Max : %" PRId32, max);
        PrintAndLogEx(INFO, "  Avg : %.2f", avg);
        PrintAndLogEx(NORMAL, "");
    }

    // DC offset removal: subtract average from every sample
    for (int i = 0; i < num_samples; i++) {
        double v = round((double)samples[i] - avg);
        samples[i] = (int32_t)v;
    }

    // Auto threshold estimation
    if (threshold < 0) {
        double high_level, low_level;
        find_avg_high_low(samples, num_samples, clock, &high_level, &low_level);
        threshold = (low_level + high_level) * 0.5;
        if (verbose) {
            PrintAndLogEx(INFO, "  Auto threshold: low_level = %.2f, high_level = %.2f --> threshold = %.2f", low_level, high_level, threshold);
        }
    }

    // Auto clock-start detection (first edge detection)
    if (clock_start == -1) {
        clock_start = detect_edge(samples, num_samples, 0, threshold);
        if (verbose) {
            PrintAndLogEx(INFO, "  Detected clock start candidate: sample #%d", clock_start);
        }
    }

    // High/low raw demodulation of clock-half cycles
    int high_low_demod_01_len = (num_samples - clock_start) / clock_half + 16;

    high_low_demod_01 = calloc(high_low_demod_01_len, sizeof(uint8_t));
    if (high_low_demod_01 == NULL) {
        PrintAndLogEx(ERR, "Error: out of memory");
        rv = PM3_EMALLOC;
        goto end;
    }

    int high_low_demod_01_count = 0;

    for (int idx = clock_start; idx + clock <= num_samples; idx += clock) {

        // Trimmed mean of absolute values of first half
        double clock_half1_val = trimmed_mean_abs(samples, idx, clock_half);

        // Trimmed mean of absolute values of second half
        double clock_half2_val = trimmed_mean_abs(samples, idx + clock_half, clock_half);

        uint8_t half1 = (clock_half1_val >= threshold) ? 1 : 0;
        uint8_t half2 = (clock_half2_val >= threshold) ? 1 : 0;

        high_low_demod_01[high_low_demod_01_count]     = half1;
        high_low_demod_01[high_low_demod_01_count + 1] = half2;
        high_low_demod_01_count += 2;
    }

    // Manchester demodulation buffer
    int manchester_demod_len = high_low_demod_01_count / 2;
    manchester_demod = calloc(manchester_demod_len, sizeof(uint8_t));
    if (manchester_demod == NULL) {
        PrintAndLogEx(ERR, "Error: out of memory");
        rv = PM3_EMALLOC;
        goto end;
    }

    // Manchester demodulation (Thomas) from raw high/low demod (high_low_demod_01)
    const int MAX_MANDEMOD_ERRORS = 64;
    bool demod_success = true;
    int mandemod_err_count = 0;

    for (int i = 0; i + 1 < high_low_demod_01_count;) {

        uint8_t half1 = high_low_demod_01[i];
        uint8_t half2 = high_low_demod_01[i + 1];

        if (half1 == 0 && half2 == 1) {

            manchester_demod[manchester_count++] = 0;
            i += 2;

        } else if (half1 == 1 && half2 == 0) {

            manchester_demod[manchester_count++] = 1;
            i += 2;

        } else {

            if (verbose) {
                PrintAndLogEx(INFO, "  Manchester demod error: index %d ( sample #%" PRId32 " ): half1=%u, half2=%u --> clock align by half cycle"
                              , i
                              , (int32_t)(clock_start + i * clock_half)
                              , (unsigned)half1, (unsigned)half2
                             );
            }

            // re-align by one half-clock forward
            i += 1;

            mandemod_err_count++;

            if (mandemod_err_count >= MAX_MANDEMOD_ERRORS) {
                fail = "too many Manchester errors";
                demod_success = false;
                break;
            }
        }
    }

    if (demod_success) {
        if (verbose) {
            PrintAndLogEx(INFO, "  Manchester demod: %d bits", manchester_count);
        }
    } else {
        goto end;
    }

    // Reverse order of bits
    manchester_demod_reversed = calloc(manchester_demod_len, sizeof(uint8_t));
    if (manchester_demod_reversed == NULL) {
        PrintAndLogEx(ERR, "Error: out of memory");
        rv = PM3_EMALLOC;
        goto end;
    }

    for (int i = 0; i < manchester_count; i++) {
        manchester_demod_reversed[i] = manchester_demod[manchester_count - 1 - i];
    }

    if (verbose) {
        char manchester_demod_reversed_str[manchester_count + 1];
        for (int i = 0; i < manchester_count; i++) {
            manchester_demod_reversed_str[i] = '0' + manchester_demod_reversed[i];
        }
        manchester_demod_reversed_str[manchester_count] = '\0';
        PrintAndLogEx(INFO, "  Manchester demod reversed:");
        PrintAndLogEx(INFO, "  %s", manchester_demod_reversed_str);
        PrintAndLogEx(NORMAL, "");
    }

    /*
     * Example cotag card dump (manchester demod reversed):
     *
     * 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0001 0000 0101 1000 0010 0100 1110 0000 0000 0000 0000 1000 0000 0010 0100 1010 1000 1000 1111
     *    0    0    0    0    0    0    0    0    0    0    0    0    0    1    0    5    8    2    4    E    0    0    0    0    8    0    2    4    A    8    8    F
     *
     * Card number: 0x24A88F
     */

    // Find preamble.
    static const uint8_t preamble_a[] = {
        // type A: 62 zeros followed by 1,0,1,0,0,0
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
        1, 0, 0, 0
    };
    static const uint8_t preamble_p[] = {
        // type P: 55 zeros followed by 1,0,0,0,0,0,1
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 1
    };
    static const uint8_t preamble_p0[] = {
        // type P-0: 61 zeros followed by 1
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1
    };

    struct {
        const uint8_t *pat;
        int len;
        const char *name;
    } preamble_patterns[] = {
        { preamble_a, ARRAYLEN(preamble_a), "A"   },
        { preamble_p, ARRAYLEN(preamble_p),  "P"   },
        { preamble_p0, ARRAYLEN(preamble_p0), "P-0" },
        { NULL, 0, "" },
    };

    int preamble_index = -1;
    const char *preamble_type  = NULL;

    for (int i = 0; i < manchester_count && preamble_index < 0; i++) {
        for (int p = 0; preamble_patterns[p].pat != NULL; p++) {
            if (((i + preamble_patterns[p].len) <= manchester_count)
                    && (memcmp(&manchester_demod_reversed[i], preamble_patterns[p].pat, preamble_patterns[p].len) == 0)) {
                preamble_index = i;
                preamble_type  = preamble_patterns[p].name;
                break;
            }
        }
    }

    if (preamble_index < 0) {
        fail = "no preamble found";
        goto end;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "  Preamble found ( type %s ) in manchester_demod_reversed at index %d", preamble_type, preamble_index);
    }

    // data_bits: 128 bits starting at preamble
    if (preamble_index + LF_COTAG_DATA_LEN > manchester_count) {
        fail = "preamble found but the capture ends before a full 128 bit block";
        rv = PM3_EPARTIAL;
        goto end;
    }

    const uint8_t *data_bits = &manchester_demod_reversed[preamble_index];

    // Print raw 128 bits
    if (verbose) {
        char str[LF_COTAG_DATA_LEN + 1];
        for (int i = 0; i < LF_COTAG_DATA_LEN; i++) {
            str[i] = '0' + data_bits[i];
        }
        str[LF_COTAG_DATA_LEN] = '\0';
        PrintAndLogEx(SUCCESS, "  data bits: %s", str);
    }

    // Print bits grouped by 4, space-separated
    if (verbose) {
        char str[LF_COTAG_DATA_LEN + LF_COTAG_DATA_LEN / 4];

        int p = 0;
        for (int i = 0; i < LF_COTAG_DATA_LEN; i += 4) {

            if (i > 0) {
                str[p++] = ' ';
            }

            for (int j = 0; j < 4; j++) {
                str[p++] = '0' + data_bits[i + j];
            }
        }

        str[p] = '\0';
        PrintAndLogEx(SUCCESS, "  data bits: %s", str);
    }

    // Print bits as hex nibbles
    if (verbose) {
        char str[LF_COTAG_DATA_LEN / 4 * 5 + 1];
        int p = 0;
        for (int i = 0; i < LF_COTAG_DATA_LEN; i += 4) {

            int nibble = (data_bits[i] << 3)
                         | (data_bits[i + 1] << 2)
                         | (data_bits[i + 2] << 1)
                         |  data_bits[i + 3];

            str[p++] = ' ';
            str[p++] = ' ';
            str[p++] = ' ';
            str[p++] = ' ';
            str[p++] = "0123456789ABCDEF"[nibble];
        }
        str[p] = '\0';
        PrintAndLogEx(SUCCESS, "  data hex: %s", str);
    }

    // Card number: last 24 bits of data_bits as an integer
    uint32_t c_num = 0;
    for (int i = LF_COTAG_DATA_LEN - 24; i < LF_COTAG_DATA_LEN; i++) {
        c_num = (c_num << 1) | data_bits[i];
    }

    // Count how many subsequent 128-bit blocks equal data_bits
    int repeat_count = 0;
    bool fully_repeats = true;
    int pos = preamble_index + LF_COTAG_DATA_LEN;

    while (pos + LF_COTAG_DATA_LEN <= manchester_count) {

        if (memcmp(&manchester_demod_reversed[pos], data_bits, LF_COTAG_DATA_LEN) == 0) {
            repeat_count++;
        } else {
            fully_repeats = false;
            break;
        }
        pos += LF_COTAG_DATA_LEN;
    }

    if (verbose) {
        if (fully_repeats && repeat_count > 0) {
            PrintAndLogEx(INFO, "  Sequence fully repeats until the end %d time(s)", repeat_count);
        } else {
            PrintAndLogEx(INFO, "  Sequence does NOT match at index %d ( repeat count = %d )", pos, repeat_count);
        }
    }

    PrintAndLogEx(SUCCESS, "COTAG - Card number " _GREEN_("%u") "  ( 0x%06X )", c_num, c_num);

    rv = PM3_SUCCESS;
end:
    // One line when there is no card number to show, so a failed demod says
    // how far it got rather than either going silent or dumping every stage.
    if (rv != PM3_SUCCESS && fail != NULL) {
        PrintAndLogEx((verbose ? FAILED : DEBUG), "COTAG demod failed - %s  ( %d Manchester bits at rf/%d )"
                      , fail
                      , manchester_count
                      , clock
                     );
    }

    free(manchester_demod_reversed);
    free(manchester_demod);
    free(high_low_demod_01);
    return rv;
}

int demodCOTAG(bool verbose, int clock, int threshold) {
    int clk = (clock > 0) ? clock : LF_COTAG_CLOCK;
    if (clk < 32 || clk > LF_COTAG_CLOCK) {
        PrintAndLogEx(FAILED, "custom clock must be between 32 and " STR(LF_COTAG_CLOCK) ", got " _RED_("%d"), clk);
        return PM3_EINVARG;
    }
    return demod_cotag(g_GraphBuffer, (int)g_GraphTraceLen, clk, -1, threshold, verbose);
}

static int CmdCOTAGDemod(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf cotag demod",
                  "Demodulate COTAG samples from g_GraphBuffer.\n"
                  "Try to find COTAG preamble, if found decode / descramble data.",
                  "lf cotag demod"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_int0("c", "clk", "<dec>", "set clock manually ( def " STR(LF_COTAG_CLOCK) ")"),
        arg_int0("t", "threshold", "<dec>", "set high value threshold manually ( def: auto-detected )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    int clock = arg_get_int_def(ctx, 2, -1);
    int thresh = arg_get_int_def(ctx, 3, -1);
    CLIParserFree(ctx);
    return demodCOTAG(verbose, clock, thresh);
}

static int CmdCOTAGReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf cotag reader",
                  "Read a COTAG tag.\n"
                  " - use " _YELLOW_("`lf config`") _CYAN_(" to set parameters except divisor "
                                                           "( which is assumed " STR(LF_COTAG_DIVISOR) " for cotag. Use --divisor to override ).\n")
                  _CYAN_(" - use ") _YELLOW_("`data plot`") _CYAN_(" to look at it.\n")
                  _CYAN_(" - use ") _YELLOW_("`lf cotag demod`") _CYAN_(" to try to demodulate it.\n")
                  _CYAN_("If the number of samples is more than the device memory limit, ")
                  _CYAN_("it will try to use the real-time sampling mode.\n\n")
                  _CYAN_("Note: Cotag has an extremely slow data rate - RF/" STR(LF_COTAG_CLOCK) " ")
                  _CYAN_("-- capturing a full " STR(LF_COTAG_DATA_LEN) " bit card read requires a minimum of ")
                  _CYAN_(STR(LF_COTAG_DATA_LEN) " x " STR(LF_COTAG_CLOCK) " samples, or a multiple thereof."),
                  "lf cotag reader -v -s 700000   --> collect 700000 samples\n"
                  "lf cotag reader -v --divisor 89 -s 700000   --> use divisor 89, collect 700000 samples\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("s", "samples", "<dec>", "number of samples to collect ( def " STR(LF_COTAG_DEF_SAMPLES_READ) ")"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0("@", NULL, "continuous reading mode"),
        arg_int0(NULL, "divisor", "<19-255>", "Manually set freq divisor"),
        arg_param_end
    };

    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint64_t samples = arg_get_u64_def(ctx, 1, LF_COTAG_DEF_SAMPLES_READ);
    bool verbose = arg_get_lit(ctx, 2);
    bool cm = arg_get_lit(ctx, 3);
    int16_t divisor = arg_get_int_def(ctx, 4, -1);
    CLIParserFree(ctx);

    bool realtime = lf_use_realtime(verbose, samples);

    if (divisor > -1 && (divisor < 19 || divisor > 255)) {
        PrintAndLogEx(ERR, "divisor must be between 19 and 255");
        return PM3_EINVARG;
    }

    if (g_session.pm3_present == false) {
        return PM3_ENOTTY;
    }

    uint8_t effective_divisor = (divisor > -1) ? (uint8_t)divisor : LF_COTAG_DIVISOR;

    /* Set lf config divisor for cotag, restore lfconfig at the end. */
    sample_config orig_config;
    int res = lf_getconfig(&orig_config);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "could not read current LF config");
        return res;
    }

    sample_config tmp_config = orig_config;
    tmp_config.divisor = effective_divisor;
    tmp_config.verbose = verbose;
    res = lf_setconfig(&tmp_config);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "could not set LF config");
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "\nUsing divisor " _YELLOW_("%u") " ( %.2f kHz )\n", effective_divisor, LF_DIV2FREQ(effective_divisor));
    }

    if (cm || realtime) {
        // close any inline line the caller left open, ie: `lf search` printing
        // "Searching for COTAG tag..." right before this
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    int ret = PM3_SUCCESS;
    do {
        ret = lf_read_cotag(realtime, verbose, samples);
    } while (cm && (kbd_enter_pressed() == false));

    orig_config.verbose = false;
    lf_setconfig(&orig_config);

    if (verbose) {
        PrintAndLogEx(INFO, "\nRestored divisor " _YELLOW_("%u") " ( %.2f kHz )\n", orig_config.divisor, LF_DIV2FREQ(orig_config.divisor));
    }

    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Got " _YELLOW_("%zu") " samples", g_GraphTraceLen);

        if (getSignalProperties()->isnoise) {
            PrintAndLogEx(INFO, "signal looks like noise");
        }
    }
    return ret;
}

static int CmdCOTAGSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf cotag sim",
                  "Enables simulation of a COTAG tag.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.\n"
                  "Without " _YELLOW_("`-r`") _CYAN_(" it only reports detected reader activation sequence.\n")
                  _CYAN_("Note: COTAG tag full repeating sequence is 128 bits, but readers seem to care about LSB 64 bits only."),
                  "lf cotag sim                                        --> only detect the reader\n"
                  "lf cotag sim -r A37E0D37000C1337                    --> send 64 bits\n"
                  "lf cotag sim -r 0000000000000002A37E0D37000C1337    --> send 128 bits\n"
                  "lf cotag sim -r A37E0D37000C1337 --active           --> send 64 bits, active tx mode\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("r", "raw", "<hex>", "raw data to answer with, " STR(LF_COTAG_SIM_MIN_BYTES) " to " STR(LF_COTAG_SIM_DATA_LEN) " bytes ( 64-128 bits )"),
        arg_int0("n", "repeat", "<1-" STR(LF_COTAG_SIM_MAX_REPEATS) ">", "repeat data frame this many times per answer ( def 1 )"),
        arg_lit0(NULL, "active", "simulate tag with active tx instead ( may give better range but may not work with all readers )"),
        arg_int0(NULL, "hb_delay_us", "<2900-2918>", "custom half bit delay [us] for active mode ( should be around 2909 )"),
        arg_int0(NULL, "floor", "<16-65535>", "minimum rise threshold for activation detection ( def " STR(LF_COTAG_SIM_FLOOR) ")"),
        arg_lit0("v", "verbose", "report detected reader activation while answering"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t data[LF_COTAG_SIM_DATA_LEN] = {0};
    int dlen = 0;
    CLIGetHexWithReturn(ctx, 1, data, &dlen);
    int repeats = arg_get_int_def(ctx, 2, 1);
    bool active = arg_get_lit(ctx, 3);
    int hb_delay = arg_get_int_def(ctx, 4, 0);
    int thr_floor = arg_get_int_def(ctx, 5, LF_COTAG_SIM_FLOOR);
    bool verbose = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (dlen && (dlen < LF_COTAG_SIM_MIN_BYTES || dlen > LF_COTAG_SIM_DATA_LEN)) {
        PrintAndLogEx(ERR, "data must be %d to %d bytes ( 64 to 128 bits ), got %d"
                      , LF_COTAG_SIM_MIN_BYTES, LF_COTAG_SIM_DATA_LEN, dlen);
        return PM3_EINVARG;
    }

    if (repeats < 1 || repeats > LF_COTAG_SIM_MAX_REPEATS) {
        PrintAndLogEx(ERR, "repeat must be between 1 and %d", LF_COTAG_SIM_MAX_REPEATS);
        return PM3_EINVARG;
    }

    if (thr_floor < 16 || thr_floor > 0xFFFF) {
        PrintAndLogEx(ERR, "floor must be between 16 and 65535");
        return PM3_EINVARG;
    }

    if (hb_delay && (hb_delay < 2900 || hb_delay > 2918)) {
        PrintAndLogEx(ERR, "hb_delay_us must be between 2900 and 2918 us");
        return PM3_EINVARG;
    }

    if (hb_delay && active == false) {
        PrintAndLogEx(ERR, "hb_delay_us can only be used with --active");
        return PM3_EINVARG;
    }

    lf_cotagsim_t payload = {
        .thr_floor = (uint16_t)thr_floor,
        .hb_delay_us = (uint16_t)hb_delay,
        .nbits = (uint8_t)(dlen * 8),
        .repeats = (uint8_t)repeats,
        .verbose = verbose,
        .active = active,
    };
    memcpy(payload.data, data, dlen);

    PrintAndLogEx(INFO, "Simulating COTAG tag");
    if (dlen == 0) {
        PrintAndLogEx(INFO, "No " _YELLOW_("`-r`") " given, detecting reader activation sequence only");
    }

    clearCommandBuffer();
    SendCommandNG(CMD_LF_COTAG_SIMULATE, (uint8_t *)&payload, sizeof(payload));
    return lfsim_wait_check(CMD_LF_COTAG_SIMULATE);
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,         AlwaysAvailable, "This help"},
    {"demod",   CmdCOTAGDemod,   AlwaysAvailable, "demodulate a COTAG tag"},
    {"reader",  CmdCOTAGReader,  IfPm3Lf,         "attempt to read and extract tag data"},
    {"sim",     CmdCOTAGSim,     IfPm3Lf,         "simulate a COTAG tag"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFCOTAG(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

int readCOTAGUid(void) {
    return (CmdCOTAGReader("") == PM3_SUCCESS && CmdCOTAGDemod("") == PM3_SUCCESS);
}

static int cmp_int32_asc(const void *a, const void *b) {
    int32_t x = *(const int32_t *)a;
    int32_t y = *(const int32_t *)b;

    return (x > y) - (x < y);
}

/**
 * Calculate trimmed mean of the absolute values of samples[start .. start+count).
 *
 * Spikes/outliers resistant, and mean/averaging gives sub-integer
 * resolution for very low amplitude captures.
 */
static double trimmed_mean_abs(const int32_t *samples, int start, int count) {
    /// The values are sorted and the top 1/TRIM_DROP_DEN are discarded before averaging
    const int TRIM_DROP_DEN = 4;   // trimmed mean denominator
    int32_t buf[count];

    for (int k = 0; k < count; k++) {
        buf[k] = abs(samples[start + k]);
    }

    qsort(buf, count, sizeof(int32_t), cmp_int32_asc);

    int keep = count - count / TRIM_DROP_DEN;
    if (keep < 1) {
        keep = 1;
    }

    int64_t sum = 0;
    for (int k = 0; k < keep; k++) {
        sum += buf[k];
    }

    return (double)sum / (double)keep;
}

/**
 * Determine the typical high and low amplitude levels in the samples capture.
 *
 * @param samples        DC-removed samples array.
 * @param num_samples    Total number of samples.
 * @param clock          Samples per clock cycle.
 * @param out_high_level the highest window trimmed mean seen
 * @param out_low_level  the lowest window trimmed mean seen
 */
static void find_avg_high_low(const int32_t *samples, int num_samples, int clock, double *out_high_level, double *out_low_level) {
    const int WINDOW = 256;
    double high_level = -DBL_MAX;
    double low_level  =  DBL_MAX;

    int scan_end = 8 * clock;
    if (scan_end > num_samples) {
        scan_end = num_samples;
    }

    for (int i = 0; i + WINDOW <= scan_end; i++) {
        double window_val = trimmed_mean_abs(samples, i, WINDOW);

        if (window_val < low_level) {
            low_level = window_val;
        }

        if (window_val > high_level) {
            high_level = window_val;
        }
    }

    *out_high_level = high_level;
    *out_low_level  = low_level;
}

/**
 * Find the first amplitude edge (threshold crossing) in samples[],
 * starting at index_start, with glitch rejection.
 *
 * @param samples      Array of (DC-removed) samples.
 * @param num_samples  Number of samples in the array.
 * @param index_start  Index to start scanning from.
 * @param threshold    Amplitude threshold defining "high".
 *
 * @return Index of the detected edge, or 0 if none found.
 */
static int detect_edge(const int32_t *samples, int num_samples, int index_start, double threshold) {

    const int GLITCH_WINDOW = 10;

    if (num_samples <= 0 || index_start < 0 || index_start >= num_samples) {
        return 0;
    }

    bool prev_high = abs(samples[index_start]) >= threshold;

    for (int i = index_start + 1; i < num_samples; i++) {
        bool curr_high = abs(samples[i]) >= threshold;

        if (curr_high != prev_high) {
            // Need enough samples on both sides for glitch check
            if ((int)i < GLITCH_WINDOW || i + GLITCH_WINDOW > num_samples) {
                prev_high = curr_high;
                continue;
            }

            // Sum of GLITCH_WINDOW absolute values before the crossing
            int64_t before_sum = 0;
            for (int k = 0; k < GLITCH_WINDOW; k++)
                before_sum += abs(samples[i - GLITCH_WINDOW + k]);

            // Sum of GLITCH_WINDOW absolute values after the crossing
            int64_t after_sum = 0;
            for (int k = 0; k < GLITCH_WINDOW; k++)
                after_sum += abs(samples[i + k]);

            bool before_high = (double)before_sum >= threshold * GLITCH_WINDOW;
            bool after_high  = (double)after_sum  >= threshold * GLITCH_WINDOW;

            if (before_high != after_high) {
                return (int)i;
            }
        }

        prev_high = curr_high;
    }

    return 0;
}
