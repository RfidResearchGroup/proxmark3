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
// Low frequency Electra tag commands
// ASK/Manchester, RF/64, 128 bits: EM410x frame + Electra number
//-----------------------------------------------------------------------------

#include "cmdlfelectra.h"
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include <stdio.h>
#include "commonutil.h"    // ARRAYLEN
#include "common.h"
#include "cmdparser.h"     // command_t
#include "comms.h"
#include "ui.h"
#include "graph.h"
#include "cmddata.h"
#include "cmdlf.h"         // lf_read, CmdLFSim
#include "protocols.h"     // for T55xx config register definitions
#include "lfdemod.h"       // bytebits_to_byte
#include "cmdlft55xx.h"    // clone_t55xx_tag, print_blocks
#include "cmdlfem4x05.h"   // em4x05_clone_tag
#include "cliparser.h"

#define ELECTRA_FRAME_LEN   128
// on every original fob seen so far
#define ELECTRA_NUMBER      0x7C7
// blocks 3/4 written by older `lf em 410x clone --electra` and lf_electra.lua
#define ELECTRA_CLONE_TAIL  0x7E1EAAAAAAAAAAAAULL

static int CmdHelp(const char *Cmd);

/*
 * 1 1111 1111            <-- EM410x header
 * XXXX P                 <-- 10 rows, 40 bit EM ID, even row parity
 * CCCC 0                 <-- column parity, stop bit
 * XXXX P                 <-- 11 rows, 3 nibbles Electra number, 8 zero nibbles
 * 0 0000 0000            <-- 9 bits, assumed zero
 */
static void electra_put_row(uint8_t *bits, uint8_t nibble) {
    for (uint8_t i = 0; i < 4; i++) {
        bits[i] = (nibble >> (3 - i)) & 1;
    }
    bits[4] = bits[0] ^ bits[1] ^ bits[2] ^ bits[3];
}

static bool electra_get_row(const uint8_t *bits, uint8_t *nibble) {
    if ((bits[0] ^ bits[1] ^ bits[2] ^ bits[3]) != bits[4]) {
        return false;
    }

    *nibble = (bits[0] << 3) | (bits[1] << 2) | (bits[2] << 1) | bits[3];
    return true;
}

// uid = 5 byte EM ID, bits = ELECTRA_FRAME_LEN data bits
static void electra_build_frame(const uint8_t *uid, uint8_t *bits) {
    memset(bits, 0, ELECTRA_FRAME_LEN);
    memset(bits, 1, 9);

    uint8_t col = 0;
    for (uint8_t i = 0; i < 10; i++) {
        uint8_t nibble = (i & 1) ? (uid[i >> 1] & 0x0F) : (uid[i >> 1] >> 4);
        electra_put_row(bits + 9 + (i * 5), nibble);
        col ^= nibble;
    }

    for (uint8_t i = 0; i < 4; i++) {
        bits[59 + i] = (col >> (3 - i)) & 1;
    }

    electra_put_row(bits + 64, (ELECTRA_NUMBER >> 8) & 0x0F);
    electra_put_row(bits + 69, (ELECTRA_NUMBER >> 4) & 0x0F);
    electra_put_row(bits + 74, ELECTRA_NUMBER & 0x0F);
}

// f points at the header, ELECTRA_FRAME_LEN bits
static bool electra_decode_frame(const uint8_t *f, uint64_t *id, uint16_t *number, bool *clone_tail) {
    for (uint8_t i = 0; i < 9; i++) {
        if (f[i] != 1) {
            return false;
        }
    }

    uint64_t em = 0;
    uint8_t col = 0;
    for (uint8_t i = 0; i < 10; i++) {
        uint8_t nibble = 0;
        if (electra_get_row(f + 9 + (i * 5), &nibble) == false) {
            return false;
        }
        em = (em << 4) | nibble;
        col ^= nibble;
    }

    uint8_t colp = (f[59] << 3) | (f[60] << 2) | (f[61] << 1) | f[62];
    if ((colp != col) || (f[63] != 0)) {
        return false;
    }

    uint64_t tail = ((uint64_t)bytebits_to_byte((uint8_t *)f + 64, 32) << 32) | bytebits_to_byte((uint8_t *)f + 96, 32);
    if (tail == ELECTRA_CLONE_TAIL) {
        *id = em;
        *number = ELECTRA_NUMBER;
        *clone_tail = true;
        return true;
    }

    uint64_t data = 0;
    for (uint8_t i = 0; i < 11; i++) {
        uint8_t nibble = 0;
        if (electra_get_row(f + 64 + (i * 5), &nibble) == false) {
            return false;
        }
        data = (data << 4) | nibble;
    }

    // Electra number, then zero nibbles
    if (((data & 0xFFFFFFFF) != 0) || ((data >> 32) == 0)) {
        return false;
    }

    *id = em;
    *number = data >> 32;
    *clone_tail = false;
    return true;
}

// find an Electra frame in demodulated bits
// returns start of the frame, or negative on failure
int detectElectra(const uint8_t *bits, size_t size, uint64_t *id, uint16_t *number, bool *clone_tail) {
    if (size < (ELECTRA_FRAME_LEN + 1)) {
        return -1;
    }

    // a stop bit 0 comes before the header
    for (size_t i = 0; (i + 1 + ELECTRA_FRAME_LEN) <= size; i++) {
        if (bits[i] != 0) {
            continue;
        }

        if (electra_decode_frame(bits + i + 1, id, number, clone_tail)) {
            return (int)(i + 1);
        }
    }
    return -2;
}

int demodElectra(bool verbose) {
    (void) verbose; // unused so far
    buffer_savestate_t saveState = save_graphbuffer();

    // sim commands put 0/1 bits in the graph
    if (isGraphBitstream()) {
        convertGraphFromBitstream();
    }

    // ASK / Manchester
    bool st = true;
    if (ASKDemod_ext(0, 0, 100, 0, false, false, false, 1, &st) != PM3_SUCCESS) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - Electra: ASK/Manchester Demod failed");
        restore_graphbuffer(saveState);
        free_buffer_savestate(saveState);
        return PM3_ESOFT;
    }

    uint64_t id = 0;
    uint16_t number = 0;
    bool clone_tail = false;
    int ans = detectElectra(g_DemodBuffer, g_DemodBufferLen, &id, &number, &clone_tail);
    if (ans < 0) {
        if (ans == -1) {
            PrintAndLogEx(DEBUG, "DEBUG: Error - Electra: too few bits found");
        } else {
            PrintAndLogEx(DEBUG, "DEBUG: Error - Electra: frame not found");
        }
        restore_graphbuffer(saveState);
        free_buffer_savestate(saveState);
        return PM3_ESOFT;
    }

    setDemodBuff(g_DemodBuffer, ELECTRA_FRAME_LEN, ans);
    setClockGrid(g_DemodClock, g_DemodStartIdx + (ans * g_DemodClock));

    PrintAndLogEx(SUCCESS, "Electra - EM ID: " _GREEN_("%010" PRIX64) " Electra: " _GREEN_("%u") " ( 0x%03X ), Raw: %08X%08X%08X%08X",
                  id,
                  number,
                  number,
                  bytebits_to_byte(g_DemodBuffer, 32),
                  bytebits_to_byte(g_DemodBuffer + 32, 32),
                  bytebits_to_byte(g_DemodBuffer + 64, 32),
                  bytebits_to_byte(g_DemodBuffer + 96, 32)
                 );

    if (clone_tail) {
        PrintAndLogEx(INFO, "Tail " _YELLOW_("7E1EAAAA AAAAAAAA") " from an older clone, an original fob ends in zero rows");
    }

    free_buffer_savestate(saveState);
    return PM3_SUCCESS;
}

static int CmdElectraDemod(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf electra demod",
                  "Try to find Electra preamble, if found decode / descramble data",
                  "lf electra demod"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return demodElectra(true);
}

static int CmdElectraReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf electra reader",
                  "read an Electra tag",
                  "lf electra reader -@   -> continuous reader mode"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool cm = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    do {
        // two 128 bit frames at RF/64, plus margin
        lf_read(false, 20000);
        demodElectra(!cm);
    } while (cm && (kbd_enter_pressed() == false));

    return PM3_SUCCESS;
}

static int CmdElectraClone(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf electra clone",
                  "clone an Electra tag to a T55x7, Q5/T5555 or EM4305/4469 tag.\n"
                  "Writes the EM ID followed by Electra number 1991, as on original fobs",
                  "lf electra clone --id 0F0368568B        -> encode for T55x7 tag\n"
                  "lf electra clone --id 0F0368568B --q5   -> encode for Q5/T5555 tag\n"
                  "lf electra clone --id 0F0368568B --em   -> encode for EM4305/4469"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "id", "<hex>", "EM Tag ID number (5 hex bytes)"),
        arg_lit0(NULL, "q5", "optional - specify writing to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - specify writing to EM4305/4469 tag"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int uid_len = 0;
    uint8_t uid[5] = {0};
    CLIGetHexWithReturn(ctx, 1, uid, &uid_len);
    bool q5 = arg_get_lit(ctx, 2);
    bool em = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (uid_len != 5) {
        PrintAndLogEx(FAILED, "EM ID must include 5 hex bytes (10 hex symbols), got " _YELLOW_("%u"), uid_len);
        return PM3_EINVARG;
    }

    if (q5 && em) {
        PrintAndLogEx(FAILED, "Can't specify both Q5 and EM4305 at the same time");
        return PM3_EINVARG;
    }

    uint8_t bits[ELECTRA_FRAME_LEN];
    electra_build_frame(uid, bits);

    uint32_t blocks[5] = {T55x7_MODULATION_MANCHESTER | T55x7_BITRATE_RF_64 | 4 << T55x7_MAXBLOCK_SHIFT, 0};
    for (uint8_t i = 0; i < 4; i++) {
        blocks[1 + i] = bytebits_to_byte(bits + (i * 32), 32);
    }

    char cardtype[16] = {"T55x7"};
    // Q5
    if (q5) {
        blocks[0] = T5555_FIXED | T5555_MODULATION_MANCHESTER | T5555_SET_BITRATE(64) | 4 << T5555_MAXBLOCK_SHIFT;
        snprintf(cardtype, sizeof(cardtype), "Q5/T5555");
    }

    // EM4305
    if (em) {
        blocks[0] = EM4x05_SET_BITRATE(64) | EM4x05_MODULATION_MANCHESTER | EM4x05_SET_NUM_BLOCKS(4);
        snprintf(cardtype, sizeof(cardtype), "EM4305/4469");
    }

    PrintAndLogEx(INFO, "Preparing to clone Electra to " _YELLOW_("%s") " with EM ID " _GREEN_("%s") " Electra " _GREEN_("%u"),
                  cardtype,
                  sprint_hex_inrow(uid, sizeof(uid)),
                  ELECTRA_NUMBER
                 );
    print_blocks(blocks, ARRAYLEN(blocks));

    int res;
    if (em) {
        res = em4x05_clone_tag(blocks, ARRAYLEN(blocks), 0, false);
    } else {
        res = clone_t55xx_tag(blocks, ARRAYLEN(blocks));
    }
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Cloning ( " _RED_("fail") " )");
        return res;
    }
    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("lf electra reader") "` to verify");
    return res;
}

static int CmdElectraSim(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf electra sim",
                  "Enables simulation of Electra card with specified EM ID.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  "lf electra sim --id 0F0368568B"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "id", "<hex>", "EM Tag ID number (5 hex bytes)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int uid_len = 0;
    uint8_t uid[5] = {0};
    CLIGetHexWithReturn(ctx, 1, uid, &uid_len);
    CLIParserFree(ctx);

    if (uid_len != 5) {
        PrintAndLogEx(FAILED, "EM ID must include 5 hex bytes (10 hex symbols), got " _YELLOW_("%u"), uid_len);
        return PM3_EINVARG;
    }

    PrintAndLogEx(SUCCESS, "Simulating Electra - EM ID: " _YELLOW_("%s") " Electra: " _YELLOW_("%u"),
                  sprint_hex_inrow(uid, sizeof(uid)),
                  ELECTRA_NUMBER
                 );

    uint8_t bits[ELECTRA_FRAME_LEN];
    electra_build_frame(uid, bits);

    // raw Manchester in the graph, ASK sim would add a leading gap to every frame
    ClearGraph(true);
    for (uint8_t i = 0; i < ELECTRA_FRAME_LEN; i++) {
        AppendGraph(i == (ELECTRA_FRAME_LEN - 1), 64, bits[i]);
    }
    return CmdLFSim("");
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,          AlwaysAvailable, "This help"},
    {"demod",   CmdElectraDemod,  AlwaysAvailable, "demodulate an Electra tag from the GraphBuffer"},
    {"reader",  CmdElectraReader, IfPm3Lf,         "attempt to read and extract tag data"},
    {"clone",   CmdElectraClone,  IfPm3Lf,         "clone Electra tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",     CmdElectraSim,    IfPm3Lf,         "simulate Electra tag"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFElectra(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
