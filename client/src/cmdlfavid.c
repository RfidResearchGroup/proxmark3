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
// Low frequency AVID encrypted pet tag commands
//-----------------------------------------------------------------------------
#include "cmdlfavid.h"
#include <ctype.h>        // isdigit
#include <stdlib.h>       // calloc
#include <string.h>       // memcpy
#include "commonutil.h"   // ARRAYLEN
#include "common.h"
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "ui.h"
#include "cmddata.h"
#include "cmdlf.h"        // lf_read
#include "lfdemod.h"      // preamble test
#include "protocols.h"    // t55xx defines
#include "cmdlft55xx.h"   // clone..
#include "crc16.h"        // update_crc16_ex
#include "cliparser.h"    // cli parse input
#include "cmdlfem4x05.h"  // EM defines

#define AVID_FRAME_SIZE 96
#define AVID_PREAMBLE_SIZE 16
#define AVID_RECORD_SIZE 8

// Self-inverse substitution table: avid_table[avid_table[x]] == x
// Recovered from tag reads, no generator found
static const uint8_t avid_table[256] = {
    0xA4, 0x89, 0xB5, 0xA9, 0x79, 0x88, 0xA3, 0x33, 0xCB, 0xB4, 0x3D, 0x37, 0xED, 0xBF, 0xDE, 0x22,
    0xBE, 0xC6, 0x3A, 0x3C, 0x41, 0x74, 0x4D, 0x42, 0x6E, 0xAF, 0xFF, 0xA7, 0xEB, 0xE0, 0x85, 0xA8,
    0x96, 0x50, 0x0F, 0x97, 0xB0, 0x73, 0x60, 0x67, 0xFE, 0x91, 0x8E, 0x95, 0xEA, 0xE3, 0x3B, 0x76,
    0x5A, 0x8B, 0x90, 0x07, 0xF3, 0x8A, 0x40, 0x0B, 0xC4, 0x84, 0x12, 0x2E, 0x13, 0x0A, 0xE9, 0x56,
    0x36, 0x14, 0x17, 0xC0, 0x94, 0xE4, 0xE1, 0x81, 0x6B, 0xD1, 0x7F, 0x7A, 0xB2, 0x16, 0xCE, 0xE6,
    0x21, 0xAC, 0xF7, 0x64, 0xBB, 0x86, 0x3F, 0xFD, 0xB3, 0x8D, 0x30, 0xC1, 0x65, 0xC8, 0x68, 0xB7,
    0x26, 0xD7, 0xFC, 0x9E, 0x53, 0x5C, 0x82, 0x27, 0x5E, 0xDA, 0xBD, 0x48, 0x92, 0xB6, 0x18, 0xA0,
    0xCD, 0x93, 0xB9, 0x25, 0x15, 0xAE, 0x2F, 0xD4, 0xD6, 0x04, 0x4B, 0xFA, 0x8F, 0x99, 0xE7, 0x4A,
    0xD5, 0x47, 0x66, 0xBC, 0x39, 0x1E, 0x55, 0x9B, 0x05, 0x01, 0x35, 0x31, 0xF4, 0x59, 0x2A, 0x7C,
    0x32, 0x29, 0x6C, 0x71, 0x44, 0x2B, 0x20, 0x23, 0xAB, 0x7D, 0xD9, 0x87, 0xD3, 0xDC, 0x63, 0xFB,
    0x6F, 0xEC, 0xC3, 0x06, 0x00, 0xD0, 0xB1, 0x1B, 0x1F, 0x03, 0xE8, 0x98, 0x51, 0xD2, 0x75, 0x19,
    0x24, 0xA6, 0x4C, 0x58, 0x09, 0x02, 0x6D, 0x5F, 0xCA, 0x72, 0xDB, 0x54, 0x83, 0x6A, 0x10, 0x0D,
    0x43, 0x5B, 0xEE, 0xA2, 0x38, 0xD8, 0x11, 0xDF, 0x5D, 0xCC, 0xB8, 0x08, 0xC9, 0x70, 0x4E, 0xE2,
    0xA5, 0x49, 0xAD, 0x9C, 0x77, 0x80, 0x78, 0x61, 0xC5, 0x9A, 0x69, 0xBA, 0x9D, 0xE5, 0x0E, 0xC7,
    0x1D, 0x46, 0xCF, 0x2D, 0x45, 0xDD, 0x4F, 0x7E, 0xAA, 0x3E, 0x2C, 0x1C, 0xA1, 0x0C, 0xC2, 0xF2,
    0xF8, 0xF9, 0xEF, 0x34, 0x8C, 0xF6, 0xF5, 0x52, 0xF0, 0xF1, 0x7B, 0x9F, 0x62, 0x57, 0x28, 0x1A
};

static int CmdHelp(const char *Cmd);

// CRC-16/ARC over the (inverted) second preamble byte and the record
static uint16_t avid_crc(const uint8_t *record) {
    uint16_t crc = update_crc16_ex(0, 0x81, 0xA001);
    for (int i = 0; i < AVID_RECORD_SIZE; i++) {
        crc = update_crc16_ex(crc, record[i], 0xA001);
    }
    return crc;
}

// frame is the ten bytes after the preamble
// record is: 01, hi/lo of group 1, hi/lo of group 2, 00, hi/lo of group 3
static bool avid_decode(const uint8_t *frame, uint8_t *record) {
    uint8_t plain[10];
    for (int i = 0; i < 10; i++) {
        plain[i] = avid_table[(uint8_t)(~frame[i] + i)] - i;
    }

    // last byte is the key, added to every other byte
    uint8_t key = plain[9];
    for (int i = 0; i < 9; i++) {
        plain[i] -= key;
    }

    if (plain[0] > 1) {
        return false;
    }
    if (avid_crc(plain) != ((plain[8] << 8) | key)) {
        return false;
    }
    memcpy(record, plain, AVID_RECORD_SIZE);
    return true;
}

static void avid_encode(const uint8_t *record, uint8_t *frame) {
    uint16_t crc = avid_crc(record);
    uint8_t key = crc & 0xFF;

    uint8_t plain[10] = {0};
    memcpy(plain, record, AVID_RECORD_SIZE);
    plain[8] = crc >> 8;

    for (int i = 0; i < 10; i++) {
        frame[i] = ~(avid_table[(uint8_t)(plain[i] + key + i)] - i);
    }
}

// Real tags only use hi 0-3 and lo 0-127. For anything else this matches what the
// Max Microchip online translator shows: top bit of each byte dropped, last three digits
static uint16_t avid_group(uint8_t hi, uint8_t lo) {
    return (((hi & 0x7F) << 8) | (lo & 0x7F)) % 1000;
}

int demodAvid(bool verbose) {
    (void) verbose; // unused so far
    if (FSKrawDemod(0, 0, 0, 0, false) != PM3_SUCCESS) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: FSK Demod failed");
        return PM3_ESOFT;
    }

    size_t size = g_DemodBufferLen;
    int ans = detectAvid(g_DemodBuffer, &size);
    if (ans < 0) {
        if (ans == -1)
            PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: too few bits found");
        else if (ans == -2)
            PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: preamble not found");
        else if (ans == -3)
            PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: Size not correct: %zu", size);
        else
            PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: ans: %d", ans);

        return PM3_ESOFT;
    }

    setDemodBuff(g_DemodBuffer, AVID_FRAME_SIZE, ans);
    setClockGrid(g_DemodClock, g_DemodStartIdx + (ans * g_DemodClock));

    uint8_t frame[10] = {0};
    for (int i = 0; i < sizeof(frame); i++) {
        frame[i] = bytebits_to_byte(g_DemodBuffer + AVID_PREAMBLE_SIZE + i * 8, 8);
    }

    uint8_t record[AVID_RECORD_SIZE] = {0};
    if (avid_decode(frame, record) == false) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - AVID: checksum failed");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "AVID ID: " _GREEN_("%03u*%03u*%03u") ", Raw: A07E%s"
                  , avid_group(record[1], record[2])
                  , avid_group(record[3], record[4])
                  , avid_group(record[6], record[7])
                  , sprint_hex_inrow(frame, sizeof(frame))
                 );
    return PM3_SUCCESS;
}

static int CmdAvidDemod(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf avid demod",
                  "Try to find AVID preamble, if found decode / descramble data",
                  "lf avid demod"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return demodAvid(true);
}

static int CmdAvidReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf avid reader",
                  "read an AVID tag",
                  "lf avid reader -@   -> continuous reader mode"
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
        lf_read(false, 16000);
        demodAvid(!cm);
    } while (cm && (kbd_enter_pressed() == false));

    return PM3_SUCCESS;
}

// id is nine digits, with or without * between groups: 046794110, 046*794*110
static int getAvidBlocks(const char *id, uint32_t *blocks) {
    uint16_t groups[3] = {0};
    int n = 0;
    for (const char *p = id; *p; p++) {
        if (*p == '*') {
            continue;
        }
        if (isdigit((unsigned char)*p) == 0 || n == 9) {
            n = 0;
            break;
        }
        groups[n / 3] = groups[n / 3] * 10 + (*p - '0');
        n++;
    }
    if (n != 9) {
        PrintAndLogEx(FAILED, "ID must be 9 digits, got " _YELLOW_("%s"), id);
        return PM3_EINVARG;
    }

    uint8_t record[AVID_RECORD_SIZE] = {1, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 3; i++) {
        if ((groups[i] & 0xFF) > 0x7F) {
            PrintAndLogEx(FAILED, "Group %d is " _YELLOW_("%03u") ", each group is 000-127, 256-383, 512-639 or 768-895", i + 1, groups[i]);
            return PM3_EINVARG;
        }
        uint8_t *dest = record + ((i == 2) ? 6 : 1 + i * 2);
        dest[0] = groups[i] >> 8;
        dest[1] = groups[i] & 0xFF;
    }

    uint8_t raw[12] = {0xA0, 0x7E};
    avid_encode(record, raw + 2);
    for (int i = 0; i < 3; i++) {
        blocks[i] = bytes_to_num(raw + i * 4, 4);
    }
    return PM3_SUCCESS;
}

static int CmdAvidClone(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf avid clone",
                  "clone an AVID tag to a T55x7, Q5/T5555 or EM4305/4469 tag.",
                  "lf avid clone --id 046794110\n"
                  "lf avid clone --q5  --id 046794110   -> encode for Q5/T5555 tag\n"
                  "lf avid clone --em  --id 046794110   -> encode for EM4305/4469"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "id", "<dec>", "9 digit AVID number, 046794110 or 046*794*110"),
        arg_lit0(NULL, "q5", "optional - specify writing to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - specify writing to EM4305/4469 tag"),
        arg_param_end
    };

    CLIExecWithReturn(ctx, Cmd, argtable, false);

    char id[32] = {0};
    int idlen = sizeof(id) - 1;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)id, idlen, &idlen);
    bool q5 = arg_get_lit(ctx, 2);
    bool em = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (q5 && em) {
        PrintAndLogEx(FAILED, "Can't specify both Q5 and EM4305 at the same time");
        return PM3_EINVARG;
    }

    uint32_t blocks[4] = {0};
    if (getAvidBlocks(id, blocks + 1) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    blocks[0] = T55x7_BITRATE_RF_50 | T55x7_MODULATION_FSK2 | 3 << T55x7_MAXBLOCK_SHIFT;
    char cardtype[16] = {"T55x7"};
    // Q5
    if (q5) {
        blocks[0] = T5555_FIXED | T5555_MODULATION_FSK2  | T5555_SET_BITRATE(50) | 3 << T5555_MAXBLOCK_SHIFT;
        snprintf(cardtype, sizeof(cardtype), "Q5/T5555");
    }

    // EM4305
    if (em) {
        PrintAndLogEx(WARNING, "Beware some EM4305 tags don't support FSK and datarate = RF/50, check your tag copy!");
        blocks[0] = EM4305_DESTRON_CONFIG_BLOCK;
        snprintf(cardtype, sizeof(cardtype), "EM4305/4469");
    }

    PrintAndLogEx(INFO, "Preparing to clone AVID tag to " _YELLOW_("%s") " with ID: " _YELLOW_("%s"), cardtype, id);

    print_blocks(blocks, ARRAYLEN(blocks));
    int res;
    if (em) {
        res = em4x05_clone_tag(blocks, ARRAYLEN(blocks), 0, false);
    } else {
        res = clone_t55xx_tag(blocks, ARRAYLEN(blocks), q5);
    }
    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("lf avid reader") "` to verify");
    return res;
}

static int CmdAvidSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf avid sim",
                  "Enables simulation of AVID tag with specified id.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  "lf avid sim --id 046794110"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, "id", "<dec>", "9 digit AVID number, 046794110 or 046*794*110"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    char id[32] = {0};
    int idlen = sizeof(id) - 1;
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)id, idlen, &idlen);
    CLIParserFree(ctx);

    uint32_t blocks[3] = {0};
    if (getAvidBlocks(id, blocks) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    PrintAndLogEx(SUCCESS, "Simulating AVID - ID: " _YELLOW_("%s") ", Raw: " _YELLOW_("%08X%08X%08X")
                  , id
                  , blocks[0], blocks[1], blocks[2]
                 );

    uint8_t bs[AVID_FRAME_SIZE];
    for (size_t i = 0; i < ARRAYLEN(blocks); i++) {
        num_to_bytebits(blocks[i], 32, bs + (i * 32));
    }

    // FSK2 as in clone: 1 is fc/8, 0 is fc/10
    lf_fsksim_t *payload = calloc(1, sizeof(lf_fsksim_t) + sizeof(bs));
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    payload->fchigh = 8;
    payload->fclow = 10;
    payload->separator = 0;
    payload->clock = 50;
    memcpy(payload->data, bs, sizeof(bs));

    clearCommandBuffer();
    SendCommandNG(CMD_LF_FSK_SIMULATE, (uint8_t *)payload,  sizeof(lf_fsksim_t) + sizeof(bs));
    free(payload);

    return lfsim_wait_check(CMD_LF_FSK_SIMULATE);
}

static command_t CommandTable[] = {
    {"help",   CmdHelp,       AlwaysAvailable, "This help"},
    {"demod",  CmdAvidDemod,  AlwaysAvailable, "demodulate an AVID tag from the GraphBuffer"},
    {"reader", CmdAvidReader, IfPm3Lf,         "attempt to read and extract tag data"},
    {"clone",  CmdAvidClone,  IfPm3Lf,         "clone AVID tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",    CmdAvidSim,    IfPm3Lf,         "simulate AVID tag"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFAvid(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

// find AVID preamble in already demoded data
int detectAvid(uint8_t *dest, size_t *size) {

    //make sure buffer has data
    if (*size < 64)
        return -1;

    size_t found_size = *size;
    size_t start_idx = 0;

    uint8_t preamble[AVID_PREAMBLE_SIZE] = {1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0};

    // preamble not found
    if (!preambleSearch(dest, preamble, sizeof(preamble), &found_size, &start_idx)) {
        return -2;
    }
    PrintAndLogEx(DEBUG, "DEBUG: detectAvid FSK found preamble");

    *size = found_size;
    // wrong demoded size
    if (*size != AVID_FRAME_SIZE)
        return -3;

    return (int)start_idx;
}
