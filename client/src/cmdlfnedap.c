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
// Low frequency NEDAP tag commands
//-----------------------------------------------------------------------------

#include "cmdlfnedap.h"

#define _GNU_SOURCE
#include <string.h>
#include <stdlib.h>
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "crc16.h"
#include "cmdlft55xx.h"   // verify write
#include "ui.h"
#include "cmddata.h"
#include "cmdlf.h"
#include "lfdemod.h"
#include "protocols.h"
#include "cliparser.h"
#include "cmdlfem4x05.h"  // EM defines
#include "commonutil.h"
#include "lfnedap.h"

static int CmdHelp(const char *Cmd);

static const uint8_t invTranslateTable[16] = {8, 2, 1, 0xff, 4, 5, 0xff, 0xff, 0, 9, 6, 0xff, 3, 7, 0xff, 0xff};
static const uint8_t preamble[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0}; // zero inside

static int NedapDecode(const uint8_t *data, size_t size, bool verbose) {
    int ret = PM3_EINVARG;
    uint8_t buffer[5], subtype; // 4 bits
    uint8_t idxC0 = 0, idxC1, idxC2, idxC3, idxC4, idxC5;
    uint8_t r0, r1, r2, r3, r4, r5, fixed0, fixed1, parity;
    uint16_t checksum, checksum2, customerCode; // 8 or 12 bits
    uint32_t badgeId; // max 999999
    bool isValid, six_digits;

    if ((size == 64) || (size == 128)) {
        ret = PM3_SUCCESS;
        // first part

        // parity 1 check
        parity = nedap_identity_parity(data);
        if (parity != (data[7] & 0x01)) {
            PrintAndLogEx(ERR, "Bad parity (%1u)", data[7] & 0x01);
            ret = PM3_ESOFT;
        }

        // header 1 check
        // (1111111110 0 -- zero inside)
        if ((data[0] != 0xFF) || ((data[1] & 0xE0) != 0x80)) {
            PrintAndLogEx(ERR, "Bad header");
            ret = PM3_ESOFT;
        }

        checksum2 = nedap_identity_unpack(data, buffer);

        // CHECKSUM
        init_table(CRC_XMODEM);
        checksum = crc16_xmodem(buffer, sizeof(buffer));
        isValid = (checksum == checksum2);

        subtype = (data[1] & 0x1e) >> 1;
        customerCode = ((data[1] & 0x01) << 11) | (data[2] << 3) | ((data[3] & 0xe0) >> 5);

        if (isValid == false) {
            PrintAndLogEx(ERR, "Checksum : %s (calc 0x%04X != 0x%04X)", _RED_("fail"), checksum, checksum2);
            ret = PM3_ESOFT;
        }

        six_digits = (subtype >= 8) && (subtype <= 11);
        if (six_digits) {
            // The middle customer nibble carries the first of six digit symbols.
            idxC0 = invTranslateTable[(customerCode >> 4) & 0x0f];
            customerCode = ((customerCode >> 4) & 0xf0) | (customerCode & 0x0f);
        }
        idxC1 = invTranslateTable[(data[3] & 0x1e) >> 1];
        idxC2 = invTranslateTable[(data[4] & 0x1e) >> 1];
        idxC3 = invTranslateTable[(data[5] & 0x1e) >> 1];
        idxC4 = invTranslateTable[(data[6] & 0x1e) >> 1];
        idxC5 = invTranslateTable[(data[7] & 0x1e) >> 1];

        // validation
        if ((idxC0 != 0xFF) && (idxC1 != 0xFF) && (idxC2 != 0xFF) && (idxC3 != 0xFF) && (idxC4 != 0xFF) && (idxC5 != 0xFF)) {
            r0 = six_digits ? (idxC0 + 13 - (customerCode & 7)) % 10 : 0;
            r1 = six_digits ? (idxC1 + 9 - idxC0) % 10 : (idxC1 + 13 - (customerCode & 7)) % 10;
            r2 = ((10 + idxC2) - (idxC1 + 1)) % 10;
            r3 = ((10 + idxC3) - (idxC2 + 1)) % 10;
            r4 = ((10 + idxC4) - (idxC3 + 1)) % 10;
            r5 = ((10 + idxC5) - (idxC4 + 1)) % 10;

            badgeId = r0 * 100000 + r1 * 10000 + r2 * 1000 + r3 * 100 + r4 * 10 + r5;

            PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _YELLOW_("%0*u") " subtype: " _YELLOW_("%1u") " customer code: " _YELLOW_("%u / 0x%03X") " Raw: " _YELLOW_("%s"), (size == 128) ? "128b" : "64b", six_digits ? 6 : 5, badgeId, subtype, customerCode, customerCode, sprint_hex_inrow(data, size / 8));
            if (isValid) {
                PrintAndLogEx(DEBUG, "Checksum ( %s ) 0x%04X",  _GREEN_("ok"), checksum);
            }
            if (verbose) {
                PrintAndLogEx(INFO, "Block 1       : %s", sprint_hex_inrow(data, 8));
                PrintAndLogEx(INFO, "Header        : %.10s; Z = %u", sprint_bin(data, 2), (data[1] >> 5) & 1);
                PrintAndLogEx(INFO, "Subtype       : %u (%u digits)", subtype, six_digits ? 6 : 5);
                PrintAndLogEx(INFO, "CC            : 0x%0*X (%u, %u bits); CC & 7 = %u", six_digits ? 2 : 3, customerCode, customerCode, six_digits ? 8 : 12, customerCode & 7);
                if (six_digits) {
                    PrintAndLogEx(INFO, "T[idxC0..5]   : %X %X %X %X %X %X", buffer[1] & 0x0f, buffer[2] & 0x0f, buffer[3] >> 4, buffer[3] & 0x0f, buffer[4] >> 4, buffer[4] & 0x0f);
                    PrintAndLogEx(INFO, "idxC0..5      : %u %u %u %u %u %u", idxC0, idxC1, idxC2, idxC3, idxC4, idxC5);
                    PrintAndLogEx(INFO, "r0..5         : %u %u %u %u %u %u", r0, r1, r2, r3, r4, r5);
                } else {
                    PrintAndLogEx(INFO, "T[idxC1..5]   : %X %X %X %X %X", buffer[2] & 0x0f, buffer[3] >> 4, buffer[3] & 0x0f, buffer[4] >> 4, buffer[4] & 0x0f);
                    PrintAndLogEx(INFO, "idxC1..5      : %u %u %u %u %u", idxC1, idxC2, idxC3, idxC4, idxC5);
                    PrintAndLogEx(INFO, "r1..5         : %u %u %u %u %u", r1, r2, r3, r4, r5);
                }
                PrintAndLogEx(INFO, "CRC input     : %s", sprint_hex_inrow(buffer, sizeof(buffer)));
                PrintAndLogEx(INFO, "CRC16-XMODEM  : received %04X; calculated %04X (%s)", checksum2, checksum, isValid ? _GREEN_("ok") : _RED_("fail"));
                PrintAndLogEx(INFO, "CRC fields    : crc[15..12]=%X crc[11..8]=%X crc[7..4]=%X crc[3..0]=%X", checksum2 >> 12, (checksum2 >> 8) & 0x0f, (checksum2 >> 4) & 0x0f, checksum2 & 0x0f);
                PrintAndLogEx(INFO, "p             : received %u; calculated %u (even parity, %s)", data[7] & 1, parity, (parity == (data[7] & 1)) ? _GREEN_("ok") : _RED_("fail"));
            }

        } else {
            PrintAndLogEx(ERR, "Invalid idx (0:%02x - 1:%02x - 2:%02x - 3:%02x - 4:%02x - 5:%02x)", idxC0, idxC1, idxC2, idxC3, idxC4, idxC5);
            ret = PM3_ESOFT;
        }

        if (size > 64) {
            // second part
            PrintAndLogEx(DEBUG, "NEDAP Tag, second part found");

            if (nedap_identity_ext_zeros(data + 8) == false) {
                // validation
                PrintAndLogEx(ERR, "Bad zeros");
                ret = PM3_ESOFT;
            } else {
                checksum2 = nedap_identity_unpack_ext(data + 8, buffer);
                checksum = crc16_xmodem(buffer, sizeof(buffer));
                isValid = (checksum == checksum2);
                if (isValid == false) {
                    PrintAndLogEx(ERR, "Second checksum : %s (calc 0x%04X != 0x%04X)", _RED_("fail"), checksum, checksum2);
                    ret = PM3_ESOFT;
                }

                r4 = buffer[0] >> 4;
                r5 = buffer[0] & 0x0F;
                r2 = buffer[1] >> 4;
                r3 = buffer[1] & 0x0F;
                r0 = buffer[2] >> 4;
                r1 = buffer[2] & 0x0F;

                fixed0 = buffer[3];
                fixed1 = buffer[4];

                // validation 2
                if ((six_digits || !r0) && (r0 < 10) && (r1 < 10) && (r2 < 10) && (r3 < 10) && (r4 < 10) && (r5 < 10)) {

                    badgeId = r0 * 100000 + r1 * 10000 + r2 * 1000 + r3 * 100 + r4 * 10 + r5;
                    PrintAndLogEx(SUCCESS, "Second Card: " _YELLOW_("%0*u"), six_digits ? 6 : 5, badgeId);

                    if ((fixed0 == NEDAP_ID_FIXED_0) && (fixed1 == NEDAP_ID_FIXED_1)) {
                        PrintAndLogEx(DEBUG, "Fixed part {0 = 0x%02x, 1 = 0x%02x}", fixed0, fixed1);
                    } else {
                        PrintAndLogEx(DEBUG, "Bad fixed: {0 = 0x%02x (%02x), 1 = 0x%02x (%02x)}", fixed0, NEDAP_ID_FIXED_0, fixed1, NEDAP_ID_FIXED_1);
                    }

                    if (isValid) {
                        PrintAndLogEx(DEBUG, "Second checksum ( %s ) 0x%04X", _GREEN_("ok"), checksum);
                    }
                    if (verbose) {
                        PrintAndLogEx(INFO, "Block 2       : %s", sprint_hex_inrow(data + 8, 8));
                        PrintAndLogEx(INFO, "id2 id1 id0   : %02X %02X %02X (BCD)", buffer[0], buffer[1], buffer[2]);
                        PrintAndLogEx(INFO, "fixed0 fixed1 : %02X %02X", fixed0, fixed1);
                        PrintAndLogEx(INFO, "Z             : 8 reserved zero bits (%s)", _GREEN_("ok"));
                        PrintAndLogEx(INFO, "CRC input     : %s", sprint_hex_inrow(buffer, sizeof(buffer)));
                        PrintAndLogEx(INFO, "CRC16-XMODEM  : received %04X; calculated %04X (%s)", checksum2, checksum, isValid ? _GREEN_("ok") : _RED_("fail"));
                        PrintAndLogEx(INFO, "CRC fields    : crc[15..9]=%02X crc[8..0]=%03X", checksum2 >> 9, checksum2 & 0x01ff);
                    }
                } else {
                    PrintAndLogEx(ERR, "Bad digits (0:%1x - 1:%1x - 2:%1x - 3:%1x - 4:%1x - 5:%1x)", r0, r1, r2, r3, r4, r5);
                    ret = PM3_ESOFT;
                }
            }
        }
    }
    return ret;
}

//NEDAP demod - ASK/Biphase (or Diphase), RF/64 with preamble of 1111111110 (64 or 128 bits)
int demodNedap(bool verbose) {
    int ret = PM3_ESOFT;
    uint8_t data[16];
    size_t size, offset = 0;

    if (ASKbiphaseDemod(0, 64, 1, 0, false) != PM3_SUCCESS) {
        if (g_debugMode) PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: ASK/Biphase Demod failed");
    } else {
        size = g_DemodBufferLen;
        if (!preambleSearch(g_DemodBuffer, (uint8_t *)preamble, sizeof(preamble), &size, &offset)) {
            PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: preamble not found");
        } else {
            // set plot
            setDemodBuff(g_DemodBuffer, size, offset);
            setClockGrid(g_DemodClock, g_DemodStartIdx + (g_DemodClock * offset));

            // sanity checks
            if ((size != 128) && (size != 64)) {
                PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: Size not correct: %zu", size);
            } else if (bits_to_array(g_DemodBuffer, size, data) != PM3_SUCCESS) {
                PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: bits_to_array error\n");
            } else {
                ret = NedapDecode(data, size, verbose);
            }
        }
    }
    return ret;
}

static int CmdLFNedapDemod(const char *Cmd) {
    int ret = PM3_ESOFT;
    CLIParserContext *ctx;
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };

    CLIParserInit(&ctx, "lf nedap demod",
                  "Try to find Nedap preamble, if found decode / descramble data",
                  "lf nedap demod"
                 );
    ret = (CLIParserParseString(ctx, Cmd, argtable, arg_getsize(argtable), true) == 0) ? PM3_SUCCESS : PM3_ESOFT;
    CLIParserFree(ctx);
    if (ret == PM3_SUCCESS) {
        ret = demodNedap(false);
    }
    return ret;
}

static int CmdLFNedapReader(const char *Cmd) {
    int ret = PM3_ESOFT;
    CLIParserContext *ctx;
    bool cm = false, verbose = false;
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_lit0("v", "verbose", "show identity fields, CRCs and parity"),
        arg_param_end
    };

    CLIParserInit(&ctx, "lf nedap reader",
                  "Read a Nedap tag",
                  "lf nedap reader\n"
                  "lf nedap reader -v\n"
                  "lf nedap reader -@   -> continuous reader mode"
                 );
    if (CLIParserParseString(ctx, Cmd, argtable, arg_getsize(argtable), true) == 0) {
        cm = arg_get_lit(ctx, 1);
        verbose = arg_get_lit(ctx, 2);
        ret = PM3_SUCCESS;
    }
    CLIParserFree(ctx);
    if (ret == PM3_SUCCESS) {
        if (cm) {
            PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
        }
        do {
            ret = lf_read(false, 16000);
            if (ret == PM3_SUCCESS) {
                ret = demodNedap(verbose);
            }
        } while ((ret != PM3_EOPABORTED) && cm && !kbd_enter_pressed());
        if (cm) {
            ret = PM3_SUCCESS;
        }
    }
    return ret;
}

static void NedapGen(uint8_t subType, uint16_t customerCode, uint32_t id, bool isLong, uint8_t *data) { // 8 or 16
    static const uint8_t translateTable[10] = {8, 2, 1, 12, 4, 5, 10, 13, 0, 9};
    uint8_t buffer[7], i, tmp, carry = 0, id0, id1, id2, idxC0 = 0, idxC1, idxC2, idxC3, idxC4, idxC5;
    uint16_t checksum;
    uint8_t r0 = 0;
    uint8_t r1 = (uint8_t)((id % 100000) / 10000);
    uint8_t r2 = (uint8_t)((id % 10000) / 1000);
    uint8_t r3 = (uint8_t)((id % 1000) / 100);
    uint8_t r4 = (uint8_t)((id % 100) / 10);
    uint8_t r5 = (uint8_t)(id % 10);
    bool six_digits = (subType >= 8) && (subType <= 11);

    // first part
    idxC1 = (r1 + (customerCode & 7) + 7) % 10;
    if (six_digits) {
        r0 = (uint8_t)(id / 100000);
        idxC0 = (r0 + (customerCode & 7) + 7) % 10;
        idxC1 = (idxC0 + 1 + r1) % 10;
    }
    idxC2 = (idxC1 + 1 + r2) % 10;
    idxC3 = (idxC2 + 1 + r3) % 10;
    idxC4 = (idxC3 + 1 + r4) % 10;
    idxC5 = (idxC4 + 1 + r5) % 10;

    buffer[0] = 0xc0 | (subType & 0x0F);
    // Six-digit formats use an 8-bit customer code and one extra digit symbol.
    buffer[1] = six_digits ? (customerCode & 0xF0) | translateTable[idxC0] : (customerCode & 0x0FF0) >> 4;
    buffer[2] = ((customerCode & 0x000F) << 4) | translateTable[idxC1];
    buffer[3] = (translateTable[idxC2] << 4) | translateTable[idxC3];
    buffer[4] = (translateTable[idxC4] << 4) | translateTable[idxC5];

    // checksum
    init_table(CRC_XMODEM);
    checksum = crc16_xmodem(buffer, 5);

    buffer[6] = ((checksum & 0x000F) << 4) | (buffer[4] & 0x0F);
    buffer[5] = (checksum & 0x00F0) | ((buffer[4] & 0xF0) >> 4);
    buffer[4] = ((checksum & 0x0F00) >> 4) | (buffer[3] & 0x0F);
    buffer[3] = ((checksum & 0xF000) >> 8) | ((buffer[3] & 0xF0) >> 4);

    // carry calc
    for (i = 0; i < sizeof(buffer); i++) {
        tmp = buffer[sizeof(buffer) - 1 - i];
        data[7 - i] = ((tmp & 0x7F) << 1) | carry;
        carry = (tmp & 0x80) >> 7;
    }
    data[0] = 0xFE | carry;
    data[7] |= nedap_identity_parity(data);

    // second part
    if (isLong) {
        id0 = (r0 << 4) | r1;
        id1 = (r2 << 4) | r3;
        id2 = (r4 << 4) | r5;
        buffer[0] = id2;
        buffer[1] = id1;
        buffer[2] = id0;
        buffer[3] = NEDAP_ID_FIXED_0;
        buffer[4] = NEDAP_ID_FIXED_1;
        checksum = crc16_xmodem(buffer, 5);

        data[8] = (id2 >> 1);
        data[9] = ((id2 & 0x01) << 7) | (id1 >> 2);
        data[10] = ((id1 & 0x03) << 6) | (id0 >> 3);
        data[11] = ((id0 & 0x07) << 5) | (NEDAP_ID_FIXED_0 >> 4);
        data[12] = ((NEDAP_ID_FIXED_0 & 0x0F) << 4) | (NEDAP_ID_FIXED_1 >> 5);
        data[13] = ((NEDAP_ID_FIXED_1 & 0x1F) << 3) | (checksum >> 15);
        data[14] = ((checksum >> 7) & 0xfc) | ((checksum >> 8) & 1);
        data[15] = checksum & 0xff;
    }
}

static int CmdLFNedapClone(const char *Cmd) {
    int ret = PM3_ESOFT;
    CLIParserContext *ctx;
    uint8_t sub_type = 0, max, i, data[16];
    uint16_t customer_code = 0;
    uint32_t id = 0;
    uint64_t subtype_arg, customer_arg, id_arg;
    bool is_long = false, q5 = false, em = false, six_digits = false;
    uint32_t blocks[5] = {0};
    const char *cardtype;
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "st", "<dec>", "optional - sub type (default 5)"),
        arg_u64_1(NULL, "cc", "<dec>", "customer code (0-255 for subtypes 8-11, otherwise 0-4095)"),
        arg_u64_1(NULL, "id", "<dec>", "ID (0-999999 for subtypes 8-11, otherwise 0-99999)"),
        arg_lit0("l", "long", "optional - long (128), default to short (64)"),
        arg_lit0(NULL, "q5", "optional - specify writing to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - specify writing to EM4305/4469 tag"),
        arg_param_end
    };

    CLIParserInit(&ctx, "lf nedap clone",
                  "clone a Nedap tag to a T55x7, Q5/T5555 or EM4305/4469 tag.",
                  "lf nedap clone --st 1 --cc 101 --id 1337\n"
                  "lf nedap clone --st 1 --cc 101 --id 1337 --long"
                 );
    if (CLIParserParseString(ctx, Cmd, argtable, arg_getsize(argtable), false) == 0) {
        ret = PM3_SUCCESS;
        subtype_arg = arg_get_u64_def(ctx, 1, 5);
        customer_arg = arg_get_u64_def(ctx, 2, 0);
        id_arg = arg_get_u64_def(ctx, 3, 0);
        six_digits = (subtype_arg >= 8) && (subtype_arg <= 11);
        is_long = arg_get_lit(ctx, 4);
        q5 = arg_get_lit(ctx, 5);
        em = arg_get_lit(ctx, 6);

        // Validations
        if (q5 && em) {
            PrintAndLogEx(FAILED, "Can't specify both Q5 and EM4305 at the same time");
            ret = PM3_EINVARG;
        } else if (subtype_arg > 0xF) {
            PrintAndLogEx(FAILED, "out-of-range, valid subtype is between 0-15");
            ret = PM3_EINVARG;
        } else if (customer_arg > (six_digits ? 0xFF : 0xFFF)) {
            PrintAndLogEx(FAILED, "out-of-range, customer code max value is %u for this subtype", six_digits ? 255 : 4095);
            ret = PM3_EINVARG;
        } else if (id_arg > (six_digits ? 999999 : 99999)) {
            PrintAndLogEx(FAILED, "out-of-range, id max value is %u for this subtype", six_digits ? 999999 : 99999);
            ret = PM3_EINVARG;
        } else {
            sub_type = (uint8_t)subtype_arg;
            customer_code = (uint16_t)customer_arg;
            id = (uint32_t)id_arg;
        }
    }
    CLIParserFree(ctx);
    if (ret == PM3_SUCCESS) {
        cardtype = em ? "EM4305/4469" : (q5 ? "Q5/T5555" : "T55x7");
        PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _GREEN_("%0*u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X"), is_long ? "128b" : "64b", six_digits ? 6 : 5, id, sub_type, customer_code, customer_code);

        //NEDAP - compat mode, ASK/DIphase, data rate 64, 2 or 4 data blocks
        // DI-phase (CDP) T55x7_MODULATION_DIPHASE
        if (is_long) {
            max = 5;
            blocks[0] = T55X7_NEDAP_128_CONFIG_BLOCK;
        } else {
            max = 3;
            blocks[0] = T55X7_NEDAP_64_CONFIG_BLOCK;
        }

        // Q5
        if (q5) {
            if (is_long) {
                blocks[0] = T5555_FIXED | T5555_MODULATION_BIPHASE | T5555_INVERT_OUTPUT | T5555_SET_BITRATE(64) | 4 << T5555_MAXBLOCK_SHIFT;
            } else {
                blocks[0] = T5555_FIXED | T5555_MODULATION_BIPHASE | T5555_INVERT_OUTPUT | T5555_SET_BITRATE(64) | 2 << T5555_MAXBLOCK_SHIFT;
            }
        }

        // EM4305
        if (em) {
            if (is_long) {
                blocks[0] = EM4305_NEDAP_128_CONFIG_BLOCK;
            } else {
                blocks[0] = EM4305_NEDAP_64_CONFIG_BLOCK;
            }
        }

        // generate nedap bitstream
        NedapGen(sub_type, customer_code, id, is_long, data);

        for (i = 1; i < max; i++) {
            blocks[i] = bytes_to_num(data + ((i - 1) * 4), 4);
        }

        PrintAndLogEx(SUCCESS, "Preparing to clone NEDAP to " _YELLOW_("%s") " tag", cardtype);
        print_blocks(blocks, max);

        if (em) {
            ret = em4x05_clone_tag(blocks, max, 0, false);
        } else {
            ret = clone_t55xx_tag(blocks, max);
        }

        if (ret == PM3_SUCCESS) {
            if (!em && !q5) {
                PrintAndLogEx(INFO, "The block 0 was changed (eXtended) which can be hard to detect.");
                PrintAndLogEx(INFO, "Configure it manually " _YELLOW_("`lf t55xx config --rate 64 --BI -i -o 32`"));
            }
            PrintAndLogEx(SUCCESS, "Done!");
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`lf nedap reader`") " to verify");
        }
    }
    return ret;
}

static int CmdLFNedapSim(const char *Cmd) {
    int ret = PM3_ESOFT;
    CLIParserContext *ctx;
    uint8_t sub_type = 0, max, i, data[16];
    uint16_t customer_code = 0;
    uint32_t id = 0;
    uint64_t subtype_arg, customer_arg, id_arg;
    bool is_long = false, six_digits = false;
    uint8_t bs[16 * 8] = {0};
    size_t bitlen;
    lf_asksim_t *payload;
    PacketResponseNG resp;
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "st", "<dec>", "optional - sub type (default 5)"),
        arg_u64_1(NULL, "cc", "<dec>", "customer code (0-255 for subtypes 8-11, otherwise 0-4095)"),
        arg_u64_1(NULL, "id", "<dec>", "ID (0-999999 for subtypes 8-11, otherwise 0-99999)"),
        arg_lit0("l", "long", "optional - long (128), default to short (64)"),
        arg_param_end
    };

    CLIParserInit(&ctx, "lf nedap sim",
                  "Enables simulation of NEDAP card with specified card number.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  "lf nedap sim --st 1 --cc 101 --id 1337\n"
                  "lf nedap sim --st 1 --cc 101 --id 1337 --long"
                 );
    if (CLIParserParseString(ctx, Cmd, argtable, arg_getsize(argtable), false) == 0) {
        ret = PM3_SUCCESS;
        subtype_arg = arg_get_u64_def(ctx, 1, 5);
        customer_arg = arg_get_u64_def(ctx, 2, 0);
        id_arg = arg_get_u64_def(ctx, 3, 0);
        six_digits = (subtype_arg >= 8) && (subtype_arg <= 11);
        is_long = arg_get_lit(ctx, 4);

        if (subtype_arg > 0xF) {
            PrintAndLogEx(FAILED, "out-of-range, valid subtype is between 0-15");
            ret = PM3_EINVARG;
        } else if (customer_arg > (six_digits ? 0xFF : 0xFFF)) {
            PrintAndLogEx(FAILED, "out-of-range, customer code max value is %u for this subtype", six_digits ? 255 : 4095);
            ret = PM3_EINVARG;
        } else if (id_arg > (six_digits ? 999999 : 99999)) {
            PrintAndLogEx(FAILED, "out-of-range, id max value is %u for this subtype", six_digits ? 999999 : 99999);
            ret = PM3_EINVARG;
        } else {
            sub_type = (uint8_t)subtype_arg;
            customer_code = (uint16_t)customer_arg;
            id = (uint32_t)id_arg;
        }
    }
    CLIParserFree(ctx);
    if (ret == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _GREEN_("%0*u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X"), is_long ? "128b" : "64b", six_digits ? 6 : 5, id, sub_type, customer_code, customer_code);

        // generate nedap bitstream
        max = (is_long) ? 16 : 8;
        NedapGen(sub_type, customer_code, id, is_long, data);

        for (i = 0; i < max; i++) {
            num_to_bytebits(data[i], 8, bs + i * 8);
        }

        PrintAndLogEx(SUCCESS, "Simulating NEDAP - Raw: " _YELLOW_("%s"), sprint_hex_inrow(data, max));

        // NEDAP,  Biphase = 2, clock 64, inverted,  (DIPhase == inverted BIphase)
        bitlen = max * 8;
        payload = calloc(1, sizeof(lf_asksim_t) + bitlen);
        if (payload == NULL) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            ret = PM3_EMALLOC;
        } else {
            payload->encoding = 2;
            payload->invert = 1;
            payload->separator = 0;
            payload->clock = 64;
            memcpy(payload->data, bs, bitlen);

            clearCommandBuffer();
            SendCommandNG(CMD_LF_ASK_SIMULATE, (uint8_t *)payload,  sizeof(lf_asksim_t) + bitlen);
            free(payload);

            if (WaitForResponse(CMD_LF_ASK_SIMULATE, &resp)) {
                ret = (resp.status == PM3_EOPABORTED) ? PM3_SUCCESS : resp.status;
                if (ret == PM3_SUCCESS) {
                    PrintAndLogEx(INFO, "Done!");
                }
            } else {
                PrintAndLogEx(WARNING, "No simulation reply; check the connection");
                ret = PM3_ETIMEOUT;
            }
        }
    }
    return ret;
}

static const command_t CommandTable[] = {
    {"help",   CmdHelp,          AlwaysAvailable, "This help"},
    {"demod",  CmdLFNedapDemod,  AlwaysAvailable, "demodulate Nedap tag from the GraphBuffer"},
    {"reader", CmdLFNedapReader, IfPm3Lf,         "attempt to read and extract tag data"},
    {"clone",  CmdLFNedapClone,  IfPm3Lf,         "clone Nedap tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",    CmdLFNedapSim,    IfPm3Lf,         "simulate Nedap tag"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    int ret = PM3_SUCCESS;

    (void)Cmd;
    CmdsHelp(CommandTable);
    return ret;
}

int CmdLFNedap(const char *Cmd) {
    int ret;

    clearCommandBuffer();
    ret = CmdsParse(CommandTable, Cmd);
    return ret;
}
