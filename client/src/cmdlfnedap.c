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
#include <ctype.h>
#include <stdlib.h>
#include <math.h>
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "crc16.h"
#include "cmdlft55xx.h"   // verify write
#include "ui.h"
#include "cmddata.h"
#include "cmdlf.h"
#include "cmdhw.h"
#include "graph.h"
#include "lfdemod.h"
#include "protocols.h"
#include "cliparser.h"
#include "cmdlfem4x05.h"  // EM defines
#include "commonutil.h"
#include "lfnedap.h"
#include "crypto/libpcrypto.h"
#include "fileutils.h"
#include "mbedtls/platform_util.h"
#include "util_posix.h"
#include "pm3_dsp.h"
#include "fpga.h"

#define FIXED_71    0x71
#define FIXED_40    0x40

static int CmdHelp(const char *Cmd);
static int NedapDecode(const uint8_t *data, size_t size);
static int NedapParseKeys(struct arg_str *km, struct arg_str *kchall, struct arg_str *kresp, uint8_t key[16], bool *has_key, bool *card_keys);

static const uint8_t invTranslateTable[16] = {8, 2, 1, 0xff, 4, 5, 0xff, 0xff, 0, 9, 6, 0xff, 3, 7, 0xff, 0xff};
static const uint8_t preamble[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0}; // zero inside

typedef struct {
    uint8_t subtype;
    uint16_t customer_code;
    uint32_t card_number;
    uint8_t indices[6];
    bool six_digits;
} nedap_identity_fields_t;

static bool NedapIdentityFields(const uint8_t buffer[5], nedap_identity_fields_t *fields) {
    uint8_t digit, previous = 0;
    unsigned i, first;
    bool ret = true;

    fields->subtype = buffer[0] & 0x0f;
    fields->customer_code = (buffer[1] << 4) | (buffer[2] >> 4);
    fields->six_digits = ((fields->subtype >= 8) && (fields->subtype <= 11));
    fields->indices[0] = 0;
    if (fields->six_digits) {
        // The extra digit symbol replaces four customer-code bits.
        fields->indices[0] = invTranslateTable[(fields->customer_code >> 4) & 0x0f];
        fields->customer_code = ((fields->customer_code >> 4) & 0xf0) | (fields->customer_code & 0x0f);
    }
    fields->indices[1] = invTranslateTable[buffer[2] & 0x0f];
    fields->indices[2] = invTranslateTable[buffer[3] >> 4];
    fields->indices[3] = invTranslateTable[buffer[3] & 0x0f];
    fields->indices[4] = invTranslateTable[buffer[4] >> 4];
    fields->indices[5] = invTranslateTable[buffer[4] & 0x0f];
    fields->card_number = 0;
    first = fields->six_digits ? 0 : 1;
    for (i = first; ret && (i < ARRAYLEN(fields->indices)); i++) {
        ret = (fields->indices[i] != 0xff);
        if (ret) {
            digit = (i == first) ? (fields->indices[i] + 13 - (fields->customer_code & 7)) % 10 : (fields->indices[i] + 9 - previous) % 10;
            fields->card_number = fields->card_number * 10 + digit;
            previous = fields->indices[i];
        }
    }
    return ret;
}

//NEDAP demod - ASK/Biphase (or Diphase),  RF/64 with preamble of 1111111110  (64 or 128 bits)
int demodNedap(bool verbose) {
    (void) verbose; // unused so far
    uint8_t data[16];
    size_t size = 0, offset = 0, available, start;
    int ret = PM3_ESOFT;

    if (ASKbiphaseDemod(0, 64, 1, 0, false) == PM3_SUCCESS) {
        while ((size == 0) && ((offset + 64 + sizeof(preamble)) <= g_DemodBufferLen)) {
            available = g_DemodBufferLen - offset;
            start = 0;
            if (preambleSearchEx(g_DemodBuffer + offset, (uint8_t *) preamble, sizeof(preamble), &available, &start, true)) {
                offset += start;
                available = g_DemodBufferLen - offset;
                if ((available >= 128) && (bits_to_array(g_DemodBuffer + offset, 128, data) == PM3_SUCCESS) && nedap_xs_identity_valid(data, sizeof(data))) {
                    size = 128;
                } else if ((available >= (64 + sizeof(preamble))) && (memcmp(g_DemodBuffer + offset + 64, preamble, sizeof(preamble)) == 0) && (bits_to_array(g_DemodBuffer + offset, 64, data) == PM3_SUCCESS) && nedap_xs_identity_valid(data, 8)) {
                    // The next preamble distinguishes a short frame from a truncated long frame.
                    size = 64;
                }
                if (size == 0) {
                    offset++;
                }
            } else {
                break;
            }
        }
        if (size != 0) {
            // set plot
            setDemodBuff(g_DemodBuffer, size, offset);
            setClockGrid(g_DemodClock, g_DemodStartIdx + (g_DemodClock * offset));
            ret = NedapDecode(data, size);
        } else {
            PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: no complete valid frame");
        }
    } else {
        if (g_debugMode) PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: ASK/Biphase Demod failed");
    }

    return ret;
}

static int NedapDecode(const uint8_t *data, size_t size) {
    uint8_t buffer[5];
    uint16_t checksum, checksum2;
    uint32_t badgeId; // max 999999
    nedap_identity_fields_t fields;
    int ret = PM3_SUCCESS;

    // first part

    // parity 1 check
    if (nedap_parity(data) != (data[7] & 0x01)) {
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
    bool isValid = (checksum == checksum2);

    if (isValid == false) {
        PrintAndLogEx(ERR, "Checksum : %s (calc 0x%04X != 0x%04X)", _RED_("fail"), checksum, checksum2);
        ret = PM3_ESOFT;
    }

    // validation
    if (NedapIdentityFields(buffer, &fields)) {
        PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _YELLOW_("%0*u") " subtype: " _YELLOW_("%1u")" customer code: " _YELLOW_("%u / 0x%03X") " Raw: " _YELLOW_("%s")
                      , (size == 128) ? "128b" : "64b"
                      , fields.six_digits ? 6 : 5
                      , fields.card_number
                      , fields.subtype
                      , fields.customer_code
                      , fields.customer_code
                      , sprint_hex_inrow(data, size / 8)
                     );
        if (isValid) {
            PrintAndLogEx(DEBUG, "Checksum ( %s ) 0x%04X",  _GREEN_("ok"), checksum);
        }

    } else {
        PrintAndLogEx(ERR, "Invalid idx (0:%02x - 1:%02x - 2:%02x - 3:%02x - 4:%02x - 5:%02x)", fields.indices[0], fields.indices[1], fields.indices[2], fields.indices[3], fields.indices[4], fields.indices[5]);
        ret = PM3_ESOFT;
    }

    if (size > 64) {
        // second part
        PrintAndLogEx(DEBUG, "NEDAP Tag, second part found");

        // validation
        if (!nedap_identity_ext_zeros(data + 8)) {
            PrintAndLogEx(ERR, "Bad zeros");
            return PM3_ESOFT;
        }

        checksum2 = nedap_identity_unpack_ext(data + 8, buffer);
        checksum = crc16_xmodem(buffer, sizeof(buffer));
        isValid = (checksum == checksum2);
        if (isValid == false) {
            PrintAndLogEx(ERR, "Second checksum : %s (calc 0x%04X != 0x%04X)", _RED_("fail"), checksum, checksum2);
            ret = PM3_ESOFT;
        }

        // BCD pairs are transmitted least significant first.
        uint8_t r4 = buffer[0] >> 4;
        uint8_t r5 = buffer[0] & 0x0F;
        uint8_t r2 = buffer[1] >> 4;
        uint8_t r3 = buffer[1] & 0x0F;
        uint8_t r0 = buffer[2] >> 4;
        uint8_t r1 = buffer[2] & 0x0F;

        uint8_t fixed0 = buffer[3];
        uint8_t fixed1 = buffer[4];

        // validation 2
        if ((fields.six_digits || !r0) && (r0 < 10) && (r1 < 10) && (r2 < 10) && (r3 < 10) && (r4 < 10) && (r5 < 10)) {

            badgeId = r0 * 100000 + r1 * 10000 + r2 * 1000 + r3 * 100 + r4 * 10 + r5;
            PrintAndLogEx(SUCCESS, "Second Card: " _YELLOW_("%0*u"), fields.six_digits ? 6 : 5, badgeId);

            if ((fixed0 == FIXED_71) && (fixed1 == FIXED_40))
                PrintAndLogEx(DEBUG, "Fixed part {0 = 0x%02x, 1 = 0x%02x}", fixed0, fixed1);
            else
                PrintAndLogEx(DEBUG, "Bad fixed: {0 = 0x%02x (%02x), 1 = 0x%02x (%02x)}", fixed0, FIXED_71, fixed1, FIXED_40);

            if (isValid) {
                PrintAndLogEx(DEBUG, "Second checksum ( %s ) 0x%04X", _GREEN_("ok"), checksum);
            }
        } else {
            PrintAndLogEx(ERR, "Bad digits (0:%1x - 1:%1x - 2:%1x - 3:%1x - 4:%1x - 5:%1x)", r0, r1, r2, r3, r4, r5);
            return PM3_ESOFT;
        }
    }

    return ret;
}

static int CmdLFNedapDemod(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap demod",
                  "Try to find Nedap preamble, if found decode / descramble data",
                  "lf nedap demod"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    return demodNedap(true);
}
/* Index map (sample 1, MSB first)
 First block:
 preamble    Z subtype customer      idx/CRC interleave                      P
 1111111110  0 0101    101000001011 010001100100100001011010100110101100 1

 Second block:
 Z id2      Z id1      Z id0      Z fixed0   Z fixed1   ZZ crc[15..9] Z crc[8..0]
 0 00110011 0 10010000 0 00000100 0 01110001 0 01000000 00 1000101   0 111001111

     Tag ID is 049033 (BCD id0 || id1 || id2).
     CRC16-XMODEM over 33 90 04 71 40 = 8BCF; sample 2 = 437C.

configuration
lf t55xx wr -b 0 -d 00170082

1) uid 049033
lf t55xx wr -b 1 -d FF8B4168
lf t55xx wr -b 2 -d C90B5359
lf t55xx wr -b 3 -d 19A40087
lf t55xx wr -b 4 -d 120115CF

2) uid 001630
lf t55xx wr -b 1 -d FF8B6B20
lf t55xx wr -b 2 -d F19B84A3
lf t55xx wr -b 3 -d 18058007
lf t55xx wr -b 4 -d 1200857C

3) uid 39feff (invalid CRC and digit symbols)
lf t55xx wr -b 1 -d ffbfa73e
lf t55xx wr -b 2 -d 4c0003ff
lf t55xx wr -b 3 -d ffbfa73e
lf t55xx wr -b 4 -d 4c0003ff

*/

static int CmdLFNedapReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap reader",
                  "read a Nedap tag",
                  "lf nedap reader -@   -> continuous reader mode"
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

    int ret;
    do {
        ret = lf_read(false, 20000);
        if (ret == PM3_SUCCESS) {
            ret = demodNedap(!cm);
            if (ret != PM3_SUCCESS && cm == false) {
                PrintAndLogEx(FAILED, "No valid NEDAP tag found");
            }
        }
    } while (cm && (kbd_enter_pressed() == false));

    return cm ? PM3_SUCCESS : ret;
}

static int CmdLFNedapClone(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap clone",
                  "clone a Nedap tag to a T55x7, Q5/T5555 or EM4305/4469 tag.",
                  "lf nedap clone --st 1 --cc 101 --id 1337"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "st", "<dec>", "optional - sub type (0-15, default 5)"),
        arg_u64_1(NULL, "cc", "<dec>", "customer code (0-255 for subtypes 8-11, otherwise 0-4095)"),
        arg_u64_1(NULL, "id", "<dec>", "ID (0-999999 for subtypes 8-11, otherwise 0-99999)"),
        arg_lit0("l", "long", "optional - long (128), default to short (64)"),
        arg_lit0(NULL, "q5", "optional - specify writing to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - specify writing to EM4305/4469 tag"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t subtype_arg = arg_get_u64_def(ctx, 1, 5);
    uint64_t customer_arg = arg_get_u64_def(ctx, 2, 0);
    uint64_t id_arg = arg_get_u64_def(ctx, 3, 0);
    bool is_long = arg_get_lit(ctx, 4);
    bool q5 = arg_get_lit(ctx, 5);
    bool em = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    // Validations
    bool six_digits = (subtype_arg >= 8) && (subtype_arg <= 11);
    if (q5 && em) {
        PrintAndLogEx(FAILED, "Can't specify both Q5 and EM4305 at the same time");
        return PM3_EINVARG;
    }
    if (subtype_arg > 0xF) {
        PrintAndLogEx(FAILED, "out-of-range, valid subtype is between 0-15");
        return PM3_EINVARG;
    }

    if (customer_arg > (six_digits ? 0xFF : 0xFFF)) {
        PrintAndLogEx(FAILED, "out-of-range, customer code max value is %u for this subtype", six_digits ? 255 : 4095);
        return PM3_EINVARG;
    }

    if (id_arg > (six_digits ? 999999 : 99999)) {
        PrintAndLogEx(FAILED, "out-of-range, id max value is %u for this subtype", six_digits ? 999999 : 99999);
        return PM3_EINVARG;
    }

    uint8_t sub_type = (uint8_t)subtype_arg;
    uint16_t customer_code = (uint16_t)customer_arg;
    uint32_t id = (uint32_t)id_arg;
    PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _GREEN_("%0*u") " subtype: " _GREEN_("%1u") " customer code: " _GREEN_("%u / 0x%03X")
                  , is_long ? "128b" : "64b"
                  , six_digits ? 6 : 5
                  , id
                  , sub_type
                  , customer_code
                  , customer_code
                 );


    //NEDAP - compat mode, ASK/DIphase, data rate 64, 4 data blocks
    // DI-phase (CDP) T55x7_MODULATION_DIPHASE
    uint8_t max;
    uint32_t blocks[5] = {0};
    if (is_long) {
        max = 5;
        blocks[0] = T55X7_NEDAP_128_CONFIG_BLOCK;
    } else {
        max = 3;
        blocks[0] = T55X7_NEDAP_64_CONFIG_BLOCK;
    }
    char cardtype[16] = {"T55x7"};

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
        snprintf(cardtype, sizeof(cardtype), "EM4305/4469");
    }

    // generate nedap bitstream
    uint8_t data[16];
    if (nedap_generate(sub_type, customer_code, id, is_long, data) == false) {
        return PM3_EINVARG;
    }

    for (uint8_t i = 1; i < max ; i++) {
        blocks[i] = bytes_to_num(data + ((i - 1) * 4), 4);
    }

    PrintAndLogEx(SUCCESS, "Preparing to clone NEDAP to " _YELLOW_("%s") " tag", cardtype);
    print_blocks(blocks, max);

    int res;
    if (em) {
        res = em4x05_clone_tag(blocks, max, 0, false);
    } else {
        res = clone_t55xx_tag(blocks, max);
    }

    if (res == PM3_SUCCESS) {
        PrintAndLogEx(INFO, "The block 0 was changed (eXtended) which can be hard to detect.");
        PrintAndLogEx(INFO,  "Configure it manually " _YELLOW_("`lf t55xx config --rate 64 --BI -i -o 32`"));
    } else {
        PrintAndLogEx(NORMAL, "");
    }
    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`lf nedap reader`") " to verify");
    return res;
}

typedef struct {
    uint8_t kd[8];
    uint8_t kchall[8];
    uint8_t kresp[8];
    uint8_t rand_r[8];
    uint8_t expected_rand_rc[8];
    uint8_t expected_resp[8];
} nedap_auth_calculation_t;

static void NedapDeriveKeys(const uint8_t id[8], const uint8_t key[16], bool card_keys, nedap_auth_calculation_t *calculation) {
    if (card_keys) {
        memset(calculation->kd, 0, sizeof(calculation->kd));
        memcpy(calculation->kchall, key, 8);
        memcpy(calculation->kresp, key + 8, 8);
    } else {
        memcpy(calculation->kd, id, sizeof(calculation->kd));
        xor(calculation->kd, key, sizeof(calculation->kd));
        xor(calculation->kd, key + 8, sizeof(calculation->kd));
        des_encrypt(calculation->kchall, key, calculation->kd);
        des_encrypt(calculation->kresp, key + 8, calculation->kd);
    }
}

static int NedapLoadProfile(const char *filename, uint8_t data[sizeof(((lf_nedap_sim_t *)0)->id) + sizeof(((lf_nedap_sim_t *)0)->key)], lf_nedap_profile_t *profile) {
    uint8_t *file_data = NULL;
    size_t data_len = 0;
    int ret = loadFile_safeEx(filename, ".bin", (void **)&file_data, &data_len, false);

    if (ret == PM3_SUCCESS) {
        if (!nedap_profile_decode(file_data, data_len, profile)) {
            PrintAndLogEx(ERR, "Invalid Nedap profile: %s", filename);
            ret = PM3_EINVARG;
        } else {
            memcpy(data, file_data, data_len);
            profile->id = data;
            if (profile->keys != NULL) {
                profile->keys = data + profile->id_len;
            }
        }
        mbedtls_platform_zeroize(file_data, data_len);
    }
    free(file_data);
    return ret;
}

static int NedapParseProfile(const char *Cmd, bool create, uint8_t data[sizeof(((lf_nedap_sim_t *)0)->id) + sizeof(((lf_nedap_sim_t *)0)->key)], lf_nedap_profile_t *profile, char filename[FILE_PATH_SIZE]) {
    CLIParserContext *ctx;
    nedap_auth_calculation_t calculation = {0};
    uint8_t key[16] = {0};
    uint64_t subtype, customer, id;
    size_t arglen = 9;
    int filename_len = 0, ret = PM3_SUCCESS;
    bool has_file, no_flash, identity_args, key_args, is_long, six_digits, has_key = false, card_keys = false;

    void *argtable[11] = {
        arg_param_begin,
        arg_u64_0(NULL, "st", "<dec>", "optional - sub type (0-15, default 5)"),
        arg_u64_0(NULL, "cc", "<dec>", "customer code (0-255 for subtypes 8-11, otherwise 0-4095)"),
        arg_u64_0(NULL, "id", "<dec>", "ID (0-999999 for subtypes 8-11, otherwise 0-99999)"),
        arg_lit0("l", "long", "optional - long (128), default to short (64)"),
        arg_str0(NULL, "key,km", "<hex>", "master key (8 or 16 bytes); excludes --kchall/--kresp"),
        arg_str0(NULL, "kchall", "<hex>", "8-byte card challenge key; requires --kresp, excludes --km/--key"),
        arg_str0(NULL, "kresp", "<hex>", "8-byte card response key; requires --kchall"),
        arg_str0("f", "file", "<file>", create ? "output profile file; excludes --no-flash" : "input profile file; excludes identity and key arguments")
    };

    if (create) {
        argtable[arglen++] = arg_lit0(NULL, "no-flash", "print a C profile for the standalone source; excludes --file");
    }
    argtable[arglen++] = arg_param_end;

    CLIParserInit(&ctx, create ? "lf nedap create" : "lf nedap sim",
                  create ?
                  "Create a Nedap profile for simulation or standalone use (offline).\n"
                  "Choose --file for a binary profile or --no-flash for a C initializer.\n"
                  "Use --km to derive card keys, or provide both --kchall and --kresp.\n"
                  "Only card keys are stored in the profile." :
                  "Simulate a Nedap card from identity parameters or a profile file.\n"
                  "Use --km to derive card keys, or provide both --kchall and --kresp.\n"
                  "A profile file excludes identity and key arguments.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  create ?
                  "lf nedap create --st 5 --cc 101 --id 1337 --long -f card_a.bin\n"
                  "lf nedap create --st 9 --cc 101 --id 123456 --long --km 0123456789ABCDEF23456789ABCDEF01 -f card_b.bin\n"
                  "lf nedap create --st 5 --cc 0x123 --id 42425 --long --km 0123456789ABCDEF23456789ABCDEF01 --no-flash" :
                  "lf nedap sim --st 1 --cc 101 --id 1337\n"
                  "lf nedap sim --st 9 --cc 101 --id 123456 --long --km 0123456789ABCDEF23456789ABCDEF01\n"
                  "lf nedap sim --st 9 --cc 101 --id 123456 --long --kchall 0123456789ABCDEF --kresp FEDCBA9876543210\n"
                  "lf nedap sim -f card_a.bin"
                 );
    if (CLIParserParseString(ctx, Cmd, argtable, arglen, false) != 0) {
        ret = PM3_ESOFT;
    } else {
        subtype = arg_get_u64_def(ctx, 1, 5);
        customer = arg_get_u64_def(ctx, 2, 0);
        id = arg_get_u64_def(ctx, 3, 0);
        is_long = arg_get_lit(ctx, 4);
        six_digits = (subtype >= 8) && (subtype <= 11);
        has_file = (arg_get_str(ctx, 8)->count != 0);
        no_flash = create && (arg_get_lit(ctx, 9) != 0);
        identity_args = (arg_get_u64_count(ctx, 1) != 0) || (arg_get_u64_count(ctx, 2) != 0) || (arg_get_u64_count(ctx, 3) != 0) || is_long;
        key_args = (arg_get_str(ctx, 5)->count != 0) || (arg_get_str(ctx, 6)->count != 0) || (arg_get_str(ctx, 7)->count != 0);

        if ((CLIParamStrToBuf(arg_get_str(ctx, 8), (uint8_t *)filename, FILE_PATH_SIZE, &filename_len) != 0) || (has_file && (filename_len == 0))) {
            PrintAndLogEx(ERR, "Invalid filename for --file");
            ret = PM3_EINVARG;
        } else if (create && (has_file == no_flash)) {
            PrintAndLogEx(ERR, "Choose either --file or --no-flash");
            ret = PM3_EINVARG;
        } else if (!create && has_file) {
            if (identity_args || key_args) {
                PrintAndLogEx(ERR, "--file cannot be combined with identity or key arguments");
                ret = PM3_EINVARG;
            } else {
                ret = NedapLoadProfile(filename, data, profile);
            }
        } else if ((arg_get_u64_count(ctx, 2) == 0) || (arg_get_u64_count(ctx, 3) == 0)) {
            PrintAndLogEx(ERR, "Supply both --cc and --id");
            ret = PM3_EINVARG;
        } else if (subtype > 0xF) {
            PrintAndLogEx(FAILED, "out-of-range, valid subtype is between 0-15");
            ret = PM3_EINVARG;
        } else if (customer > (six_digits ? 0xFF : 0xFFF)) {
            PrintAndLogEx(FAILED, "out-of-range, customer code max value is %u for this subtype", six_digits ? 255 : 4095);
            ret = PM3_EINVARG;
        } else if (id > (six_digits ? 999999 : 99999)) {
            PrintAndLogEx(FAILED, "out-of-range, id max value is %u for this subtype", six_digits ? 999999 : 99999);
            ret = PM3_EINVARG;
        } else {
            ret = NedapParseKeys(arg_get_str(ctx, 5), arg_get_str(ctx, 6), arg_get_str(ctx, 7), key, &has_key, &card_keys);
            if (ret == PM3_SUCCESS) {
                // generate nedap bitstream
                if (nedap_generate((uint8_t)subtype, (uint16_t)customer, (uint32_t)id, is_long, data)) {
                    profile->id = data;
                    profile->id_len = is_long ? 16 : 8;
                    profile->keys = has_key ? data + profile->id_len : NULL;
                    if (has_key) {
                        NedapDeriveKeys(profile->id, key, card_keys, &calculation);
                        memcpy(data + profile->id_len, calculation.kchall, sizeof(calculation.kchall));
                        memcpy(data + profile->id_len + 8, calculation.kresp, sizeof(calculation.kresp));
                    }
                } else {
                    ret = PM3_EINVARG;
                }
            }
        }
    }
    CLIParserFree(ctx);
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(&calculation, sizeof(calculation));
    return ret;
}

static void NedapPrintCBytes(const uint8_t *data, size_t len) {
    size_t i;

    for (i = 0; i < len; i++) {
        PrintAndLogEx(NORMAL, "%s0x%02x" NOLF, (i == 0) ? "" : ", ", data[i]);
    }
}

static int CmdLFNedapCreate(const char *Cmd) {
    lf_nedap_profile_t profile = {.id = NULL, .id_len = 0, .keys = NULL};
    uint8_t data[sizeof(((lf_nedap_sim_t *)0)->id) + sizeof(((lf_nedap_sim_t *)0)->key)] = {0};
    char filename[FILE_PATH_SIZE] = {0};
    int ret = NedapParseProfile(Cmd, true, data, &profile, filename);

    if (ret == PM3_SUCCESS) {
        if (filename[0] == '\0') {
            PrintAndLogEx(NORMAL, "    {.id = (const uint8_t[]){" NOLF);
            NedapPrintCBytes(profile.id, profile.id_len);
            PrintAndLogEx(NORMAL, "}, .id_len = %u, .keys = " NOLF, profile.id_len);
            if (profile.keys != NULL) {
                PrintAndLogEx(NORMAL, "(const uint8_t[]){/* Kchall */ " NOLF);
                NedapPrintCBytes(profile.keys, 8);
                PrintAndLogEx(NORMAL, ", /* Kresp */ " NOLF);
                NedapPrintCBytes(profile.keys + 8, 8);
                PrintAndLogEx(NORMAL, "}" NOLF);
            } else {
                PrintAndLogEx(NORMAL, "NULL" NOLF);
            }
            PrintAndLogEx(NORMAL, "},");
        } else {
            (void)NedapDecode(profile.id, profile.id_len * 8);
            ret = saveFile(filename, ".bin", data, profile.id_len + ((profile.keys != NULL) ? 16 : 0));
        }
    }
    mbedtls_platform_zeroize(data, sizeof(data));
    return ret;
}

static int CmdLFNedapSim(const char *Cmd) {
    lf_nedap_profile_t profile = {.id = NULL, .id_len = 0, .keys = NULL};
    lf_nedap_sim_t request = {0};
    lf_asksim_t *payload = NULL;
    uint8_t data[sizeof(request.id) + sizeof(request.key)] = {0};
    char filename[FILE_PATH_SIZE] = {0};
    size_t bit_count;
    int ret = NedapParseProfile(Cmd, false, data, &profile, filename);

    if (ret == PM3_SUCCESS) {
        (void)NedapDecode(profile.id, profile.id_len * 8);
        if (profile.keys != NULL) {
            nedap_profile_to_sim(&profile, &request);
            clearCommandBuffer();
            SendCommandNG(CMD_LF_NEDAP_SIMULATE, (uint8_t *)&request, sizeof(request));
            ret = lfsim_wait_check(CMD_LF_NEDAP_SIMULATE);
        } else {
            bit_count = profile.id_len * 8;
            payload = calloc(1, sizeof(lf_asksim_t) + bit_count);
            if (payload == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                ret = PM3_EMALLOC;
            } else {
                // NEDAP,  Biphase = 2, clock 64, inverted,  (DIPhase == inverted BIphase)
                payload->encoding = 2;
                payload->invert = 1;
                payload->clock = 64;
                bytes_to_bytebits(profile.id, profile.id_len, payload->data);
                clearCommandBuffer();
                SendCommandNG(CMD_LF_ASK_SIMULATE, (uint8_t *)payload, sizeof(lf_asksim_t) + bit_count);
                ret = lfsim_wait_check(CMD_LF_ASK_SIMULATE);
            }
            free(payload);
        }
    }
    mbedtls_platform_zeroize(data, sizeof(data));
    mbedtls_platform_zeroize(&request, sizeof(request));
    return ret;
}

static void NedapAuthCalculate(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, nedap_auth_calculation_t *calculation) {
    NedapDeriveKeys(result->id, request->key, ((request->flags & NEDAP_AUTH_CARD_KEYS) != 0), calculation);
    des_decrypt(calculation->rand_r, result->chall, calculation->kchall);
    memcpy(calculation->expected_rand_rc, calculation->rand_r, sizeof(calculation->expected_rand_rc));
    xor(calculation->expected_rand_rc, result->id, sizeof(calculation->expected_rand_rc));
    calculation->expected_rand_rc[0] = (calculation->expected_rand_rc[0] & 0x0f) | (request->ctrl << 4);
    des_encrypt(calculation->expected_resp, calculation->expected_rand_rc, calculation->kresp);
}

static int NedapParseKeys(struct arg_str *km, struct arg_str *kchall, struct arg_str *kresp, uint8_t key[16], bool *has_key, bool *card_keys) {
    int ret = PM3_EINVARG;
    uint8_t chall_key[8] = {0}, resp_key[8] = {0};
    int km_len = 0, kchall_len = 0, kresp_len = 0;
    bool has_km = (km->count != 0);
    bool has_kchall = (kchall->count != 0);
    bool has_kresp = (kresp->count != 0);

    *has_key = false;
    *card_keys = false;
    if (CLIParamHexToBuf(km, key, 16, &km_len) != 0) {
        PrintAndLogEx(ERR, "Invalid hexadecimal value for --km/--key");
    } else if (CLIParamHexToBuf(kchall, chall_key, sizeof(chall_key), &kchall_len) != 0) {
        PrintAndLogEx(ERR, "Invalid hexadecimal value for --kchall");
    } else if (CLIParamHexToBuf(kresp, resp_key, sizeof(resp_key), &kresp_len) != 0) {
        PrintAndLogEx(ERR, "Invalid hexadecimal value for --kresp");
    } else if (has_km && (km_len != 8) && (km_len != 16)) {
        PrintAndLogEx(ERR, "--km/--key requires 8 or 16 bytes");
    } else if (has_kchall && (kchall_len != 8)) {
        PrintAndLogEx(ERR, "--kchall requires 8 bytes");
    } else if (has_kresp && (kresp_len != 8)) {
        PrintAndLogEx(ERR, "--kresp requires 8 bytes");
    } else if (has_kchall != has_kresp) {
        PrintAndLogEx(ERR, "Supply both --kchall and --kresp");
    } else if (has_km && has_kchall) {
        PrintAndLogEx(ERR, "--km/--key cannot be combined with --kchall/--kresp");
    } else {
        if (has_kchall) {
            memcpy(key, chall_key, sizeof(chall_key));
            memcpy(key + 8, resp_key, sizeof(resp_key));
        } else if (km_len == 8) {
            memcpy(key + 8, key, 8);
        }
        *has_key = has_km || has_kchall;
        *card_keys = has_kchall;
        ret = PM3_SUCCESS;
    }
    return ret;
}

static void NedapAuthPrint(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, const nedap_auth_calculation_t *calculation, bool verified, int status, bool verbose, bool verbose2) {
    const uint8_t tx_preamble = 0x9a;
    uint8_t tx_data[9] = {nedap_xs_prefix(request->ctrl)};
    bool card_keys = ((request->flags & NEDAP_AUTH_CARD_KEYS) != 0);
    bool keyless = ((request->flags & NEDAP_AUTH_KEYLESS) != 0);

    if (result->id_len != 0) {
        if (verbose2) {
            PrintAndLogEx(INFO, "<< Identity bits (biphase inverted RF/64, %u bits, MSB first):", result->id_len * 8);
            PrintAndLogEx(INFO, "<<   %s", sprint_bin(result->id, result->id_len));
        }
        PrintAndLogEx(INFO, "RF identity   : %s", sprint_hex_inrow(result->id, result->id_len));
        (void)NedapDecode(result->id, result->id_len * 8);
        if (verbose && (calculation != NULL)) {
            if (!card_keys) {
                PrintAndLogEx(INFO, "Km            : %s", sprint_hex_inrow(request->key, 16));
                PrintAndLogEx(INFO, "Km1           : %s", sprint_hex_inrow(request->key, 8));
                PrintAndLogEx(INFO, "Km2           : %s", sprint_hex_inrow(request->key + 8, 8));
            }
            PrintAndLogEx(INFO, "IdCard        : %s", sprint_hex_inrow(result->id, 8));
            if (!card_keys) {
                PrintAndLogEx(INFO, "Kd            : %s", sprint_hex_inrow(calculation->kd, 8));
            }
            PrintAndLogEx(INFO, "Kchall        : %s", sprint_hex_inrow(calculation->kchall, 8));
            PrintAndLogEx(INFO, "Kresp         : %s", sprint_hex_inrow(calculation->kresp, 8));
        }
        if (verbose || (request->ctrl != 0)) {
            PrintAndLogEx(INFO, "Ctrl          : %u (RF prefix %02X)", request->ctrl, nedap_xs_prefix(request->ctrl));
        }
        if (verbose) {
            PrintAndLogEx(INFO, "XS RF profile: 9A NRZ/128, gap %u, %02X||Chall Manchester/32, response biphase inverted/32", NEDAP_XS_GAP_CYCLES, nedap_xs_prefix(request->ctrl));
        }
    }
    if (calculation != NULL) {
        PrintAndLogEx(INFO, "RandR         : %s", sprint_hex_inrow(calculation->rand_r, 8));
    }
    if (result->flags & NEDAP_AUTH_PREPARED) {
        PrintAndLogEx(INFO, "Chall         : %s", sprint_hex_inrow(result->chall, 8));
    }
    if (calculation != NULL) {
        if (verbose) {
            PrintAndLogEx(INFO, "ExpectedRandRC: %s", sprint_hex_inrow(calculation->expected_rand_rc, 8));
        }
        PrintAndLogEx(INFO, "ExpectedResp  : %s", sprint_hex_inrow(calculation->expected_resp, 8));
    }
    if (verbose2 && (result->flags & NEDAP_AUTH_TRANSMITTED)) {
        memcpy(tx_data + 1, result->chall, sizeof(result->chall));
        PrintAndLogEx(INFO, ">> TX (MSB first):");
        PrintAndLogEx(INFO, ">>   Preamble, NRZ RF/128: %s", sprint_bin(&tx_preamble, sizeof(tx_preamble)));
        PrintAndLogEx(INFO, ">>   Gap: full field for %u carrier cycles", NEDAP_XS_GAP_CYCLES);
        PrintAndLogEx(INFO, ">>   %02X||Chall, Manchester RF/32: %s", tx_data[0], sprint_bin(tx_data, sizeof(tx_data)));
    }
    if (result->flags & NEDAP_AUTH_RECEIVED) {
        if (verbose2) {
            PrintAndLogEx(INFO, "<< RX bits (biphase inverted RF/32, MSB first; final 32 sync zeros):");
            PrintAndLogEx(INFO, "<<   00000000000000000000000000000000 | 1 | %s | 0000", sprint_bin(result->resp, sizeof(result->resp)));
        }
        PrintAndLogEx(INFO, "Resp          : %s", sprint_hex_inrow(result->resp, sizeof(result->resp)));
        if (verbose) {
            PrintAndLogEx(INFO, "RX frame: 64 bits, RF/32, start %u, 0 boundary errors", result->frame_start);
            PrintAndLogEx(INFO, "RX pattern: >=32 zero bits | 1 | 64 data bits | 0000");
        }
        if (keyless) {
            PrintAndLogEx(SUCCESS, "Response received");
        } else if (verified) {
            PrintAndLogEx(SUCCESS, "Response verified");
        } else {
            PrintAndLogEx(WARNING, "Response mismatch");
        }
    } else if (result->id_len == 0) {
        PrintAndLogEx(WARNING, "No complete identity acquired (status %d)", status);
    } else if (!(result->flags & NEDAP_AUTH_TRANSMITTED)) {
        PrintAndLogEx(WARNING, "ARM exchange stopped before TX completed (status %d)", status);
    } else {
        PrintAndLogEx(WARNING, "No complete RF/32 frame (status %d)", status);
    }
}

static int NedapAuthRun(lf_nedap_auth_t *request, bool capture, bool verbose, bool verbose2) {
    int ret;
    PacketResponseNG response;
    lf_nedap_auth_response_t result;
    nedap_auth_calculation_t calculation = {0};
    bool keyless = ((request->flags & NEDAP_AUTH_KEYLESS) != 0);
    bool calculated, verified = false;

    clearCommandBuffer();
    SendCommandNG(CMD_LF_NEDAP_AUTH, (uint8_t *)request, sizeof(*request));
    if (!WaitForResponseTimeout(CMD_LF_NEDAP_AUTH, &response, 6000)) {
        PrintAndLogEx(WARNING, "No AUTH reply; check the connection and update both client and device");
        return PM3_ETIMEOUT;
    }
    if (response.status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "Nedap authentication is not implemented by this device firmware");
        return response.status;
    }
    if ((response.status != PM3_SUCCESS) && (response.length == 0)) {
        PrintAndLogEx(WARNING, "AUTH failed (status %d)", response.status);
        return response.status;
    }
    if (response.length != sizeof(result)) {
        PrintAndLogEx(WARNING, "Unexpected AUTH reply length; update both client and device");
        return PM3_ESOFT;
    }

    memcpy(&result, response.data.asBytes, sizeof(result));
    if ((result.id_len != 0) && (result.id_len != 8) && (result.id_len != 16)) {
        PrintAndLogEx(WARNING, "Invalid AUTH identity length: %u", result.id_len);
        return PM3_ESOFT;
    }
    if (result.samples > NEDAP_XS_CAPTURE_SAMPLES) {
        PrintAndLogEx(WARNING, "Invalid AUTH capture length: %u", result.samples);
        return PM3_ESOFT;
    }
    if ((result.flags & ~(NEDAP_AUTH_PREPARED | NEDAP_AUTH_TRANSMITTED | NEDAP_AUTH_RECEIVED)) ||
            ((result.id_len == 0) && (result.flags != 0)) ||
            ((result.samples != 0) && !(result.flags & NEDAP_AUTH_TRANSMITTED)) ||
            ((result.flags & NEDAP_AUTH_TRANSMITTED) && !(result.flags & NEDAP_AUTH_PREPARED)) ||
            ((result.flags & NEDAP_AUTH_RECEIVED) && !(result.flags & NEDAP_AUTH_TRANSMITTED))) {
        PrintAndLogEx(WARNING, "Invalid AUTH reply flags");
        return PM3_ESOFT;
    }
    if ((result.id_len != 0) && !nedap_xs_identity_valid(result.id, result.id_len)) {
        PrintAndLogEx(WARNING, "Invalid AUTH identity");
        return PM3_ESOFT;
    }
    if ((result.flags & NEDAP_AUTH_RECEIVED) && (result.frame_start + (64 + 4) * NEDAP_XS_DATA_BIT_CYCLES > result.samples)) {
        PrintAndLogEx(WARNING, "Invalid AUTH response position");
        return PM3_ESOFT;
    }
    calculated = !keyless && (result.id_len != 0) && ((result.flags & NEDAP_AUTH_PREPARED) != 0);
    ret = response.status;
    if (calculated) {
        NedapAuthCalculate(request, &result, &calculation);
        verified = ((result.flags & NEDAP_AUTH_RECEIVED) != 0) && (memcmp(result.resp, calculation.expected_resp, sizeof(result.resp)) == 0);
    }
    if ((ret == PM3_SUCCESS) && (!(result.flags & NEDAP_AUTH_RECEIVED) || (!keyless && !verified))) {
        ret = PM3_ESOFT;
    }
    NedapAuthPrint(request, &result, calculated ? &calculation : NULL, verified, ret, verbose, verbose2);
    if (capture && (result.samples != 0)) {
        int download_status = getSamplesEx(0, result.samples, false, true);
        if (download_status == PM3_SUCCESS) {
            PrintAndLogEx(HINT, "RX window is in GraphBuffer: data save -f nedap-auth; data plot");
        } else if (ret == PM3_SUCCESS) {
            ret = download_status;
        }
    }
    return ret;
}

static int CmdLFNedapAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap auth",
                  "XS reader authentication on Proxmark3 and Proxmark5.\n"
                  "Receives 128 identity bits, or only the first 64 with --id64.\n"
                  "With Km or both card keys, verify the response; RandR is random unless --rnd or --chall is supplied.\n"
                  "Without keys, --chall is required; receive the response without verification.\n"
                  "Use --delay to adjust the start of 9A after the selected identity boundary.\n"
                  "The default delay is 3780 carrier cycles for both identity lengths.\n"
                  "Use --ctrl for a logical control nibble (0..15, default 0).\n"
                  "Use -v for keys and RF framing, -vv for binary streams, --capture for ADC samples.",
                  "lf nedap auth --chall 0123456789ABCDEF --ctrl 0 -vv\n"
                  "lf nedap auth --km 0123456789ABCDEF -vv\n"
                  "lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 -vv\n"
                  "lf nedap auth --kchall 0123456789ABCDEF --kresp FEDCBA9876543210 --rnd 0123456789ABCDEF\n"
                  "lf nedap auth --key 0123456789ABCDEF23456789ABCDEF01 --chall 0123456789ABCDEF --capture\n"
                  "lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --rnd 0123456789ABCDEF --ctrl 0 -vv"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key,km", "<hex>", "Km: 8 bytes (Km1=Km2) or 16 bytes (Km1||Km2)"),
        arg_str0(NULL, "kchall", "<hex>", "8-byte card challenge key; requires --kresp, excludes --km/--key"),
        arg_str0(NULL, "kresp", "<hex>", "8-byte card response key; requires --kchall"),
        arg_str0(NULL, "rnd", "<hex>", "8-byte RandR; requires a key; otherwise random with a key"),
        arg_str0(NULL, "chall", "<hex>", "8-byte challenge to send directly, with or without keys; excludes --rnd"),
        arg_lit0(NULL, "capture", "download the response ADC samples into GraphBuffer"),
        arg_litn("v", "verbose", 0, 2, "-v: keys, intermediate values and RF framing; -vv: also binary RF streams"),
        arg_int0(NULL, "delay", "<cycles>", "TX delay after selected ID, default 3780 (0..32768)"),
        arg_lit0(NULL, "id64", "receive only the first 64 identity bits"),
        arg_int0(NULL, "ctrl", "<0..15>", "logical control nibble, default 0; RF prefix = ctrl << 2"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    lf_nedap_auth_t request = {0};
    uint8_t chall[8] = {0};
    int rand_len = 0, chall_len = 0;
    bool has_key = false, card_keys = false;
    int key_status = NedapParseKeys(arg_get_str(ctx, 1), arg_get_str(ctx, 2), arg_get_str(ctx, 3), request.key, &has_key, &card_keys);
    if (key_status != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return key_status;
    }
    if (CLIParamHexToBuf(arg_get_str(ctx, 4), request.input, sizeof(request.input), &rand_len) != 0) {
        PrintAndLogEx(ERR, "Invalid hexadecimal value for --rnd");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (CLIParamHexToBuf(arg_get_str(ctx, 5), chall, sizeof(chall), &chall_len) != 0) {
        PrintAndLogEx(ERR, "Invalid hexadecimal value for --chall");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool has_rand = arg_get_str(ctx, 4)->count != 0;
    bool has_chall = arg_get_str(ctx, 5)->count != 0;
    bool capture = arg_get_lit(ctx, 6);
    bool verbose = arg_get_lit(ctx, 7);
    bool verbose2 = arg_get_lit(ctx, 7) > 1;
    int tx_delay = arg_get_int_def(ctx, 8, NEDAP_AUTH_DEFAULT_DELAY);
    bool first_id = arg_get_lit(ctx, 9);
    int ctrl = arg_get_int_def(ctx, 10, 0);
    if (!has_key && !has_chall && !has_rand) {
        PrintAndLogEx(ERR, "Supply --km, both --kchall and --kresp, or --chall without keys");
        CLIParserPrintHelp(ctx);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (has_rand && (rand_len != 8)) {
        PrintAndLogEx(ERR, "--rnd requires 8 bytes");
        return PM3_EINVARG;
    }
    if (has_chall && (chall_len != 8)) {
        PrintAndLogEx(ERR, "--chall requires 8 bytes");
        return PM3_EINVARG;
    }
    if (has_rand && has_chall) {
        PrintAndLogEx(ERR, "--rnd and --chall are mutually exclusive");
        return PM3_EINVARG;
    }
    bool keyless = !has_key;
    if (keyless && has_rand) {
        PrintAndLogEx(ERR, "--rnd requires a key; use --chall without keys");
        return PM3_EINVARG;
    }
    if ((tx_delay < 0) || (tx_delay > NEDAP_AUTH_MAX_DELAY)) {
        PrintAndLogEx(ERR, "Invalid TX delay: use 0..%u carrier cycles", NEDAP_AUTH_MAX_DELAY);
        return PM3_EINVARG;
    }
    if ((ctrl < 0) || (ctrl > NEDAP_AUTH_MAX_CTRL)) {
        PrintAndLogEx(ERR, "Invalid control: use 0..%u", NEDAP_AUTH_MAX_CTRL);
        return PM3_EINVARG;
    }

    request.tx_delay = tx_delay;
    request.ctrl = ctrl;
    if (first_id) {
        request.flags |= NEDAP_AUTH_FIRST_ID;
    }
    if (keyless) {
        request.flags |= NEDAP_AUTH_KEYLESS | NEDAP_AUTH_CHALLENGE;
    } else if (card_keys) {
        request.flags |= NEDAP_AUTH_CARD_KEYS;
    }
    if (has_chall) {
        request.flags |= NEDAP_AUTH_CHALLENGE;
        memcpy(request.input, chall, sizeof(chall));
    } else if (!has_rand) {
        int ret = pcrypto_rng_fill_oneshot(request.input, sizeof(request.input), "nedap-xs-reader");
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }
    return NedapAuthRun(&request, capture, verbose, verbose2);
}

#define NEDAP_SNIFF_WINDOW 32768
#define NEDAP_SNIFF_OVERLAP (NEDAP_SNIFF_WINDOW / 2)
#define NEDAP_SNIFF_NORMALIZED (NEDAP_SNIFF_WINDOW + NEDAP_SNIFF_OVERLAP / 2)
// RF/32 half-bit: 16 samples, with two samples of clock tolerance.
#define NEDAP_SNIFF_HALF_BIT_MIN 14
#define NEDAP_SNIFF_HALF_BIT_MAX 18
// Try the edge and the preceding bit, each at phases 0, -1, +1, ... -8, +8.
#define NEDAP_SNIFF_ID_PHASES 17

typedef struct {
    uint8_t raw[NEDAP_SNIFF_WINDOW];
    double input[NEDAP_SNIFF_WINDOW];
    uint8_t samples[NEDAP_SNIFF_NORMALIZED];
    uint8_t levels[NEDAP_SNIFF_NORMALIZED];
    uint8_t identity[16];
    uint8_t id_len;
    uint8_t challenge[9];
    bool has_challenge;
    bool pending;
    bool verbose;
    unsigned raw_count;
    unsigned quiet;
    double scale;
    uint64_t origin;
    uint64_t cursor;
    uint64_t challenge_end;
    uint64_t quiet_cursor;
    uint64_t identities;
    uint64_t challenges;
    uint64_t responses;
} nedap_sniff_t;

static bool NedapSniffClock(const uint8_t *samples, unsigned count, double *period) {
    unsigned lo = 255, hi = 0;
    for (unsigned i = 0; i < count; i++) {
        lo = MIN(lo, samples[i]);
        hi = MAX(hi, samples[i]);
    }
    bool ret = false;
    // At least 32 nominal bit periods and 32 ADC levels of contrast.
    if ((count >= 1024) && (hi - lo >= 32)) {
        unsigned threshold = lo + (hi - lo) * 3 / 4;
        unsigned middle = lo + (hi - lo) / 2;
        unsigned at[32], tick[32], previous = 0, used = 0, ticks = 0;
        bool high = false;
        for (unsigned i = 0; (i < count) && !ret; i++) {
            if (samples[i] <= middle) {
                high = false;
            }
            if (!high && (samples[i] >= threshold)) {
                high = true;
                unsigned gap = i - previous;
                // Round to half-bits; accept rising-edge gaps of one to four bits.
                unsigned units = (gap + 8) / 16;
                if ((used == 0) || (units < 2) || (units > 8) || (gap < NEDAP_SNIFF_HALF_BIT_MIN * units) || (gap > NEDAP_SNIFF_HALF_BIT_MAX * units)) {
                    used = 0;
                    ticks = 0;
                } else {
                    ticks += units;
                }
                previous = i;
                if (used == ARRAYLEN(at)) {
                    memmove(at, at + 1, (ARRAYLEN(at) - 1) * sizeof(at[0]));
                    memmove(tick, tick + 1, (ARRAYLEN(tick) - 1) * sizeof(tick[0]));
                    used--;
                }
                at[used] = i;
                tick[used++] = ticks;
                if (used == ARRAYLEN(at)) {
                    double sx = 0, sy = 0, sxx = 0, sxy = 0;
                    for (unsigned j = 0; j < used; j++) {
                        sx += tick[j];
                        sy += at[j];
                        sxx += (double)tick[j] * tick[j];
                        sxy += (double)tick[j] * at[j];
                    }
                    double slope = (used * sxy - sx * sy) / (used * sxx - sx * sx);
                    double intercept = (sy - slope * sx) / used;
                    double error = 0;
                    for (unsigned j = 0; j < used; j++) {
                        error = MAX(error, fabs(at[j] - intercept - slope * tick[j]));
                    }
                    // Manchester rising fronts may be separated by half-bit intervals.
                    // Bound the fit residual to two samples at every measured edge.
                    ret = ((slope >= NEDAP_SNIFF_HALF_BIT_MIN) && (slope <= NEDAP_SNIFF_HALF_BIT_MAX) && (error <= 2));
                    if (ret) {
                        *period = 2 * slope;
                    }
                }
            }
        }
    }
    return ret;
}

static uint64_t NedapSniffPosition(const nedap_sniff_t *sniff, unsigned sample) {
    return sniff->origin + (uint64_t)(sample * sniff->scale + 0.5);
}

static unsigned NedapSniffCursor(const nedap_sniff_t *sniff) {
    unsigned ret = 0;

    if (sniff->cursor > sniff->origin) {
        ret = (unsigned)((sniff->cursor - sniff->origin) / sniff->scale + 0.5);
    }
    return ret;
}

static bool NedapSniffIdentityBlock(const uint8_t *levels, unsigned count, unsigned at, uint8_t data[8]) {
    bool ret = ((at <= count) && (count - at >= 64 * NEDAP_XS_ID_BIT_CYCLES));

    if (ret) {
        uint8_t halves[128];
        // Sample the centre of each RF/64 half-bit.
        for (size_t i = 0; i < sizeof(halves); i++) {
            halves[i] = levels[at + i * 32 + 16];
        }
        size_t bits = sizeof(halves);
        int offset = 0;
        ret = ((BiphaseRawDecode(halves, &bits, &offset, 1) == 0) && (offset == 0) && (bits == 64) && (bits_to_array(halves, bits, data) == PM3_SUCCESS));
    }
    return ret;
}

static bool NedapSniffIdentity(nedap_sniff_t *sniff, unsigned count, unsigned limit, unsigned from, unsigned *start, uint8_t data[16], uint8_t *length) {
    *length = 0;
    bool ret = false;
    signal_t *signal = getSignalProperties(), saved = *signal;
    if ((from < limit) && (from < count) && (count - from >= (64 + sizeof(preamble)) * NEDAP_XS_ID_BIT_CYCLES)) {
        unsigned origin = (from > 64) ? from - 64 : 0;
        computeSignalProperties(sniff->samples + origin, count - origin);
        int high, low;
        getHiLo(&high, &low, 75, 75);
        bool level = (sniff->samples[origin] >= signal->mean);
        for (unsigned i = origin; i < count; i++) {
            if (sniff->samples[i] >= high) {
                level = true;
            } else if (sniff->samples[i] <= low) {
                level = false;
            }
            sniff->levels[i] = level;
        }
        // Include one preceding bit and the eight-sample phase margin.
        for (unsigned edge = MAX(origin, (from > 8) ? from - 8 : 0); !ret && !signal->isnoise && (edge < limit + 64 + 8) && (edge < count); edge++) {
            if ((edge == origin) || (sniff->levels[edge] != sniff->levels[edge - 1])) {
                // The first identity bit may have no edge against the preceding idle level.
                for (int shift = 0; (shift < 2 * NEDAP_SNIFF_ID_PHASES) && !ret; shift++) {
                    unsigned anchor = edge;
                    if (shift >= NEDAP_SNIFF_ID_PHASES) {
                        if (edge < 64) {
                            continue;
                        }
                        anchor -= 64;
                    }
                    int phase = shift % NEDAP_SNIFF_ID_PHASES;
                    if (((phase % 2) != 0) && (anchor < (unsigned)((phase + 1) / 2))) {
                        continue;
                    }
                    unsigned at = ((phase % 2) != 0) ? anchor - (phase + 1) / 2 : anchor + phase / 2;
                    bool match = ((at >= from) && (at < limit) && (at <= count) && (count - at >= (64 + sizeof(preamble)) * NEDAP_XS_ID_BIT_CYCLES));
                    for (unsigned i = 0; match && (i < sizeof(preamble)); i++) {
                        match = ((sniff->levels[at + i * 64 + 16] == sniff->levels[at + i * 64 + 48]) == preamble[i]);
                    }
                    if (match && NedapSniffIdentityBlock(sniff->levels, count, at, data) && nedap_xs_identity_valid(data, 8)) {
                        unsigned next = at + 64 * NEDAP_XS_ID_BIT_CYCLES;
                        if (NedapSniffIdentityBlock(sniff->levels, count, next, data + 8) && nedap_xs_identity_valid(data, 16)) {
                            *length = 16;
                        } else {
                            // A following preamble distinguishes a short identity from a partial extension.
                            for (unsigned i = 0; match && (i < sizeof(preamble)); i++) {
                                match = ((sniff->levels[next + i * 64 + 16] == sniff->levels[next + i * 64 + 48]) == preamble[i]);
                            }
                            if (match) {
                                *length = 8;
                            }
                        }
                        ret = (*length != 0);
                        if (ret) {
                            *start = at;
                        }
                    }
                }
            }
        }
    }
    *signal = saved;
    return ret;
}

static void NedapSniffPrint(nedap_sniff_t *sniff, const uint8_t *response) {
    if (sniff->pending || (response != NULL)) {
        char identity[128] = "Raw:?";
        if (sniff->id_len != 0) {
            uint8_t buffer[5];
            nedap_identity_unpack(sniff->identity, buffer);
            nedap_identity_fields_t fields;
            if (NedapIdentityFields(buffer, &fields)) {
                snprintf(identity, sizeof(identity), "Raw:%s (%ub) subtype:%u cc:%u/0x%03X id:%0*u"
                         , sprint_hex_inrow(sniff->identity, sniff->id_len)
                         , sniff->id_len * 8
                         , fields.subtype
                         , fields.customer_code
                         , fields.customer_code
                         , fields.six_digits ? 6 : 5
                         , fields.card_number
                        );
            }
        }
        char challenge[48] = "";
        if (sniff->has_challenge) {
            snprintf(challenge, sizeof(challenge), " ctrl:%u chall:%s"
                     , sniff->challenge[0] >> 2
                     , sprint_hex_inrow(sniff->challenge + 1, 8)
                    );
        }
        char resp[24] = "";
        if (response != NULL) {
            snprintf(resp, sizeof(resp), " resp:%s", sprint_hex_inrow(response, 8));
        }
        PrintAndLogEx(INFO, "%s%s%s", identity, challenge, resp);
        sniff->has_challenge = false;
        sniff->pending = false;
    }
}

static void NedapSniffExpire(nedap_sniff_t *sniff, unsigned end) {
    unsigned at = 0;
    if (sniff->quiet_cursor > sniff->origin) {
        at = (unsigned)((sniff->quiet_cursor - sniff->origin) / sniff->scale + 0.5);
    }
    for (; (sniff->id_len != 0) && (at + 64 <= end); at += 64) {
        unsigned lo = 255, hi = 0;
        for (unsigned i = at; i < at + 64; i++) {
            lo = MIN(lo, sniff->samples[i]);
            hi = MAX(hi, sniff->samples[i]);
        }
        // A 64-sample block is quiet within eight ADC levels peak-to-peak.
        sniff->quiet = (hi - lo <= 8) ? sniff->quiet + 64 : 0;
        sniff->quiet_cursor = NedapSniffPosition(sniff, at + 64);
        if (sniff->quiet >= NEDAP_XS_CAPTURE_SAMPLES) {
            NedapSniffPrint(sniff, NULL);
            sniff->id_len = 0;
            sniff->quiet_cursor = NedapSniffPosition(sniff, end);
        }
    }
}

static void NedapSniffIdentities(nedap_sniff_t *sniff, unsigned count, unsigned limit) {
    uint8_t identity[16], length;
    unsigned from = NedapSniffCursor(sniff), start;

    while (NedapSniffIdentity(sniff, count, limit, from, &start, identity, &length)) {
        NedapSniffExpire(sniff, start);
        bool same = ((sniff->id_len != 0) && (memcmp(sniff->identity, identity, MIN(sniff->id_len, length)) == 0));
        if (!same || sniff->has_challenge) {
            NedapSniffPrint(sniff, NULL);
        }
        if (!same || (length > sniff->id_len)) {
            memcpy(sniff->identity, identity, length);
            sniff->id_len = length;
            sniff->pending = true;
        }
        from = start + length * 8 * NEDAP_XS_ID_BIT_CYCLES;
        sniff->cursor = NedapSniffPosition(sniff, from);
        sniff->quiet_cursor = sniff->cursor;
        sniff->quiet = 0;
        sniff->identities++;
        if (sniff->verbose) {
            PrintAndLogEx(INFO, "%" PRIu64 "..%" PRIu64 " << Biphase inv RF/64 ID:%s"
                          , NedapSniffPosition(sniff, start)
                          , sniff->cursor
                          , sprint_hex_inrow(identity, length)
                         );
        }
    }
}

static bool NedapSniffChallenge(const uint8_t *samples, unsigned count, unsigned at, unsigned *start, uint8_t data[9]) {
    bool ret = false;

    if ((at >= 64) && (at <= count) && (count - at >= NEDAP_XS_DATA_CYCLES + NEDAP_XS_PHASE_AFTER)) {
        unsigned lo = 255, hi = 0, before = 0;
        // Measure 40 idle samples, leaving eight samples clear of the edge.
        for (unsigned i = at - 48; i < at - 8; i++) {
            lo = MIN(lo, samples[i]);
            hi = MAX(hi, samples[i]);
            before += samples[i];
        }
        // Allow up to 24 ADC levels peak-to-peak on the idle plateau.
        if ((hi - lo) <= 24) {
            unsigned after = 0;
            // Skip the edge and average eight samples of the first low half-bit.
            for (unsigned i = at + 2; i < at + 10; i++) {
                after += samples[i];
            }
            // Compare 40- and 8-sample sums: the mean must drop by more than eight ADC levels.
            if (before > (5 * after + 8 * 40)) {
                unsigned phase = at;
                ret = nedap_xs_decode_challenge(samples, count, &phase, data);
                if (ret) {
                    *start = phase;
                }
            }
        }
    }
    return ret;
}

static unsigned NedapSniffResponseBegin(const uint8_t *samples, unsigned data_start) {
    // The minimum prefix is 32 zero bits followed by the start bit.
    unsigned start = data_start - 33 * NEDAP_XS_DATA_BIT_CYCLES;
    bool more = true;

    // Exclude the entire zero prefix from Manchester challenge detection.
    while (more && (start >= NEDAP_XS_DATA_BIT_CYCLES)) {
        unsigned a = 0, b = 0, c = 0;
        // Eight centre samples from each of three consecutive half-bits.
        for (unsigned i = 0; i < 8; i++) {
            a += samples[start - 28 + i];
            b += samples[start - 12 + i];
            c += samples[start + 4 + i];
        }
        // Eight-sample sums require more than four ADC levels of contrast.
        more = (((a + 32 < b) && (c + 32 < b)) || ((b + 32 < a) && (b + 32 < c)));
        if (more) {
            start -= NEDAP_XS_DATA_BIT_CYCLES;
        }
    }
    return start;
}

static int NedapSniffDecode(nedap_sniff_t *sniff, bool final) {
    double period;
    if (NedapSniffClock(sniff->raw, sniff->raw_count, &period)) {
        sniff->scale = period / NEDAP_XS_DATA_BIT_CYCLES;
        if (sniff->verbose) {
            PrintAndLogEx(INFO, "RF/32 clock: %.5f captured samples", period);
        }
    }
    unsigned count = 0;
    int ret = PM3_SUCCESS;
    if (sniff->raw_count >= 64) {
        for (unsigned i = 0; i < sniff->raw_count; i++) {
            sniff->input[i] = sniff->raw[i];
        }
        size_t normalized_count = 0;
        double *normalized = pm3_resample(sniff->input, sniff->raw_count, 1.0 / sniff->scale, &normalized_count);
        if (normalized != NULL) {
            count = MIN(normalized_count, sizeof(sniff->samples));
            for (unsigned i = 0; i < count; i++) {
                sniff->samples[i] = normalized[i] + 0.5;
            }
        } else {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
            ret = PM3_EMALLOC;
        }
        free(normalized);
    }
    if (ret == PM3_SUCCESS) {
        unsigned retained = final ? 0 : NEDAP_SNIFF_OVERLAP;
        unsigned limit = final ? count : (unsigned)((sniff->raw_count - retained) / sniff->scale);
        unsigned at = NedapSniffCursor(sniff), response_begin = count;
        bool searched = false;
        nedap_xs_response_t response = {0};
        while (at < limit) {
            if (!searched) {
                // Require the 33-bit prefix, 64 data bits and four trailing zero bits.
                for (unsigned i = at + 33 * NEDAP_XS_DATA_BIT_CYCLES; !response.found && (i + 68 * NEDAP_XS_DATA_BIT_CYCLES <= count); i++) {
                    response = nedap_xs_frame_at(sniff->samples, count, i);
                }
                response_begin = response.found ? NedapSniffResponseBegin(sniff->samples, response.start) : count;
                searched = true;
            }
            unsigned start;
            uint8_t challenge[9];
            // Keep the eight-sample boundary margin out of Manchester detection.
            if (response.found && (at + 8 >= response_begin)) {
                NedapSniffIdentities(sniff, response_begin, response_begin);
                NedapSniffExpire(sniff, response_begin);
                if (sniff->has_challenge && (NedapSniffPosition(sniff, response.start) > sniff->challenge_end + NEDAP_XS_CAPTURE_SAMPLES * sniff->scale)) {
                    NedapSniffPrint(sniff, NULL);
                }
                if (sniff->verbose) {
                    PrintAndLogEx(INFO, "%" PRIu64 "..%" PRIu64 " << Biphase inv RF/32 Resp:%s"
                                  , NedapSniffPosition(sniff, response.start)
                                  , NedapSniffPosition(sniff, response.start + 64 * NEDAP_XS_DATA_BIT_CYCLES)
                                  , sprint_hex_inrow(response.data, sizeof(response.data))
                                 );
                }
                NedapSniffPrint(sniff, response.data);
                sniff->responses++;
                at = response.start + 68 * NEDAP_XS_DATA_BIT_CYCLES;
                sniff->cursor = NedapSniffPosition(sniff, at);
                sniff->quiet_cursor = sniff->cursor;
                sniff->quiet = 0;
                response.found = false;
                searched = false;
            } else if (NedapSniffChallenge(sniff->samples, count, at, &start, challenge)) {
                NedapSniffIdentities(sniff, start, start);
                NedapSniffExpire(sniff, start);
                if (sniff->has_challenge) {
                    NedapSniffPrint(sniff, NULL);
                }
                memcpy(sniff->challenge, challenge, sizeof(challenge));
                sniff->has_challenge = true;
                sniff->pending = true;
                sniff->challenge_end = NedapSniffPosition(sniff, start + NEDAP_XS_DATA_CYCLES);
                sniff->quiet_cursor = sniff->challenge_end;
                sniff->quiet = 0;
                sniff->challenges++;
                if (sniff->verbose) {
                    PrintAndLogEx(INFO, "%" PRIu64 "..%" PRIu64 " >> Manchester RF/32 ctrl:%u chall:%s"
                                  , NedapSniffPosition(sniff, start)
                                  , sniff->challenge_end
                                  , challenge[0] >> 2
                                  , sprint_hex_inrow(challenge + 1, 8)
                                 );
                }
                at = start + NEDAP_XS_DATA_CYCLES;
                sniff->cursor = NedapSniffPosition(sniff, at);
            } else {
                at++;
            }
        }
        NedapSniffIdentities(sniff, count, limit);
        NedapSniffExpire(sniff, limit);
        sniff->cursor = MAX(sniff->cursor, sniff->origin + sniff->raw_count - retained);
        if (sniff->has_challenge && (sniff->cursor > sniff->challenge_end + NEDAP_XS_CAPTURE_SAMPLES * sniff->scale)) {
            NedapSniffPrint(sniff, NULL);
        }
        if (!final) {
            memmove(sniff->raw, sniff->raw + sniff->raw_count - retained, retained);
            sniff->origin += sniff->raw_count - retained;
            sniff->raw_count = retained;
        }
    }
    return ret;
}

static int NedapSniffGraph(nedap_sniff_t *sniff) {
    if (!HasGraphData()) {
        return PM3_ENODATA;
    }

    size_t received = 0;
    while (received < g_GraphTraceLen) {
        size_t room = MIN(sizeof(sniff->raw) - sniff->raw_count, g_GraphTraceLen - received);
        for (size_t i = 0; i < room; i++) {
            sniff->raw[sniff->raw_count + i] = MAX(-128, MIN(127, g_GraphBuffer[received + i])) + 128;
        }
        sniff->raw_count += room;
        received += room;
        if (sniff->raw_count == sizeof(sniff->raw)) {
            int ret = NedapSniffDecode(sniff, false);
            if (ret != PM3_SUCCESS) {
                return ret;
            }
        }
    }
    return NedapSniffDecode(sniff, true);
}

static int NedapSniffStream(nedap_sniff_t *sniff) {
    int ret = set_fpga_mode(FPGA_BITSTREAM_LF);
    if (ret != PM3_SUCCESS) {
        return ret;
    }
    clearCommandBuffer();
    ret = StartRawDataStream(1024 * 1024);
    if (ret != PM3_SUCCESS) {
        if (ret == PM3_EMALLOC) {
            PrintAndLogEx(WARNING, "Failed to allocate memory");
        }
        return ret;
    }

    PrintAndLogEx(INFO, "Sniffing; Enter or the device button to stop");
    lf_sample_payload_t payload = {.samples = 0, .realtime = true, .verbose = false};
    SendCommandNG(CMD_LF_SNIFF_RAW_ADC, (uint8_t *)&payload, sizeof(payload));

    int decoded = PM3_SUCCESS;
    uint64_t last = msclock();
    uint64_t stopped = 0;
    bool stopping = false;
    while (true) {
        if (!stopping && (kbd_enter_pressed() || (msclock() - last > 1000) || (ret != PM3_SUCCESS))) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            if (!WaitForTxIdle(1000) && (ret == PM3_SUCCESS)) {
                ret = PM3_ETIMEOUT;
            }
            stopping = true;
            stopped = msclock();
        }

        // After a decoder failure, drain without retrying its failed window.
        if (decoded != PM3_SUCCESS) {
            sniff->raw_count = 0;
        }
        int got = ReadRawDataStream(sniff->raw + sniff->raw_count,
                                    sizeof(sniff->raw) - sniff->raw_count,
                                    stopping ? 100 : 20);
        if (got > 0) {
            last = msclock();
            if (decoded == PM3_SUCCESS) {
                sniff->raw_count += got;
                if (sniff->raw_count == sizeof(sniff->raw)) {
                    decoded = NedapSniffDecode(sniff, false);
                    if (ret == PM3_SUCCESS) {
                        ret = decoded;
                    }
                }
            }
        } else if (got < 0) {
            if (ret == PM3_SUCCESS) {
                ret = got;
            }
            if (stopping) {
                if ((got == PM3_ENOTTY) || IsCommunicationThreadDead()) {
                    break;
                }
                // Persistent errors cannot wait; RX still counts discarded transport bytes.
                size_t transferred = GetCommunicationRawReceiveNum();
                msleep(100);
                if (GetCommunicationRawReceiveNum() == transferred) {
                    break;
                }
            }
        } else if (stopping) {
            break;
        }

        // Bound shutdown if the device continues sending after the stop command.
        if (stopping && (msclock() - stopped >= 2000)) {
            PrintAndLogEx(WARNING, "Raw capture did not drain before the stop timeout");
            if (ret == PM3_SUCCESS) {
                ret = PM3_ETIMEOUT;
            }
            break;
        }
    }
    StopRawDataStream();
    clearCommandBuffer();

    if (decoded == PM3_SUCCESS) {
        decoded = NedapSniffDecode(sniff, true);
        if (ret == PM3_SUCCESS) {
            ret = decoded;
        }
    }
    if (ret == PM3_EOVFLOW) {
        PrintAndLogEx(WARNING, "Raw capture overflow: host processing could not keep up; only samples before the loss were decoded");
    } else if (ret != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Raw capture stopped (%d)", ret);
    }
    return ret;
}

static int NedapSniffCapture(nedap_sniff_t *sniff, bool continuous, uint64_t samples) {
    sample_config saved;
    int ret = lf_getconfig(&saved);
    if (ret != PM3_SUCCESS) {
        return ret;
    }

    sample_config config = saved;
    config.divisor = LF_DIVISOR_125;
    config.bits_per_sample = 8;
    config.decimation = 1;
    config.averaging = false;
    config.trigger_threshold = 0;
    config.samples_to_skip = 0;
    config.verbose = false;
    ret = lf_setconfig(&config);
    if (ret == PM3_SUCCESS) {
        if (continuous) {
            ret = NedapSniffStream(sniff);
        } else {
            // An empty transfer must not leave the previous capture available to the decoder.
            ClearGraph(false);
            ret = lf_sniff(true, false, samples);
            if ((ret == PM3_SUCCESS) || ((ret == PM3_ETIMEOUT) && (g_GraphTraceLen != 0))) {
                int decoded = NedapSniffGraph(sniff);
                if (ret == PM3_SUCCESS) {
                    ret = decoded;
                }
            }
        }
    }
    saved.verbose = false;
    int restored = lf_setconfig(&saved);
    return (ret == PM3_SUCCESS) ? restored : ret;
}

static int CmdLFNedapSniff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap sniff",
                  "Passively decode Nedap identity and XS ctrl/challenge/response exchanges.\n"
                  "Finite captures remain in the GraphBuffer for data plot / data save.\n"
                  "Use -@ for continuous USB sampling with bounded client buffers.\n"
                  "Offline input must be sampled at 125 kS/s, 8 bits per sample, without decimation.",
                  "lf nedap sniff\n"
                  "lf nedap sniff -s 500000\n"
                  "lf nedap sniff -@\n"
                  "lf nedap sniff -1 -v");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("1", NULL, "decode the current GraphBuffer without capturing"),
        arg_u64_0("s", "samples", "<dec>", "sample limit (default: 500000; incompatible with -1 and -@)"),
        arg_lit0("v", "verbose", "show sample positions and RF encodings"),
        arg_lit0("@", NULL, "capture continuously until Enter or the device button"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool offline = arg_get_lit(ctx, 1);
    uint64_t samples = arg_get_u64_def(ctx, 2, 500000);
    bool has_samples = (arg_get_u64_count(ctx, 2) != 0);
    bool verbose = arg_get_lit(ctx, 3);
    bool continuous = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    if (offline && continuous) {
        PrintAndLogEx(WARNING, "Options -1 and -@ cannot be combined");
        return PM3_EINVARG;
    }
    if (has_samples && (offline || continuous)) {
        PrintAndLogEx(WARNING, "Option -s cannot be combined with -1 or -@");
        return PM3_EINVARG;
    }
    if (samples == 0) {
        PrintAndLogEx(WARNING, "Sample count must be greater than zero");
        return PM3_EINVARG;
    }
    if (offline && !HasGraphData()) {
        return PM3_ENODATA;
    }
    if (!offline && (!g_session.pm3_present || g_conn.send_via_fpc_usart)) {
        PrintAndLogEx(WARNING, "Live sniffing requires a USB-connected device");
        return PM3_ENOTTY;
    }
    if (!offline && !continuous && (samples > MAX_GRAPH_TRACE_LEN)) {
        PrintAndLogEx(INFO, "Capping to " _YELLOW_("%d") " samples, the graph buffer size"
                      , MAX_GRAPH_TRACE_LEN
                     );
        samples = MAX_GRAPH_TRACE_LEN;
    }

    nedap_sniff_t *sniff = calloc(1, sizeof(*sniff));
    if (sniff == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    sniff->verbose = verbose;
    sniff->scale = 1.0;
    if (verbose) {
        PrintAndLogEx(INFO, "Positions are captured sample offsets; RF clock is estimated from the signal");
    }
    int ret = offline ? NedapSniffGraph(sniff) : NedapSniffCapture(sniff, continuous, samples);
    if ((sniff->origin != 0) || (sniff->raw_count != 0)) {
        NedapSniffPrint(sniff, NULL);
        PrintAndLogEx(INFO, "Decoded %" PRIu64 " identity frame(s), %" PRIu64 " challenge(s), %" PRIu64 " response(s)"
                      , sniff->identities
                      , sniff->challenges
                      , sniff->responses
                     );
    }
    free(sniff);
    return ret;
}


static command_t CommandTable[] = {
    {"help",   CmdHelp,          AlwaysAvailable, "This help"},
    {"demod",  CmdLFNedapDemod,  AlwaysAvailable, "demodulate Nedap tag from the GraphBuffer"},
    {"reader", CmdLFNedapReader, IfPm3Lf,         "attempt to read and extract tag data"},
    {"auth",   CmdLFNedapAuth,   IfPm3Lf,         "authenticate a Nedap XS tag"},
    {"sniff",  CmdLFNedapSniff,  AlwaysAvailable, "sniff Nedap identities and XS authentication"},
    {"clone",  CmdLFNedapClone,  IfPm3Lf,         "clone Nedap tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"create", CmdLFNedapCreate, AlwaysAvailable, "create a Nedap profile for simulation or standalone"},
    {"sim",    CmdLFNedapSim,    IfPm3Lf,         "simulate Nedap tag from parameters or a profile file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFNedap(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
