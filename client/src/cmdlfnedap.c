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
#include <inttypes.h>
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "crc16.h"
#include "cmdlft55xx.h"   // verify write
#include "ui.h"
#include "cmddata.h"
#include "graph.h"
#include "cmdlf.h"
#include "lfdemod.h"
#include "protocols.h"
#include "cliparser.h"
#include "cmdlfem4x05.h"  // EM defines
#include "commonutil.h"
#include "lfnedap.h"
#include "crypto/libpcrypto.h"

static int CmdHelp(const char *Cmd);
static int NedapDecode(const uint8_t *data, size_t size, bool verbose);

static const uint8_t invTranslateTable[16] = {8, 2, 1, 0xff, 4, 5, 0xff, 0xff, 0, 9, 6, 0xff, 3, 7, 0xff, 0xff};
static const uint8_t preamble[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0}; // zero inside

//NEDAP demod - ASK/Biphase (or Diphase), RF/64 with preamble of 1111111110 (64 or 128 bits)
int demodNedap(bool verbose) {
    uint8_t data[16];
    size_t size, offset = 0;

    if (ASKbiphaseDemod(0, 64, 1, 1, false) != PM3_SUCCESS) {
        if (g_debugMode) PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: ASK/Biphase Demod failed");
        return PM3_ESOFT;
    }

    size = g_DemodBufferLen;
    if (!preambleSearch(g_DemodBuffer, (uint8_t *)preamble, sizeof(preamble), &size, &offset)) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: preamble not found");
        return PM3_ESOFT;
    }

    // set plot
    setDemodBuff(g_DemodBuffer, size, offset);
    setClockGrid(g_DemodClock, g_DemodStartIdx + (g_DemodClock * offset));

    // sanity checks
    if ((size != 128) && (size != 64)) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: Size not correct: %zu", size);
        return PM3_ESOFT;
    }

    if (bits_to_array(g_DemodBuffer, size, data) != PM3_SUCCESS) {
        PrintAndLogEx(DEBUG, "DEBUG: Error - NEDAP: bits_to_array error\n");
        return PM3_ESOFT;
    }

    return NedapDecode(data, size, verbose);
}

typedef struct {
    uint8_t subtype;
    uint16_t customer_code;
    uint32_t card_number;
    uint8_t indices[6];
    uint8_t digits[6];
    bool six_digits;
} nedap_identity_fields_t;

static bool NedapIdentityFields(const uint8_t data[8], nedap_identity_fields_t *fields) {
    unsigned i;
    bool ret = true;

    memset(fields, 0, sizeof(*fields));
    fields->subtype = (data[1] & 0x1e) >> 1;
    fields->customer_code = ((data[1] & 0x01) << 11) | (data[2] << 3) | ((data[3] & 0xe0) >> 5);
    fields->six_digits = (fields->subtype >= 8) && (fields->subtype <= 11);
    if (fields->six_digits) {
        // The middle customer nibble carries the first of six digit symbols.
        fields->indices[0] = invTranslateTable[(fields->customer_code >> 4) & 0x0f];
        fields->customer_code = ((fields->customer_code >> 4) & 0xf0) | (fields->customer_code & 0x0f);
    }
    for (i = 1; i < ARRAYLEN(fields->indices); i++) {
        fields->indices[i] = invTranslateTable[(data[i + 2] & 0x1e) >> 1];
    }
    for (i = 0; i < ARRAYLEN(fields->indices); i++) {
        ret = ret && (fields->indices[i] != 0xff);
    }
    if (ret) {
        fields->digits[0] = fields->six_digits ? (fields->indices[0] + 13 - (fields->customer_code & 7)) % 10 : 0;
        fields->digits[1] = fields->six_digits ? (fields->indices[1] + 9 - fields->indices[0]) % 10 : (fields->indices[1] + 13 - (fields->customer_code & 7)) % 10;
        for (i = 2; i < ARRAYLEN(fields->digits); i++) {
            fields->digits[i] = (fields->indices[i] + 9 - fields->indices[i - 1]) % 10;
        }
        for (i = 0; i < ARRAYLEN(fields->digits); i++) {
            fields->card_number = fields->card_number * 10 + fields->digits[i];
        }
    }
    return ret;
}

static int NedapDecode(const uint8_t *data, size_t size, bool verbose) {
    if ((size != 64) && (size != 128)) {
        return PM3_EINVARG;
    }

    uint8_t buffer[5], subtype; // 4 bits
    uint16_t checksum, customerCode; // 8 or 12 bits
    uint32_t badgeId; // max 999999
    nedap_identity_fields_t fields;
    bool valid_number = NedapIdentityFields(data, &fields);
    int ret = PM3_SUCCESS;

    // first part

    // parity 1 check
    uint8_t parity = nedap_identity_parity(data);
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

    uint16_t checksum2 = nedap_identity_unpack(data, buffer);

    // CHECKSUM
    init_table(CRC_XMODEM);
    checksum = crc16_xmodem(buffer, sizeof(buffer));
    bool isValid = (checksum == checksum2);

    subtype = fields.subtype;
    customerCode = fields.customer_code;

    if (isValid == false) {
        PrintAndLogEx(ERR, "Checksum : %s (calc 0x%04X != 0x%04X)", _RED_("fail"), checksum, checksum2);
        ret = PM3_ESOFT;
    }

    bool six_digits = fields.six_digits;

    // validation
    if (valid_number) {
        badgeId = fields.card_number;

        PrintAndLogEx(SUCCESS, "NEDAP (%s) - ID: " _YELLOW_("%0*u") " subtype: " _YELLOW_("%1u") " customer code: " _YELLOW_("%u / 0x%03X") " Raw: " _YELLOW_("%s")
                      , (size == 128) ? "128b" : "64b"
                      , six_digits ? 6 : 5
                      , badgeId
                      , subtype
                      , customerCode
                      , customerCode
                      , sprint_hex_inrow(data, size / 8)
                     );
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
                PrintAndLogEx(INFO, "idxC0..5      : %u %u %u %u %u %u", fields.indices[0], fields.indices[1], fields.indices[2], fields.indices[3], fields.indices[4], fields.indices[5]);
                PrintAndLogEx(INFO, "r0..5         : %u %u %u %u %u %u", fields.digits[0], fields.digits[1], fields.digits[2], fields.digits[3], fields.digits[4], fields.digits[5]);
            } else {
                PrintAndLogEx(INFO, "T[idxC1..5]   : %X %X %X %X %X", buffer[2] & 0x0f, buffer[3] >> 4, buffer[3] & 0x0f, buffer[4] >> 4, buffer[4] & 0x0f);
                PrintAndLogEx(INFO, "idxC1..5      : %u %u %u %u %u", fields.indices[1], fields.indices[2], fields.indices[3], fields.indices[4], fields.indices[5]);
                PrintAndLogEx(INFO, "r1..5         : %u %u %u %u %u", fields.digits[1], fields.digits[2], fields.digits[3], fields.digits[4], fields.digits[5]);
            }
            PrintAndLogEx(INFO, "CRC input     : %s", sprint_hex_inrow(buffer, sizeof(buffer)));
            PrintAndLogEx(INFO, "CRC16-XMODEM  : received %04X; calculated %04X (%s)", checksum2, checksum, isValid ? _GREEN_("ok") : _RED_("fail"));
            PrintAndLogEx(INFO, "CRC fields    : crc[15..12]=%X crc[11..8]=%X crc[7..4]=%X crc[3..0]=%X", checksum2 >> 12, (checksum2 >> 8) & 0x0f, (checksum2 >> 4) & 0x0f, checksum2 & 0x0f);
            PrintAndLogEx(INFO, "p             : received %u; calculated %u (even parity, %s)", data[7] & 1, parity, (parity == (data[7] & 1)) ? _GREEN_("ok") : _RED_("fail"));
        }

    } else {
        PrintAndLogEx(ERR, "Invalid idx (0:%02x - 1:%02x - 2:%02x - 3:%02x - 4:%02x - 5:%02x)", fields.indices[0], fields.indices[1], fields.indices[2], fields.indices[3], fields.indices[4], fields.indices[5]);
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

            uint8_t r4 = buffer[0] >> 4;
            uint8_t r5 = buffer[0] & 0x0F;
            uint8_t r2 = buffer[1] >> 4;
            uint8_t r3 = buffer[1] & 0x0F;
            uint8_t r0 = buffer[2] >> 4;
            uint8_t r1 = buffer[2] & 0x0F;

            uint8_t fixed0 = buffer[3];
            uint8_t fixed1 = buffer[4];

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
    return demodNedap(false);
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
lf t55xx wr -b 0 -d 907F0082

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

3) uid 39feff (historical capture; invalid CRC and digit symbols)
lf t55xx wr -b 1 -d ffbfa73e
lf t55xx wr -b 2 -d 4c0003ff
lf t55xx wr -b 3 -d ffbfa73e
lf t55xx wr -b 4 -d 4c0003ff

*/

static int CmdLFNedapReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap reader",
                  "read a Nedap tag",
                  "lf nedap reader\n"
                  "lf nedap reader -v\n"
                  "lf nedap reader -@   -> continuous reader mode"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_lit0("v", "verbose", "show identity fields, CRCs and parity"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool cm = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    int ret;
    do {
        ret = lf_read(false, 20000);
        if (ret != PM3_SUCCESS) {
            return ret;
        }
        ret = demodNedap(verbose);
    } while (cm && (kbd_enter_pressed() == false));

    return cm ? PM3_SUCCESS : ret;
}

static int CmdLFNedapClone(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap clone",
                  "clone a Nedap tag to a T55x7, Q5/T5555 or EM4305/4469 tag.",
                  "lf nedap clone --st 1 --cc 101 --id 1337\n"
                  "lf nedap clone --st 1 --cc 101 --id 1337 --long"
                 );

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
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t subtype_arg = arg_get_u64_def(ctx, 1, 5);
    uint64_t customer_arg = arg_get_u64_def(ctx, 2, 0);
    uint64_t id_arg = arg_get_u64_def(ctx, 3, 0);
    bool six_digits = (subtype_arg >= 8) && (subtype_arg <= 11);
    bool is_long = arg_get_lit(ctx, 4);
    bool q5 = arg_get_lit(ctx, 5);
    bool em = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    // Validations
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

    //NEDAP - compat mode, ASK/DIphase, data rate 64, 2 or 4 data blocks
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
    const char *cardtype = em ? "EM4305/4469" : (q5 ? "Q5/T5555" : "T55x7");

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
    uint8_t data[16];
    nedap_identity_generate(sub_type, customer_code, id, is_long, data);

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
        if (!em && !q5) {
            PrintAndLogEx(INFO, "The block 0 was changed (eXtended) which can be hard to detect.");
            PrintAndLogEx(INFO, "Configure it manually " _YELLOW_("`lf t55xx config --rate 64 --BI -i -o 32`"));
        }
        PrintAndLogEx(SUCCESS, "Done!");
        PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`lf nedap reader`") " to verify");
    }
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

static int CmdLFNedapSim(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf nedap sim",
                  "Enables simulation of NEDAP card with specified card number.\n"
                  "Use --km or both --kchall and --kresp to answer authentication challenges.\n"
                  "Authentication support must be validated with your reader.\n"
                  "The last simulation identity and keys remain in RAM for standalone use until the device restarts.\n"
                  "Simulation runs until the button or Enter is pressed, or another USB command is issued.",
                  "lf nedap sim --st 1 --cc 101 --id 1337\n"
                  "lf nedap sim --st 1 --cc 101 --id 1337 --long\n"
                  "lf nedap sim --st 1 --cc 101 --id 1337 --long --km 0123456789ABCDEF23456789ABCDEF01\n"
                  "lf nedap sim --st 1 --cc 101 --id 1337 --long --kchall 0123456789ABCDEF --kresp FEDCBA9876543210"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "st", "<dec>", "optional - sub type (default 5)"),
        arg_u64_1(NULL, "cc", "<dec>", "customer code (0-255 for subtypes 8-11, otherwise 0-4095)"),
        arg_u64_1(NULL, "id", "<dec>", "ID (0-999999 for subtypes 8-11, otherwise 0-99999)"),
        arg_lit0("l", "long", "optional - long (128), default to short (64)"),
        arg_str0("k", "key,km", "<hex>", "Km: 8 bytes (Km1=Km2) or 16 bytes (Km1||Km2)"),
        arg_str0(NULL, "kchall", "<hex>", "8-byte card challenge key; requires --kresp, excludes --km/--key"),
        arg_str0(NULL, "kresp", "<hex>", "8-byte card response key; requires --kchall"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t subtype_arg = arg_get_u64_def(ctx, 1, 5);
    uint64_t customer_arg = arg_get_u64_def(ctx, 2, 0);
    uint64_t id_arg = arg_get_u64_def(ctx, 3, 0);
    bool six_digits = (subtype_arg >= 8) && (subtype_arg <= 11);
    bool is_long = arg_get_lit(ctx, 4);
    bool has_key = false, card_keys = false;
    lf_nedap_sim_t request = {0};
    int key_status = NedapParseKeys(arg_get_str(ctx, 5), arg_get_str(ctx, 6), arg_get_str(ctx, 7), request.key, &has_key, &card_keys);
    CLIParserFree(ctx);
    if (key_status != PM3_SUCCESS) {
        return key_status;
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

    // generate nedap bitstream
    request.id_len = is_long ? 16 : 8;
    nedap_identity_generate(sub_type, customer_code, id, is_long, request.id);
    if (has_key) {
        if (!card_keys) {
            nedap_auth_calculation_t calculation = {0};
            NedapDeriveKeys(request.id, request.key, false, &calculation);
            memcpy(request.key, calculation.kchall, 8);
            memcpy(request.key + 8, calculation.kresp, 8);
        }
        request.flags |= NEDAP_SIM_AUTH;
    }

    PrintAndLogEx(SUCCESS, "Simulating NEDAP - Raw: " _YELLOW_("%s"), sprint_hex_inrow(request.id, request.id_len));

    clearCommandBuffer();
    SendCommandNG(CMD_LF_NEDAP_SIM, (uint8_t *)&request, sizeof(request));

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort simulation");
    PacketResponseNG resp;
    bool stopping = false;
    unsigned stop_waits = 0;
    for (;;) {
        if (!stopping && kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            stopping = true;
        }
        if (WaitForResponseTimeoutW(CMD_LF_NEDAP_SIM, &resp, 500, false)) {
            break;
        }
        if (IsCommunicationThreadDead()) {
            PrintAndLogEx(WARNING, "Connection lost; cannot confirm that simulation stopped");
            return PM3_ENOTTY;
        }
        if (stopping && (++stop_waits == 4)) {
            PrintAndLogEx(WARNING, "No final reply after the stop request; the device may still be simulating");
            return PM3_ETIMEOUT;
        }
    }
    if (resp.status == PM3_ENOTIMPL) {
        PrintAndLogEx(WARNING, "Nedap simulation is not implemented by this device firmware");
        return resp.status;
    }
    if ((resp.status != PM3_SUCCESS) && (resp.status != PM3_EOPABORTED)) {
        PrintAndLogEx(WARNING, "Simulation failed (status %d)", resp.status);
        return resp.status;
    }
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

static void NedapAuthPrintChallengeBits(const uint8_t chall[8], uint8_t ctrl, bool first) {
    const uint8_t tx_preamble = 0x9a;
    uint8_t tx_data[9] = {nedap_xs_prefix(ctrl)};
    memcpy(tx_data + 1, chall, 8);
    PrintAndLogEx(INFO, ">> TX (MSB first):");
    if (first) {
        PrintAndLogEx(INFO, ">>   Preamble, NRZ RF/128: %s", sprint_bin(&tx_preamble, sizeof(tx_preamble)));
        PrintAndLogEx(INFO, ">>   Gap: full field for %u carrier cycles", NEDAP_XS_GAP_CYCLES);
    } else {
        PrintAndLogEx(INFO, ">>   Wait after response: %u carrier cycles", NEDAP_AUTH_REPEAT_WAIT);
    }
    PrintAndLogEx(INFO, ">>   %02X||Chall, Manchester RF/32: %s", tx_data[0], sprint_bin(tx_data, sizeof(tx_data)));
}

static void NedapAuthPrintResponseBits(const uint8_t resp[8]) {
    PrintAndLogEx(INFO, "<< RX bits (biphase inverted RF/32, MSB first; final 32 sync zeros):");
    PrintAndLogEx(INFO, "<<   00000000000000000000000000000000 | 1 | %s | 0000", sprint_bin(resp, 8));
}

static void NedapAuthPrintIdentity(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, const nedap_auth_calculation_t *calculation, bool verbose, bool verbose2) {
    bool card_keys = ((request->flags & NEDAP_AUTH_CARD_KEYS) != 0);
    if (verbose2) {
        PrintAndLogEx(INFO, "<< Identity bits (biphase inverted RF/64, %u bits, MSB first):", result->id_len * 8);
        PrintAndLogEx(INFO, "<<   %s", sprint_bin(result->id, result->id_len));
    }
    PrintAndLogEx(INFO, "RF identity   : %s", sprint_hex_inrow(result->id, result->id_len));
    (void)NedapDecode(result->id, result->id_len * 8, false);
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

static void NedapAuthPrintRound(const lf_nedap_auth_t *request, const lf_nedap_auth_response_t *result, const nedap_auth_calculation_t *calculation, bool verified, int status, bool verbose, bool verbose2) {
    bool keyless = ((request->flags & NEDAP_AUTH_KEYLESS) != 0);

    if ((request->count > 1) && (result->round != 0)) {
        PrintAndLogEx(INFO, "Exchange %u/%u", result->round, request->count);
    }
    if (calculation != NULL) {
        PrintAndLogEx(INFO, "RandR         : %s", sprint_hex_inrow(calculation->rand_r, 8));
    }
    if ((result->flags & NEDAP_AUTH_PREPARED) || (result->round != 0)) {
        PrintAndLogEx(INFO, "Chall         : %s", sprint_hex_inrow(result->chall, 8));
    }
    if (calculation != NULL) {
        if (verbose) {
            PrintAndLogEx(INFO, "ExpectedRandRC: %s", sprint_hex_inrow(calculation->expected_rand_rc, 8));
        }
        PrintAndLogEx(INFO, "ExpectedResp  : %s", sprint_hex_inrow(calculation->expected_resp, 8));
    }
    if (verbose2 && (result->flags & NEDAP_AUTH_TRANSMITTED)) {
        NedapAuthPrintChallengeBits(result->chall, request->ctrl, (result->round == 1));
    }
    if (result->flags & NEDAP_AUTH_RECEIVED) {
        if (verbose2) {
            NedapAuthPrintResponseBits(result->resp);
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
    int ret = PM3_SUCCESS;
    unsigned count = 1;
    uint16_t samples = 0;
    bool keyless = ((request->flags & NEDAP_AUTH_KEYLESS) != 0);

    clearCommandBuffer();
    SendCommandNG(CMD_LF_NEDAP_AUTH, (uint8_t *)request, sizeof(*request));
    for (unsigned round = 0; round < count; round++) {
        PacketResponseNG response;
        if (!WaitForResponseTimeout(CMD_LF_NEDAP_AUTH, &response, (round == 0) ? 6000 + request->count * 250 : 1500)) {
            PrintAndLogEx(WARNING, "No AUTH reply for exchange %u; check the connection and update both client and device", round + 1);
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
        if (response.length != sizeof(lf_nedap_auth_response_t)) {
            PrintAndLogEx(WARNING, "Unexpected AUTH reply length; update both client and device");
            return PM3_ESOFT;
        }

        lf_nedap_auth_response_t result;
        memcpy(&result, response.data.asBytes, sizeof(result));
        if ((result.id_len != 0) && (result.id_len != 8) && (result.id_len != 16)) {
            PrintAndLogEx(WARNING, "Invalid AUTH identity length: %u", result.id_len);
            return PM3_ESOFT;
        }
        if (result.samples > NEDAP_XS_CAPTURE_SAMPLES) {
            PrintAndLogEx(WARNING, "Invalid AUTH capture length: %u", result.samples);
            return PM3_ESOFT;
        }
        if (result.count > request->count) {
            PrintAndLogEx(WARNING, "Invalid AUTH exchange count: %u", result.count);
            return PM3_ESOFT;
        }
        nedap_auth_calculation_t calculation = {0};
        bool calculated = !keyless && (result.id_len != 0) && ((result.flags & NEDAP_AUTH_PREPARED) != 0);
        bool verified = false;
        int status = response.status;
        if (calculated) {
            NedapAuthCalculate(request, &result, &calculation);
            verified = ((result.flags & NEDAP_AUTH_RECEIVED) != 0) && (memcmp(result.resp, calculation.expected_resp, sizeof(result.resp)) == 0);
        }
        if ((status == PM3_SUCCESS) && !keyless && (result.flags & NEDAP_AUTH_RECEIVED) && !verified) {
            status = PM3_ESOFT;
        }
        if (round == 0) {
            count = result.count;
            if (result.id_len != 0) {
                NedapAuthPrintIdentity(request, &result, calculated ? &calculation : NULL, verbose, verbose2);
            }
        }
        NedapAuthPrintRound(request, &result, calculated ? &calculation : NULL, verified, status, verbose, verbose2);
        if ((ret == PM3_SUCCESS) && (status != PM3_SUCCESS)) {
            ret = status;
        }
        samples = result.samples;
    }
    if ((count < request->count) && (ret == PM3_SUCCESS)) {
        PrintAndLogEx(WARNING, "AUTH stopped after %u of %u exchanges", count, request->count);
        ret = PM3_ESOFT;
    }
    if (capture && (samples != 0)) {
        int download_status = getSamplesEx(0, samples, false, true);
        if (download_status == PM3_SUCCESS) {
            PrintAndLogEx(HINT, "Final RX window is in GraphBuffer: data save -f nedap-auth; data plot");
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
                  "Use --count for 1..32 exchanges with the field on; later challenges follow the response by 380 cycles, without 9A.\n"
                  "Each exchange uses a new RandR unless --rnd or --chall is supplied; explicit inputs are repeated.\n"
                  "Use --delay to adjust the start of 9A after the selected identity boundary.\n"
                  "The default delay is 3780 carrier cycles for both identity lengths.\n"
                  "Use --ctrl for a logical control nibble (0..15, default 0).\n"
                  "Use -v for keys and RF framing, -vv for binary streams, --capture for ADC samples.",
                  "lf nedap auth --chall 0123456789ABCDEF --ctrl 0 -vv\n"
                  "lf nedap auth --km 0123456789ABCDEF -vv\n"
                  "lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 -vv\n"
                  "lf nedap auth --kchall 0123456789ABCDEF --kresp FEDCBA9876543210 --rnd 0123456789ABCDEF\n"
                  "lf nedap auth --key 0123456789ABCDEF23456789ABCDEF01 --chall 0123456789ABCDEF --capture\n"
                  "lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --rnd 0123456789ABCDEF --ctrl 0 -vv\n"
                  "lf nedap auth --km 0123456789ABCDEF23456789ABCDEF01 --count 20 --ctrl 0"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "key,km", "<hex>", "Km: 8 bytes (Km1=Km2) or 16 bytes (Km1||Km2)"),
        arg_str0(NULL, "kchall", "<hex>", "8-byte card challenge key; requires --kresp, excludes --km/--key"),
        arg_str0(NULL, "kresp", "<hex>", "8-byte card response key; requires --kchall"),
        arg_str0(NULL, "rnd", "<hex>", "8-byte RandR; requires a key; otherwise random with a key"),
        arg_str0(NULL, "chall", "<hex>", "8-byte challenge to send directly, with or without keys; excludes --rnd"),
        arg_lit0(NULL, "capture", "download the final response ADC samples into GraphBuffer"),
        arg_litn("v", "verbose", 0, 2, "-v: keys, intermediate values and RF framing; -vv: also binary RF streams"),
        arg_int0(NULL, "delay", "<cycles>", "TX delay after selected ID, default 3780 (0..32768)"),
        arg_lit0(NULL, "id64", "receive only the first 64 identity bits"),
        arg_int0(NULL, "ctrl", "<0..15>", "logical control nibble, default 0; RF prefix = ctrl << 2"),
        arg_int0("n", "count", "<1..32>", "number of exchanges, default 1; identity and 9A only once"),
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
    if (CLIParamHexToBuf(arg_get_str(ctx, 4), request.input[0], sizeof(request.input[0]), &rand_len) != 0) {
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
    int count = arg_get_int_def(ctx, 11, 1);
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
    if ((count < 1) || (count > NEDAP_AUTH_MAX_COUNT)) {
        PrintAndLogEx(ERR, "Invalid count: use 1..%u exchanges", NEDAP_AUTH_MAX_COUNT);
        return PM3_EINVARG;
    }

    request.tx_delay = tx_delay;
    request.ctrl = ctrl;
    request.count = count;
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
        memcpy(request.input[0], chall, sizeof(chall));
    }
    if (has_chall || has_rand) {
        for (unsigned i = 1; i < request.count; i++) {
            memcpy(request.input[i], request.input[0], sizeof(request.input[0]));
        }
    } else {
        int ret = pcrypto_rng_fill_oneshot(request.input[0], request.count * sizeof(request.input[0]), "nedap-xs-reader");
        if (ret != PM3_SUCCESS) {
            return ret;
        }
    }
    return NedapAuthRun(&request, capture, verbose, verbose2);
}

typedef enum {
    NEDAP_SNIFF_EXT_INVALID,
    NEDAP_SNIFF_EXT_IDENTITY,
    NEDAP_SNIFF_EXT_CRC_ERROR
} nedap_sniff_extension_t;

typedef struct {
    size_t start;
    size_t end;
    size_t bits;
    uint8_t data[16];
    nedap_sniff_extension_t extension;
} nedap_sniff_identity_t;

typedef struct {
    nedap_sniff_identity_t identity;
    uint8_t challenge[9];
    bool has_challenge;
    bool pending;
} nedap_sniff_row_t;

static bool NedapSniffIdentityBlock(const uint8_t *levels, size_t count, size_t at, uint8_t data[8]) {
    uint8_t halves[129];
    size_t i, bit_count = sizeof(halves);
    int offset = 0;
    bool ret = false;

    if ((at < count) && (count - at > 64 * 64 + 16)) {
        for (i = 0; i < sizeof(halves); i++) {
            halves[i] = levels[at + i * 32 + 16];
        }
        ret = (BiphaseRawDecode(halves, &bit_count, &offset, 1) == 0) && (offset == 0) && (bit_count == 64) && (bits_to_array(halves, 64, data) == 0);
    }
    return ret;
}

static bool NedapSniffIdentityAt(const uint8_t *levels, size_t count, size_t at, nedap_sniff_identity_t *result) {
    bool ret = false;

    memset(result, 0, sizeof(*result));
    if (NedapSniffIdentityBlock(levels, count, at, result->data) && nedap_xs_identity_valid(result->data, 8)) {
        result->start = at;
        result->bits = 64;
        if (NedapSniffIdentityBlock(levels, count, at + 64 * 64, result->data + 8)) {
            if (nedap_xs_identity_valid(result->data + 8, 8)) {
                result->extension = NEDAP_SNIFF_EXT_IDENTITY;
            } else if (nedap_identity_ext_zeros(result->data + 8)) {
                if (nedap_xs_identity_valid(result->data, 16)) {
                    result->bits = 128;
                } else {
                    result->extension = NEDAP_SNIFF_EXT_CRC_ERROR;
                }
            }
        }
        result->end = at + result->bits * 64;
        ret = true;
    }
    return ret;
}

static bool NedapSniffIdentity(const uint8_t *samples, size_t count, size_t from, nedap_sniff_identity_t *result) {
    signal_t *signal = getSignalProperties(), saved;
    nedap_sniff_identity_t candidate;
    uint8_t *levels = NULL;
    size_t edge, at, i, origin, local_count, begin;
    int shift, high, low;
    bool level, match, ret = false;

    if ((from < count) && (count - from > 64 * 64 + 16)) {
        saved = *signal;
        origin = (from > 64) ? from - 64 : 0;
        local_count = count - origin;
        begin = from - origin;
        samples += origin;
        levels = malloc(local_count);
        if (levels != NULL) {
            memset(result, 0, sizeof(*result));
            computeSignalProperties(samples, local_count);
            getHiLo(&high, &low, 75, 75);
            level = (samples[0] >= signal->mean);
            for (i = 0; i < local_count; i++) {
                if (samples[i] >= high) {
                    level = true;
                } else if (samples[i] <= low) {
                    level = false;
                }
                levels[i] = level;
            }
            for (edge = (begin > 8) ? begin - 8 : 1; !ret && !signal->isnoise && (edge < local_count) && (local_count - edge > 64 * 64 + 8); edge++) {
                if (levels[edge] != levels[edge - 1]) {
                    // Prefer the measured edge; allow small analog phase shifts.
                    for (shift = 0; (shift <= 16) && (!ret || (result->bits != 128)); shift++) {
                        if ((shift & 1) && (edge < (size_t)((shift + 1) / 2))) {
                            continue;
                        }
                        at = (shift & 1) ? edge - (shift + 1) / 2 : edge + shift / 2;
                        match = (at >= begin) && (at < local_count) && (local_count - at > 64 * 64 + 16);
                        for (i = 0; match && (i < sizeof(preamble)); i++) {
                            match = ((levels[at + i * 64 + 16] == levels[at + i * 64 + 48]) == preamble[i]);
                        }
                        if (match && NedapSniffIdentityAt(levels, local_count, at, &candidate) && (!ret || (candidate.bits > result->bits))) {
                            *result = candidate;
                            ret = true;
                        }
                    }
                }
            }
            if (ret) {
                result->start += origin;
                result->end += origin;
            }
        }
        *signal = saved;
        free(levels);
    }
    return ret;
}

static bool NedapSniffChallengeAt(const uint8_t *samples, unsigned count, unsigned at, unsigned *start, uint8_t data[9]) {
    unsigned j, lo = 255, hi = 0, before = 0, after = 0, phase = at, quality;
    bool ret = false;

    if ((at >= 64) && (at <= count) && (count - at >= NEDAP_XS_DATA_CYCLES + NEDAP_XS_PHASE_AFTER)) {
        for (j = at - 48; j < at - 8; j++) {
            lo = MIN(lo, samples[j]);
            hi = MAX(hi, samples[j]);
            before += samples[j];
        }
        if (hi - lo <= 24) {
            for (j = at + 2; j < at + 10; j++) {
                after += samples[j];
            }
            if (before > 5 * after + 8 * 40) {
                ret = nedap_xs_decode_challenge(samples, count, &phase, data, &quality) && nedap_xs_challenge_start(samples, count, phase);
                if (ret) {
                    *start = phase;
                }
            }
        }
    }
    return ret;
}

static void NedapSniffEvent(unsigned start, unsigned end, const char *direction, const char *encoding, const char *label, const uint8_t *data, size_t length, bool show_bits) {
    PrintAndLogEx(INFO, "%7u..%-7u %s %-21s %-8s %s", start, end, direction, encoding, label, sprint_hex_inrow(data, length));
    if (show_bits) {
        PrintAndLogEx(INFO, "                  %s %s", direction, sprint_bin(data, length));
    }
}

static void NedapSniffPrint(nedap_sniff_row_t *row, const uint8_t *response) {
    nedap_identity_fields_t fields;
    char identity[128] = "Raw:?", challenge[48] = "", resp[24] = "";

    if (row->pending || (response != NULL)) {
        if (row->identity.bits != 0) {
            if (NedapIdentityFields(row->identity.data, &fields)) {
                snprintf(identity, sizeof(identity), "Raw:%s (%zub) subtype:%u cc:%u/0x%03X id:%0*u",
                         sprint_hex_inrow(row->identity.data, row->identity.bits / 8), row->identity.bits,
                         fields.subtype, fields.customer_code, fields.customer_code,
                         fields.six_digits ? 6 : 5, fields.card_number);
            } else {
                snprintf(identity, sizeof(identity), "Raw:%s (%zub) id:invalid", sprint_hex_inrow(row->identity.data, row->identity.bits / 8), row->identity.bits);
            }
        }
        if (row->has_challenge) {
            snprintf(challenge, sizeof(challenge), " ctrl:%u chall:%s", row->challenge[0] >> 2, sprint_hex_inrow(row->challenge + 1, 8));
        }
        if (response != NULL) {
            snprintf(resp, sizeof(resp), " resp:%s", sprint_hex_inrow(response, 8));
        }
        PrintAndLogEx(INFO, "%s%s%s", identity, challenge, resp);
        if (row->has_challenge && (response == NULL)) {
            PrintAndLogEx(WARNING, "No complete response after this challenge");
        }
        row->has_challenge = false;
        row->pending = false;
    }
}

static unsigned NedapSniffIdentities(const uint8_t *samples, unsigned count, unsigned from, nedap_sniff_row_t *row, bool verbose) {
    nedap_sniff_identity_t identity;
    unsigned ret = 0;
    bool same_identity;

    while (NedapSniffIdentity(samples, count, from, &identity)) {
        same_identity = (row->identity.bits != 0) && (memcmp(row->identity.data, identity.data, MIN(row->identity.bits, identity.bits) / 8) == 0);
        if (!same_identity || row->has_challenge) {
            NedapSniffPrint(row, NULL);
        }
        if (!same_identity || (identity.bits > row->identity.bits)) {
            row->identity = identity;
            row->pending = true;
        }
        if (verbose) {
            NedapSniffEvent(identity.start, identity.end, "<<", "Biphase inv RF/64", "Identity", identity.data, identity.bits / 8, true);
        }
        if (identity.extension == NEDAP_SNIFF_EXT_CRC_ERROR) {
            PrintAndLogEx(WARNING, "Extension CRC check failed: %s", sprint_hex_inrow(identity.data + 8, 8));
        } else if (verbose && (identity.bits == 64) && (identity.extension != NEDAP_SNIFF_EXT_IDENTITY)) {
            PrintAndLogEx(INFO, "No complete valid extension at sample %zu", identity.end);
        }
        from = identity.end;
        ret++;
    }
    return ret;
}

typedef struct {
    uint64_t identities;
    uint64_t commands;
    uint64_t responses;
} nedap_sniff_stats_t;

static void NedapSniffSummary(const nedap_sniff_stats_t *stats) {
    PrintAndLogEx(INFO, "Decoded %" PRIu64 " identity frame(s), %" PRIu64 " challenge(s), %" PRIu64 " response(s)", stats->identities, stats->commands, stats->responses);
}

static int NedapSniffDecode(bool verbose, nedap_sniff_stats_t *stats) {
    uint8_t *samples = NULL, challenge[9];
    unsigned count = g_GraphTraceLen, at, start, cursor = 0, responses = 0, commands = 0, identities = 0, response_begin = 0, i;
    nedap_xs_response_t response = {0};
    nedap_sniff_row_t row = {0};
    bool response_pending = false;
    int ret = PM3_SUCCESS;

    if (count < NEDAP_XS_DATA_CYCLES) {
        ret = PM3_ENODATA;
    } else {
        samples = malloc(count);
        if (samples == NULL) {
            ret = PM3_EMALLOC;
        }
    }
    if (ret == PM3_SUCCESS) {
        // Restore unsigned samples without modifying GraphBuffer.
        for (i = 0; i < count; i++) {
            samples[i] = MAX(-127, MIN(127, g_GraphBuffer[i])) + 127;
        }
        if (verbose) {
            PrintAndLogEx(INFO, "Sample intervals (estimated, 125 kS/s); >> reader, << card");
        }
        for (at = 0; at < count; at++) {
            if (!response_pending) {
                for (i = at + 33 * 32; (i + 68 * 32 <= count) && !response.found; i++) {
                    response = nedap_xs_frame_at(samples, count, i);
                }
                response_begin = response.found ? nedap_xs_response_begin(samples, count, response.start) : count;
                response_pending = true;
            }
            if (response.found && (at + 8 >= response_begin)) {
                identities += NedapSniffIdentities(samples, response_begin, cursor, &row, verbose);
                if (verbose) {
                    NedapSniffEvent(response_begin, response.start + 68 * 32, "<<", "Biphase inv RF/32", "Resp", response.data, 8, false);
                    NedapAuthPrintResponseBits(response.data);
                }
                NedapSniffPrint(&row, response.data);
                responses++;
                cursor = response.start + 68 * 32;
                at = cursor - 1;
                memset(&response, 0, sizeof(response));
                response_pending = false;
            } else if (NedapSniffChallengeAt(samples, count, at, &start, challenge)) {
                identities += NedapSniffIdentities(samples, start, cursor, &row, verbose);
                if (!row.has_challenge && ((identities != 0) || response.found)) {
                    memcpy(row.challenge, challenge, sizeof(row.challenge));
                    row.has_challenge = true;
                    row.pending = true;
                    if (verbose) {
                        PrintAndLogEx(INFO, "%7u..%-7u >> Manchester RF/32      Ctrl: %u  Chall: %s", start, start + NEDAP_XS_DATA_CYCLES, challenge[0] >> 2, sprint_hex_inrow(challenge + 1, 8));
                        PrintAndLogEx(INFO, "                  >> %s", sprint_bin(challenge, sizeof(challenge)));
                    }
                    commands++;
                    cursor = start + NEDAP_XS_DATA_CYCLES;
                    at = cursor - 1;
                }
            }
        }
        identities += NedapSniffIdentities(samples, count, cursor, &row, verbose);
        NedapSniffPrint(&row, NULL);
        stats->identities += identities;
        stats->commands += commands;
        stats->responses += responses;
        if ((commands == 0) && (identities == 0) && (responses == 0)) {
            ret = PM3_ENODATA;
        }
    }
    free(samples);
    return ret;
}

static int CmdLFNedapSniff(const char *Cmd) {
    CLIParserContext *ctx;
    nedap_sniff_stats_t stats = {0};
    sample_config saved, config;
    uint32_t captured;
    int ret, decoded, restore;
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("1", NULL, "decode the current GraphBuffer without capturing"),
        arg_u64_0("s", "samples", "<dec>", "samples per capture (default: device memory)"),
        arg_u64_0("t", "trigger", "<0-128>", "capture trigger threshold (default 20)"),
        arg_lit0("v", "verbose", "show sample positions and decoded bits"),
        arg_lit0("@", NULL, "continuous device-memory captures; Enter or device button stops"),
        arg_param_end
    };

    CLIParserInit(&ctx, "lf nedap sniff",
                  "Passively capture Nedap identity and XS authentication. No key or 9A detection is required.\n"
                  "Raw samples remain in the GraphBuffer for data save or data plot.\n"
                  "Capture starts on amplitude trigger; press Enter or the device button to stop a device-memory capture.\n"
                  "With -@, decode and rearm after each capture; data between captures is not recorded.\n"
                  "Continuous mode uses device memory; omit -s or request fewer samples than the device buffer.\n"
                  "Offline input must be sampled at 125 kS/s without decimation.",
                  "lf nedap sniff\n"
                  "lf nedap sniff -@\n"
                  "lf nedap sniff -1 -v\n"
                  "lf nedap sniff -s 125000");
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool offline = arg_get_lit(ctx, 1);
    uint64_t samples = arg_get_u64_def(ctx, 2, 0);
    uint64_t trigger = arg_get_u64_def(ctx, 3, 20);
    bool verbose = arg_get_lit(ctx, 4);
    bool continuous = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (samples > MAX_GRAPH_TRACE_LEN) {
        PrintAndLogEx(ERR, "Sample count must be 0..%u", (unsigned)MAX_GRAPH_TRACE_LEN);
        return PM3_EINVARG;
    }
    if (trigger > 128) {
        PrintAndLogEx(ERR, "Trigger threshold must be 0..128");
        return PM3_EINVARG;
    }
    if (offline && continuous) {
        PrintAndLogEx(ERR, "-@ cannot be combined with -1");
        return PM3_EINVARG;
    }
    if (offline) {
        ret = NedapSniffDecode(verbose, &stats);
        NedapSniffSummary(&stats);
        return ret;
    }

    ret = lf_getconfig(&saved);
    if (ret != PM3_SUCCESS) {
        return ret;
    }
    bool realtime = samples >= g_pm3_capabilities.bigbuf_size;
    if (continuous && realtime) {
        PrintAndLogEx(ERR, "-@ requires device-memory capture; omit -s or use fewer than %u samples", g_pm3_capabilities.bigbuf_size);
        return PM3_EINVARG;
    }
    config = saved;
    config.decimation = 1;
    config.bits_per_sample = 8;
    config.averaging = false;
    config.divisor = LF_DIVISOR_125;
    config.trigger_threshold = trigger;
    config.samples_to_skip = 0;
    config.verbose = false;
    ret = lf_setconfig(&config);
    if (ret != PM3_SUCCESS) {
        return ret;
    }
    if (realtime) {
        PrintAndLogEx(WARNING, "USB streaming may lose samples; use device-memory capture for timing measurements");
    }
    if (continuous) {
        PrintAndLogEx(INFO, "Continuous sniff: Enter or device button to stop; gaps occur between captures");
    }
    PrintAndLogEx(INFO, "Waiting for LF activity; start the reader");
    do {
        ret = lf_sniff_ex(realtime, false, samples, &captured);
        if (captured != 0) {
            decoded = NedapSniffDecode(verbose, &stats);
            if ((ret == PM3_SUCCESS) && (!continuous || (decoded != PM3_ENODATA))) {
                ret = decoded;
            }
        }
        if (ret == PM3_EOPABORTED) {
            ret = PM3_SUCCESS;
            break;
        }
    } while (continuous && (ret == PM3_SUCCESS) && !kbd_enter_pressed());
    NedapSniffSummary(&stats);
    saved.verbose = false;
    restore = lf_setconfig(&saved);
    if (ret == PM3_SUCCESS) {
        ret = restore;
    }
    return ret;
}

static const command_t CommandTable[] = {
    {"help",   CmdHelp,          AlwaysAvailable, "This help"},
    {"demod",  CmdLFNedapDemod,  AlwaysAvailable, "demodulate Nedap tag from the GraphBuffer"},
    {"reader", CmdLFNedapReader, IfPm3Lf,         "attempt to read and extract tag data"},
    {"sniff",  CmdLFNedapSniff,  AlwaysAvailable, "capture Nedap identity and XS authentication"},
    {"auth",   CmdLFNedapAuth,   IfPm3Lf,         "XS reader authentication"},
    {"clone",  CmdLFNedapClone,  IfPm3Lf,         "clone Nedap tag to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",    CmdLFNedapSim,    IfPm3Lf,         "simulate Nedap tag"},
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
