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
// Low frequency Paxton commands
// Hitag 2 in password mode, card number in pages 4-7
//-----------------------------------------------------------------------------
#include "cmdlfpaxton.h"
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include "common.h"
#include "cmdparser.h"    // command_t
#include "comms.h"
#include "ui.h"
#include "cmdlf.h"
#include "cmdlfem410x.h"  // CmdLFEM410X
#include "fileutils.h"    // pm3_load_dump
#include "commonutil.h"   // num_to_bytes
#include "cliparser.h"
#include "pm3_cmd.h"
#include "hitag.h"

#define PAXTON_FF_MAG       0x02
#define PAXTON_FF_FOB       0x03
#define PAXTON_FF_CARD      0x06

typedef enum {
    PAXTON_NONE,
    PAXTON_NET2,
    PAXTON_SWITCH2,
} paxton_type_t;

typedef struct {
    paxton_type_t type;
    uint32_t cn;        // digits 0-7
    uint32_t em;        // number for the EM4102 downgrade
    uint8_t kind;       // Switch2 token type, 1 = user, 2 = shadow
    uint8_t colour;     // Switch2 colour, 1 = green, 2 = yellow, 4 = red
} paxton_card_t;

static const uint8_t paxton_pwd[HITAG_PASSWORD_SIZE] = {0xBD, 0xF5, 0xE8, 0x46};

// pages 2-3 of Paxton tokens, page 3 = config 06 (password mode) + tag password
static const uint8_t paxton_page2[HITAG_BLOCK_SIZE] = {0x20, 0xF0, 0x4F, 0x4E};
static const uint8_t paxton_page3[HITAG_BLOCK_SIZE] = {0x06, 0xF9, 0x07, 0xC2};

// Net2 pages 6-7
static const uint8_t paxton_net2_p67[2 * HITAG_BLOCK_SIZE] = {0x00, 0x60, 0x0F, 0x8E, 0xC6, 0x00, 0x00, 0x10};

static int CmdHelp(const char *Cmd);

static bool paxton_odd_parity(uint8_t v) {
    uint8_t ones = 0;
    for (; v; v >>= 1) {
        ones += v & 1;
    }
    return (ones & 1);
}

// 5 bit group n of pages 4-7, six per page, the last 2 bits of a page unused
static uint8_t paxton_group(const uint8_t *pages, uint8_t n) {
    uint32_t page = bytes_to_num(pages + ((n / 6) * HITAG_BLOCK_SIZE), HITAG_BLOCK_SIZE);
    return (page >> (27 - ((n % 6) * 5))) & 0x1F;
}

// Net2: 8 digits of odd parity + BCD, then F end sentinel
// [=]  4/0x04 | 39 04 21 1C | 9.!.  | RW  | User
// [=]  5/0x05 | AC 3F 00 06 | .?..  | RW  | User
static bool paxton_decode_net2(const uint8_t *pages, paxton_card_t *card) {
    uint32_t num = 0;
    for (uint8_t i = 0; i < 9; i++) {
        uint8_t g = paxton_group(pages, i);
        if (paxton_odd_parity(g) == false) {
            return false;
        }

        uint8_t d = g & 0xF;
        if (i == 8) {
            if (d != 0xF) {
                return false;
            }
            break;
        }

        if (d > 9) {
            return false;
        }
        num = (num * 10) + d;
    }
    card->type = PAXTON_NET2;
    card->cn = num;
    card->em = num;
    return true;
}

// Switch2: 24 digits, 0-7 card number, 21 type, 22 colour, 23 always 1.
// A user token's number is digits 8,10,12,14,1,3,5,7 (Paxtogeddon)
static bool paxton_decode_switch2(const uint8_t *pages, paxton_card_t *card) {
    uint8_t d[24];
    for (uint8_t i = 0; i < ARRAYLEN(d); i++) {
        uint8_t g = paxton_group(pages, i);
        if (paxton_odd_parity(g) == false) {
            return false;
        }

        d[i] = g & 0xF;
        if (d[i] > 9) {
            return false;
        }
    }

    if (d[23] != 1) {
        return false;
    }

    for (uint8_t p = 0; p < 4; p++) {
        if (pages[(p * HITAG_BLOCK_SIZE) + 3] & 0x03) {
            return false;
        }
    }

    uint32_t cn = 0;
    for (uint8_t i = 0; i < 8; i++) {
        cn = (cn * 10) + d[i];
    }

    card->type = PAXTON_SWITCH2;
    card->cn = cn;
    card->em = cn;
    card->kind = d[21];
    card->colour = d[22];

    if (card->kind == 1) {
        static const uint8_t pos[] = {8, 10, 12, 14, 1, 3, 5, 7};
        uint32_t num = 0;
        for (uint8_t i = 0; i < ARRAYLEN(pos); i++) {
            num = (num * 10) + d[pos[i]];
        }
        card->em = num;
    }
    return true;
}

// pages = page 4 onwards, len 8 (pages 4-5) or 16 (pages 4-7)
static paxton_type_t paxton_decode(const uint8_t *pages, size_t len, paxton_card_t *card) {
    memset(card, 0, sizeof(paxton_card_t));

    if (len >= (2 * HITAG_BLOCK_SIZE) && paxton_decode_net2(pages, card)) {
        return card->type;
    }

    if (len >= (4 * HITAG_BLOCK_SIZE) && paxton_decode_switch2(pages, card)) {
        return card->type;
    }
    return PAXTON_NONE;
}

// Net2 pages 4-5: 8 digits of odd parity + BCD, 2 zero bits after the sixth,
// then F end sentinel, a one bit and the form factor
static void paxton_net2_encode(uint32_t id, uint8_t ff, uint8_t *out) {
    uint8_t digits[8];
    for (int i = 7; i >= 0; i--) {
        digits[i] = id % 10;
        id /= 10;
    }

    uint64_t bits = 0;
    for (uint8_t i = 0; i < ARRAYLEN(digits); i++) {
        uint8_t g = digits[i];
        if (paxton_odd_parity(g) == false) {
            g |= 0x10;
        }
        bits = (bits << 5) | g;

        if (i == 5) {
            bits <<= 2;
        }
    }
    bits = (bits << 22) | 0x3F0000 | ff;
    num_to_bytes(bits, 8, out);
}

static void paxton_ff_str(uint8_t ff, char *s, size_t n) {
    switch (ff) {
        case PAXTON_FF_CARD:
            snprintf(s, n, "iso card");
            break;
        case PAXTON_FF_FOB:
            snprintf(s, n, "fob");
            break;
        case PAXTON_FF_MAG:
            snprintf(s, n, "iso magstripe");
            break;
        default:
            snprintf(s, n, "unk: %02x", ff);
            break;
    }
}

static void paxton_kind_str(uint8_t kind, char *s, size_t n) {
    switch (kind) {
        case 1:
            snprintf(s, n, "user");
            break;
        case 2:
            snprintf(s, n, "shadow");
            break;
        default:
            snprintf(s, n, "function %u", kind);
            break;
    }
}

static void paxton_colour_str(uint8_t colour, char *s, size_t n) {
    switch (colour) {
        case 1:
            snprintf(s, n, "green");
            break;
        case 2:
            snprintf(s, n, "yellow");
            break;
        case 4:
            snprintf(s, n, "red");
            break;
        default:
            snprintf(s, n, "colour %u", colour);
            break;
    }
}

static bool paxton_print(bool show_header, const uint8_t *pages, size_t len) {
    paxton_card_t card;
    if (paxton_decode(pages, len, &card) == PAXTON_NONE) {
        return false;
    }

    if (show_header) {
        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("Paxton") " ------------------------------------");
    }

    if (card.type == PAXTON_NET2) {
        char ff[16] = {0};
        paxton_ff_str(pages[7], ff, sizeof(ff));
        PrintAndLogEx(SUCCESS, "Paxton Net2.... " _GREEN_("%08" PRIu32) " ( %s )", card.cn, ff);
    } else {
        char kind[16] = {0};
        char colour[16] = {0};
        paxton_kind_str(card.kind, kind, sizeof(kind));
        paxton_colour_str(card.colour, colour, sizeof(colour));
        PrintAndLogEx(SUCCESS, "Paxton Switch2. " _GREEN_("%08" PRIu32) " ( %s, %s )", card.cn, kind, colour);
        if (card.kind == 1) {
            PrintAndLogEx(SUCCESS, "Switch2 id..... %08" PRIu32, card.em);
        }
    }

    // no downgrade for shadow and function cards
    if (card.type == PAXTON_NET2 || card.kind == 1) {
        PrintAndLogEx(SUCCESS, "EM4102 ID...... %010" PRIX32, card.em);
    }

    if (show_header) {
        PrintAndLogEx(INFO, "");
    }
    return true;
}

void print_paxton_ht2(bool show_header, const uint8_t *dump) {
    if (memcmp(dump + HITAG_BLOCK_SIZE, paxton_pwd, sizeof(paxton_pwd))) {
        return;
    }
    paxton_print(show_header, dump + (4 * HITAG_BLOCK_SIZE), 4 * HITAG_BLOCK_SIZE);
}

// dump = pages 0-7
static int paxton_read_ht2(const uint8_t *pwd, uint8_t *dump) {
    lf_hitag_data_t packet;
    memset(&packet, 0, sizeof(packet));
    packet.cmd = HT2F_PASSWORD;
    memcpy(packet.pwd, pwd, sizeof(packet.pwd));

    clearCommandBuffer();
    SendCommandNG(CMD_LF_HITAG_READER, (uint8_t *)&packet, sizeof(packet));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_LF_HITAG_READER, &resp, 2000) == false) {
        SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
        return PM3_ETIMEOUT;
    }

    if (resp.status != PM3_SUCCESS) {
        return PM3_ESOFT;
    }

    if (resp.length < HITAG2_MAX_BYTE_SIZE) {
        return PM3_ESOFT;
    }

    memcpy(dump, resp.data.asBytes, HITAG2_MAX_BYTE_SIZE);
    return PM3_SUCCESS;
}

static int paxton_write_ht2(const uint8_t *pwd, uint8_t page, const uint8_t *data) {
    lf_hitag_data_t packet;
    memset(&packet, 0, sizeof(packet));
    packet.cmd = HT2F_PASSWORD;
    packet.page = page;
    memcpy(packet.pwd, pwd, sizeof(packet.pwd));
    memcpy(packet.data, data, HITAG_BLOCK_SIZE);

    clearCommandBuffer();
    SendCommandNG(CMD_LF_HITAG2_WRITE, (uint8_t *)&packet, sizeof(packet));

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_LF_HITAG2_WRITE, &resp, 4000) == false) {
        return PM3_ETIMEOUT;
    }
    return resp.status;
}

static int paxton_reader(const uint8_t *pwd, bool verbose) {
    uint8_t dump[HITAG2_MAX_BYTE_SIZE] = {0};
    int res = paxton_read_ht2(pwd, dump);
    if (res != PM3_SUCCESS) {
        if (verbose) {
            PrintAndLogEx(FAILED, "No Paxton tag found");
        }
        return res;
    }

    const uint8_t *pages = dump + (4 * HITAG_BLOCK_SIZE);
    if (paxton_print(false, pages, 4 * HITAG_BLOCK_SIZE) == false) {
        if (verbose) {
            PrintAndLogEx(FAILED, "Hitag 2 read with Paxton password, card number not decoded");
            PrintAndLogEx(INFO, "Raw............ %s", sprint_hex_inrow(pages, 4 * HITAG_BLOCK_SIZE));
        }
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Raw............ %s", sprint_hex_inrow(pages, 4 * HITAG_BLOCK_SIZE));
    return PM3_SUCCESS;
}

int readPaxton(bool verbose) {
    return paxton_reader(paxton_pwd, verbose);
}

// -k password, defaults to the Paxton one
static int paxton_get_pwd(CLIParserContext *ctx, uint8_t n, uint8_t *pwd) {
    int pwdlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, n), pwd, HITAG_PASSWORD_SIZE, &pwdlen);
    if (res) {
        return PM3_EINVARG;
    }

    if (pwdlen == 0) {
        memcpy(pwd, paxton_pwd, sizeof(paxton_pwd));
    } else if (pwdlen != HITAG_PASSWORD_SIZE) {
        PrintAndLogEx(ERR, "Password must be 4 hex bytes, got %d", pwdlen);
        return PM3_EINVARG;
    }
    return PM3_SUCCESS;
}

// reader clock and data frame, 10 zero bits lead-in / lead-out, B start, F stop,
// characters of 4 bits LSB first + odd parity, last one the column parity LRC.
// returns characters before the LRC, 0 if not a valid frame
static uint8_t paxton_wire_chars(const uint8_t *bits, int blen, uint8_t *chars, uint8_t maxchars) {

    if (blen < 35 || (blen % 5)) {
        return 0;
    }

    int n = (blen - 20) / 5;
    if (n > maxchars) {
        return 0;
    }

    for (int i = 0; i < 10; i++) {
        if (bits[i] || bits[blen - 1 - i]) {
            return 0;
        }
    }

    uint8_t lrc = 0;
    for (int i = 0; i < n; i++) {
        const uint8_t *b = bits + 10 + (i * 5);
        uint8_t c = b[0] | (b[1] << 1) | (b[2] << 2) | (b[3] << 3);
        if (paxton_odd_parity(c | (b[4] << 4)) == false) {
            return 0;
        }

        if (i < n - 1) {
            lrc ^= c;
        } else if (c != lrc) {
            return 0;
        }
        chars[i] = c;
    }

    if (chars[0] != 0xB || chars[n - 2] != 0xF) {
        return 0;
    }
    return n - 1;
}

static bool paxton_wire_digits(const uint8_t *chars, uint8_t from, uint8_t cnt, uint32_t *num) {
    *num = 0;
    for (int i = from; i < from + cnt; i++) {
        if (chars[i] > 9) {
            return false;
        }
        *num = (*num * 10) + chars[i];
    }
    return true;
}

// 55 bit keypad, 75 bit Net2, 100 bit Net2 UID, 105 bit Net2 long range, 220 bit Switch2
static int paxton_wire_decode(const uint8_t *bits, int blen) {
    uint8_t chars[44] = {0};
    uint8_t n = paxton_wire_chars(bits, blen, chars, sizeof(chars));
    if (n == 0) {
        PrintAndLogEx(FAILED, "No valid Paxton clock and data frame");
        return PM3_ESOFT;
    }

    char frame[sizeof(chars) + 1] = {0};
    for (uint8_t i = 0; i < n; i++) {
        frame[i] = "0123456789ABCDEF"[chars[i]];
    }

    uint32_t cn = 0;
    switch (blen) {
        case 55: {
            // B C <key> E F, key 99 = released
            uint32_t key = 0;
            if (chars[1] != 0xC || chars[4] != 0xE || paxton_wire_digits(chars, 2, 2, &key) == false) {
                break;
            }
            PrintAndLogEx(SUCCESS, "Frame.......... %s ( 55 bit, keypad )", frame);
            if (key == 99) {
                PrintAndLogEx(SUCCESS, "Keypad......... released");
            } else {
                PrintAndLogEx(SUCCESS, "Keypad......... " _GREEN_("%02" PRIu32), key);
            }
            return PM3_SUCCESS;
        }
        case 75:
        case 100:
        case 105: {
            // B <cn> F, B xx <cn> D xx F, B <cn> D xxxxx F
            uint8_t from = (blen == 100) ? 3 : 1;
            if (paxton_wire_digits(chars, from, 8, &cn) == false) {
                break;
            }

            if (blen != 75 && chars[from + 8] != 0xD) {
                break;
            }

            const char *s = (blen == 75) ? "Net2" : (blen == 100) ? "Net2 UID" : "Net2 long range";
            PrintAndLogEx(SUCCESS, "Frame.......... %s ( %d bit, %s )", frame, blen, s);
            PrintAndLogEx(SUCCESS, "Paxton Net2.... " _GREEN_("%08" PRIu32), cn);
            PrintAndLogEx(SUCCESS, "EM4102 ID...... %010" PRIX32, cn);
            PrintAndLogEx(HINT, "Hint: try `" _YELLOW_("lf paxton clone --id %08" PRIu32) "`", cn);
            return PM3_SUCCESS;
        }
        case 220: {
            // B <cn> D <15 digits> D <12 digits> F, pages 4-7 hold cn, the 15 digits and a 1
            if (chars[9] != 0xD || chars[25] != 0xD) {
                break;
            }

            uint8_t d[24];
            memcpy(d, chars + 1, 8);
            memcpy(d + 8, chars + 10, 15);
            d[23] = 1;

            uint8_t pages[4 * HITAG_BLOCK_SIZE] = {0};
            for (uint8_t p = 0; p < 4; p++) {
                uint32_t page = 0;
                for (uint8_t i = 0; i < 6; i++) {
                    uint8_t g = d[(p * 6) + i];
                    if (paxton_odd_parity(g) == false) {
                        g |= 0x10;
                    }
                    page = (page << 5) | g;
                }
                num_to_bytes(page << 2, HITAG_BLOCK_SIZE, pages + (p * HITAG_BLOCK_SIZE));
            }

            PrintAndLogEx(SUCCESS, "Frame.......... %s ( 220 bit, Switch2 )", frame);
            if (paxton_print(false, pages, sizeof(pages)) == false) {
                break;
            }
            PrintAndLogEx(SUCCESS, "Pages 4-7...... %s", sprint_hex_inrow(pages, sizeof(pages)));
            PrintAndLogEx(HINT, "Hint: try `" _YELLOW_("lf paxton clone -d %s") "`", sprint_hex_inrow(pages, sizeof(pages)));
            return PM3_SUCCESS;
        }
        default:
            break;
    }

    PrintAndLogEx(FAILED, "Frame.......... %s ( %d bit, unknown layout )", frame, blen);
    return PM3_ESOFT;
}

// card number (--id) or raw pages 4-7 (-d) into pages, plen = bytes used
static int paxton_get_pages(uint64_t id, const uint8_t *raw, int rawlen, bool card, bool mag, uint8_t *pages, uint8_t *plen) {

    if ((id != UINT64_MAX) == (rawlen != 0)) {
        PrintAndLogEx(ERR, "Specify either a card number or raw pages");
        return PM3_EINVARG;
    }

    if (card && mag) {
        PrintAndLogEx(ERR, "Specify only one form factor");
        return PM3_EINVARG;
    }

    if (rawlen) {
        if (rawlen != (4 * HITAG_BLOCK_SIZE)) {
            PrintAndLogEx(ERR, "Raw pages 4-7 must be 16 hex bytes, got %d", rawlen);
            return PM3_EINVARG;
        }
        memcpy(pages, raw, rawlen);
        *plen = rawlen;
        return PM3_SUCCESS;
    }

    if (id > 99999999) {
        PrintAndLogEx(ERR, "Card number must be at most 8 digits");
        return PM3_EINVARG;
    }

    uint8_t ff = PAXTON_FF_FOB;
    if (card) {
        ff = PAXTON_FF_CARD;
    } else if (mag) {
        ff = PAXTON_FF_MAG;
    }

    paxton_net2_encode((uint32_t)id, ff, pages);
    memcpy(pages + (2 * HITAG_BLOCK_SIZE), paxton_net2_p67, sizeof(paxton_net2_p67));
    *plen = 4 * HITAG_BLOCK_SIZE;
    return PM3_SUCCESS;
}

static int CmdPaxtonDecode(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf paxton decode",
                  "Decode the card number from Paxton Hitag 2 pages 4-5 ( Net2 ) or 4-7 ( Net2 / Switch2 ),\n"
                  "or a Paxton reader clock and data frame ( 55 bit keypad, 75 bit Net2, 100 bit Net2 UID,\n"
                  "105 bit Net2 long range, 220 bit Switch2 )",
                  "lf paxton decode -d 3904211CAC3F0006\n"
                  "lf paxton decode -b 000000000011010100110001010011001001001110000000100001011111000010000000000"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("d", "data", "<hex>", "pages 4-5 or 4-7, 8 or 16 hex bytes"),
        arg_str0("b", "bin", "<bin>", "reader clock and data frame, with lead-in / lead-out"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint8_t pages[4 * HITAG_BLOCK_SIZE] = {0};
    int plen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 1), pages, sizeof(pages), &plen);

    uint8_t bits[256] = {0};
    int blen = 0;
    res |= CLIParamBinToBuf(arg_get_str(ctx, 2), bits, sizeof(bits), &blen);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    if ((plen != 0) == (blen != 0)) {
        PrintAndLogEx(ERR, "Specify either pages or a clock and data frame");
        return PM3_EINVARG;
    }

    if (blen) {
        return paxton_wire_decode(bits, blen);
    }

    if (plen != (2 * HITAG_BLOCK_SIZE) && plen != (4 * HITAG_BLOCK_SIZE)) {
        PrintAndLogEx(ERR, "Expected 8 or 16 hex bytes, got %d", plen);
        return PM3_EINVARG;
    }

    if (paxton_print(false, pages, plen) == false) {
        PrintAndLogEx(FAILED, "No Paxton card number found");
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int CmdPaxtonView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf paxton view",
                  "Decode the card number from a Paxton Hitag 2 dump file ( bin/eml/json )",
                  "lf paxton view -f lf-hitag-01020304-dump.bin"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    CLIParserFree(ctx);

    uint8_t *dump = NULL;
    size_t bytes_read = 0;
    int res = pm3_load_dump(filename, (void **)&dump, &bytes_read, HITAG2_MAX_BYTE_SIZE);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (bytes_read < HITAG2_MAX_BYTE_SIZE) {
        PrintAndLogEx(ERR, "Error, dump file is too small");
        free(dump);
        return PM3_ESOFT;
    }

    const uint8_t *pages = dump + (4 * HITAG_BLOCK_SIZE);
    PrintAndLogEx(SUCCESS, "UID............ %s", sprint_hex_inrow(dump, HITAG_UID_SIZE));
    if (memcmp(dump + HITAG_BLOCK_SIZE, paxton_pwd, sizeof(paxton_pwd))) {
        PrintAndLogEx(WARNING, "Password....... %s ( not the Paxton password )", sprint_hex_inrow(dump + HITAG_BLOCK_SIZE, HITAG_PASSWORD_SIZE));
    }

    res = PM3_SUCCESS;
    if (paxton_print(false, pages, 4 * HITAG_BLOCK_SIZE) == false) {
        PrintAndLogEx(FAILED, "No Paxton card number found");
        res = PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "Raw............ %s", sprint_hex_inrow(pages, 4 * HITAG_BLOCK_SIZE));
    free(dump);
    return res;
}

static int CmdPaxtonReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf paxton reader",
                  "Read a Paxton Hitag 2 tag and decode the card number",
                  "lf paxton reader\n"
                  "lf paxton reader -@   -> continuous reader mode"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0("k", "pwd", "<hex>", "Hitag 2 password, 4 hex bytes ( def BDF5E846 )"),
        arg_lit0("@", NULL, "optional - continuous reader mode"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t pwd[HITAG_PASSWORD_SIZE] = {0};
    if (paxton_get_pwd(ctx, 1, pwd) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool cm = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (cm) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    int res;
    do {
        res = paxton_reader(pwd, !cm);
    } while (cm && (kbd_enter_pressed() == false));

    return res;
}

static int CmdPaxtonClone(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf paxton clone",
                  "Clone a Paxton card number to a Hitag 2 tag with the Paxton password.\n"
                  "--id writes pages 4-5 and keeps the tag's pages 6-7, -d writes pages 4-7.\n"
                  "With --t55 / --q5 / --em the EM4102 downgrade ID is written instead,\n"
                  "a Paxton reader only accepts it with EM4102 enabled",
                  "lf paxton clone --id 74222750           -> Net2 fob on Hitag 2\n"
                  "lf paxton clone --id 74222750 --card    -> Net2 iso card on Hitag 2\n"
                  "lf paxton clone -d 3904211CAC3F000600600F8EC6000010  -> raw pages 4-7\n"
                  "lf paxton clone --id 74222750 --t55     -> EM4102 on T55x7\n"
                  "lf paxton clone --id 74222750 --q5      -> EM4102 on Q5/T5555\n"
                  "lf paxton clone --id 74222750 --em      -> EM4102 on EM4305/4469"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "id", "<dec>", "Net2 card number, 8 digits"),
        arg_str0("d", "data", "<hex>", "raw pages 4-7, 16 hex bytes"),
        arg_lit0(NULL, "card", "form factor iso card ( def fob )"),
        arg_lit0(NULL, "mag", "form factor iso magstripe ( def fob )"),
        arg_str0("k", "pwd", "<hex>", "Hitag 2 password, 4 hex bytes ( def BDF5E846 )"),
        arg_lit0(NULL, "t55", "optional - write EM4102 downgrade to T55x7 tag"),
        arg_lit0(NULL, "q5", "optional - write EM4102 downgrade to Q5/T5555 tag"),
        arg_lit0(NULL, "em", "optional - write EM4102 downgrade to EM4305/4469 tag"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t id = arg_get_u64_def(ctx, 1, UINT64_MAX);

    uint8_t raw[4 * HITAG_BLOCK_SIZE] = {0};
    int rawlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), raw, sizeof(raw), &rawlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool card = arg_get_lit(ctx, 3);
    bool mag = arg_get_lit(ctx, 4);

    uint8_t pwd[HITAG_PASSWORD_SIZE] = {0};
    if (paxton_get_pwd(ctx, 5, pwd) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool t55 = arg_get_lit(ctx, 6);
    bool q5 = arg_get_lit(ctx, 7);
    bool em = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if ((t55 + q5 + em) > 1) {
        PrintAndLogEx(ERR, "Specify only one tag type");
        return PM3_EINVARG;
    }

    uint8_t pages[4 * HITAG_BLOCK_SIZE] = {0};
    uint8_t plen = 0;
    res = paxton_get_pages(id, raw, rawlen, card, mag, pages, &plen);
    if (res != PM3_SUCCESS) {
        return res;
    }

    paxton_card_t pc;
    bool decoded = (paxton_decode(pages, plen, &pc) != PAXTON_NONE);

    if (t55 || q5 || em) {
        if (decoded == false || (pc.type == PAXTON_SWITCH2 && pc.kind != 1)) {
            PrintAndLogEx(ERR, "No Net2 or Switch2 user number in the raw pages");
            return PM3_EINVARG;
        }

        char cmd[64] = {0};
        snprintf(cmd, sizeof(cmd), "clone --id %010" PRIX32 "%s", pc.em, q5 ? " --q5" : (em ? " --em" : ""));
        PrintAndLogEx(INFO, "Paxton " _YELLOW_("%08" PRIu32) " -> EM4102 ID " _YELLOW_("%010" PRIX32), pc.em, pc.em);
        return CmdLFEM410X(cmd);
    }

    uint8_t dump[HITAG2_MAX_BYTE_SIZE] = {0};
    if (paxton_read_ht2(pwd, dump) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No Hitag 2 tag found with password " _YELLOW_("%s"), sprint_hex_inrow(pwd, sizeof(pwd)));
        return PM3_ESOFT;
    }

    // a card number only needs pages 4-5
    if (id != UINT64_MAX) {
        plen = 2 * HITAG_BLOCK_SIZE;
        PrintAndLogEx(INFO, "Keeping the tag's pages 6-7 " _YELLOW_("%s"), sprint_hex_inrow(dump + (6 * HITAG_BLOCK_SIZE), 2 * HITAG_BLOCK_SIZE));
    }

    uint8_t last = 4 + (plen / HITAG_BLOCK_SIZE) - 1;
    if (decoded) {
        PrintAndLogEx(INFO, "Paxton card number " _YELLOW_("%08" PRIu32), pc.cn);
    }
    PrintAndLogEx(INFO, "Preparing to clone to " _YELLOW_("Hitag 2") " pages 4-%u " _YELLOW_("%s")
                  , last
                  , sprint_hex_inrow(pages, plen)
                 );

    for (uint8_t p = 4; p <= last; p++) {
        res = paxton_write_ht2(pwd, p, pages + ((p - 4) * HITAG_BLOCK_SIZE));
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Write page %u ( " _RED_("fail") " )", p);
            return res;
        }
    }

    memset(dump, 0, sizeof(dump));
    if (paxton_read_ht2(pwd, dump) != PM3_SUCCESS ||
            memcmp(dump + (4 * HITAG_BLOCK_SIZE), pages, plen)) {
        PrintAndLogEx(FAILED, "Verify ( " _RED_("fail") " )");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`lf paxton reader`") " to verify");
    return PM3_SUCCESS;
}

static int CmdPaxtonSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "lf paxton sim",
                  "Simulate a Paxton Hitag 2 tag.\n"
                  "Simulation runs until the button is pressed or another USB command is issued.",
                  "lf paxton sim --id 74222750\n"
                  "lf paxton sim --id 74222750 --card --uid 11223344\n"
                  "lf paxton sim -d 84030104B072299C3C2168400C213084"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "id", "<dec>", "Net2 card number, 8 digits"),
        arg_str0("d", "data", "<hex>", "raw pages 4-7, 16 hex bytes"),
        arg_lit0(NULL, "card", "form factor iso card ( def fob )"),
        arg_lit0(NULL, "mag", "form factor iso magstripe ( def fob )"),
        arg_str0(NULL, "uid", "<hex>", "UID, 4 hex bytes ( def 11223344 )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    uint64_t id = arg_get_u64_def(ctx, 1, UINT64_MAX);

    uint8_t raw[4 * HITAG_BLOCK_SIZE] = {0};
    int rawlen = 0;
    int res = CLIParamHexToBuf(arg_get_str(ctx, 2), raw, sizeof(raw), &rawlen);
    if (res) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool card = arg_get_lit(ctx, 3);
    bool mag = arg_get_lit(ctx, 4);

    uint8_t uid[HITAG_UID_SIZE] = {0x11, 0x22, 0x33, 0x44};
    int uidlen = 0;
    res = CLIParamHexToBuf(arg_get_str(ctx, 5), uid, sizeof(uid), &uidlen);
    CLIParserFree(ctx);
    if (res) {
        return PM3_EINVARG;
    }

    if (uidlen != 0 && uidlen != HITAG_UID_SIZE) {
        PrintAndLogEx(ERR, "UID must be 4 hex bytes, got %d", uidlen);
        return PM3_EINVARG;
    }

    uint8_t pages[4 * HITAG_BLOCK_SIZE] = {0};
    uint8_t plen = 0;
    res = paxton_get_pages(id, raw, rawlen, card, mag, pages, &plen);
    if (res != PM3_SUCCESS) {
        return res;
    }

    // pages 0-7: UID, password, page 2, config, card data
    lf_hitag_t *payload = calloc(1, sizeof(lf_hitag_t) + HITAG2_MAX_BYTE_SIZE);
    if (payload == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    payload->type = 2;
    payload->len = HITAG2_MAX_BYTE_SIZE;
    memcpy(payload->data, uid, HITAG_UID_SIZE);
    memcpy(payload->data + HITAG_BLOCK_SIZE, paxton_pwd, sizeof(paxton_pwd));
    memcpy(payload->data + (2 * HITAG_BLOCK_SIZE), paxton_page2, sizeof(paxton_page2));
    memcpy(payload->data + (3 * HITAG_BLOCK_SIZE), paxton_page3, sizeof(paxton_page3));
    memcpy(payload->data + (4 * HITAG_BLOCK_SIZE), pages, plen);

    if (paxton_print(false, payload->data + (4 * HITAG_BLOCK_SIZE), 4 * HITAG_BLOCK_SIZE) == false) {
        PrintAndLogEx(WARNING, "No Paxton card number in the raw pages, simulating anyway");
    }

    clearCommandBuffer();
    SendCommandNG(CMD_LF_HITAG_ELOAD, (uint8_t *)payload, sizeof(lf_hitag_t) + HITAG2_MAX_BYTE_SIZE);
    free(payload);

    PacketResponseNG resp;
    if (WaitForResponseTimeout(CMD_LF_HITAG_ELOAD, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }
    if (resp.status != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "failed to load emulator memory ( %d )", resp.status);
        return resp.status;
    }

    // tag content comes from emulator memory, zero = firmware defaults
    hitag_sim_t sim = {0};
    clearCommandBuffer();
    SendCommandNG(CMD_LF_HITAG_SIMULATE, (uint8_t *)&sim, sizeof(sim));

    PrintAndLogEx(INFO, "Simulating Paxton, press " _GREEN_("pm3 button") " to abort");
    return PM3_SUCCESS;
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,         AlwaysAvailable, "This help"},
    {"decode",  CmdPaxtonDecode, AlwaysAvailable, "decode card number from Hitag 2 pages 4-7"},
    {"reader",  CmdPaxtonReader, IfPm3Hitag,      "attempt to read and extract tag data"},
    {"clone",   CmdPaxtonClone,  IfPm3Hitag,      "clone Paxton tag to Hitag 2, or EM4102 to T55x7, Q5/T5555 or EM4305/4469"},
    {"sim",     CmdPaxtonSim,    IfPm3Hitag,      "simulate Paxton tag"},
    {"view",    CmdPaxtonView,   AlwaysAvailable, "view Paxton Hitag 2 dump file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdLFPaxton(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
