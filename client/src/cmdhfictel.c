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
// High frequency NTT IC telephone card commands (ISO14443-A timeslot)
//-----------------------------------------------------------------------------

#include "cmdhfictel.h"

#include <string.h>
#include "cliparser.h"
#include "cmdparser.h"      // command_t
#include "comms.h"
#include "cmdhf14a.h"       // timeslot select / exchange
#include "cmdtrace.h"
#include "fileutils.h"
#include "emv/emvjson.h"    // JsonSaveBufAsHexCompact
#include "protocols.h"
#include "ui.h"
#include "util.h"

#define ICTEL_UID_SIZE          8
#define ICTEL_BLOCK_SIZE        8
#define ICTEL_BLOCKS            16
#define ICTEL_UID_BLOCK         3
// byte 1 = maker initial in ASCII
#define ICTEL_MAKER_BLOCK       4
// issue and expiry YYYYMM, BCD with the digits stored in reverse
#define ICTEL_DATES_BLOCK       5
// remaining units, 16 bit little endian
#define ICTEL_UNITS_BLOCK       7

// READ answers, NONE: no answer
#define ICTEL_STATUS_NONE       0x00
#define ICTEL_STATUS_OK         0x06
#define ICTEL_STATUS_PARAM      0x11
#define ICTEL_STATUS_REFUSED    0x12

// SAK_t follows the corner loop the chip senses, not card use
#define ICTEL_SAK_INTACT        0x42
#define ICTEL_SAK_SNAPPED       0x06

static int CmdHelp(const char *Cmd);

typedef struct {
    uint8_t uid[ICTEL_UID_SIZE];
    uint8_t atqa;
    uint8_t sak;
} ictel_card_t;

// card and block status of the last dump, for its json
static ictel_card_t ictel_dump_card;
static uint8_t ictel_dump_status[ICTEL_BLOCKS];

static const char *ictel_sak_str(uint8_t sak) {
    switch (sak) {
        case ICTEL_SAK_INTACT:
            return "corner intact";
        case ICTEL_SAK_SNAPPED:
            return "corner snapped";
        default:
            return "unknown";
    }
}

static const char *ictel_status_str(uint8_t status) {
    switch (status) {
        case ICTEL_STATUS_OK:
            return "ok";
        case ICTEL_STATUS_PARAM:
            return "parameter error";
        case ICTEL_STATUS_REFUSED:
            return "read refused";
        case ICTEL_STATUS_NONE:
            return "no answer";
        default:
            return "unknown";
    }
}

static const char *ictel_block_note(uint8_t blockno) {
    switch (blockno) {
        case ICTEL_UID_BLOCK:
            return "UID";
        case ICTEL_UNITS_BLOCK:
            return "units";
        case 9:
            return "MAC (DES?)";
        case 13:
        case 14:
        case 15:
            return "dial memo?";
        default:
            return "";
    }
}

static const char *ictel_maker_str(uint8_t initial) {
    switch (initial) {
        case 'D':
            return "Denso";
        case 'H':
            return "Hitachi";
        case 'T':
            return "Tokin";
        default:
            return NULL;
    }
}

// one nibble swapped BCD byte, -1 if not BCD
static int ictel_bcd_rev(uint8_t b) {
    if ((b & 0x0F) > 9 || (b >> 4) > 9) {
        return -1;
    }
    return ((b & 0x0F) * 10) + (b >> 4);
}

// YYYY-MM from 3 bytes: month, year lo, year hi
static void ictel_print_date(const char *label, const uint8_t *d) {
    int yh = ictel_bcd_rev(d[2]);
    int yl = ictel_bcd_rev(d[1]);
    int mm = ictel_bcd_rev(d[0]);
    if (yh < 0 || yl < 0 || mm < 1 || mm > 12) {
        PrintAndLogEx(SUCCESS, "%s" _RED_("%s"), label, sprint_hex_inrow(d, 3));
        return;
    }
    PrintAndLogEx(SUCCESS, "%s" _YELLOW_("%02d%02d-%02d"), label, yh, yl, mm);
}

// selects with CID_t 0 and leaves the field on
static int ictel_select(ictel_card_t *card) {
    uint8_t sak[33] = {0};
    uint16_t sak_len = 0;
    int res = hf14a_timeslot_connect(card->uid, &card->atqa, sak, &sak_len);
    if (res != PM3_SUCCESS) {
        return res;
    }

    // a ProxIC card answers SEL_t with an ATR
    if (sak_len != 1) {
        DropField();
        return PM3_ESOFT;
    }
    card->sak = sak[0];
    return PM3_SUCCESS;
}

// an unused card leaves protected blocks unanswered, PM3_ETIMEOUT
static int ictel_read_block(uint8_t blockno, uint8_t *status, uint8_t *data) {
    uint8_t cmd[] = {ICTEL_CMD_READ, (uint8_t)(blockno << 3), 0x00};
    PacketResponseNG resp;
    uint16_t len = 0;
    int res = hf14a_timeslot_exchange(cmd, sizeof(cmd), false, &resp, &len);
    if (res != PM3_SUCCESS) {
        return res;
    }

    *status = resp.data.asBytes[0];
    if (*status == ICTEL_STATUS_OK) {
        if (len != 1 + ICTEL_BLOCK_SIZE) {
            return PM3_ESOFT;
        }
        memcpy(data, resp.data.asBytes + 1, ICTEL_BLOCK_SIZE);
    }
    return PM3_SUCCESS;
}

static void ictel_json_callback(json_t *root) {
    JsonSaveBufAsHexCompact(root, "$.Card.UID", ictel_dump_card.uid, sizeof(ictel_dump_card.uid));
    JsonSaveBufAsHexCompact(root, "$.Card.SAK", &ictel_dump_card.sak, 1);
    JsonSaveBufAsHexCompact(root, "$.Card.BlockStatus", ictel_dump_status, sizeof(ictel_dump_status));
}

static int CmdHFIctelInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf ictel info",
                  "Get info about a NTT IC telephone card",
                  "hf ictel info");

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    int res = info_ictel(true);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf ictel dump") "`");
        PrintAndLogEx(NORMAL, "");
    }
    return res;
}

static int CmdHFIctelRdBl(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf ictel rdbl",
                  "Read a block from a NTT IC telephone card",
                  "hf ictel rdbl -b 1");

    void *argtable[] = {
        arg_param_begin,
        arg_int1("b", "blk", "<dec>", "block number ( 0-15 )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int blockno = arg_get_int_def(ctx, 1, 0);
    CLIParserFree(ctx);

    if (blockno < 0 || blockno >= ICTEL_BLOCKS) {
        PrintAndLogEx(WARNING, "Block number must be 0 - %d", ICTEL_BLOCKS - 1);
        return PM3_EINVARG;
    }

    ictel_card_t card;
    memset(&card, 0, sizeof(card));
    int res = ictel_select(&card);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "No NTT IC telephone card found");
        return res;
    }

    uint8_t status = 0;
    uint8_t data[ICTEL_BLOCK_SIZE] = {0};
    res = ictel_read_block(blockno, &status, data);
    DropField();

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No answer to read, SAK_t %02X ( %s )", card.sak, ictel_sak_str(card.sak));
        return res;
    }

    if (status != ICTEL_STATUS_OK) {
        PrintAndLogEx(FAILED, "Block %d... " _RED_("%02X") " ( %s )", blockno, status, ictel_status_str(status));
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Block %d... " _GREEN_("%s"), blockno, sprint_hex(data, sizeof(data)));
    return PM3_SUCCESS;
}

static int CmdHFIctelDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf ictel dump",
                  "Dump all blocks of a NTT IC telephone card to file ( bin/json )\n"
                  "Refused or unanswered blocks are saved as 00, the json holds each block's status.\n"
                  "If no <name> given, UID will be used as filename",
                  "hf ictel dump\n"
                  "hf ictel dump --ns");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "ns", "no save to file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool nosave = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    memset(&ictel_dump_card, 0, sizeof(ictel_dump_card));
    memset(ictel_dump_status, 0, sizeof(ictel_dump_status));

    int res = ictel_select(&ictel_dump_card);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "No NTT IC telephone card found");
        return res;
    }

    uint8_t mem[ICTEL_BLOCKS * ICTEL_BLOCK_SIZE] = {0};
    uint8_t answered = 0;
    for (uint8_t i = 0; i < ICTEL_BLOCKS; i++) {
        res = ictel_read_block(i, &ictel_dump_status[i], mem + (i * ICTEL_BLOCK_SIZE));
        // card stays selected after a silent read, a reconnect can be missed
        if (res == PM3_ETIMEOUT) {
            ictel_dump_status[i] = ICTEL_STATUS_NONE;
            res = PM3_SUCCESS;
        } else if (res == PM3_SUCCESS) {
            answered++;
        }

        if (res != PM3_SUCCESS) {
            break;
        }
    }
    DropField();

    if (res != PM3_SUCCESS || answered == 0) {
        PrintAndLogEx(FAILED, "No answer to read, SAK_t %02X ( %s )", ictel_dump_card.sak, ictel_sak_str(ictel_dump_card.sak));
        return (res != PM3_SUCCESS) ? res : PM3_ESOFT;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "UID... " _GREEN_("%s"), sprint_hex(ictel_dump_card.uid, sizeof(ictel_dump_card.uid)));
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, " blk | data                    | note");
    PrintAndLogEx(INFO, "-----+-------------------------+------------");
    for (uint8_t i = 0; i < ICTEL_BLOCKS; i++) {
        if (ictel_dump_status[i] == ICTEL_STATUS_OK) {
            PrintAndLogEx(INFO, " %3u | %s| %s", i, sprint_hex(mem + (i * ICTEL_BLOCK_SIZE), ICTEL_BLOCK_SIZE), ictel_block_note(i));
        } else {
            PrintAndLogEx(INFO, " %3u | " _RED_("%-23s") " | %s", i, ictel_status_str(ictel_dump_status[i]), ictel_block_note(i));
        }
    }
    PrintAndLogEx(INFO, "-----+-------------------------+------------");
    PrintAndLogEx(NORMAL, "");

    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
        PrintAndLogEx(NORMAL, "");
        return PM3_SUCCESS;
    }

    if (filename[0] == 0) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-ictel-");
        FillFileNameByUID(fptr, ictel_dump_card.uid, "-dump", sizeof(ictel_dump_card.uid));
    }

    // the json also gets the UID, SAK_t and each block's status
    pm3_save_dump_cb(filename, mem, sizeof(mem), jsfRaw, ictel_json_callback);
    return PM3_SUCCESS;
}

static int CmdHFIctelList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf ictel", "14a");
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,         AlwaysAvailable, "This help"},
    {"list",    CmdHFIctelList,  AlwaysAvailable, "List ISO-14443A timeslot history"},
    {"--------", CmdHelp,        AlwaysAvailable, "----------------------- " _CYAN_("Operations") " -----------------------"},
    {"info",    CmdHFIctelInfo,  IfPm3Iso14443a,  "Tag information"},
    {"dump",    CmdHFIctelDump,  IfPm3Iso14443a,  "Read all blocks, save to file"},
    {"rdbl",    CmdHFIctelRdBl,  IfPm3Iso14443a,  "Read a block"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFIctel(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

// field left on when found
static int ictel_identify(ictel_card_t *card) {
    memset(card, 0, sizeof(ictel_card_t));
    int res = ictel_select(card);
    if (res != PM3_SUCCESS) {
        return res;
    }

    // positive id, the UID block echoes the UID
    uint8_t status = 0;
    uint8_t data[ICTEL_BLOCK_SIZE] = {0};
    res = ictel_read_block(ICTEL_UID_BLOCK, &status, data);
    if (res != PM3_SUCCESS || status != ICTEL_STATUS_OK || memcmp(data, card->uid, sizeof(card->uid)) != 0) {
        DropField();
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

bool detect_ictel(void) {
    ictel_card_t card;
    if (ictel_identify(&card) != PM3_SUCCESS) {
        return false;
    }
    DropField();
    return true;
}

int info_ictel(bool verbose) {
    ictel_card_t card;
    int res = ictel_identify(&card);
    if (res != PM3_SUCCESS) {
        if (verbose) {
            PrintAndLogEx(WARNING, "No NTT IC telephone card found");
        }
        return res;
    }

    uint8_t status = 0;
    uint8_t data[ICTEL_BLOCK_SIZE] = {0};
    uint8_t maker_status = 0;
    uint8_t maker[ICTEL_BLOCK_SIZE] = {0};
    int maker_res = ictel_read_block(ICTEL_MAKER_BLOCK, &maker_status, maker);
    const char *maker_name = NULL;
    if (maker_res == PM3_SUCCESS && maker_status == ICTEL_STATUS_OK) {
        maker_name = ictel_maker_str(maker[1]);
    }

    uint8_t dates_status = 0;
    uint8_t dates[ICTEL_BLOCK_SIZE] = {0};
    int dates_res = ictel_read_block(ICTEL_DATES_BLOCK, &dates_status, dates);

    res = ictel_read_block(ICTEL_UNITS_BLOCK, &status, data);
    DropField();

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("NTT IC Telephone Card Information") " ---------------------");
    PrintAndLogEx(SUCCESS, "UID...... " _GREEN_("%s"), sprint_hex(card.uid, sizeof(card.uid)));
    PrintAndLogEx(SUCCESS, "ATQA_t... %02X", card.atqa);
    PrintAndLogEx(SUCCESS, "SAK_t.... %02X ( %s )", card.sak, ictel_sak_str(card.sak));

    // circled maker mark on the back, UID byte 2 = 0x10 + mark
    uint8_t mark = card.uid[2];
    bool mark_ok = ((mark >> 4) == 1 && (mark & 0x0F) >= 1 && (mark & 0x0F) <= 9);
    if (maker_name && mark_ok) {
        PrintAndLogEx(SUCCESS, "Maker.... " _YELLOW_("%s") " ( mark %u )", maker_name, mark & 0x0F);
    } else if (maker_name) {
        PrintAndLogEx(SUCCESS, "Maker.... " _YELLOW_("%s"), maker_name);
    } else if (mark_ok) {
        PrintAndLogEx(SUCCESS, "Maker.... " _YELLOW_("%u") " ( printed mark )", mark & 0x0F);
    } else {
        PrintAndLogEx(SUCCESS, "Maker.... " _RED_("%02X") " ( unknown )", mark);
    }

    if (dates_res != PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Issued... " _RED_("no answer"));
    } else if (dates_status != ICTEL_STATUS_OK) {
        PrintAndLogEx(SUCCESS, "Issued... " _RED_("%02X") " ( %s )", dates_status, ictel_status_str(dates_status));
    } else {
        ictel_print_date("Issued... ", dates + 3);
        ictel_print_date("Expires.. ", dates);
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Units.... " _RED_("no answer"));
    } else if (status != ICTEL_STATUS_OK) {
        PrintAndLogEx(SUCCESS, "Units.... " _RED_("%02X") " ( %s )", status, ictel_status_str(status));
    } else {
        PrintAndLogEx(SUCCESS, "Units.... " _YELLOW_("%u"), (uint16_t)(data[0] | (data[1] << 8)));
    }

    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}
