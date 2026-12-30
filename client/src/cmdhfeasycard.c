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
// EasyCard with a CPU chip (Taiwan), reads only
//-----------------------------------------------------------------------------

#include "cmdhfeasycard.h"

#include <stdio.h>
#include <string.h>

#include "cliparser.h"
#include "cmdparser.h"
#include "comms.h"
#include "emv/emvjson.h"
#include "fileutils.h"
#include "iso7816/iso7816core.h"
#include "jansson.h"
#include "parsers/parseeasycard.h"
#include "protocols.h"          // ISO7816_OK
#include "ui.h"
#include "util.h"

#define EASYCARD_FILE_TYPE      "easycard"
#define EASYCARD_SFI_LOG        0x1E

static int CmdHelp(const char *Cmd);

static int easycard_read_card(easycard_chip_t *card) {
    uint8_t aid[] = {0xA0, 0x00, 0x00, 0x03, 0x22, 0x10, 0x07, 0x01};
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    sAPDU_t select = {0x00, 0xA4, 0x04, 0x00, sizeof(aid), aid};
    int res = Iso7816ExchangeEx(CC_CONTACTLESS, true, true, select, true, 0, buf, sizeof(buf), &len, &sw);
    if (res != PM3_SUCCESS && sw == 0) {
        PrintAndLogEx(WARNING, "No card found or exchange failed");
        return PM3_ECARDEXCHANGE;
    }
    if (sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "No EasyCard application found ( %04X )", sw);
        PrintAndLogEx(HINT, "Hint: Older cards are MIFARE Classic, try `" _YELLOW_("hf mf") "`");
        return PM3_ENODATA;
    }

    // SFI and record pairs, as sent by the phone app. Needed before any READ RECORD
    uint8_t files[] = {0x01, 0x02, 0x01, 0x03, 0x02, 0x02, 0x02, 0x01};
    sAPDU_t info = {0x80, 0x30, 0x00, 0x00, sizeof(files), files};
    sw = 0;
    res = Iso7816ExchangeEx(CC_CONTACTLESS, false, true, info, false, 0, buf, sizeof(buf), &len, &sw);
    if (sw != ISO7816_OK) {
        PrintAndLogEx(ERR, "Reading card info failed ( %d, %04X )", res, sw);
        return (sw == 0) ? PM3_ECARDEXCHANGE : PM3_ENODATA;
    }
    card->info_len = MIN(len, sizeof(card->info));
    memcpy(card->info, buf, card->info_len);

    for (uint8_t i = 0; i < EASYCARD_CHIP_LOGS; i++) {
        sAPDU_t read = {0x00, 0xB2, i + 1, (EASYCARD_SFI_LOG << 3) | 0x04, 0, NULL};
        sw = 0;
        res = Iso7816ExchangeEx(CC_CONTACTLESS, false, true, read, true, 0, buf, sizeof(buf), &len, &sw);
        if (sw == 0) {
            PrintAndLogEx(ERR, "Exchange failed at log record %u ( %d ), try again", i + 1, res);
            return PM3_ECARDEXCHANGE;
        }
        // an error locks the files again, stop here
        if (sw != ISO7816_OK) {
            PrintAndLogEx(DEBUG, "Log record %u, status %04X", i + 1, sw);
            break;
        }
        card->log[i].len = MIN(len, sizeof(card->log[i].data));
        memcpy(card->log[i].data, buf, card->log[i].len);
    }

    if (is_valid_easycard_chip(card) == false) {
        PrintAndLogEx(FAILED, "Application found, but the card info is not understood");
        return PM3_ENODATA;
    }
    return PM3_SUCCESS;
}

static json_t *easycard_to_json(const easycard_chip_t *card) {
    json_t *root = json_object();
    if (root == NULL) {
        return NULL;
    }
    JsonSaveStr(root, "$.Created", "proxmark3");
    JsonSaveStr(root, "$.FileType", EASYCARD_FILE_TYPE);
    JsonSaveStr(root, "$.Info", sprint_hex_inrow(card->info, card->info_len));
    json_t *list = json_array();
    for (uint8_t i = 0; i < EASYCARD_CHIP_LOGS && card->log[i].len; i++) {
        json_array_append_new(list, json_string(sprint_hex_inrow(card->log[i].data, card->log[i].len)));
    }
    json_object_set_new(root, "Transactions", list);
    return root;
}

static size_t easycard_hex(const json_t *item, uint8_t *out, size_t outlen) {
    const char *hex = json_string_value(item);
    if (hex == NULL || strlen(hex) > outlen * 2) {
        return 0;
    }
    int len = hex_to_bytes(hex, out, outlen);
    return (len > 0) ? (size_t)len : 0;
}

static int easycard_from_json(const json_t *root, easycard_chip_t *card) {
    const char *ft = json_string_value(json_object_get(root, "FileType"));
    if (ft == NULL || strcmp(ft, EASYCARD_FILE_TYPE) != 0) {
        PrintAndLogEx(ERR, "Not an EasyCard dump file");
        return PM3_EFILE;
    }

    card->info_len = easycard_hex(json_object_get(root, "Info"), card->info, sizeof(card->info));
    const json_t *list = json_object_get(root, "Transactions");
    for (size_t i = 0; i < EASYCARD_CHIP_LOGS && i < json_array_size(list); i++) {
        card->log[i].len = easycard_hex(json_array_get(list, i), card->log[i].data, sizeof(card->log[i].data));
    }

    if (is_valid_easycard_chip(card) == false) {
        PrintAndLogEx(ERR, "No valid card info in dump file");
        return PM3_EFILE;
    }
    return PM3_SUCCESS;
}

static int easycard_read(bool apdu_log, easycard_chip_t *card) {
    memset(card, 0, sizeof(*card));
    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = easycard_read_card(card);
    DropFieldEx(CC_CONTACTLESS);
    SetAPDULogging(restore_apdu_logging);
    if (res == PM3_SUCCESS) {
        easycard_chip_parse(card);
        PrintAndLogEx(NORMAL, "");
    }
    return res;
}

static int CmdHFEasycardInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf easycard info",
                  "Read balance and transactions of an EasyCard with a CPU chip, like the SuperCard ( Taiwan ).\n"
                  "The output holds personal data.",
                  "hf easycard info\n"
                  "hf easycard info -a     -> show APDUs");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool apdu_log = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    easycard_chip_t card;
    return easycard_read(apdu_log, &card);
}

static int CmdHFEasycardDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf easycard dump",
                  "Read an EasyCard with a CPU chip ( Taiwan ) and save the records to a json file.\n"
                  "If no <name> given, the card number will be used as filename.\n"
                  "The file holds personal data.",
                  "hf easycard dump\n"
                  "hf easycard dump -f mycard");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool apdu_log = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    easycard_chip_t card;
    int res = easycard_read(apdu_log, &card);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (fnlen == 0) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-easycard-");
        FillFileNameByUID(fptr, card.info + EASYCARD_CHIP_NUMBER, "-dump", EASYCARD_CHIP_NUMBER_LEN);
    }

    json_t *root = easycard_to_json(&card);
    if (root == NULL) {
        return PM3_EMALLOC;
    }
    res = saveFileJSONroot(filename, root, JSON_INDENT(2), true);
    json_decref(root);
    return res;
}

static int CmdHFEasycardView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf easycard view",
                  "Decode an EasyCard dump file",
                  "hf easycard view -f hf-easycard-0123456789012345-dump.json\n"
                  "hf easycard view --selftest");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "selftest", "run the parser selftest"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool selftest = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (selftest) {
        return easycard_chip_selftest();
    }

    if (fnlen == 0) {
        PrintAndLogEx(ERR, "Must specify a filename");
        return PM3_EINVARG;
    }

    json_t *root = NULL;
    int res = loadFileJSONroot(filename, (void **)&root, true);
    if (res != PM3_SUCCESS) {
        return res;
    }

    easycard_chip_t card;
    memset(&card, 0, sizeof(card));
    res = easycard_from_json(root, &card);
    json_decref(root);
    if (res == PM3_SUCCESS) {
        easycard_chip_parse(&card);
        PrintAndLogEx(NORMAL, "");
    }
    return res;
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,            AlwaysAvailable, "This help"},
    {"dump",    CmdHFEasycardDump,  IfPm3Iso14443,   "Save records to file"},
    {"info",    CmdHFEasycardInfo,  IfPm3Iso14443,   "Read balance and transactions"},
    {"view",    CmdHFEasycardView,  AlwaysAvailable, "Display content from dump file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFEasycard(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
