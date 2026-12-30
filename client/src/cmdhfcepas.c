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
// CEPAS (Singapore SS 518) e-purse cards, EZ-Link / NETS FlashPay
//-----------------------------------------------------------------------------
// Only the open reads: select 4000, read purse (90 32) and its log.
// Debit, credit and signed reads need the terminal SAM.
//-----------------------------------------------------------------------------

#include "cmdhfcepas.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cliparser.h"
#include "cmdparser.h"
#include "cmdhf14a.h"
#include "cmdhf14b.h"
#include "comms.h"
#include "commonutil.h"
#include "emv/emvjson.h"
#include "fileutils.h"
#include "iso14b.h"
#include "iso7816/apduinfo.h"
#include "iso7816/iso7816core.h"
#include "jansson.h"
#include "parsers/parseezlink.h"
#include "protocols.h"          // ISO7816_OK
#include "ui.h"
#include "util.h"

#define CEPAS_PURSES            16
#define CEPAS_PURSE_MAX         256
#define CEPAS_HISTORY_MAX       512
#define CEPAS_FILE_TYPE         "cepas"

typedef struct {
    bool present;
    uint8_t purse[CEPAS_PURSE_MAX];
    size_t purse_len;
    uint8_t history[CEPAS_HISTORY_MAX];
    size_t history_len;
} cepas_purse_t;

typedef struct {
    uint8_t uid[10];
    uint8_t uidlen;
    bool is14b;
    cepas_purse_t purses[CEPAS_PURSES];
} cepas_card_t;

static int CmdHelp(const char *Cmd);

static int cepas_connect(cepas_card_t *card) {
    iso14a_card_select_t a;
    if (SelectCard14443A_4(false, false, &a) == PM3_SUCCESS) {
        card->uidlen = MIN(a.uidlen, sizeof(card->uid));
        memcpy(card->uid, a.uid, card->uidlen);
        card->is14b = false;
        return PM3_SUCCESS;
    }

    iso14b_card_select_t b;
    if (select_card_14443b_4(false, &b) == PM3_SUCCESS) {
        card->uidlen = MIN(b.uidlen, sizeof(card->uid));
        memcpy(card->uid, b.uid, card->uidlen);
        card->is14b = true;
        return PM3_SUCCESS;
    }
    return PM3_ECARDEXCHANGE;
}

static int cepas_exchange(sAPDU_t apdu, uint8_t *out, size_t outmax, size_t *outlen) {
    uint16_t sw = 0;
    int res = Iso7816ExchangeEx(CC_CONTACTLESS, false, true, apdu, true, 0, out, outmax, outlen, &sw);
    if (res != PM3_SUCCESS) {
        return res;
    }
    return (sw == ISO7816_OK) ? PM3_SUCCESS : PM3_ENODATA;
}

static int cepas_select(void) {
    uint8_t fid[] = { 0x40, 0x00 };
    uint8_t buf[APDU_RES_LEN];
    size_t len = 0;
    sAPDU_t apdu = { 0x00, 0xA4, 0x00, 0x00, sizeof(fid), fid };
    return cepas_exchange(apdu, buf, sizeof(buf), &len);
}

// empty answer means no such purse
static int cepas_read_purse(uint8_t id, cepas_purse_t *p) {
    uint8_t buf[APDU_RES_LEN];
    size_t len = 0;
    sAPDU_t apdu = { 0x90, 0x32, id, 0x00, 0, NULL };
    int res = cepas_exchange(apdu, buf, sizeof(buf), &len);
    if (res != PM3_SUCCESS || len == 0) {
        return PM3_ENODATA;
    }
    p->purse_len = MIN(len, sizeof(p->purse));
    memcpy(p->purse, buf, p->purse_len);
    p->present = true;
    return PM3_SUCCESS;
}

// data byte is the first record to send, the log comes in several answers
static void cepas_read_history(uint8_t id, cepas_purse_t *p) {
    size_t want = (p->purse_len > 40) ? (size_t)p->purse[40] * EZLINK_RECORD_LEN : sizeof(p->history);
    p->history_len = 0;
    while (p->history_len < want && p->history_len < sizeof(p->history)) {
        uint8_t start = (uint8_t)(p->history_len / EZLINK_RECORD_LEN);
        uint8_t buf[APDU_RES_LEN];
        size_t len = 0;
        sAPDU_t apdu = { 0x90, 0x32, id, 0x00, 1, &start };
        if (cepas_exchange(apdu, buf, sizeof(buf), &len) != PM3_SUCCESS || len < EZLINK_RECORD_LEN) {
            break;
        }
        len -= len % EZLINK_RECORD_LEN;
        len = MIN(len, sizeof(p->history) - p->history_len);
        memcpy(p->history + p->history_len, buf, len);
        p->history_len += len;
    }
}

// all purses, or the transit one only
static int cepas_read_card(cepas_card_t *card, bool all) {
    if (cepas_connect(card) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "No ISO14443-4 card in field");
        return PM3_ECARDEXCHANGE;
    }

    if (cepas_select() != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No CEPAS file 4000, not a CEPAS card");
        return PM3_ECARDEXCHANGE;
    }

    uint8_t found = 0;
    for (uint8_t id = 0; id < CEPAS_PURSES; id++) {
        if (all == false && id != EZLINK_PURSE_ID) {
            continue;
        }
        if (cepas_read_purse(id, &card->purses[id]) == PM3_SUCCESS) {
            cepas_read_history(id, &card->purses[id]);
            found++;
        }
    }

    if (found == 0) {
        PrintAndLogEx(FAILED, "CEPAS file found, but no purse answered");
        return PM3_ENODATA;
    }
    return PM3_SUCCESS;
}

static void cepas_print_card(const cepas_card_t *card) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("CEPAS card") " ------------------------------");
    if (card->uidlen > 0) {
        PrintAndLogEx(SUCCESS, "%s........ " _GREEN_("%s"), card->is14b ? "PUPI" : "UID.", sprint_hex_inrow(card->uid, card->uidlen));
    }
    PrintAndLogEx(SUCCESS, "Protocol.... %s", card->is14b ? "ISO14443-B" : "ISO14443-A");

    char ids[64] = {0};
    size_t n = 0;
    for (uint8_t id = 0; id < CEPAS_PURSES; id++) {
        if (card->purses[id].present) {
            int r = snprintf(ids + n, sizeof(ids) - n, "%s%u", (n > 0) ? ", " : "", id);
            if (r < 0 || (size_t)r >= sizeof(ids) - n) {
                break;
            }
            n += r;
        }
    }
    PrintAndLogEx(SUCCESS, "Purses...... %s", (n > 0) ? ids : _RED_("none"));
}

static void cepas_print_purses(const cepas_card_t *card) {
    const cepas_purse_t *p = &card->purses[EZLINK_PURSE_ID];
    if (p->present == false) {
        PrintAndLogEx(INFO, "No purse %u, nothing to decode", EZLINK_PURSE_ID);
        return;
    }

    if (ezlink_parser_parse(p->purse, p->purse_len, p->history, p->history_len) != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Purse %u too short ( %zu bytes )", EZLINK_PURSE_ID, p->purse_len);
    }
}

static json_t *cepas_to_json(const cepas_card_t *card) {
    json_t *root = json_object();
    if (root == NULL) {
        return NULL;
    }
    JsonSaveStr(root, "$.Created", "proxmark3");
    JsonSaveStr(root, "$.FileType", CEPAS_FILE_TYPE);
    JsonSaveBufAsHexCompact(root, "$.Card.UID", (uint8_t *)card->uid, card->uidlen);
    JsonSaveStr(root, "$.Card.Protocol", card->is14b ? "14b" : "14a");

    json_t *purses = json_object();
    json_object_set_new(root, "Purses", purses);
    for (uint8_t id = 0; id < CEPAS_PURSES; id++) {
        const cepas_purse_t *p = &card->purses[id];
        if (p->present == false) {
            continue;
        }
        char key[4];
        snprintf(key, sizeof(key), "%u", id);
        json_t *e = json_object();
        json_object_set_new(purses, key, e);
        JsonSaveBufAsHexCompact(e, "$.Purse", (uint8_t *)p->purse, p->purse_len);
        JsonSaveBufAsHexCompact(e, "$.History", (uint8_t *)p->history, p->history_len);
    }
    return root;
}

static int cepas_from_json(json_t *root, cepas_card_t *card) {
    const char *ft = json_string_value(json_object_get(root, "FileType"));
    if (ft == NULL || strcmp(ft, CEPAS_FILE_TYPE) != 0) {
        PrintAndLogEx(ERR, "Not a CEPAS dump file");
        return PM3_EFILE;
    }

    size_t len = 0;
    if (JsonLoadBufAsHex(root, "$.Card.UID", card->uid, sizeof(card->uid), &len) == 0) {
        card->uidlen = (uint8_t)len;
    }
    const char *proto = json_string_value(json_path_get(root, "$.Card.Protocol"));
    card->is14b = (proto != NULL && strcmp(proto, "14b") == 0);

    json_t *purses = json_object_get(root, "Purses");
    for (uint8_t id = 0; json_is_object(purses) && id < CEPAS_PURSES; id++) {
        char key[4];
        snprintf(key, sizeof(key), "%u", id);
        json_t *e = json_object_get(purses, key);
        cepas_purse_t *p = &card->purses[id];
        if (e == NULL || JsonLoadBufAsHex(e, "$.Purse", p->purse, sizeof(p->purse), &p->purse_len) != 0) {
            continue;
        }
        p->present = true;
        (void)JsonLoadBufAsHex(e, "$.History", p->history, sizeof(p->history), &p->history_len);
    }
    return PM3_SUCCESS;
}

static int CmdHFCepasInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf cepas info",
                  "Read purse 3 and its log of a CEPAS card ( EZ-Link, NETS FlashPay ) and decode them",
                  "hf cepas info\n"
                  "hf cepas info -a     -> show APDUs");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool apdu_log = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    cepas_card_t *card = calloc(1, sizeof(cepas_card_t));
    if (card == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = cepas_read_card(card, false);
    DropField();
    SetAPDULogging(restore_apdu_logging);

    if (res == PM3_SUCCESS) {
        cepas_print_card(card);
        cepas_print_purses(card);
        PrintAndLogEx(NORMAL, "");
    }
    free(card);
    return res;
}

static int CmdHFCepasDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf cepas dump",
                  "Read all purses and their logs of a CEPAS card to a json file.\n"
                  "If no <name> given, UID will be used as filename",
                  "hf cepas dump\n"
                  "hf cepas dump --ns");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "ns", "no save to file"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool nosave = arg_get_lit(ctx, 2);
    bool apdu_log = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    cepas_card_t *card = calloc(1, sizeof(cepas_card_t));
    if (card == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = cepas_read_card(card, true);
    DropField();
    SetAPDULogging(restore_apdu_logging);

    if (res != PM3_SUCCESS) {
        free(card);
        return res;
    }

    cepas_print_card(card);
    cepas_print_purses(card);
    PrintAndLogEx(NORMAL, "");

    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
        PrintAndLogEx(NORMAL, "");
        free(card);
        return PM3_SUCCESS;
    }

    if (filename[0] == 0) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-cepas-");
        FillFileNameByUID(fptr, card->uid, "-dump", card->uidlen);
    }

    json_t *root = cepas_to_json(card);
    free(card);
    if (root == NULL) {
        return PM3_EMALLOC;
    }
    res = saveFileJSONroot(filename, root, JSON_INDENT(2), true);
    json_decref(root);
    return res;
}

static int CmdHFCepasView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf cepas view",
                  "Print a CEPAS dump file and decode purse 3",
                  "hf cepas view -f hf-cepas-01020304-dump.json\n"
                  "hf cepas view --selftest");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "selftest", "run the EZ-Link parser selftest"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool selftest = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    if (selftest) {
        return ezlink_selftest();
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

    cepas_card_t *card = calloc(1, sizeof(cepas_card_t));
    if (card == NULL) {
        json_decref(root);
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    res = cepas_from_json(root, card);
    json_decref(root);
    if (res == PM3_SUCCESS) {
        cepas_print_card(card);
        cepas_print_purses(card);
        PrintAndLogEx(NORMAL, "");
    }
    free(card);
    return res;
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,         AlwaysAvailable, "This help"},
    {"dump",    CmdHFCepasDump,  IfPm3Iso14443,   "Dump all purses and logs to file"},
    {"info",    CmdHFCepasInfo,  IfPm3Iso14443,   "Read and decode purse 3"},
    {"view",    CmdHFCepasView,  AlwaysAvailable, "Display content from dump file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFCepas(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
