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
// German GeldKarte / girogo e-purse, reads only
//-----------------------------------------------------------------------------

#include "cmdhfgeldkarte.h"

#include <stdio.h>
#include <string.h>

#include "cliparser.h"
#include "cmdparser.h"
#include "comms.h"
#include "commonutil.h"         // ARRAYLEN
#include "emv/emvjson.h"
#include "fileutils.h"
#include "iso7816/iso7816core.h"
#include "jansson.h"
#include "parsers/parsegeldkarte.h"
#include "protocols.h"          // ISO7816_OK
#include "ui.h"
#include "util.h"

#define GELDKARTE_FILE_TYPE     "geldkarte"

static int CmdHelp(const char *Cmd);

typedef struct {
    const char *name;
    uint8_t sfi;
    uint8_t count;
    size_t offset;
} geldkarte_file_t;

// record files in reading order
static const geldkarte_file_t geldkarte_files[] = {
    {"ID", 0x17, 1, offsetof(geldkarte_card_t, id)},
    {"Amounts", 0x18, 1, offsetof(geldkarte_card_t, amounts)},
    {"Issuer", 0x19, 1, offsetof(geldkarte_card_t, issuer)},
    {"Loads", 0x1C, GELDKARTE_LOADS, offsetof(geldkarte_card_t, loads)},
    {"Payments", 0x1D, GELDKARTE_PAYMENTS, offsetof(geldkarte_card_t, payments)},
};

static geldkarte_record_t *geldkarte_record(geldkarte_card_t *card, const geldkarte_file_t *f, size_t idx) {
    return (geldkarte_record_t *)((uint8_t *)card + f->offset) + idx;
}

// PM3_ENODATA when the card answers with a status word, like 6A83 after the last record
static int geldkarte_read_record(Iso7816CommandChannel channel, uint8_t sfi, uint8_t rec, geldkarte_record_t *r) {
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    sAPDU_t apdu = {0x00, 0xB2, rec, (uint8_t)((sfi << 3) | 0x04), 0, NULL};
    int res = Iso7816ExchangeEx(channel, false, true, apdu, true, 0, buf, sizeof(buf), &len, &sw);
    if (sw == 0) {
        PrintAndLogEx(DEBUG, "SFI %02X record %u, no answer ( %d )", sfi, rec, res);
        return PM3_ECARDEXCHANGE;
    }
    if (sw != ISO7816_OK || len == 0) {
        PrintAndLogEx(DEBUG, "SFI %02X record %u, status %04X", sfi, rec, sw);
        return PM3_ENODATA;
    }
    r->len = MIN(len, sizeof(r->data));
    memcpy(r->data, buf, r->len);
    return PM3_SUCCESS;
}

static int geldkarte_read_card(Iso7816CommandChannel channel, geldkarte_card_t *card) {
    uint8_t aid[] = {0xD2, 0x76, 0x00, 0x00, 0x25, 0x45, 0x50, 0x02, 0x00};
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    sAPDU_t select = {0x00, 0xA4, 0x04, 0x0C, sizeof(aid), aid};
    int res = Iso7816ExchangeEx(channel, true, true, select, false, 0, buf, sizeof(buf), &len, &sw);
    if (res != PM3_SUCCESS && sw == 0) {
        PrintAndLogEx(WARNING, "No card found or exchange failed");
        return PM3_ECARDEXCHANGE;
    }
    if (sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "No GeldKarte application found ( %04X )", sw);
        return PM3_ENODATA;
    }

    for (size_t i = 0; i < ARRAYLEN(geldkarte_files); i++) {
        const geldkarte_file_t *f = &geldkarte_files[i];
        for (uint8_t n = 0; n < f->count; n++) {
            res = geldkarte_read_record(channel, f->sfi, n + 1, geldkarte_record(card, f, n));
            if (res == PM3_ENODATA) {
                break;
            }
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Exchange failed at %s record %u, try again", f->name, n + 1);
                return res;
            }
        }
    }

    if (is_valid_geldkarte_card(card) == false) {
        PrintAndLogEx(FAILED, "Application found, but no valid EF_ID");
        return PM3_ENODATA;
    }
    return PM3_SUCCESS;
}

static json_t *geldkarte_to_json(geldkarte_card_t *card) {
    json_t *root = json_object();
    if (root == NULL) {
        return NULL;
    }
    JsonSaveStr(root, "$.Created", "proxmark3");
    JsonSaveStr(root, "$.FileType", GELDKARTE_FILE_TYPE);
    for (size_t i = 0; i < ARRAYLEN(geldkarte_files); i++) {
        const geldkarte_file_t *f = &geldkarte_files[i];
        json_t *list = json_array();
        for (uint8_t n = 0; n < f->count; n++) {
            const geldkarte_record_t *r = geldkarte_record(card, f, n);
            json_array_append_new(list, json_string(sprint_hex_inrow(r->data, r->len)));
        }
        json_object_set_new(root, f->name, list);
    }
    return root;
}

static int geldkarte_from_json(json_t *root, geldkarte_card_t *card) {
    const char *ft = json_string_value(json_object_get(root, "FileType"));
    if (ft == NULL || strcmp(ft, GELDKARTE_FILE_TYPE) != 0) {
        PrintAndLogEx(ERR, "Not a GeldKarte dump file");
        return PM3_EFILE;
    }

    for (size_t i = 0; i < ARRAYLEN(geldkarte_files); i++) {
        const geldkarte_file_t *f = &geldkarte_files[i];
        json_t *list = json_object_get(root, f->name);
        for (size_t n = 0; n < f->count && n < json_array_size(list); n++) {
            const char *hex = json_string_value(json_array_get(list, n));
            geldkarte_record_t *r = geldkarte_record(card, f, n);
            if (hex == NULL || strlen(hex) > sizeof(r->data) * 2) {
                continue;
            }
            int len = hex_to_bytes(hex, r->data, sizeof(r->data));
            r->len = (len > 0) ? (uint8_t)len : 0;
        }
    }

    if (is_valid_geldkarte_card(card) == false) {
        PrintAndLogEx(ERR, "No valid EF_ID in dump file");
        return PM3_EFILE;
    }
    return PM3_SUCCESS;
}

static int geldkarte_read(bool wired, bool apdu_log, geldkarte_card_t *card) {
    Iso7816CommandChannel channel = wired ? CC_CONTACT : CC_CONTACTLESS;
    memset(card, 0, sizeof(*card));
    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = geldkarte_read_card(channel, card);
    DropFieldEx(channel);
    SetAPDULogging(restore_apdu_logging);
    if (res == PM3_SUCCESS) {
        geldkarte_parser_parse(card);
        PrintAndLogEx(NORMAL, "");
    }
    return res;
}

static int CmdHFGeldkarteInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf geldkarte info",
                  "Read balance and logs of a German GeldKarte / girogo card.\n"
                  "The output holds personal data.",
                  "hf geldkarte info\n"
                  "hf geldkarte info -w     -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool wired = arg_get_lit(ctx, 1);
    bool apdu_log = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    geldkarte_card_t card;
    return geldkarte_read(wired, apdu_log, &card);
}

static int CmdHFGeldkarteDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf geldkarte dump",
                  "Read a German GeldKarte / girogo card and save the records to a json file.\n"
                  "If no <name> given, the card number will be used as filename.\n"
                  "The file holds personal data.",
                  "hf geldkarte dump\n"
                  "hf geldkarte dump -w -f mycard");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool wired = arg_get_lit(ctx, 2);
    bool apdu_log = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    geldkarte_card_t card;
    int res = geldkarte_read(wired, apdu_log, &card);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (fnlen == 0) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-geldkarte-");
        FillFileNameByUID(fptr, card.id.data + 4, "-dump", 5);
    }

    json_t *root = geldkarte_to_json(&card);
    if (root == NULL) {
        return PM3_EMALLOC;
    }
    res = saveFileJSONroot(filename, root, JSON_INDENT(2), true);
    json_decref(root);
    return res;
}

static int CmdHFGeldkarteView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf geldkarte view",
                  "Decode a GeldKarte dump file",
                  "hf geldkarte view -f hf-geldkarte-0123456789-dump.json\n"
                  "hf geldkarte view --selftest");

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
        return geldkarte_selftest();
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

    geldkarte_card_t card;
    memset(&card, 0, sizeof(card));
    res = geldkarte_from_json(root, &card);
    json_decref(root);
    if (res == PM3_SUCCESS) {
        geldkarte_parser_parse(&card);
        PrintAndLogEx(NORMAL, "");
    }
    return res;
}

static command_t CommandTable[] = {
    {"help",    CmdHelp,             AlwaysAvailable, "This help"},
    {"dump",    CmdHFGeldkarteDump,  IfPm3Iso14443,   "Save records to file"},
    {"info",    CmdHFGeldkarteInfo,  IfPm3Iso14443,   "Read balance and logs"},
    {"view",    CmdHFGeldkarteView,  AlwaysAvailable, "Display content from dump file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFGeldkarte(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
