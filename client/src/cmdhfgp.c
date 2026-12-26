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
// GlobalPlatform commands
//
// CRS: GPC Contactless Services v1.2 (GPC_SPE_025), section 3.11
// transit: China CPU transit cards, read as Metrodroid ChinaCard does
//-----------------------------------------------------------------------------

#include "cmdhfgp.h"

#include <string.h>
#include <stdlib.h>
#include "cmdparser.h"          // command_t
#include "cliparser.h"
#include "comms.h"              // DropFieldEx
#include "ui.h"
#include "util.h"               // sprint_hex_inrow
#include "jansson.h"
#include "aidsearch.h"
#include "emv/tlv.h"
#include "iso7816/apduinfo.h"   // GetAPDUCodeDescription
#include "protocols.h"          // ISO7816_OK
#include "commonutil.h"         // ARRAYLEN
#include "parsers/parsetransit.h"  // transit_china_parse
#include "cmdhf14a.h"            // SelectCard14443A_4
#include "cmdhf14b.h"            // select_card_14443b_4
#include "iso14b.h"              // iso14b_card_select_t
#include "fileutils.h"          // saveFileJSONroot
#include "emv/emvjson.h"        // JsonSaveBufAsHexCompact

#define GP_SW_MORE_DATA     0x6310
#define GP_CRS_MAX_ROUNDS   32

static const uint8_t gp_crs_aid[] = {0xA0, 0x00, 0x00, 0x01, 0x51, 0x43, 0x52, 0x53, 0x00};

static int CmdHelp(const char *Cmd);

// longest aidlist.json entry that is a prefix of aid
static void gp_print_aid_name(json_t *root, const uint8_t *aid, size_t aid_len, int indent) {
    if (root == NULL) {
        return;
    }

    json_t *best = NULL;
    int best_len = 0;
    for (size_t i = 0; i < json_array_size(root); i++) {
        json_t *data = json_array_get(root, i);
        if (json_is_object(data) == false) {
            continue;
        }

        uint8_t vaid[64] = {0};
        int vaid_len = 0;
        if (AIDGetFromElm(data, vaid, sizeof(vaid), &vaid_len) == false || vaid_len == 0) {
            continue;
        }

        if ((size_t)vaid_len > aid_len || vaid_len <= best_len || memcmp(vaid, aid, vaid_len) != 0) {
            continue;
        }

        best = data;
        best_len = vaid_len;
    }

    if (best == NULL) {
        return;
    }

    const char *vendor = json_string_value(json_object_get(best, "Vendor"));
    const char *name = json_string_value(json_object_get(best, "Name"));
    PrintAndLogEx(SUCCESS, "%*s  " _GREEN_("%s") "%s%s%s", indent, "",
                  (name && strlen(name)) ? name : "?",
                  (vendor && strlen(vendor)) ? " | " : "",
                  (vendor) ? vendor : "",
                  ((size_t)best_len < aid_len) ? " ( prefix match )" : "");
}

static const char *gp_lifecycle_str(uint8_t lc) {
    if ((lc & 0x83) == 0x83) {
        return "LOCKED";
    }
    if ((lc & 0x87) == 0x07) {
        return "SELECTABLE";
    }
    if (lc == 0x03) {
        return "INSTALLED";
    }
    return "unknown";
}

// GPC Contactless Services, table 8-1
static const char *gp_cl_activation_str(uint8_t st) {
    if (st & 0x80) {
        return _RED_("NON_ACTIVATABLE");
    }
    return (st & 0x01) ? _GREEN_("ACTIVATED") : _YELLOW_("DEACTIVATED");
}

// display data is often UTF-8, so only control chars force hex
static void gp_print_text(const char *label, const uint8_t *p, size_t len, int indent) {
    bool text = (len > 0);
    for (size_t i = 0; i < len; i++) {
        if (p[i] < 0x20 || p[i] == 0x7F) {
            text = false;
            break;
        }
    }

    if (text) {
        PrintAndLogEx(SUCCESS, "%*s%s" _YELLOW_("%.*s"), indent, "", label, (int)len, (const char *)p);
    } else {
        PrintAndLogEx(SUCCESS, "%*s%s%s", indent, "", label, sprint_hex_inrow(p, len));
    }
}

static void gp_crs_print_tlvs(json_t *root, const uint8_t *buf, size_t len, int indent, bool verbose) {
    const uint8_t *cursor = buf;
    size_t left = len;

    while (left > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
            PrintAndLogEx(WARNING, "%*sMalformed TLV", indent, "");
            return;
        }
        const uint8_t *v = cursor;
        cursor += tlv.len;
        left -= tlv.len;

        switch (tlv.tag) {
            case 0x4F:
                PrintAndLogEx(SUCCESS, "%*sAID.............. " _YELLOW_("%s"), indent, "", sprint_hex_inrow(v, tlv.len));
                gp_print_aid_name(root, v, tlv.len, indent + 16);
                break;
            case 0x9F70:
                if (tlv.len == 2) {
                    PrintAndLogEx(SUCCESS, "%*sLifecycle........ %02X ( %s )", indent, "", v[0], gp_lifecycle_str(v[0]));
                    PrintAndLogEx(SUCCESS, "%*sContactless...... %02X ( %s )", indent, "", v[1], gp_cl_activation_str(v[1]));
                } else {
                    PrintAndLogEx(SUCCESS, "%*sLifecycle........ %s", indent, "", sprint_hex_inrow(v, tlv.len));
                }
                break;
            case 0x7F20:
                PrintAndLogEx(SUCCESS, "%*sDisplay control..", indent, "");
                gp_crs_print_tlvs(root, v, tlv.len, indent + 2, verbose);
                break;
            case 0x5F45:
                gp_print_text("Display message.. ", v, tlv.len, indent);
                break;
            case 0x5F50:
                gp_print_text("URL.............. ", v, tlv.len, indent);
                break;
            case 0x6D:
                PrintAndLogEx(SUCCESS, "%*sImage template... %zu bytes", indent, "", tlv.len);
                break;
            case 0x80: {
                uint32_t cnt = 0;
                for (size_t i = 0; i < tlv.len && i < 4; i++) {
                    cnt = (cnt << 8) | v[i];
                }
                PrintAndLogEx(SUCCESS, "%*sUpdate counter... %u", indent, "", cnt);
                break;
            }
            case 0x81:
                if (tlv.len == 1) {
                    PrintAndLogEx(SUCCESS, "%*sPriority......... %u", indent, "", v[0]);
                }
                break;
            case 0xA2:
                PrintAndLogEx(SUCCESS, "%*sGroup head.......", indent, "");
                gp_crs_print_tlvs(root, v, tlv.len, indent + 2, verbose);
                break;
            case 0xA3:
                PrintAndLogEx(SUCCESS, "%*sGroup members....", indent, "");
                gp_crs_print_tlvs(root, v, tlv.len, indent + 2, verbose);
                break;
            case 0xA4:
                PrintAndLogEx(SUCCESS, "%*sCREL apps........", indent, "");
                gp_crs_print_tlvs(root, v, tlv.len, indent + 2, verbose);
                break;
            case 0xA5:
                PrintAndLogEx(SUCCESS, "%*sPolicy restricted", indent, "");
                gp_crs_print_tlvs(root, v, tlv.len, indent + 2, verbose);
                break;
            case 0x87:
                PrintAndLogEx(SUCCESS, "%*sApp family....... %s", indent, "", sprint_hex_inrow(v, tlv.len));
                break;
            case 0x95:
                PrintAndLogEx(SUCCESS, "%*sInterface access. %s", indent, "", sprint_hex_inrow(v, tlv.len));
                break;
            default:
                if (verbose) {
                    PrintAndLogEx(SUCCESS, "%*sTag %X........... %s", indent, "", tlv.tag, sprint_hex_inrow(v, tlv.len));
                }
                break;
        }
    }
}

int gp_crs_list(Iso7816CommandChannel channel, const uint8_t *aid, size_t aid_len, bool verbose) {

    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;

    int res = Iso7816Select(channel, true, true, (uint8_t *)gp_crs_aid, sizeof(gp_crs_aid), resp, sizeof(resp), &resp_len, &sw);
    if (res != PM3_SUCCESS && sw == 0) {
        PrintAndLogEx(FAILED, "No card found or exchange failed");
        DropFieldEx(channel);
        return PM3_ECARDEXCHANGE;
    }

    if (sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "CRS application not found ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
        PrintAndLogEx(HINT, "Hint: Phones usually expose the CRS only to the host, not over NFC");
        DropFieldEx(channel);
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "CRS application ( " _GREEN_("ok") " )");

    // search criterion 4F, empty AID = all applets
    uint8_t data[2 + 16] = {0x4F, (uint8_t)aid_len};
    memcpy(data + 2, aid, aid_len);

    json_t *root = AIDSearchInit(false);

    int found = 0;
    uint8_t p2 = 0x00;
    res = PM3_SUCCESS;
    for (int round = 0; round < GP_CRS_MAX_ROUNDS; round++) {

        sAPDU_t apdu = {0x80, 0xF2, 0x40, p2, (uint8_t)(2 + aid_len), data};
        res = Iso7816ExchangeEx(channel, false, true, apdu, true, 0, resp, sizeof(resp), &resp_len, &sw);
        // with APDU logging on, a non-9000 SW also comes back as an error
        if (res != PM3_SUCCESS && sw == 0) {
            PrintAndLogEx(FAILED, "GET STATUS exchange failed");
            res = PM3_ECARDEXCHANGE;
            break;
        }

        if (sw != ISO7816_OK && sw != GP_SW_MORE_DATA) {
            if (sw == 0x6A88 && found == 0) {
                PrintAndLogEx(INFO, "No matching contactless applets registered");
            } else if (sw != 0x6A88) {
                PrintAndLogEx(FAILED, "GET STATUS failed ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
                res = PM3_ESOFT;
            }
            break;
        }

        if (verbose) {
            PrintAndLogEx(INFO, "Raw.. %s", sprint_hex_inrow(resp, resp_len));
        }

        const uint8_t *cursor = resp;
        size_t left = resp_len;
        while (left > 0) {
            struct tlv tlv = {0};
            if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
                PrintAndLogEx(WARNING, "Malformed GET STATUS response");
                left = 0;
                break;
            }

            if (tlv.tag == 0x61) {
                found++;
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(INFO, "--- " _CYAN_("Applet %d") " ---------------------------", found);
                gp_crs_print_tlvs(root, cursor, tlv.len, 0, verbose);
            }

            cursor += tlv.len;
            left -= tlv.len;
        }

        if (sw != GP_SW_MORE_DATA) {
            break;
        }
        p2 = 0x01;
    }

    DropFieldEx(channel);
    AIDSearchFree(root);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "Found " _YELLOW_("%d") " contactless applet(s)", found);
    return res;
}

// DF name (tag 84) from a SELECT response, inside FCI 6F or at top level
static bool gp_get_dfname(const uint8_t *buf, size_t len, const uint8_t **name, size_t *name_len) {
    const uint8_t *cursor = buf;
    size_t left = len;

    while (left > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
            return false;
        }

        if (tlv.tag == 0x84 && tlv.len > 0 && tlv.len <= 16) {
            *name = cursor;
            *name_len = tlv.len;
            return true;
        }

        if (tlv.tag == 0x6F) {
            return gp_get_dfname(cursor, tlv.len, name, name_len);
        }

        cursor += tlv.len;
        left -= tlv.len;
    }
    return false;
}

#define GP_AIDS_MAX         64
#define GP_AID_MAX_LEN      16
#define GP_WALK_MAX_APDUS   200000

typedef struct {
    uint8_t aid[GP_AID_MAX_LEN];
    size_t len;
} gp_aid_t;

typedef struct {
    Iso7816CommandChannel channel;
    bool reselect;          // last hit left an applet selected, it gets unmatched SELECTs forwarded
    bool abort;
    uint32_t apdus;
    json_t *root;
    gp_aid_t found[GP_AIDS_MAX];
    int count;
} gp_walk_t;

static bool gp_aid_known(const gp_aid_t *list, int count, const uint8_t *aid, size_t len) {
    for (int i = 0; i < count; i++) {
        if (list[i].len == len && memcmp(list[i].aid, aid, len) == 0) {
            return true;
        }
    }
    return false;
}

static void gp_add_aid(gp_walk_t *w, const uint8_t *aid, size_t len) {
    if (len == 0 || w->count >= GP_AIDS_MAX || gp_aid_known(w->found, w->count, aid, len)) {
        return;
    }
    memcpy(w->found[w->count].aid, aid, len);
    w->found[w->count].len = len;
    w->count++;
    PrintAndLogEx(SUCCESS, "Found............ " _YELLOW_("%s"), sprint_hex_inrow(aid, len));
    gp_print_aid_name(w->root, aid, len, 0);
}

// SELECT by DF name, first occurrence. *hit when the card selected an applet
static int gp_try_select(gp_walk_t *w, bool activate, const uint8_t *prefix, size_t len, bool *hit, gp_aid_t *dfname) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;
    *hit = false;
    dfname->len = 0;

    if (w->apdus >= GP_WALK_MAX_APDUS) {
        PrintAndLogEx(WARNING, "APDU budget exhausted, stopping");
        w->abort = true;
        return PM3_SUCCESS;
    }

    // empty DF name selects the default applet again
    if (w->reselect) {
        sAPDU_t def = {0x00, 0xA4, 0x04, 0x00, 0, NULL};
        int res = Iso7816ExchangeEx(w->channel, false, true, def, true, 0, resp, sizeof(resp), &resp_len, &sw);
        w->apdus++;
        if (res != PM3_SUCCESS && sw == 0) {
            return PM3_ECARDEXCHANGE;
        }
        w->reselect = false;
    }

    sAPDU_t apdu = {0x00, 0xA4, 0x04, 0x00, (uint8_t)len, (uint8_t *)prefix};
    int res = Iso7816ExchangeEx(w->channel, activate, true, apdu, true, 0, resp, sizeof(resp), &resp_len, &sw);
    w->apdus++;
    // with APDU logging on, a non-9000 SW also comes back as an error
    if (res != PM3_SUCCESS && sw == 0) {
        return PM3_ECARDEXCHANGE;
    }

    // 6283 = selected but blocked / invalidated
    if (sw != ISO7816_OK && sw != 0x6283) {
        return PM3_SUCCESS;
    }

    *hit = true;
    w->reselect = (len > 0);

    const uint8_t *name = NULL;
    size_t name_len = 0;
    if (gp_get_dfname(resp, resp_len, &name, &name_len) && name_len >= len && (len == 0 || memcmp(name, prefix, len) == 0)) {
        memcpy(dfname->aid, name, name_len);
        dfname->len = name_len;
    }
    return PM3_SUCCESS;
}

// extend a matching prefix one byte at a time, siblings included
static int gp_walk(gp_walk_t *w, const uint8_t *prefix, size_t len, const gp_aid_t *dfname) {
    int children = 0;

    if (len < GP_AID_MAX_LEN) {
        uint8_t next[GP_AID_MAX_LEN] = {0};
        memcpy(next, prefix, len);

        for (int b = 0; b < 256 && w->abort == false; b++) {
            if (kbd_enter_pressed()) {
                PrintAndLogEx(WARNING, "aborted via keyboard");
                w->abort = true;
                break;
            }

            next[len] = (uint8_t)b;
            bool hit = false;
            gp_aid_t dn = {0};
            int res = gp_try_select(w, false, next, len + 1, &hit, &dn);
            if (res != PM3_SUCCESS) {
                return res;
            }
            if (hit == false) {
                continue;
            }

            children++;
            res = gp_walk(w, next, len + 1, &dn);
            if (res != PM3_SUCCESS) {
                return res;
            }
        }
    }

    // nothing longer matches, so the prefix is a complete AID
    bool exact = (dfname->len == len && memcmp(dfname->aid, prefix, len) == 0);
    if ((children == 0 && w->abort == false) || exact) {
        gp_add_aid(w, prefix, len);
    }
    return PM3_SUCCESS;
}

static void gp_add_seed(gp_aid_t *seeds, size_t *n, size_t max, const uint8_t *p, size_t len) {
    if (*n >= max || gp_aid_known(seeds, (int)*n, p, len)) {
        return;
    }
    memcpy(seeds[*n].aid, p, len);
    seeds[*n].len = len;
    (*n)++;
}

int gp_find_aids(Iso7816CommandChannel channel, const uint8_t *prefix, size_t prefix_len, bool quick, bool verbose) {

    gp_walk_t *w = calloc(1, sizeof(gp_walk_t));
    if (w == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    w->channel = channel;
    w->root = AIDSearchInit(false);

    gp_aid_t *seeds = NULL;
    int res = PM3_SUCCESS;
    bool hit = false;
    gp_aid_t def = {0};

    res = gp_try_select(w, true, NULL, 0, &hit, &def);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No card found or exchange failed");
        goto out;
    }

    if (def.len) {
        PrintAndLogEx(SUCCESS, "Default applet... " _YELLOW_("%s"), sprint_hex_inrow(def.aid, def.len));
        w->found[w->count++] = def;
    } else if (verbose) {
        PrintAndLogEx(INFO, "Default applet... none");
    }

    // a default applet that accepts any SELECT makes every prefix look like a hit
    static const uint8_t bogus[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    gp_aid_t dn = {0};
    res = gp_try_select(w, false, bogus, sizeof(bogus), &hit, &dn);
    if (res != PM3_SUCCESS) {
        goto out;
    }
    if (hit) {
        PrintAndLogEx(FAILED, "Card answers any SELECT, cannot tell real AIDs apart");
        PrintAndLogEx(HINT, "Hint: try `" _YELLOW_("hf 14a info -s") "` instead");
        res = PM3_ESOFT;
        goto out;
    }

    // shortest prefix the card accepts for partial selection, 0 = full AIDs only
    static const uint8_t isd_rid[] = {0xA0, 0x00, 0x00, 0x01, 0x51};
    const uint8_t *probe = (def.len >= 5) ? def.aid : isd_rid;
    size_t minlen = 0;
    for (size_t l = 1; l <= 5; l++) {
        res = gp_try_select(w, false, probe, l, &hit, &dn);
        if (res != PM3_SUCCESS) {
            goto out;
        }
        if (hit) {
            minlen = l;
            break;
        }
    }

    if (minlen) {
        PrintAndLogEx(INFO, "Partial selection with " _YELLOW_("%zu") " byte prefix", minlen);
    } else {
        PrintAndLogEx(WARNING, "No partial selection, trying full AIDs from aidlist.json only");
    }

    if (prefix_len && minlen && prefix_len < minlen) {
        PrintAndLogEx(FAILED, "Card needs a prefix of at least %zu bytes", minlen);
        res = PM3_EINVARG;
        goto out;
    }

    size_t seeds_max = 256 + 0x1000 + json_array_size(w->root);
    seeds = calloc(seeds_max, sizeof(gp_aid_t));
    if (seeds == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        res = PM3_EMALLOC;
        goto out;
    }
    size_t nseeds = 0;

    if (prefix_len) {
        gp_add_seed(seeds, &nseeds, seeds_max, prefix, prefix_len);
    } else if (minlen == 1) {
        for (int b = 0; b < 256; b++) {
            uint8_t p = (uint8_t)b;
            gp_add_seed(seeds, &nseeds, seeds_max, &p, 1);
        }
    } else {
        // known AIDs first, truncated to what the card accepts
        for (size_t i = 0; i < json_array_size(w->root); i++) {
            json_t *data = json_array_get(w->root, i);
            uint8_t aid[64] = {0};
            int aid_len = 0;
            if (json_is_object(data) == false || AIDGetFromElm(data, aid, sizeof(aid), &aid_len) == false) {
                continue;
            }
            if (aid_len < 5 || aid_len > GP_AID_MAX_LEN || (minlen && (size_t)aid_len < minlen)) {
                continue;
            }
            gp_add_seed(seeds, &nseeds, seeds_max, aid, minlen ? minlen : (size_t)aid_len);
        }

        // every registered RID, A0 00 00 0x xx
        if (minlen && quick == false) {
            for (int r = 0; r < 0x1000; r++) {
                uint8_t rid[5] = {0xA0, 0x00, 0x00, (uint8_t)(r >> 8), (uint8_t)(r & 0xFF)};
                gp_add_seed(seeds, &nseeds, seeds_max, rid, minlen);
            }
        }
    }

    PrintAndLogEx(INFO, "Trying " _YELLOW_("%zu") " prefixes, press " _GREEN_("<Enter>") " to abort", nseeds);

    for (size_t i = 0; i < nseeds && w->abort == false; i++) {
        if (kbd_enter_pressed()) {
            PrintAndLogEx(WARNING, "aborted via keyboard");
            break;
        }

        res = gp_try_select(w, false, seeds[i].aid, seeds[i].len, &hit, &dn);
        if (res != PM3_SUCCESS) {
            break;
        }
        if (hit == false) {
            continue;
        }

        if (verbose) {
            PrintAndLogEx(INFO, "Prefix hit....... %s", sprint_hex_inrow(seeds[i].aid, seeds[i].len));
        }

        if (minlen) {
            res = gp_walk(w, seeds[i].aid, seeds[i].len, &dn);
            if (res != PM3_SUCCESS) {
                break;
            }
        } else {
            gp_add_aid(w, seeds[i].aid, seeds[i].len);
        }
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Exchange failed, card lost?");
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("%d AID(s)") " ( %u APDUs ) --------------", w->count, w->apdus);
    for (int i = 0; i < w->count; i++) {
        PrintAndLogEx(SUCCESS, _YELLOW_("%s"), sprint_hex_inrow(w->found[i].aid, w->found[i].len));
        gp_print_aid_name(w->root, w->found[i].aid, w->found[i].len, 0);
    }

out:
    DropFieldEx(channel);
    free(seeds);
    AIDSearchFree(w->root);
    free(w);
    return res;
}

static int CmdHFGPAids(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp aids",
                  "Find applet AIDs without keys.\n"
                  "Selects by partial AID over all registered RIDs (A0 00 00 0x xx) and the prefixes\n"
                  "in aidlist.json, then extends every hit one byte at a time to the full AID.\n"
                  "Proprietary AIDs outside these prefixes are only found with --prefix.",
                  "hf gp aids\n"
                  "hf gp aids --quick                -> only prefixes from aidlist.json\n"
                  "hf gp aids --prefix A000000151    -> only AIDs under this prefix\n"
                  "hf gp aids -w                     -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "prefix", "<hex>", "AID prefix to enumerate"),
        arg_lit0(NULL, "quick", "Skip the registered RID sweep"),
        arg_lit0("w", "wired", "Send data via contact (iso7816) interface. (def: Contactless)"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t prefix[16] = {0};
    int prefix_len = 0;
    CLIGetHexWithReturn(ctx, 1, prefix, &prefix_len);
    bool quick = arg_get_lit(ctx, 2);
    bool wired = arg_get_lit(ctx, 3);
    bool apdu_log = arg_get_lit(ctx, 4);
    bool verbose = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    SetAPDULogging(apdu_log);
    int res = gp_find_aids(wired ? CC_CONTACT : CC_CONTACTLESS, prefix, prefix_len, quick, verbose);
    SetAPDULogging(false);
    return res;
}

// GP ISD, then the OpenPlatform / Visa card manager of older cards
static const uint8_t gp_isd_aid[] = {0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00};

// first TLV with tag in buf[0..len), value returned in *val / *vlen
static bool gp_tlv_find(const uint8_t *buf, size_t len, tlv_tag_t tag, const uint8_t **val, size_t *vlen) {
    const uint8_t *cursor = buf;
    size_t left = len;

    while (left > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
            return false;
        }
        if (tlv.tag == tag) {
            *val = cursor;
            *vlen = tlv.len;
            return true;
        }
        cursor += tlv.len;
        left -= tlv.len;
    }
    return false;
}

// BER OID to arcs and dotted string, returns number of arcs
static int gp_oid_decode(const uint8_t *p, size_t len, uint32_t *arcs, int max_arcs, char *str, size_t str_len) {
    int n = 0;
    str[0] = '\0';
    if (len == 0 || max_arcs < 2) {
        return 0;
    }

    arcs[n++] = (p[0] < 80) ? p[0] / 40 : 2;
    arcs[n++] = (p[0] < 80) ? p[0] % 40 : p[0] - 80;
    uint32_t acc = 0;
    for (size_t i = 1; i < len; i++) {
        acc = (acc << 7) | (p[i] & 0x7F);
        if ((p[i] & 0x80) == 0) {
            if (n < max_arcs) {
                arcs[n++] = acc;
            }
            acc = 0;
        }
    }

    size_t off = 0;
    for (int i = 0; i < n && off < str_len; i++) {
        off += snprintf(str + off, str_len - off, "%s%u", i ? "." : "", arcs[i]);
    }
    return n;
}

// GET DATA, falls back to CLA 00 on cards without the GP class byte
static int gp_get_data(Iso7816CommandChannel channel, uint16_t tag, uint8_t *resp, size_t resp_max, size_t *resp_len, uint16_t *sw) {
    uint8_t cla[] = {0x80, 0x00};
    int res = PM3_ESOFT;
    for (size_t i = 0; i < ARRAYLEN(cla); i++) {
        sAPDU_t apdu = {cla[i], 0xCA, (uint8_t)(tag >> 8), (uint8_t)(tag & 0xFF), 0, NULL};
        *sw = 0;
        res = Iso7816ExchangeEx(channel, false, true, apdu, true, 0, resp, resp_max, resp_len, sw);
        if (res != PM3_SUCCESS && *sw == 0) {
            return PM3_ECARDEXCHANGE;
        }
        if (*sw != 0x6E00 && *sw != 0x6D00) {
            break;
        }
    }
    return (*sw == ISO7816_OK) ? PM3_SUCCESS : PM3_ESOFT;
}

static void gp_print_unavailable(const char *what, uint16_t sw) {
    PrintAndLogEx(INFO, "%s not available ( %04X - %s )", what, sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
}

// value of tag, with or without the tag echoed in the response
static const uint8_t *gp_unwrap(const uint8_t *resp, size_t resp_len, tlv_tag_t tag, size_t *vlen) {
    const uint8_t *v = NULL;
    if (gp_tlv_find(resp, resp_len, tag, &v, vlen)) {
        return v;
    }

    // tag present but truncated, don't read it as raw value
    const uint8_t *cursor = resp;
    size_t left = resp_len;
    struct tlv tlv = {0};
    if (tlv_parse_tl(&cursor, &left, &tlv) && tlv.tag == tag) {
        *vlen = 0;
        return resp;
    }

    *vlen = resp_len;
    return resp;
}

typedef struct {
    uint16_t id;
    const char *name;
    const char *site;   // only shown with verbose
} gp_factory_t;

// 4070, 4750, 4820, 5048 and the module / ICC / perso codes are not from a public spec, seen in a vendor app
static const gp_factory_t gp_ic_fabricators[] = {
    {0x4070, "NXP, formerly Philips", NULL},
    {0x4090, "Infineon", NULL},
    {0x4180, "Atmel", NULL},
    {0x4250, "Samsung", NULL},
    {0x4750, "STMicroelectronics", NULL},
    {0x4790, "NXP", NULL},
    {0x4820, "SSMC, NXP joint venture", NULL},
    {0x5048, "NXP", NULL},
};

static const gp_factory_t gp_module_fabricators[] = {
    {0x4070, "Philips", NULL},
    {0x4790, "NXP", NULL},
    {0x4810, "NXP", NULL},
    {0x4812, "NXP", "Bangkok"},
};

static const gp_factory_t gp_icc_manufacturers[] = {
    {0x4790, "NXP", NULL},
    {0x4813, "NXP", "Bangkok"},
};

static const gp_factory_t gp_preperso_ids[] = {
    {0x4790, "NXP", NULL},
    {0x4794, "NXP", "Hamburg"},
};

static const gp_factory_t gp_perso_ids[] = {
    {0x4795, "NXP", "Hamburg"},
};

static const gp_factory_t *gp_find_factory(const gp_factory_t *list, size_t n, uint16_t id) {
    for (size_t i = 0; i < n; i++) {
        if (list[i].id == id) {
            return &list[i];
        }
    }
    return NULL;
}

static void gp_print_factory(const char *label, const uint8_t *p, const gp_factory_t *list, size_t n, bool verbose) {
    uint16_t id = (p[0] << 8) | p[1];
    const gp_factory_t *f = gp_find_factory(list, n, id);
    if (id == 0) {
        PrintAndLogEx(SUCCESS, "  %s 0000 ( not set )", label);
    } else if (f == NULL) {
        PrintAndLogEx(SUCCESS, "  %s %04X", label, id);
    } else if (verbose && f->site) {
        PrintAndLogEx(SUCCESS, "  %s %04X ( " _YELLOW_("%s %s") " )", label, id, f->name, f->site);
    } else {
        PrintAndLogEx(SUCCESS, "  %s %04X ( " _YELLOW_("%s") " )", label, id, f->name);
    }
}

// CPLC dates are BCD YDDD, last year digit + day of year
static void gp_print_cplc_date(const char *label, const uint8_t *p) {
    bool bcd = true;
    for (int i = 0; i < 2; i++) {
        if ((p[i] >> 4) > 9 || (p[i] & 0x0F) > 9) {
            bcd = false;
        }
    }
    uint16_t day = ((p[0] & 0x0F) * 100) + ((p[1] >> 4) * 10) + (p[1] & 0x0F);
    if (bcd && day >= 1 && day <= 366) {
        PrintAndLogEx(SUCCESS, "  %s %02X%02X ( year x%u, day %u )", label, p[0], p[1], p[0] >> 4, day);
    } else {
        PrintAndLogEx(SUCCESS, "  %s %02X%02X", label, p[0], p[1]);
    }
}

static void gp_print_cplc(const uint8_t *p, size_t len, bool verbose) {
    if (len < 42) {
        PrintAndLogEx(WARNING, "CPLC too short ( %zu bytes ) %s", len, sprint_hex_inrow(p, len));
        return;
    }

    uint16_t fab = (p[0] << 8) | p[1];
    const gp_factory_t *f = gp_find_factory(gp_ic_fabricators, ARRAYLEN(gp_ic_fabricators), fab);
    const char *fab_str = (fab == 0) ? "not set" : "unknown";
    if (f) {
        fab_str = f->name;
    }
    PrintAndLogEx(INFO, "--- " _CYAN_("CPLC") " ---------------------------------");
    PrintAndLogEx(SUCCESS, "  IC fabricator......... %04X ( " _YELLOW_("%s") " )", fab, fab_str);
    PrintAndLogEx(SUCCESS, "  IC type............... %02X%02X", p[2], p[3]);
    PrintAndLogEx(SUCCESS, "  OS ID................. %02X%02X", p[4], p[5]);
    gp_print_cplc_date("OS release date.......", p + 6);
    PrintAndLogEx(SUCCESS, "  OS release level...... %02X%02X", p[8], p[9]);
    gp_print_cplc_date("IC fabrication date...", p + 10);
    PrintAndLogEx(SUCCESS, "  IC serial number...... " _YELLOW_("%s"), sprint_hex_inrow(p + 12, 4));
    PrintAndLogEx(SUCCESS, "  IC batch ID........... %02X%02X", p[16], p[17]);
    gp_print_factory("Module fabricator.....", p + 18, gp_module_fabricators, ARRAYLEN(gp_module_fabricators), verbose);
    gp_print_cplc_date("Module packaging date.", p + 20);
    gp_print_factory("ICC manufacturer......", p + 22, gp_icc_manufacturers, ARRAYLEN(gp_icc_manufacturers), verbose);
    gp_print_cplc_date("IC embedding date.....", p + 24);
    gp_print_factory("Pre-perso ID..........", p + 26, gp_preperso_ids, ARRAYLEN(gp_preperso_ids), verbose);
    gp_print_cplc_date("Pre-perso date........", p + 28);
    PrintAndLogEx(SUCCESS, "  Pre-perso equipment... %s", sprint_hex_inrow(p + 30, 4));
    gp_print_factory("Perso ID..............", p + 34, gp_perso_ids, ARRAYLEN(gp_perso_ids), verbose);
    gp_print_cplc_date("Perso date............", p + 36);
    PrintAndLogEx(SUCCESS, "  Perso equipment....... %s", sprint_hex_inrow(p + 38, 4));
}

// GP Card Spec, Card Recognition Data (tag 66 / 73)
static void gp_print_card_data(const uint8_t *p, size_t len) {
    const uint8_t *crd = NULL;
    size_t crd_len = 0;
    size_t v66_len = 0;
    const uint8_t *v66 = gp_unwrap(p, len, 0x66, &v66_len);
    if (gp_tlv_find(v66, v66_len, 0x73, &crd, &crd_len) == false) {
        PrintAndLogEx(WARNING, "Card Recognition Data (73) not found");
        return;
    }

    PrintAndLogEx(INFO, "--- " _CYAN_("Card Recognition Data") " ----------------");

    const uint8_t *cursor = crd;
    size_t left = crd_len;
    while (left > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
            PrintAndLogEx(WARNING, "Malformed TLV");
            return;
        }
        const uint8_t *v = cursor;
        cursor += tlv.len;
        left -= tlv.len;

        // all entries but the top-level 06 wrap an OID in tag 06
        const uint8_t *oid = v;
        size_t oid_len = tlv.len;
        if (tlv.tag != 0x06 && gp_tlv_find(v, tlv.len, 0x06, &oid, &oid_len) == false) {
            continue;
        }

        uint32_t arcs[16] = {0};
        char oidstr[96] = {0};
        int n = gp_oid_decode(oid, oid_len, arcs, ARRAYLEN(arcs), oidstr, sizeof(oidstr));
        // 1.2.840.114283 = GlobalPlatform
        bool gp = (n >= 5 && arcs[0] == 1 && arcs[1] == 2 && arcs[2] == 840 && arcs[3] == 114283);

        switch (tlv.tag) {
            case 0x06:
                PrintAndLogEx(SUCCESS, "  Card data OID......... %s", oidstr);
                break;
            case 0x60:
                if (gp && arcs[4] == 2 && n >= 7) {
                    if (n >= 8) {
                        PrintAndLogEx(SUCCESS, "  Card management....... " _YELLOW_("GlobalPlatform %u.%u.%u"), arcs[5], arcs[6], arcs[7]);
                    } else {
                        PrintAndLogEx(SUCCESS, "  Card management....... " _YELLOW_("GlobalPlatform %u.%u"), arcs[5], arcs[6]);
                    }
                } else {
                    PrintAndLogEx(SUCCESS, "  Card management....... %s", oidstr);
                }
                break;
            case 0x63:
                PrintAndLogEx(SUCCESS, "  Card ID scheme........ %s", oidstr);
                break;
            case 0x64:
                if (gp && arcs[4] == 4 && n >= 7) {
                    PrintAndLogEx(SUCCESS, "  Secure channel........ " _YELLOW_("SCP%02u") " i=%02X", arcs[5], arcs[6]);
                } else {
                    PrintAndLogEx(SUCCESS, "  Secure channel........ %s", oidstr);
                }
                break;
            case 0x65:
                PrintAndLogEx(SUCCESS, "  Card config details... %s", oidstr);
                break;
            case 0x66:
                // 1.3.6.1.4.1.42.2.110.1.x = Java Card (Sun / Oracle)
                if (n >= 11 && arcs[0] == 1 && arcs[1] == 3 && arcs[2] == 6 && arcs[3] == 1 && arcs[4] == 4 &&
                        arcs[5] == 1 && arcs[6] == 42 && arcs[7] == 2 && arcs[8] == 110 && arcs[9] == 1) {
                    PrintAndLogEx(SUCCESS, "  Card / chip details... " _YELLOW_("Java Card v%u"), arcs[10]);
                } else {
                    PrintAndLogEx(SUCCESS, "  Card / chip details... %s", oidstr);
                }
                break;
            default:
                PrintAndLogEx(SUCCESS, "  Tag %X................ %s", tlv.tag, oidstr);
                break;
        }
    }
}

static const char *gp_key_type_str(uint8_t type) {
    switch (type) {
        case 0x80:
            return "DES";
        case 0x82:
            return "3DES CBC";
        case 0x83:
            return "DES ECB";
        case 0x84:
            return "DES CBC";
        case 0x85:
            return "TLS PSK";
        case 0x88:
            return "AES";
        case 0xA0:
            return "RSA public e";
        case 0xA1:
            return "RSA public N";
        case 0xB0:
            return "ECC public";
        default:
            return "?";
    }
}

// Key Information Template, C0 entries: key id, KVN, then (type, length) pairs
static void gp_print_key_info(const uint8_t *p, size_t len) {
    size_t e0_len = 0;
    const uint8_t *e0 = gp_unwrap(p, len, 0xE0, &e0_len);

    PrintAndLogEx(INFO, "--- " _CYAN_("Key Information") " ----------------------");
    PrintAndLogEx(INFO, "  KVN  ID  Type          Len");

    const uint8_t *cursor = e0;
    size_t left = e0_len;
    while (left > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&cursor, &left, &tlv) == false || tlv.len > left) {
            PrintAndLogEx(WARNING, "Malformed TLV");
            return;
        }
        const uint8_t *v = cursor;
        cursor += tlv.len;
        left -= tlv.len;

        if (tlv.tag != 0xC0 || tlv.len < 4) {
            continue;
        }

        for (size_t i = 2; i + 1 < tlv.len; i += 2) {
            uint8_t type = v[i];
            uint8_t klen = v[i + 1];
            // KVN 20-2F / 30-3F are the usual SCP02 / SCP03 key sets
            const char *scp = "";
            if (type == 0x80 && v[1] >= 0x20 && v[1] <= 0x2F) {
                scp = " ( SCP02 )";
            } else if (type == 0x88 && v[1] >= 0x30 && v[1] <= 0x3F) {
                scp = " ( SCP03 )";
            }
            PrintAndLogEx(SUCCESS, "  " _YELLOW_("%02X") "   %02X  %-12s  %3u%s", v[1], v[0], gp_key_type_str(type), klen, scp);
        }
    }
}

static void gp_print_ident(const char *label, const uint8_t *resp, size_t resp_len, tlv_tag_t tag) {
    size_t vlen = 0;
    const uint8_t *v = gp_unwrap(resp, resp_len, tag, &vlen);
    bool text = (vlen > 0);
    for (size_t i = 0; i < vlen; i++) {
        if (v[i] < 0x20 || v[i] > 0x7E) {
            text = false;
            break;
        }
    }
    if (text) {
        PrintAndLogEx(SUCCESS, "%s%s ( " _YELLOW_("%.*s") " )", label, sprint_hex_inrow(v, vlen), (int)vlen, (const char *)v);
    } else {
        PrintAndLogEx(SUCCESS, "%s" _YELLOW_("%s"), label, sprint_hex_inrow(v, vlen));
    }
}

int gp_info(Iso7816CommandChannel channel, bool verbose) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;

    int res = Iso7816Select(channel, true, true, (uint8_t *)gp_isd_aid, sizeof(gp_isd_aid), resp, sizeof(resp), &resp_len, &sw);
    if (res != PM3_SUCCESS && sw == 0) {
        PrintAndLogEx(FAILED, "No card found or exchange failed");
        DropFieldEx(channel);
        return PM3_ECARDEXCHANGE;
    }

    if (sw != ISO7816_OK) {
        // on the stack, a static address in a PACKED sAPDU_t is an unaligned pointer macOS ld rejects
        uint8_t op_aid[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00};
        sAPDU_t op = {0x00, 0xA4, 0x04, 0x00, sizeof(op_aid), op_aid};
        res = Iso7816ExchangeEx(channel, false, true, op, true, 0, resp, sizeof(resp), &resp_len, &sw);
        if (res != PM3_SUCCESS && sw == 0) {
            PrintAndLogEx(FAILED, "Exchange failed");
            DropFieldEx(channel);
            return PM3_ECARDEXCHANGE;
        }
    }

    // ISD with a non-default AID, the default applet may be the ISD, or not
    bool isd = (sw == ISO7816_OK);
    if (isd == false) {
        sAPDU_t def = {0x00, 0xA4, 0x04, 0x00, 0, NULL};
        res = Iso7816ExchangeEx(channel, false, true, def, true, 0, resp, sizeof(resp), &resp_len, &sw);
        if ((res != PM3_SUCCESS && sw == 0) || sw != ISO7816_OK) {
            PrintAndLogEx(FAILED, "Security domain not found ( %04X )", sw);
            DropFieldEx(channel);
            return PM3_ESOFT;
        }
        PrintAndLogEx(WARNING, "ISD not selectable by AID, data below is from the default applet");
    }

    PrintAndLogEx(NORMAL, "");
    if (isd) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Security Domain") " ----------------------");
    } else {
        PrintAndLogEx(INFO, "--- " _CYAN_("Default applet") " -----------------------");
    }

    const uint8_t *name = NULL;
    size_t name_len = 0;
    if (gp_get_dfname(resp, resp_len, &name, &name_len)) {
        PrintAndLogEx(SUCCESS, "  AID................... " _YELLOW_("%s"), sprint_hex_inrow(name, name_len));
    }

    const uint8_t *fci = NULL, *prop = NULL, *v = NULL;
    size_t fci_len = 0, prop_len = 0, vlen = 0;
    if (gp_tlv_find(resp, resp_len, 0x6F, &fci, &fci_len) && gp_tlv_find(fci, fci_len, 0xA5, &prop, &prop_len)) {
        if (gp_tlv_find(prop, prop_len, 0x9F6E, &v, &vlen)) {
            PrintAndLogEx(SUCCESS, "  Production data....... %s", sprint_hex_inrow(v, vlen));
        }
        if (gp_tlv_find(prop, prop_len, 0x9F65, &v, &vlen) && vlen == 1) {
            PrintAndLogEx(SUCCESS, "  Max command data...... %u bytes", v[0]);
        }
    }
    if (verbose) {
        PrintAndLogEx(INFO, "  FCI................... %s", sprint_hex_inrow(resp, resp_len));
    }

    // card recognition data, from the FCI when present, else via GET DATA
    const uint8_t *crd = NULL;
    size_t crd_len = 0;
    PrintAndLogEx(NORMAL, "");
    if (prop && gp_tlv_find(prop, prop_len, 0x73, &crd, &crd_len)) {
        gp_print_card_data(prop, prop_len);
    } else if (gp_get_data(channel, 0x0066, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_print_card_data(resp, resp_len);
    } else {
        gp_print_unavailable("Card Recognition Data", sw);
    }

    PrintAndLogEx(NORMAL, "");
    if (gp_get_data(channel, 0x9F7F, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        v = gp_unwrap(resp, resp_len, 0x9F7F, &vlen);
        gp_print_cplc(v, vlen, verbose);
    } else {
        gp_print_unavailable("CPLC", sw);
    }

    PrintAndLogEx(NORMAL, "");
    if (gp_get_data(channel, 0x00E0, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_print_key_info(resp, resp_len);
    } else {
        gp_print_unavailable("Key Information Template", sw);
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Identifiers") " --------------------------");
    if (gp_get_data(channel, 0x0042, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_print_ident("  IIN................... ", resp, resp_len, 0x42);
    } else {
        gp_print_unavailable("  IIN", sw);
    }
    if (gp_get_data(channel, 0x0045, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_print_ident("  CIN................... ", resp, resp_len, 0x45);
    } else {
        gp_print_unavailable("  CIN", sw);
    }
    if (gp_get_data(channel, 0x00C1, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        v = gp_unwrap(resp, resp_len, 0xC1, &vlen);
        PrintAndLogEx(SUCCESS, "  SCP sequence counter.. %s", sprint_hex_inrow(v, vlen));
    } else {
        gp_print_unavailable("  SCP sequence counter", sw);
    }

    DropFieldEx(channel);

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(HINT, "Hint: Listing applets needs the ISD keys. Failed EXTERNAL AUTHENTICATE attempts");
    PrintAndLogEx(HINT, "      count against a small limit, then the card locks for good");
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// China transit CPU cards (PBOC e-purse)
//-----------------------------------------------------------------------------

#define GP_CHINA_DF             0x1001
#define GP_CHINA_FID_LOG        0x18
#define GP_CHINA_FILES          5

// application names the China parsers match on
static const uint8_t gp_china_tunion[] = {0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05};
static const uint8_t gp_china_cityunion[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x86, 0x98, 0x07, 0x01};

typedef struct {
    const uint8_t *name;
    uint8_t len;
} gp_china_app_t;

static const gp_china_app_t gp_china_apps[] = {
    { gp_china_tunion, sizeof(gp_china_tunion) },
    { gp_china_cityunion, sizeof(gp_china_cityunion) },
    { (const uint8_t *)"OC", 2 },
    { (const uint8_t *)"PBOC", 4 },
    { (const uint8_t *)"AP1.WHCTC", 9 },
    { (const uint8_t *)"PAY.SZT", 7 },
};

#define GP_CHINA_FILE_TYPE      "china-transit"

// where an EF came from, kept in the dump
typedef enum {
    GP_CHINA_SRC_NONE = 0,
    GP_CHINA_SRC_DF,
    GP_CHINA_SRC_APP,
    GP_CHINA_SRC_SFI,
    GP_CHINA_SRC_FCI,
} gp_china_src_t;

static const char *const gp_china_src_names[] = {"", "DF 1001", "application", "SFI", "FCI"};

typedef struct {
    uint8_t uid[10];
    uint8_t uidlen;
    bool is14b;
    uint8_t fci[APDU_RES_LEN];
    size_t fci_len;
    uint8_t src[GP_CHINA_FILES];    // gp_china_src_t
    transit_china_card_t card;
} gp_china_dump_t;

static const uint8_t gp_china_fids[GP_CHINA_FILES] = {0x04, 0x05, 0x0A, 0x15, GP_CHINA_FID_LOG};

// binary EF by index into gp_china_fids, NULL for the log
static const transit_china_file_t *gp_china_file(const transit_china_card_t *card, uint8_t i) {
    const transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15};
    return (i < ARRAYLEN(files)) ? files[i] : NULL;
}

static bool gp_china_has_file(const transit_china_card_t *card, uint8_t i) {
    const transit_china_file_t *f = gp_china_file(card, i);
    return (f == NULL) ? (card->log_count > 0) : (f->len > 0);
}

// true on 9000
static bool gp_china_apdu(Iso7816CommandChannel channel, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                          const uint8_t *data, uint8_t lc, uint16_t le, uint8_t *resp, size_t resp_max, size_t *resp_len) {
    // on the stack, a static address in a PACKED sAPDU_t is an unaligned pointer macOS ld rejects
    uint8_t buf[16] = {0};
    if (lc > sizeof(buf)) {
        return false;
    }
    if (lc > 0) {
        memcpy(buf, data, lc);
    }
    sAPDU_t apdu = {cla, ins, p1, p2, lc, buf};
    uint16_t sw = 0;
    *resp_len = 0;
    int res = Iso7816ExchangeEx(channel, false, true, apdu, true, le, resp, resp_max, resp_len, &sw);
    return (res >= PM3_SUCCESS) && (sw == ISO7816_OK);
}

static bool gp_china_select_fid(Iso7816CommandChannel channel, uint16_t fid) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint8_t id[2] = {fid >> 8, fid & 0xFF};
    return gp_china_apdu(channel, 0x00, 0xA4, 0x00, 0x00, id, sizeof(id), 0, resp, sizeof(resp), &resp_len);
}

// selected EF or SFI (0 = current EF), log as records, others as binary
static bool gp_china_read_file(Iso7816CommandChannel channel, gp_china_dump_t *d, uint8_t i, uint8_t sfi, gp_china_src_t src) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    transit_china_card_t *card = &d->card;

    if (gp_china_fids[i] == GP_CHINA_FID_LOG) {
        uint8_t n = 0;
        uint8_t p2 = (uint8_t)((sfi << 3) | 0x04);
        while (n < TRANSIT_CHINA_LOG_MAX &&
                gp_china_apdu(channel, 0x00, 0xB2, n + 1, p2, NULL, 0, 0, resp, sizeof(resp), &resp_len)) {
            memset(card->log[n], 0, TRANSIT_CHINA_LOG_REC_LEN);
            memcpy(card->log[n], resp, MIN(resp_len, (size_t)TRANSIT_CHINA_LOG_REC_LEN));
            n++;
        }
        if (n == 0) {
            return false;
        }
        card->log_count = n;
    } else {
        uint8_t p1 = (sfi == 0) ? 0x00 : (uint8_t)(0x80 | sfi);
        if (gp_china_apdu(channel, 0x00, 0xB0, p1, 0x00, NULL, 0, 0, resp, sizeof(resp), &resp_len) == false || resp_len == 0) {
            return false;
        }
        transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15};
        transit_china_file_t *f = files[i];
        f->len = (uint8_t)MIN(resp_len, (size_t)TRANSIT_CHINA_FILE_MAX);
        memcpy(f->data, resp, f->len);
    }
    d->src[i] = (uint8_t)src;
    return true;
}

// SELECT the application named in card, sw 0 when nothing answered
static int gp_china_select_app(Iso7816CommandChannel channel, const transit_china_card_t *card,
                               uint8_t *fci, size_t fci_max, size_t *fci_len, uint16_t *sw) {
    uint8_t name[TRANSIT_CHINA_NAME_MAX] = {0};
    memcpy(name, card->name, card->name_len);
    *sw = 0;
    return Iso7816Select(channel, false, true, name, card->name_len, fci, fci_max, fci_len, sw);
}

// Shenzhen keeps the card info in FCI 6F / A5 / 8C when EF 15 is absent
static bool gp_china_szt_fci(transit_china_file_t *f, const uint8_t *fci, size_t fci_len) {
    const uint8_t *v = NULL;
    size_t vlen = 0;
    if (gp_tlv_find(fci, fci_len, 0x6F, &v, &vlen) &&
            gp_tlv_find(v, vlen, 0xA5, &v, &vlen) &&
            gp_tlv_find(v, vlen, 0x8C, &v, &vlen)) {
        f->len = (uint8_t)MIN(vlen, (size_t)TRANSIT_CHINA_FILE_MAX);
        memcpy(f->data, v, f->len);
        return (f->len > 0);
    }
    return false;
}

static int gp_china_connect(gp_china_dump_t *d) {
    iso14a_card_select_t a;
    if (SelectCard14443A_4(false, false, &a) == PM3_SUCCESS) {
        d->uidlen = MIN(a.uidlen, sizeof(d->uid));
        memcpy(d->uid, a.uid, d->uidlen);
        d->is14b = false;
        return PM3_SUCCESS;
    }

    iso14b_card_select_t b;
    if (select_card_14443b_4(false, &b) == PM3_SUCCESS) {
        d->uidlen = MIN(b.uidlen, sizeof(d->uid));
        memcpy(d->uid, b.uid, d->uidlen);
        d->is14b = true;
        return PM3_SUCCESS;
    }
    return PM3_ECARDEXCHANGE;
}

// EFs as Metrodroid looks them up: under DF 1001, then in the application, then by SFI
static int gp_china_read(Iso7816CommandChannel channel, gp_china_dump_t *d) {
    memset(d, 0, sizeof(*d));
    transit_china_card_t *card = &d->card;

    if (gp_china_connect(d) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No ISO14443-4 card found");
        DropFieldEx(channel);
        return PM3_ECARDEXCHANGE;
    }

    bool found = false;
    for (size_t i = 0; i < ARRAYLEN(gp_china_apps) && found == false; i++) {
        memcpy(card->name, gp_china_apps[i].name, gp_china_apps[i].len);
        card->name_len = gp_china_apps[i].len;
        uint16_t sw = 0;
        int res = gp_china_select_app(channel, card, d->fci, sizeof(d->fci), &d->fci_len, &sw);
        if (res != PM3_SUCCESS && sw == 0) {
            PrintAndLogEx(FAILED, "ISO14443-4 exchange failed");
            DropFieldEx(channel);
            return PM3_ECARDEXCHANGE;
        }
        found = (sw == ISO7816_OK);
    }
    if (found == false) {
        PrintAndLogEx(FAILED, "No China transit application found");
        DropFieldEx(channel);
        return PM3_ENODATA;
    }

    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    for (uint8_t i = 0; i < TRANSIT_CHINA_BALANCES; i++) {
        if (gp_china_apdu(channel, 0x80, 0x5C, i, 0x02, NULL, 0, 4, resp, sizeof(resp), &resp_len) && resp_len >= 4) {
            memcpy(card->balance[i], resp, 4);
            card->has_balance[i] = true;
        }
    }

    bool in_app = true;
    if (gp_china_select_fid(channel, GP_CHINA_DF)) {
        for (uint8_t i = 0; i < GP_CHINA_FILES; i++) {
            if (gp_china_select_fid(channel, gp_china_fids[i])) {
                (void)gp_china_read_file(channel, d, i, 0, GP_CHINA_SRC_DF);
            }
        }
        // back into the application for the next passes
        uint16_t sw = 0;
        (void)gp_china_select_app(channel, card, resp, sizeof(resp), &resp_len, &sw);
        in_app = (sw == ISO7816_OK);
    }

    for (uint8_t i = 0; in_app && i < GP_CHINA_FILES; i++) {
        if (gp_china_has_file(card, i) == false && gp_china_select_fid(channel, gp_china_fids[i])) {
            (void)gp_china_read_file(channel, d, i, 0, GP_CHINA_SRC_APP);
        }
    }

    for (uint8_t i = 0; in_app && i < GP_CHINA_FILES; i++) {
        if (gp_china_has_file(card, i) == false) {
            (void)gp_china_read_file(channel, d, i, gp_china_fids[i], GP_CHINA_SRC_SFI);
        }
    }
    DropFieldEx(channel);

    // EF 15
    if (card->file15.len == 0 && card->name_len == 7 && memcmp(card->name, "PAY.SZT", 7) == 0 &&
            gp_china_szt_fci(&card->file15, d->fci, d->fci_len)) {
        d->src[3] = GP_CHINA_SRC_FCI;
    }
    return PM3_SUCCESS;
}

static void gp_china_print(const gp_china_dump_t *d, bool verbose) {
    const transit_china_card_t *card = &d->card;
    if (verbose) {
        PrintAndLogEx(INFO, "%s........... %s", d->is14b ? "PUPI" : "UID.", sprint_hex_inrow(d->uid, d->uidlen));
        PrintAndLogEx(INFO, "Protocol....... %s", d->is14b ? "ISO14443-B" : "ISO14443-A");
        PrintAndLogEx(INFO, "Application.... %s", sprint_hex_inrow(card->name, card->name_len));
        if (d->fci_len > 0) {
            PrintAndLogEx(INFO, "FCI............ %s", sprint_hex_inrow(d->fci, d->fci_len));
        }
        for (uint8_t i = 0; i < TRANSIT_CHINA_BALANCES; i++) {
            if (card->has_balance[i]) {
                PrintAndLogEx(INFO, "Balance %u...... %s", i, sprint_hex_inrow(card->balance[i], 4));
            }
        }
        for (uint8_t i = 0; i < GP_CHINA_FILES; i++) {
            const char *src = (d->src[i] < ARRAYLEN(gp_china_src_names)) ? gp_china_src_names[d->src[i]] : "";
            const transit_china_file_t *f = gp_china_file(card, i);
            if (gp_china_has_file(card, i) == false) {
                PrintAndLogEx(INFO, "EF %02X.......... " _RED_("not read"), gp_china_fids[i]);
            } else if (f == NULL) {
                PrintAndLogEx(INFO, "EF %02X.......... %u records%s%s%s", gp_china_fids[i], card->log_count,
                              src[0] ? " ( " : "", src, src[0] ? " )" : "");
                for (uint8_t n = 0; n < card->log_count; n++) {
                    PrintAndLogEx(INFO, "Record %2u...... %s", n + 1, sprint_hex_inrow(card->log[n], TRANSIT_CHINA_LOG_REC_LEN));
                }
            } else {
                PrintAndLogEx(INFO, "EF %02X.......... %s%s%s%s", gp_china_fids[i], sprint_hex_inrow(f->data, f->len),
                              src[0] ? " ( " : "", src, src[0] ? " )" : "");
            }
        }
    }
    (void)transit_china_parse(card);
}

static json_t *gp_china_to_json(const gp_china_dump_t *d) {
    const transit_china_card_t *card = &d->card;
    json_t *root = json_object();
    if (root == NULL) {
        return NULL;
    }
    JsonSaveStr(root, "$.Created", "proxmark3");
    JsonSaveStr(root, "$.FileType", GP_CHINA_FILE_TYPE);
    JsonSaveBufAsHexCompact(root, "$.Card.UID", (uint8_t *)d->uid, d->uidlen);
    JsonSaveStr(root, "$.Card.Protocol", d->is14b ? "14b" : "14a");
    JsonSaveBufAsHexCompact(root, "$.Application.Name", (uint8_t *)card->name, card->name_len);
    if (d->fci_len > 0) {
        JsonSaveBufAsHexCompact(root, "$.Application.FCI", (uint8_t *)d->fci, d->fci_len);
    }

    char path[32];
    for (uint8_t i = 0; i < TRANSIT_CHINA_BALANCES; i++) {
        if (card->has_balance[i]) {
            snprintf(path, sizeof(path), "$.Balances.%u", i);
            JsonSaveBufAsHexCompact(root, path, (uint8_t *)card->balance[i], 4);
        }
    }

    for (uint8_t i = 0; i < GP_CHINA_FILES; i++) {
        if (gp_china_has_file(card, i) == false) {
            continue;
        }
        const transit_china_file_t *f = gp_china_file(card, i);
        if (f == NULL) {
            json_t *recs = json_array();
            for (uint8_t n = 0; n < card->log_count; n++) {
                json_array_append_new(recs, json_string(sprint_hex_inrow(card->log[n], TRANSIT_CHINA_LOG_REC_LEN)));
            }
            snprintf(path, sizeof(path), "$.Files.EF%02X.Records", gp_china_fids[i]);
            JsonSaveJsonObject(root, path, recs);
        } else {
            snprintf(path, sizeof(path), "$.Files.EF%02X.Data", gp_china_fids[i]);
            JsonSaveBufAsHexCompact(root, path, (uint8_t *)f->data, f->len);
        }
        if (d->src[i] > GP_CHINA_SRC_NONE && d->src[i] < ARRAYLEN(gp_china_src_names)) {
            snprintf(path, sizeof(path), "$.Files.EF%02X.Source", gp_china_fids[i]);
            JsonSaveStr(root, path, gp_china_src_names[d->src[i]]);
        }
    }
    return root;
}

static int gp_china_from_json(json_t *root, gp_china_dump_t *d) {
    const char *ft = json_string_value(json_object_get(root, "FileType"));
    if (ft == NULL || strcmp(ft, GP_CHINA_FILE_TYPE) != 0) {
        PrintAndLogEx(ERR, "Not a China transit dump file");
        return PM3_EFILE;
    }

    transit_china_card_t *card = &d->card;
    size_t len = 0;
    if (JsonLoadBufAsHex(root, "$.Card.UID", d->uid, sizeof(d->uid), &len) == 0) {
        d->uidlen = (uint8_t)len;
    }
    const char *proto = json_string_value(json_path_get(root, "$.Card.Protocol"));
    d->is14b = (proto != NULL && strcmp(proto, "14b") == 0);
    if (JsonLoadBufAsHex(root, "$.Application.Name", card->name, sizeof(card->name), &len) == 0) {
        card->name_len = (uint8_t)len;
    }
    (void)JsonLoadBufAsHex(root, "$.Application.FCI", d->fci, sizeof(d->fci), &d->fci_len);

    char path[32];
    for (uint8_t i = 0; i < TRANSIT_CHINA_BALANCES; i++) {
        snprintf(path, sizeof(path), "$.Balances.%u", i);
        card->has_balance[i] = (JsonLoadBufAsHex(root, path, card->balance[i], 4, &len) == 0 && len == 4);
    }

    transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15};
    for (uint8_t i = 0; i < GP_CHINA_FILES; i++) {
        snprintf(path, sizeof(path), "$.Files.EF%02X", gp_china_fids[i]);
        json_t *e = json_path_get(root, path);
        if (json_is_object(e) == false) {
            continue;
        }

        if (gp_china_fids[i] == GP_CHINA_FID_LOG) {
            json_t *recs = json_object_get(e, "Records");
            for (size_t n = 0; n < json_array_size(recs) && card->log_count < TRANSIT_CHINA_LOG_MAX; n++) {
                const char *hex = json_string_value(json_array_get(recs, n));
                if (hex != NULL && hex_to_bytes(hex, card->log[card->log_count], TRANSIT_CHINA_LOG_REC_LEN) > 0) {
                    card->log_count++;
                }
            }
        } else if (JsonLoadBufAsHex(e, "$.Data", files[i]->data, sizeof(files[i]->data), &len) == 0) {
            files[i]->len = (uint8_t)len;
        }

        const char *src = json_string_value(json_object_get(e, "Source"));
        for (uint8_t s = GP_CHINA_SRC_DF; src != NULL && s < ARRAYLEN(gp_china_src_names); s++) {
            if (strcmp(src, gp_china_src_names[s]) == 0) {
                d->src[i] = s;
            }
        }
    }
    return PM3_SUCCESS;
}

static int CmdHFGPInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp info",
                  "Read GlobalPlatform card information without authentication.\n"
                  "Selects the Issuer Security Domain and reads Card Recognition Data, CPLC,\n"
                  "Key Information Template, IIN, CIN and the SCP sequence counter.\n"
                  "Sends no INITIALIZE UPDATE / EXTERNAL AUTHENTICATE, so no retry counter is used.",
                  "hf gp info\n"
                  "hf gp info -w     -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "wired", "Send data via contact (iso7816) interface. (def: Contactless)"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool wired = arg_get_lit(ctx, 1);
    bool apdu_log = arg_get_lit(ctx, 2);
    bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    SetAPDULogging(apdu_log);
    int res = gp_info(wired ? CC_CONTACT : CC_CONTACTLESS, verbose);
    SetAPDULogging(false);
    return res;
}

static int CmdHFGPCrs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp crs",
                  "List contactless applets registered in the GlobalPlatform CRS\n"
                  "(Contactless Registry Service). GET STATUS on the CRS needs no keys.",
                  "hf gp crs\n"
                  "hf gp crs --aid A000000809     -> only CCC digital key applets\n"
                  "hf gp crs -w                   -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "aid", "<hex>", "AID or partial AID to search for (def: all)"),
        arg_lit0("w", "wired", "Send data via contact (iso7816) interface. (def: Contactless)"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t aid[16] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 1, aid, &aid_len);
    bool wired = arg_get_lit(ctx, 2);
    bool apdu_log = arg_get_lit(ctx, 3);
    bool verbose = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    SetAPDULogging(apdu_log);
    int res = gp_crs_list(wired ? CC_CONTACT : CC_CONTACTLESS, aid, aid_len, verbose);
    SetAPDULogging(false);
    return res;
}

static int CmdHFGPTransitHelp(const char *Cmd);

static int CmdHFGPTransitInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp transit info",
                  "Read a China transit CPU card and decode it.\n"
                  "T-Union, City Union, Beijing Yikatong, Wuhan Tong and Shenzhen Tong.\n"
                  "Plain SELECT, GET BALANCE and READ BINARY / RECORD, no keys needed.",
                  "hf gp transit info\n"
                  "hf gp transit info -v");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool apdu_log = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    gp_china_dump_t *d = calloc(1, sizeof(gp_china_dump_t));
    if (d == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    SetAPDULogging(apdu_log);
    int res = gp_china_read(CC_CONTACTLESS, d);
    SetAPDULogging(false);
    if (res == PM3_SUCCESS) {
        gp_china_print(d, verbose);
    }
    free(d);
    return res;
}

static int CmdHFGPTransitDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp transit dump",
                  "Read a China transit CPU card, decode it and save it to a json file.\n"
                  "If no <name> given, UID will be used as filename",
                  "hf gp transit dump\n"
                  "hf gp transit dump --ns");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0(NULL, "ns", "no save to file"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool nosave = arg_get_lit(ctx, 2);
    bool apdu_log = arg_get_lit(ctx, 3);
    bool verbose = arg_get_lit(ctx, 4);
    CLIParserFree(ctx);

    gp_china_dump_t *d = calloc(1, sizeof(gp_china_dump_t));
    if (d == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    SetAPDULogging(apdu_log);
    int res = gp_china_read(CC_CONTACTLESS, d);
    SetAPDULogging(false);
    if (res != PM3_SUCCESS) {
        free(d);
        return res;
    }

    gp_china_print(d, verbose);

    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
        PrintAndLogEx(NORMAL, "");
        free(d);
        return PM3_SUCCESS;
    }

    if (filename[0] == 0) {
        char *fptr = filename;
        fptr += snprintf(fptr, sizeof(filename), "hf-gp-transit-");
        FillFileNameByUID(fptr, d->uid, "-dump", d->uidlen);
    }

    json_t *root = gp_china_to_json(d);
    free(d);
    if (root == NULL) {
        return PM3_EMALLOC;
    }
    res = saveFileJSONroot(filename, root, JSON_INDENT(2), true);
    json_decref(root);
    return res;
}

static int CmdHFGPTransitView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp transit view",
                  "Decode a China transit dump file",
                  "hf gp transit view -f hf-gp-transit-01020304-dump.json\n"
                  "hf gp transit view --selftest");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Specify a filename for dump file"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_lit0(NULL, "selftest", "Run the China transit parsers self tests and exit"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    bool selftest = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (selftest) {
        return transit_china_selftest();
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

    gp_china_dump_t *d = calloc(1, sizeof(gp_china_dump_t));
    if (d == NULL) {
        json_decref(root);
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    res = gp_china_from_json(root, d);
    json_decref(root);
    if (res == PM3_SUCCESS) {
        gp_china_print(d, verbose);
    }
    free(d);
    return res;
}

static command_t CommandTransitTable[] = {
    {"help",        CmdHFGPTransitHelp, AlwaysAvailable, "This help"},
    {"dump",        CmdHFGPTransitDump, IfPm3Iso14443,   "Read, decode and save to json file"},
    {"info",        CmdHFGPTransitInfo, IfPm3Iso14443,   "Read and decode"},
    {"view",        CmdHFGPTransitView, AlwaysAvailable, "Decode a json dump file"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHFGPTransit(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTransitTable, Cmd);
}

static int CmdHFGPTransitHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTransitTable);
    return PM3_SUCCESS;
}

static command_t CommandTable[] = {
    {"-----------", CmdHelp,     AlwaysAvailable, "----------------------- " _CYAN_("General") " -----------------------"},
    {"help",        CmdHelp,     AlwaysAvailable, "This help"},
    {"-----------", CmdHelp,     IfPm3Iso14443,   "--------------------- " _CYAN_("Operations") " ----------------------"},
    {"aids",        CmdHFGPAids, IfPm3Iso14443,   "Find applet AIDs via partial SELECT walk"},
    {"info",        CmdHFGPInfo, IfPm3Iso14443,   "Read card info without authentication"},
    {"crs",         CmdHFGPCrs,  IfPm3Iso14443,   "List contactless applets via the CRS registry"},
    {"transit",     CmdHFGPTransit, AlwaysAvailable, "{ China transit CPU cards... }"},
    {NULL, NULL, NULL, NULL}
};

int CmdHFGP(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}
