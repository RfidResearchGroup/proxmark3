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
#include "crypto/libpcrypto.h"  // des3_encrypt, aes_cmac, pcrypto_rng_*
#include "mbedtls/platform_util.h"  // mbedtls_platform_zeroize

#define GP_SW_MORE_DATA     0x6310
#define GP_CRS_MAX_ROUNDS   32
#define GP_OS_JCOP          0x4791

static const uint8_t gp_crs_aid[] = {0xA0, 0x00, 0x00, 0x01, 0x51, 0x43, 0x52, 0x53, 0x00};

static int CmdHelp(const char *Cmd);
static void gp_session_clear(void);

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
                  "Selects by partial AID over all registered RIDs ( A0 00 00 0x xx ) and the prefixes\n"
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
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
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

    // the card is reset, any open secure channel is gone
    gp_session_clear();

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = gp_find_aids(wired ? CC_CONTACT : CC_CONTACTLESS, prefix, prefix_len, quick, verbose);
    SetAPDULogging(restore_apdu_logging);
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

#define GP_JCOP2_ID_LEN     19

typedef struct {
    tlv_tag_t tag;
    const char *label;
} gp_jcop_tag_t;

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

// 1291 is in NIST CMVP 1843, 1981 in the security target of Gemalto MultiApp V5.0
// 2391 and 4791 are not from a public spec, seen in a vendor app. A card with 2391 has ACOS in its ATS
static const gp_factory_t gp_os_ids[] = {
    {0x1291, "Gemalto TOP", NULL},
    {0x1981, "Gemalto", NULL},
    {0x2391, "Austria Card ACOS", NULL},
    {GP_OS_JCOP, "NXP JCOP", NULL},
};

static const gp_factory_t gp_module_fabricators[] = {
    {0x4070, "NXP, formerly Philips", NULL},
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

    PrintAndLogEx(INFO, "--- " _CYAN_("CPLC") " ---------------------------------");
    gp_print_factory("IC fabricator.........", p, gp_ic_fabricators, ARRAYLEN(gp_ic_fabricators), verbose);
    PrintAndLogEx(SUCCESS, "  IC type............... %02X%02X", p[2], p[3]);
    gp_print_factory("OS ID.................", p + 4, gp_os_ids, ARRAYLEN(gp_os_ids), verbose);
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
        PrintAndLogEx(WARNING, "Card Recognition Data ( 73 ) not found");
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

// JCOP runs on NXP chips. With an unknown OS ID, an NXP or unknown chip is worth a try
static bool gp_maybe_jcop(uint16_t ic_fabricator, uint16_t os_id) {
    if (gp_find_factory(gp_os_ids, ARRAYLEN(gp_os_ids), os_id)) {
        return (os_id == GP_OS_JCOP);
    }
    const gp_factory_t *f = gp_find_factory(gp_ic_fabricators, ARRAYLEN(gp_ic_fabricators), ic_fabricator);
    return (f == NULL) || (strstr(f->name, "NXP") != NULL);
}

// masks in the certification reports BSI-DSZ-CC-0674, 0675, 0783, 0784 and NSCIB-CC-13-37761
static const char *gp_jcop2_version_str(uint8_t mask) {
    switch (mask) {
        case 51:
        case 52:
            return "2.4.1 R3";
        case 59:
        case 60:
        case 61:
            return "2.4.2 R2";
        case 64:
        case 66:
            return "2.4.2 R3";
        default:
            return "n/a";
    }
}

// JCOP 2, see BSI-DSZ-CC-0784-2013 table 3
// FabKey ID, patch ID, target ID, mask ID, custom mask ID[4], mask name[6], fused, ROM info length, ROM info[3], FIPS
static void gp_print_jcop2(const uint8_t *d, size_t len) {
    PrintAndLogEx(SUCCESS, "  Version............... " _YELLOW_("%s"), gp_jcop2_version_str(d[3]));
    PrintAndLogEx(SUCCESS, "  Mask ID............... %u ( %s )", d[3], sprint_ascii(d + 8, 6));
    PrintAndLogEx(SUCCESS, "  Custom mask ID........ %s", sprint_hex_inrow(d + 4, 4));
    // FabKey ID has 3 nibbles, the last one is in the patch ID byte
    PrintAndLogEx(SUCCESS, "  Patch ID.............. %u", d[1] & 0x0F);
    PrintAndLogEx(SUCCESS, "  FabKey ID............. %02X%X", d[0], d[1] >> 4);
    PrintAndLogEx(SUCCESS, "  ROM info.............. %s", sprint_hex_inrow(d + 16, 3));
    PrintAndLogEx(SUCCESS, "  Fused................. %s", (d[14] == 0x01) ? "yes" : _GREEN_("no"));
    if (len > GP_JCOP2_ID_LEN) {
        PrintAndLogEx(SUCCESS, "  FIPS mode............. %s", (d[GP_JCOP2_ID_LEN] == 0x01) ? "yes" : "no");
    }
}

// JCOP 3, see ANSSI-CC-2017/43 security target table 8. JCOP 4, see NIST CMVP 3746, 4679 and NXP se05x_GetInfo.c
static void gp_print_jcop3(const uint8_t *id, size_t id_len) {

    static const gp_jcop_tag_t tags[] = {
        {0x08, "  ROM ID................ "},
        {0x0A, "  OS core ID............ "},
        {0x02, "  Patch ID.............. "},
        {0x04, "  Custom mask ID........ "},
        {0x01, "  Configuration ID...... "},
        {0x06, "  Enabled modules....... "},
    };

    const uint8_t *v = NULL;
    size_t vlen = 0;

    // 16 characters, JCOP 4 adds a fingerprint of 8 bytes
    if (gp_tlv_find(id, id_len, 0x03, &v, &vlen)) {
        gp_print_text("Platform ID........... ", v, MIN(vlen, 16), 2);
        if (vlen > 16) {
            PrintAndLogEx(SUCCESS, "  Platform fingerprint.. %s", sprint_hex_inrow(v + 16, vlen - 16));
        }
    }

    for (size_t i = 0; i < ARRAYLEN(tags); i++) {
        if (gp_tlv_find(id, id_len, tags[i].tag, &v, &vlen)) {
            PrintAndLogEx(SUCCESS, "%s%s", tags[i].label, sprint_hex_inrow(v, vlen));
        }
    }

    if (gp_tlv_find(id, id_len, 0x05, &v, &vlen) && vlen == 1) {
        PrintAndLogEx(SUCCESS, "  FIPS mode............. %s", (v[0] == 0x01) ? "yes" : "no");
    }
    if (gp_tlv_find(id, id_len, 0x07, &v, &vlen) && vlen == 1) {
        PrintAndLogEx(SUCCESS, "  Transport state....... %s", (v[0] & 0x02) ? _GREEN_("yes") : "no");
    }
}

static void gp_jcop_identify(Iso7816CommandChannel channel, bool is_jcop, bool verbose) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;

    // JCOP 3 and 4
    uint8_t df28[] = {0xDF, 0x28};
    sAPDU_t get = {0x80, 0xCA, 0x00, 0xFE, sizeof(df28), df28};
    Iso7816ExchangeEx(channel, false, true, get, true, 0, resp, sizeof(resp), &resp_len, &sw);
    if (sw == 0) {
        return;
    }

    const uint8_t *fe = NULL, *id = NULL;
    size_t fe_len = 0, id_len = 0;
    bool jcop3 = (sw == ISO7816_OK) &&
                 gp_tlv_find(resp, resp_len, 0xFE, &fe, &fe_len) &&
                 gp_tlv_find(fe, fe_len, 0xDF28, &id, &id_len);

    // JCOP 2, the data comes with 6A82
    bool jcop2 = false;
    if (jcop3 == false) {
        uint8_t aid[] = {0xA0, 0x00, 0x00, 0x01, 0x67, 0x41, 0x30, 0x00, 0xFF};
        Iso7816Select(channel, false, true, aid, sizeof(aid), resp, sizeof(resp), &resp_len, &sw);
        jcop2 = (sw == ISO7816_FILE_NOT_FOUND) && (resp_len >= GP_JCOP2_ID_LEN) && (resp[15] == 3);
    }

    if (jcop2 == false && jcop3 == false && is_jcop == false) {
        return;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("JCOP") " ---------------------------------");
    if (jcop3) {
        gp_print_jcop3(id, id_len);
    } else if (jcop2) {
        gp_print_jcop2(resp, resp_len);
    } else {
        gp_print_unavailable("  Identify", sw);
    }

    if (verbose && (jcop2 || jcop3)) {
        PrintAndLogEx(INFO, "  Identify.............. %s", sprint_hex_inrow(resp, resp_len));
    }
}

// Extended Card Resources Information, see ETSI TS 102 226 8.2.1.7.2
static void gp_print_resources(const uint8_t *p, size_t len) {

    static const struct {
        tlv_tag_t tag;
        const char *label;
        const char *unit;
    } items[] = {
        {0x81, "  Installed apps........", ""},
        {0x82, "  Free NVM..............", " bytes"},
        {0x83, "  Free RAM..............", " bytes"},
    };

    size_t r_len = 0;
    const uint8_t *r = gp_unwrap(p, len, 0xFF21, &r_len);

    bool found = false;
    for (size_t i = 0; i < ARRAYLEN(items); i++) {
        const uint8_t *v = NULL;
        size_t vlen = 0;
        if (gp_tlv_find(r, r_len, items[i].tag, &v, &vlen) == false || vlen == 0 || vlen > 8) {
            continue;
        }
        if (found == false) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(INFO, "--- " _CYAN_("Card Resources") " -----------------------");
            found = true;
        }
        PrintAndLogEx(SUCCESS, "%s " _YELLOW_("%" PRIu64) "%s", items[i].label, bytes_to_num(v, vlen), items[i].unit);
    }
}

// prints the CPLC, it also tells if asking for JCOP makes sense
static void gp_info_cplc(const uint8_t *resp, size_t resp_len, bool verbose, bool *maybe_jcop, bool *is_jcop) {
    size_t vlen = 0;
    const uint8_t *v = gp_unwrap(resp, resp_len, 0x9F7F, &vlen);
    gp_print_cplc(v, vlen, verbose);
    if (vlen >= 6) {
        *maybe_jcop = gp_maybe_jcop(MemBeToUint2byte(v), MemBeToUint2byte(v + 4));
        *is_jcop = (MemBeToUint2byte(v + 4) == GP_OS_JCOP);
    }
}

// no security domain, but some cards still give the CPLC
static int gp_info_no_sd(Iso7816CommandChannel channel, uint16_t select_sw, bool verbose) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;

    if (select_sw == 0 || gp_get_data(channel, 0x9F7F, resp, sizeof(resp), &resp_len, &sw) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Security domain not found ( %04X )", select_sw);
        return PM3_ESOFT;
    }

    PrintAndLogEx(WARNING, "Security domain not found ( %04X ), data below is from the default applet", select_sw);
    PrintAndLogEx(NORMAL, "");

    bool maybe_jcop = false, is_jcop = false;
    gp_info_cplc(resp, resp_len, verbose, &maybe_jcop, &is_jcop);
    if (maybe_jcop) {
        gp_jcop_identify(channel, is_jcop, verbose);
    }
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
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
            res = gp_info_no_sd(channel, sw, verbose);
            DropFieldEx(channel);
            return res;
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

    bool maybe_jcop = true, is_jcop = false;
    PrintAndLogEx(NORMAL, "");
    if (gp_get_data(channel, 0x9F7F, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_info_cplc(resp, resp_len, verbose, &maybe_jcop, &is_jcop);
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

    // SIM cards have it, most other cards don't
    if (gp_get_data(channel, 0xFF21, resp, sizeof(resp), &resp_len, &sw) == PM3_SUCCESS) {
        gp_print_resources(resp, resp_len);
    }

    // last one, it can leave the security domain
    if (maybe_jcop) {
        gp_jcop_identify(channel, is_jcop, verbose);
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
#define GP_CHINA_FID_TRIP       0x1E
#define GP_CHINA_FILES          7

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

static const uint8_t gp_china_fids[GP_CHINA_FILES] = {0x04, 0x05, 0x0A, 0x15, 0x17, GP_CHINA_FID_LOG, GP_CHINA_FID_TRIP};

// binary EF by index into gp_china_fids, NULL for record EFs
static const transit_china_file_t *gp_china_file(const transit_china_card_t *card, uint8_t i) {
    const transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15, &card->file17};
    return (i < ARRAYLEN(files)) ? files[i] : NULL;
}

// record length by index into gp_china_fids, 0 for binary EFs
static uint8_t gp_china_rec_len(uint8_t i) {
    switch (gp_china_fids[i]) {
        case GP_CHINA_FID_LOG:
            return TRANSIT_CHINA_LOG_REC_LEN;
        case GP_CHINA_FID_TRIP:
            return TRANSIT_CHINA_TRIP_REC_LEN;
        default:
            return 0;
    }
}

static uint8_t gp_china_rec_count(const transit_china_card_t *card, uint8_t i) {
    return (gp_china_fids[i] == GP_CHINA_FID_TRIP) ? card->trip_count : card->log_count;
}

static const uint8_t *gp_china_rec(const transit_china_card_t *card, uint8_t i, uint8_t n) {
    return (gp_china_fids[i] == GP_CHINA_FID_TRIP) ? card->trip[n] : card->log[n];
}

// record n to fill, NULL past the end
static uint8_t *gp_china_rec_slot(transit_china_card_t *card, uint8_t i, uint8_t n) {
    if (gp_china_fids[i] == GP_CHINA_FID_TRIP) {
        return (n < TRANSIT_CHINA_TRIP_MAX) ? card->trip[n] : NULL;
    }
    return (n < TRANSIT_CHINA_LOG_MAX) ? card->log[n] : NULL;
}

static void gp_china_set_rec_count(transit_china_card_t *card, uint8_t i, uint8_t n) {
    if (gp_china_fids[i] == GP_CHINA_FID_TRIP) {
        card->trip_count = n;
    } else {
        card->log_count = n;
    }
}

static bool gp_china_has_file(const transit_china_card_t *card, uint8_t i) {
    const transit_china_file_t *f = gp_china_file(card, i);
    return (f == NULL) ? (gp_china_rec_count(card, i) > 0) : (f->len > 0);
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

// selected EF or SFI (0 = current EF), log and trips as records, others as binary
static bool gp_china_read_file(Iso7816CommandChannel channel, gp_china_dump_t *d, uint8_t i, uint8_t sfi, gp_china_src_t src) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    transit_china_card_t *card = &d->card;

    uint8_t reclen = gp_china_rec_len(i);
    if (reclen > 0) {
        uint8_t n = 0;
        uint8_t p2 = (uint8_t)((sfi << 3) | 0x04);
        uint8_t *slot;
        while ((slot = gp_china_rec_slot(card, i, n)) != NULL &&
                gp_china_apdu(channel, 0x00, 0xB2, n + 1, p2, NULL, 0, 0, resp, sizeof(resp), &resp_len)) {
            memset(slot, 0, reclen);
            memcpy(slot, resp, MIN(resp_len, (size_t)reclen));
            n++;
        }
        if (n == 0) {
            return false;
        }
        gp_china_set_rec_count(card, i, n);
    } else {
        uint8_t p1 = (sfi == 0) ? 0x00 : (uint8_t)(0x80 | sfi);
        if (gp_china_apdu(channel, 0x00, 0xB0, p1, 0x00, NULL, 0, 0, resp, sizeof(resp), &resp_len) == false || resp_len == 0) {
            return false;
        }
        transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15, &card->file17};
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
                PrintAndLogEx(INFO, "EF %02X.......... %u records%s%s%s", gp_china_fids[i], gp_china_rec_count(card, i),
                              src[0] ? " ( " : "", src, src[0] ? " )" : "");
                for (uint8_t n = 0; n < gp_china_rec_count(card, i); n++) {
                    PrintAndLogEx(INFO, "Record %2u...... %s", n + 1, sprint_hex_inrow(gp_china_rec(card, i, n), gp_china_rec_len(i)));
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
            for (uint8_t n = 0; n < gp_china_rec_count(card, i); n++) {
                json_array_append_new(recs, json_string(sprint_hex_inrow(gp_china_rec(card, i, n), gp_china_rec_len(i))));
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

    transit_china_file_t *files[] = {&card->file04, &card->file05, &card->file0a, &card->file15, &card->file17};
    for (uint8_t i = 0; i < GP_CHINA_FILES; i++) {
        snprintf(path, sizeof(path), "$.Files.EF%02X", gp_china_fids[i]);
        json_t *e = json_path_get(root, path);
        if (json_is_object(e) == false) {
            continue;
        }

        uint8_t reclen = gp_china_rec_len(i);
        if (reclen > 0) {
            json_t *recs = json_object_get(e, "Records");
            uint8_t cnt = 0;
            uint8_t *slot;
            for (size_t n = 0; n < json_array_size(recs) && (slot = gp_china_rec_slot(card, i, cnt)) != NULL; n++) {
                const char *hex = json_string_value(json_array_get(recs, n));
                if (hex != NULL && hex_to_bytes(hex, slot, reclen) > 0) {
                    cnt++;
                }
            }
            gp_china_set_rec_count(card, i, cnt);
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
                  "Also the free memory, if the card gives it.\n"
                  "On NXP chips also the JCOP identification.\n"
                  "Sends no INITIALIZE UPDATE / EXTERNAL AUTHENTICATE, so no retry counter is used.",
                  "hf gp info\n"
                  "hf gp info -w     -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool wired = arg_get_lit(ctx, 1);
    bool apdu_log = arg_get_lit(ctx, 2);
    bool verbose = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    // the card is reset, any open secure channel is gone
    gp_session_clear();

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = gp_info(wired ? CC_CONTACT : CC_CONTACTLESS, verbose);
    SetAPDULogging(restore_apdu_logging);
    return res;
}

static int CmdHFGPCrs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp crs",
                  "List contactless applets registered in the GlobalPlatform CRS\n"
                  "( Contactless Registry Service ). GET STATUS on the CRS needs no keys.",
                  "hf gp crs\n"
                  "hf gp crs --aid A000000809     -> only CCC digital key applets\n"
                  "hf gp crs -w                   -> use contact interface");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "aid", "<hex>", "AID or partial AID to search for ( def: all )"),
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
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

    // the card is reset, any open secure channel is gone
    gp_session_clear();

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = gp_crs_list(wired ? CC_CONTACT : CC_CONTACTLESS, aid, aid_len, verbose);
    SetAPDULogging(restore_apdu_logging);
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

    // the card is reset, any open secure channel is gone
    gp_session_clear();

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = gp_china_read(CC_CONTACTLESS, d);
    SetAPDULogging(restore_apdu_logging);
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

    // the card is reset, any open secure channel is gone
    gp_session_clear();

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    int res = gp_china_read(CC_CONTACTLESS, d);
    SetAPDULogging(restore_apdu_logging);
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

//-----------------------------------------------------------------------------
// Secure channel, SCP02 and SCP03 with AES-128 keys
//
// SCP02: GPC v2.3.1 Annex E, modified APDU, explicit initiation
// SCP03: GPC v2.3.1 Amendment D v1.2
//-----------------------------------------------------------------------------

#define GP_SL_C_MAC         0x01
#define GP_SL_C_DEC         0x02
#define GP_SL_R_MAC         0x10
#define GP_SL_R_ENC         0x20

#define GP_INS_INIT_UPDATE  0x50
#define GP_INS_EXT_AUTH     0x82

#define GP_KEY_LEN          16
#define GP_MAX_DATA         255
#define GP_GET_RESP_ROUNDS  32

typedef enum {
    GP_KDF_NONE = 0,
    GP_KDF_EMV,
    GP_KDF_VISA2,
    GP_KDF_VISA,
    GP_KDF_KDF3,
} gp_kdf_t;

#define GP_KDF_COUNT    (GP_KDF_KDF3 + 1)

static const char *gp_kdf_names[GP_KDF_COUNT] = {"none", "emv", "visa2", "visa", "kdf3"};

typedef struct {
    bool active;
    Iso7816CommandChannel channel;
    uint8_t scp;
    uint8_t i;
    uint8_t sl;
    uint8_t kvn;
    uint8_t mac_len;                // 8, SCP03 S16 uses 16
    bool first;                     // SCP02, no ICV encryption on the first command
    uint8_t s_enc[GP_KEY_LEN];
    uint8_t s_mac[GP_KEY_LEN];
    uint8_t s_rmac[GP_KEY_LEN];
    uint8_t s_dek[GP_KEY_LEN];
    uint8_t ssc[2];                 // SCP02 sequence counter
    uint8_t icv[16];                // SCP02 C-MAC ICV, SCP03 MAC chaining value
    uint8_t ricv[8];                // SCP02 R-MAC ICV
    uint8_t counter[16];            // SCP03 encryption counter
    uint8_t rcmd[5 + GP_MAX_DATA];  // SCP02 R-MAC input, the unprotected command
    size_t rcmd_len;
} gp_session_t;

static gp_session_t gp_sc;

// swapped by hf gp test
typedef int (*gp_exchange_fn)(Iso7816CommandChannel channel, bool activate_field, bool leave_field_on,
                              sAPDU_t apdu, bool include_le, uint16_t le, uint8_t *result,
                              size_t max_result_len, size_t *result_len, uint16_t *sw);
static gp_exchange_fn gp_exchange = Iso7816ExchangeEx;
static bool gp_offline = false;
static const uint8_t *gp_test_challenge = NULL;

static void gp_session_clear(void) {
    mbedtls_platform_zeroize(&gp_sc, sizeof(gp_sc));
}

static void gp_session_close(void) {
    Iso7816CommandChannel channel = gp_sc.channel;
    gp_session_clear();
    if (gp_offline == false) {
        DropFieldEx(channel);
    }
}

static bool gp_consttime_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

static bool gp_sw_ok(uint16_t sw) {
    return sw == ISO7816_OK || (sw >> 8) == 0x62 || (sw >> 8) == 0x63;
}

static int gp_host_challenge(uint8_t *out, size_t len) {
    if (gp_test_challenge) {
        memcpy(out, gp_test_challenge, len);
        return PM3_SUCCESS;
    }
    return pcrypto_rng_fill_oneshot(out, len, "hf gp host challenge");
}

// two-key 3DES-CBC, in and out may overlap
static void gp_des3_cbc(const uint8_t *key, const uint8_t *iv, const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t chain[8];
    memcpy(chain, iv, sizeof(chain));
    for (size_t i = 0; i < len; i += 8) {
        bin_xor(chain, in + i, 8);
        des3_encrypt(out + i, chain, key, 2);
        memcpy(chain, out + i, 8);
    }
    mbedtls_platform_zeroize(chain, sizeof(chain));
}

// SCP02 card / host cryptogram, full 3DES MAC with zero ICV
static void gp_des3_mac(const uint8_t *key, const uint8_t *in, size_t len, uint8_t *mac) {
    uint8_t buf[24];
    uint8_t iv[8] = {0};
    size_t blen = 0;
    AddISO9797M2Padding(buf, &blen, in, len, 8);
    gp_des3_cbc(key, iv, buf, blen, buf);
    memcpy(mac, buf + blen - 8, 8);
    mbedtls_platform_zeroize(buf, sizeof(buf));
}

// SCP02 session key, Annex E.4.1
static void gp_scp02_session_key(const uint8_t *key, uint16_t constant, const uint8_t ssc[2], uint8_t *out) {
    uint8_t d[16] = {constant >> 8, constant & 0xFF, ssc[0], ssc[1]};
    uint8_t iv[8] = {0};
    gp_des3_cbc(key, iv, d, sizeof(d), out);
}

// SCP03 data derivation, Amendment D 6.2.2. AES-128 only, one CMAC block
static int gp_scp03_kdf(const uint8_t *key, uint8_t constant, const uint8_t *ctx, size_t ctx_len, size_t out_len, uint8_t *out) {
    uint8_t in[16 + 32] = {0};
    uint8_t mac[16];
    if (ctx_len > 32 || out_len > sizeof(mac)) {
        return PM3_EINVARG;
    }
    in[11] = constant;
    in[13] = (uint8_t)((out_len * 8) >> 8);
    in[14] = (uint8_t)(out_len * 8);
    in[15] = 0x01;
    memcpy(in + 16, ctx, ctx_len);
    int res = aes_cmac(NULL, key, in, mac, 16 + ctx_len);
    if (res == 0) {
        memcpy(out, mac, out_len);
    }
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return (res == 0) ? PM3_SUCCESS : PM3_ESOFT;
}

// static key diversification, GlobalPlatformPro templates
static int gp_diversify(const uint8_t *master, const uint8_t *kdd, uint8_t key_type, gp_kdf_t kdf, uint8_t *out) {
    uint8_t d[16];
    switch (kdf) {
        case GP_KDF_NONE:
            memcpy(out, master, GP_KEY_LEN);
            return PM3_SUCCESS;
        case GP_KDF_EMV:
            memcpy(d, kdd + 4, 6);
            break;
        case GP_KDF_VISA2:
            memcpy(d, kdd, 2);
            memcpy(d + 2, kdd + 4, 4);
            break;
        case GP_KDF_VISA:
            memcpy(d, kdd, 4);
            memcpy(d + 4, kdd + 8, 2);
            break;
        case GP_KDF_KDF3: {
            // counter || 00 00 00 key type 00 || KDD
            uint8_t in[16] = {0x01, 0x00, 0x00, 0x00, key_type, 0x00};
            memcpy(in + 6, kdd, 10);
            return (aes_cmac(NULL, master, in, out, sizeof(in)) == 0) ? PM3_SUCCESS : PM3_ESOFT;
        }
        default:
            return PM3_EINVARG;
    }
    // 3DES: 6 KDD bytes || F0 type || 6 KDD bytes || 0F type
    d[6] = 0xF0;
    d[7] = key_type;
    memcpy(d + 8, d, 6);
    d[14] = 0x0F;
    d[15] = key_type;
    des3_encrypt(out, d, master, 2);
    des3_encrypt(out + 8, d + 8, master, 2);
    mbedtls_platform_zeroize(d, sizeof(d));
    return PM3_SUCCESS;
}

static bool gp_scp02_i_supported(uint8_t i) {
    // explicit initiation, modified APDU, no ICV over AID
    return (i & 0x8E) == 0x04;
}

static bool gp_scp03_i_valid(uint8_t i) {
    return (i & 0x8E) == 0 && (i & 0x60) != 0x40;
}

static bool gp_sl_supported(uint8_t scp, uint8_t i, uint8_t sl) {
    switch (sl) {
        case 0x00:
        case GP_SL_C_MAC:
        case GP_SL_C_MAC | GP_SL_C_DEC:
            return true;
        case GP_SL_C_MAC | GP_SL_R_MAC:
        case GP_SL_C_MAC | GP_SL_C_DEC | GP_SL_R_MAC:
            // SCP02 i b6, SCP03 i b6 with or without b7
            return (i & 0x20) != 0;
        case GP_SL_C_MAC | GP_SL_C_DEC | GP_SL_R_MAC | GP_SL_R_ENC:
            return scp == 3 && (i & 0x60) == 0x60;
        default:
            return false;
    }
}

// protect one command, the result goes to out / out_data
static int gp_wrap(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
                   sAPDU_t *out, uint8_t *out_data) {
    if ((cla & 0x40) || len > GP_MAX_DATA) {
        return PM3_EINVARG;
    }

    uint8_t cla_sm = cla | 0x04;
    uint8_t body[GP_MAX_DATA + 16];
    size_t body_len = len;
    uint8_t mac[16];
    int res = PM3_SUCCESS;

    if (gp_sc.scp == 3) {
        gp_sc.counter[15]++;
        for (int i = 15; i > 0 && gp_sc.counter[i] == 0; i--) {
            gp_sc.counter[i - 1]++;
        }

        if ((gp_sc.sl & GP_SL_C_DEC) && len) {
            uint8_t icv[16];
            AddISO9797M2Padding(body, &body_len, data, len, 16);
            aes_encode(NULL, gp_sc.s_enc, gp_sc.counter, icv, sizeof(icv));
            aes_encode(icv, gp_sc.s_enc, body, body, body_len);
            mbedtls_platform_zeroize(icv, sizeof(icv));
        } else if (len) {
            memcpy(body, data, len);
        }

        if (body_len + gp_sc.mac_len > GP_MAX_DATA) {
            res = PM3_EINVARG;
            goto out;
        }

        // chaining value || header || data
        uint8_t in[16 + 5 + GP_MAX_DATA];
        memcpy(in, gp_sc.icv, 16);
        in[16] = cla_sm;
        in[17] = ins;
        in[18] = p1;
        in[19] = p2;
        in[20] = (uint8_t)(body_len + gp_sc.mac_len);
        memcpy(in + 21, body, body_len);
        res = aes_cmac(NULL, gp_sc.s_mac, in, mac, 21 + body_len) ? PM3_ESOFT : PM3_SUCCESS;
        mbedtls_platform_zeroize(in, sizeof(in));
        if (res != PM3_SUCCESS) {
            goto out;
        }
        memcpy(gp_sc.icv, mac, 16);
    } else {
        if (len + 8 > GP_MAX_DATA) {
            return PM3_EINVARG;
        }

        // R-MAC covers the command as sent without secure messaging
        gp_sc.rcmd_len = 0;
        if (gp_sc.sl & GP_SL_R_MAC) {
            gp_sc.rcmd[0] = cla & 0xFB;
            gp_sc.rcmd[1] = ins;
            gp_sc.rcmd[2] = p1;
            gp_sc.rcmd[3] = p2;
            gp_sc.rcmd[4] = (uint8_t)len;
            memcpy(gp_sc.rcmd + 5, data, len);
            gp_sc.rcmd_len = 5 + len;
        }

        // C-MAC over the clear data
        uint8_t in[5 + GP_MAX_DATA];
        in[0] = cla_sm;
        in[1] = ins;
        in[2] = p1;
        in[3] = p2;
        in[4] = (uint8_t)(len + 8);
        memcpy(in + 5, data, len);

        uint8_t iv[8];
        if (gp_sc.first || (gp_sc.i & 0x10) == 0) {
            memcpy(iv, gp_sc.icv, sizeof(iv));
        } else {
            des_encrypt(iv, gp_sc.icv, gp_sc.s_mac);
        }
        res = des_retail_mac(gp_sc.s_mac, iv, in, 5 + len, mac);
        mbedtls_platform_zeroize(in, sizeof(in));
        if (res != PM3_SUCCESS) {
            goto out;
        }
        memcpy(gp_sc.icv, mac, 8);
        gp_sc.first = false;

        if ((gp_sc.sl & GP_SL_C_DEC) && len) {
            uint8_t zero[8] = {0};
            AddISO9797M2Padding(body, &body_len, data, len, 8);
            gp_des3_cbc(gp_sc.s_enc, zero, body, body_len, body);
        } else if (len) {
            memcpy(body, data, len);
        }

        if (body_len + 8 > GP_MAX_DATA) {
            res = PM3_EINVARG;
            goto out;
        }
    }

    size_t mac_len = (gp_sc.scp == 3) ? gp_sc.mac_len : 8;
    memcpy(out_data, body, body_len);
    memcpy(out_data + body_len, mac, mac_len);
    out->CLA = cla_sm;
    out->INS = ins;
    out->P1 = p1;
    out->P2 = p2;
    out->Lc = (uint8_t)(body_len + mac_len);
    out->data = out_data;

out:
    mbedtls_platform_zeroize(body, sizeof(body));
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return res;
}

// check and strip the R-MAC, decrypt an SCP03 R-ENC body
static int gp_unwrap_response(uint8_t *resp, size_t *resp_len, uint16_t sw) {
    uint8_t in[5 + GP_MAX_DATA + 1 + APDU_RES_LEN + 2];
    uint8_t mac[16];
    size_t n = 0;
    int res = PM3_SUCCESS;

    if (*resp_len > APDU_RES_LEN) {
        return PM3_EOVFLOW;
    }

    if (gp_sc.scp == 3) {
        // SCP03 protects success and warning responses only
        if (gp_sw_ok(sw) == false) {
            return PM3_SUCCESS;
        }

        if (gp_sc.sl & GP_SL_R_MAC) {
            if (*resp_len < gp_sc.mac_len) {
                return PM3_ESOFT;
            }
            size_t body = *resp_len - gp_sc.mac_len;
            memcpy(in, gp_sc.icv, 16);
            memcpy(in + 16, resp, body);
            in[16 + body] = sw >> 8;
            in[17 + body] = sw & 0xFF;
            res = aes_cmac(NULL, gp_sc.s_rmac, in, mac, 18 + body) ? PM3_ESOFT : PM3_SUCCESS;
            if (res == PM3_SUCCESS && gp_consttime_equal(mac, resp + body, gp_sc.mac_len) == false) {
                res = PM3_ESOFT;
            }
            *resp_len = body;
        }

        if (res == PM3_SUCCESS && (gp_sc.sl & GP_SL_R_ENC) && *resp_len) {
            uint8_t ctr[16], icv[16];
            memcpy(ctr, gp_sc.counter, sizeof(ctr));
            ctr[0] = 0x80;
            aes_encode(NULL, gp_sc.s_enc, ctr, icv, sizeof(icv));
            if (*resp_len % 16) {
                res = PM3_ESOFT;
            } else {
                aes_decode(icv, gp_sc.s_enc, resp, resp, *resp_len);
                // strict 80 00.. padding
                n = *resp_len;
                while (n && resp[n - 1] == 0x00) {
                    n--;
                }

                if (n == 0 || resp[n - 1] != 0x80) {
                    res = PM3_ESOFT;
                } else {
                    *resp_len = n - 1;
                }
            }
            mbedtls_platform_zeroize(icv, sizeof(icv));
        }
    } else if (gp_sc.sl & GP_SL_R_MAC) {
        // SCP02 R-MAC covers error responses too
        if (*resp_len < 8 || gp_sc.rcmd_len == 0) {
            return PM3_ESOFT;
        }
        size_t body = *resp_len - 8;
        memcpy(in, gp_sc.rcmd, gp_sc.rcmd_len);
        n = gp_sc.rcmd_len;
        in[n++] = (uint8_t)body;
        memcpy(in + n, resp, body);
        n += body;
        in[n++] = sw >> 8;
        in[n++] = sw & 0xFF;
        res = des_retail_mac(gp_sc.s_rmac, gp_sc.ricv, in, n, mac);
        if (res == PM3_SUCCESS && gp_consttime_equal(mac, resp + body, 8) == false) {
            res = PM3_ESOFT;
        }

        if (res == PM3_SUCCESS) {
            memcpy(gp_sc.ricv, mac, sizeof(gp_sc.ricv));
        }
        gp_sc.rcmd_len = 0;
        *resp_len = body;
    }

    mbedtls_platform_zeroize(in, sizeof(in));
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return res;
}

// send one command in the open session, response data verified and unprotected
static int gp_sc_exchange(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
                          bool include_le, uint8_t *resp, size_t resp_max, size_t *resp_len, uint16_t *sw) {
    *resp_len = 0;
    *sw = 0;
    if (gp_sc.active == false) {
        PrintAndLogEx(ERR, "No secure channel, run `" _YELLOW_("hf gp auth") "` first");
        return PM3_EINVARG;
    }

    uint8_t wrapped[GP_MAX_DATA];
    sAPDU_t apdu = {cla, ins, p1, p2, (uint8_t)len, (uint8_t *)data};
    if (gp_sc.sl != 0x00) {
        int res = gp_wrap(cla, ins, p1, p2, data, len, &apdu, wrapped);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Command does not fit a short protected APDU");
            gp_session_close();
            return res;
        }
    }

    int res = gp_exchange(gp_sc.channel, false, true, apdu, include_le, 0, resp, resp_max, resp_len, sw);
    mbedtls_platform_zeroize(wrapped, sizeof(wrapped));
    // with APDU logging on, a non-9000 SW also comes back as an error
    if (res != PM3_SUCCESS && *sw == 0) {
        PrintAndLogEx(FAILED, "Exchange failed, secure channel closed");
        gp_session_close();
        return PM3_ECARDEXCHANGE;
    }

    // GET RESPONSE is not protected, the R-MAC covers the whole response
    for (int round = 0; (*sw >> 8) == 0x61; round++) {
        size_t part = 0;
        sAPDU_t get = {cla & 0x03, 0xC0, 0x00, 0x00, 0, NULL};
        if (round == GP_GET_RESP_ROUNDS || *resp_len + 2 > resp_max) {
            gp_session_close();
            return PM3_EOVFLOW;
        }
        res = gp_exchange(gp_sc.channel, false, true, get, true, *sw & 0xFF, resp + *resp_len, resp_max - *resp_len, &part, sw);
        if (res != PM3_SUCCESS && *sw == 0) {
            PrintAndLogEx(FAILED, "Exchange failed, secure channel closed");
            gp_session_close();
            return PM3_ECARDEXCHANGE;
        }
        *resp_len += part;
    }

    if (gp_unwrap_response(resp, resp_len, *sw) != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Response verification " _RED_("failed") ", secure channel closed");
        gp_session_close();
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

// SCP number and i parameter from Card Recognition Data, tag 64
static bool gp_crd_scp(const uint8_t *resp, size_t resp_len, uint8_t *scp, uint8_t *i) {
    const uint8_t *crd = NULL, *v = NULL, *oid = NULL;
    size_t crd_len = 0, vlen = 0, oid_len = 0, v66_len = 0;
    const uint8_t *v66 = gp_unwrap(resp, resp_len, 0x66, &v66_len);
    if (gp_tlv_find(v66, v66_len, 0x73, &crd, &crd_len) == false ||
            gp_tlv_find(crd, crd_len, 0x64, &v, &vlen) == false ||
            gp_tlv_find(v, vlen, 0x06, &oid, &oid_len) == false) {
        return false;
    }

    uint32_t arcs[16] = {0};
    char str[96] = {0};
    int n = gp_oid_decode(oid, oid_len, arcs, ARRAYLEN(arcs), str, sizeof(str));
    // 1.2.840.114283.4.<scp>.<i>
    if (n < 7 || arcs[0] != 1 || arcs[1] != 2 || arcs[2] != 840 || arcs[3] != 114283 || arcs[4] != 4 ||
            arcs[5] > 0xFF || arcs[6] > 0xFF) {
        return false;
    }
    *scp = (uint8_t)arcs[5];
    *i = (uint8_t)arcs[6];
    return true;
}

typedef struct {
    const uint8_t *aid;
    size_t aid_len;
    const uint8_t *key;     // ENC, MAC, DEK, 16 bytes each
    uint8_t kvn;
    uint8_t sl;
    int i;                  // -1 = from the card
    int kdf;                // -1 = try all
    bool s16;
    bool verbose;
} gp_auth_param_t;

// INITIALIZE UPDATE + EXTERNAL AUTHENTICATE, the card cryptogram is checked first
static int gp_open_session(Iso7816CommandChannel channel, const gp_auth_param_t *p) {
    uint8_t resp[APDU_RES_LEN] = {0};
    size_t resp_len = 0;
    uint16_t sw = 0;
    int ret = PM3_ESOFT;

    gp_session_clear();
    gp_sc.channel = channel;

    sAPDU_t select = {0x00, 0xA4, 0x04, 0x00, (uint8_t)p->aid_len, (uint8_t *)p->aid};
    int res = gp_exchange(channel, true, true, select, true, 0, resp, sizeof(resp), &resp_len, &sw);
    if (res != PM3_SUCCESS && sw == 0) {
        PrintAndLogEx(FAILED, "No card found or exchange failed");
        gp_session_close();
        return PM3_ECARDEXCHANGE;
    }

    if (sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "Security domain not found ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
        gp_session_close();
        return PM3_ESOFT;
    }

    // SCP02 does not echo i, take it from Card Recognition Data
    uint8_t crd_scp = 0, crd_i = 0;
    bool have_crd = false;
    if (p->i < 0) {
        sAPDU_t get = {0x80, 0xCA, 0x00, 0x66, 0, NULL};
        res = gp_exchange(channel, false, true, get, true, 0, resp, sizeof(resp), &resp_len, &sw);
        if (res != PM3_SUCCESS && sw == 0) {
            PrintAndLogEx(FAILED, "Exchange failed");
            gp_session_close();
            return PM3_ECARDEXCHANGE;
        }
        have_crd = (sw == ISO7816_OK) && gp_crd_scp(resp, resp_len, &crd_scp, &crd_i);
    }

    uint8_t host_chal[16] = {0};
    size_t chal_len = p->s16 ? 16 : 8;
    if (gp_host_challenge(host_chal, chal_len) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to generate the host challenge");
        gp_session_close();
        return PM3_ESOFT;
    }

    sAPDU_t iu = {0x80, GP_INS_INIT_UPDATE, p->kvn, 0x00, (uint8_t)chal_len, host_chal};
    res = gp_exchange(channel, false, true, iu, true, 0, resp, sizeof(resp), &resp_len, &sw);
    if ((res != PM3_SUCCESS && sw == 0) || sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "INITIALIZE UPDATE failed ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
        gp_session_close();
        return (sw == 0) ? PM3_ECARDEXCHANGE : PM3_ESOFT;
    }

    // KDD (10) || KVN || SCP || ...
    if (resp_len < 12) {
        PrintAndLogEx(FAILED, "INITIALIZE UPDATE response too short ( %zu bytes )", resp_len);
        gp_session_close();
        return PM3_ESOFT;
    }
    const uint8_t *kdd = resp;
    uint8_t scp = resp[11];
    uint8_t i = 0;
    size_t cg_len = 8;
    const uint8_t *card_chal = NULL, *card_cg = NULL;

    if (scp == 0x02) {
        i = (p->i >= 0) ? (uint8_t)p->i : (have_crd && crd_scp == 2) ? crd_i : 0x55;
        // R-MAC needs no other change on the host side
        if (p->i < 0 && (p->sl & GP_SL_R_MAC)) {
            i |= 0x20;
        }

        if (gp_scp02_i_supported(i) == false) {
            PrintAndLogEx(FAILED, "SCP02 i=%02X not supported, only explicit modified-APDU options", i);
            gp_session_close();
            return PM3_ENOTIMPL;
        }

        if (p->s16 || resp_len != 28) {
            PrintAndLogEx(FAILED, "Unexpected SCP02 INITIALIZE UPDATE response ( %zu bytes )", resp_len);
            gp_session_close();
            return PM3_ESOFT;
        }
        // sequence counter || card challenge (6)
        card_chal = resp + 12;
        card_cg = resp + 20;
    } else if (scp == 0x03) {
        if (resp_len < 13 || gp_scp03_i_valid(resp[12]) == false) {
            PrintAndLogEx(FAILED, "Invalid SCP03 INITIALIZE UPDATE response");
            gp_session_close();
            return PM3_ESOFT;
        }
        i = resp[12];
        cg_len = (i & 0x01) ? 16 : 8;
        // pseudo-random card challenge adds a 3 byte sequence counter
        size_t expect = 13 + 2 * cg_len + ((i & 0x10) ? 3 : 0);
        if (cg_len != chal_len || resp_len != expect) {
            PrintAndLogEx(FAILED, "SCP03 i=%02X needs %s, response is %zu bytes", i, (cg_len == 16) ? "--s16" : "S8", resp_len);
            gp_session_close();
            return PM3_ESOFT;
        }
        card_chal = resp + 13;
        card_cg = card_chal + cg_len;
    } else {
        PrintAndLogEx(FAILED, "SCP%02X not supported", scp);
        gp_session_close();
        return PM3_ENOTIMPL;
    }

    if (gp_sl_supported(scp, i, p->sl) == false) {
        PrintAndLogEx(FAILED, "Security level %02X not supported by SCP%02X i=%02X", p->sl, scp, i);
        gp_session_close();
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "KDD................... %s", sprint_hex_inrow(kdd, 10));
    PrintAndLogEx(INFO, "Key version........... %02X", resp[10]);
    PrintAndLogEx(INFO, "Protocol.............. " _YELLOW_("SCP%02X") " i=%02X", scp, i);
    if (p->verbose) {
        PrintAndLogEx(INFO, "Host challenge........ %s", sprint_hex_inrow(host_chal, chal_len));
        PrintAndLogEx(INFO, "Card challenge........ %s", sprint_hex_inrow(card_chal, cg_len));
        PrintAndLogEx(INFO, "Card cryptogram....... %s", sprint_hex_inrow(card_cg, cg_len));
    }

    // context for SCP03, host || card challenge
    uint8_t ctx[32];
    memcpy(ctx, host_chal, cg_len);
    memcpy(ctx + cg_len, card_chal, cg_len);

    uint8_t keys[3][GP_KEY_LEN];
    uint8_t expect[16] = {0};
    int kdf_from = (p->kdf >= 0) ? p->kdf : 0;
    int kdf_to = (p->kdf >= 0) ? p->kdf : GP_KDF_COUNT - 1;
    int kdf = -1;
    for (int k = kdf_from; k <= kdf_to && kdf < 0; k++) {
        // KDF3 is AES only, the others 3DES only
        if (k != GP_KDF_NONE && (scp == 0x03) != (k == GP_KDF_KDF3)) {
            continue;
        }
        bool fail = false;
        for (int t = 0; t < 3; t++) {
            fail |= gp_diversify(p->key + t * GP_KEY_LEN, kdd, t + 1, k, keys[t]) != PM3_SUCCESS;
        }

        if (fail) {
            continue;
        }

        if (scp == 0x02) {
            uint8_t in[16];
            gp_scp02_session_key(keys[0], 0x0182, resp + 12, gp_sc.s_enc);
            memcpy(in, host_chal, 8);
            memcpy(in + 8, card_chal, 8);
            gp_des3_mac(gp_sc.s_enc, in, sizeof(in), expect);
        } else {
            if (gp_scp03_kdf(keys[1], 0x06, ctx, 2 * cg_len, GP_KEY_LEN, gp_sc.s_mac) != PM3_SUCCESS ||
                    gp_scp03_kdf(gp_sc.s_mac, 0x00, ctx, 2 * cg_len, cg_len, expect) != PM3_SUCCESS) {
                continue;
            }
        }

        if (gp_consttime_equal(expect, card_cg, cg_len)) {
            kdf = k;
        }
    }

    if (kdf < 0) {
        PrintAndLogEx(FAILED, "Card cryptogram " _RED_("does not match") ", wrong key or diversification");
        PrintAndLogEx(HINT, "Hint: EXTERNAL AUTHENTICATE was not sent");
        gp_session_close();
        goto out;
    }
    PrintAndLogEx(SUCCESS, "Card cryptogram....... " _GREEN_("ok") " ( diversification %s )", gp_kdf_names[kdf]);

    uint8_t host_cg[16];
    if (scp == 0x02) {
        uint8_t in[16];
        memcpy(gp_sc.ssc, resp + 12, 2);
        gp_scp02_session_key(keys[0], 0x0182, gp_sc.ssc, gp_sc.s_enc);
        gp_scp02_session_key(keys[1], 0x0101, gp_sc.ssc, gp_sc.s_mac);
        gp_scp02_session_key(keys[1], 0x0102, gp_sc.ssc, gp_sc.s_rmac);
        gp_scp02_session_key(keys[2], 0x0181, gp_sc.ssc, gp_sc.s_dek);
        memcpy(in, card_chal, 8);
        memcpy(in + 8, host_chal, 8);
        gp_des3_mac(gp_sc.s_enc, in, sizeof(in), host_cg);
        gp_sc.first = true;
    } else {
        gp_scp03_kdf(keys[0], 0x04, ctx, 2 * cg_len, GP_KEY_LEN, gp_sc.s_enc);
        gp_scp03_kdf(keys[1], 0x07, ctx, 2 * cg_len, GP_KEY_LEN, gp_sc.s_rmac);
        memcpy(gp_sc.s_dek, keys[2], GP_KEY_LEN);
        gp_scp03_kdf(gp_sc.s_mac, 0x01, ctx, 2 * cg_len, cg_len, host_cg);
    }

    gp_sc.scp = scp;
    gp_sc.i = i;
    gp_sc.kvn = resp[10];
    gp_sc.mac_len = (uint8_t)cg_len;
    gp_sc.sl = GP_SL_C_MAC;     // EXTERNAL AUTHENTICATE is C-MAC only

    uint8_t ea_data[GP_MAX_DATA];
    sAPDU_t ea = {0};
    res = gp_wrap(0x80, GP_INS_EXT_AUTH, p->sl, 0x00, host_cg, cg_len, &ea, ea_data);
    mbedtls_platform_zeroize(host_cg, sizeof(host_cg));
    if (res != PM3_SUCCESS) {
        gp_session_close();
        ret = res;
        goto out;
    }

    if (scp == 0x02) {
        memcpy(gp_sc.ricv, gp_sc.icv, sizeof(gp_sc.ricv));
    } else {
        // the first protected command uses counter 1
        memset(gp_sc.counter, 0, sizeof(gp_sc.counter));
    }

    res = gp_exchange(channel, false, true, ea, false, 0, resp, sizeof(resp), &resp_len, &sw);
    mbedtls_platform_zeroize(ea_data, sizeof(ea_data));
    if ((res != PM3_SUCCESS && sw == 0) || sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "EXTERNAL AUTHENTICATE failed ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
        gp_session_close();
        ret = (sw == 0) ? PM3_ECARDEXCHANGE : PM3_ESOFT;
        goto out;
    }

    gp_sc.sl = p->sl;
    gp_sc.active = true;
    PrintAndLogEx(SUCCESS, "Secure channel........ " _GREEN_("open") " ( SCP%02X i=%02X, security level %02X%s )",
                  scp, i, p->sl, (scp == 0x03 && cg_len == 16) ? ", S16" : "");
    ret = PM3_SUCCESS;

out:
    mbedtls_platform_zeroize(keys, sizeof(keys));
    mbedtls_platform_zeroize(ctx, sizeof(ctx));
    mbedtls_platform_zeroize(expect, sizeof(expect));
    mbedtls_platform_zeroize(host_chal, sizeof(host_chal));
    return ret;
}

static int CmdHFGPAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp auth",
                  "Open a GlobalPlatform secure channel, SCP02 or SCP03 with AES-128 keys.\n"
                  "The card cryptogram is checked before EXTERNAL AUTHENTICATE is sent, so a wrong key\n"
                  "or diversification stops there. Some cards count INITIALIZE UPDATE too.\n"
                  "Security level: 00 none, 01 C-MAC, 03 C-DEC C-MAC, 11 / 13 with R-MAC, 33 R-ENC ( SCP03 )",
                  "hf gp auth                                     -> GP test key 404142..4F\n"
                  "hf gp auth -k 404142434445464748494A4B4C4D4E4F --sl 13\n"
                  "hf gp auth --enc <hex> --mac <hex> --dek <hex> --kdf emv\n"
                  "hf gp auth --s16 --sl 33                       -> SCP03 S16 with R-ENC");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "aid", "<hex>", "Security domain AID ( def: A000000151000000 )"),
        arg_str0("k", "key", "<hex>", "Key for ENC, MAC and DEK, 16 bytes"),
        arg_str0(NULL, "enc", "<hex>", "ENC key, 16 bytes"),
        arg_str0(NULL, "mac", "<hex>", "MAC key, 16 bytes"),
        arg_str0(NULL, "dek", "<hex>", "DEK key, 16 bytes"),
        arg_int0(NULL, "kvn", "<dec>", "Key version number ( def: 0, any )"),
        arg_str0(NULL, "sl", "<hex>", "Security level ( def: 03 )"),
        arg_str0("i", NULL, "<hex>", "SCP02 i parameter ( def: from Card Recognition Data, else 55 )"),
        arg_str0(NULL, "kdf", "<str>", "Key diversification: none, emv, visa2, visa, kdf3 ( def: try all )"),
        arg_lit0(NULL, "s16", "SCP03 with 16 byte challenges and MACs"),
        arg_lit0("w", "wired", "Send data via contact ( iso7816 ) interface. ( def: Contactless )"),
        arg_lit0("a", "apdu", "Show APDU requests and responses"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    uint8_t aid[16] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 1, aid, &aid_len);

    uint8_t keys[4][GP_KEY_LEN] = {{0}};
    int key_len[4] = {0};
    for (int k = 0; k < 4; k++) {
        CLIGetHexWithReturn(ctx, 2 + k, keys[k], &key_len[k]);
    }
    int kvn = arg_get_int_def(ctx, 6, 0);

    uint8_t sl[1] = {GP_SL_C_MAC | GP_SL_C_DEC};
    int sl_len = 0;
    CLIGetHexWithReturn(ctx, 7, sl, &sl_len);
    uint8_t ip[1] = {0};
    int ip_len = 0;
    CLIGetHexWithReturn(ctx, 8, ip, &ip_len);

    char kdf_str[8] = {0};
    int kdf_str_len = sizeof(kdf_str) - 1;
    CLIGetStrWithReturn(ctx, 9, (uint8_t *)kdf_str, &kdf_str_len);
    bool s16 = arg_get_lit(ctx, 10);
    bool wired = arg_get_lit(ctx, 11);
    bool apdu_log = arg_get_lit(ctx, 12);
    bool verbose = arg_get_lit(ctx, 13);
    CLIParserFree(ctx);

    int ret = PM3_EINVARG;
    gp_auth_param_t p = {
        .aid = aid_len ? aid : gp_isd_aid,
        .aid_len = aid_len ? (size_t)aid_len : sizeof(gp_isd_aid),
        .key = keys[1],
        .kvn = (uint8_t)kvn,
        .sl = sl[0],
        .i = ip_len ? ip[0] : -1,
        .kdf = -1,
        .s16 = s16,
        .verbose = verbose,
    };

    if (aid_len && aid_len < 5) {
        PrintAndLogEx(ERR, "AID must be 5 to 16 bytes");
        goto out;
    }

    if (kvn < 0 || kvn > 0x7F) {
        PrintAndLogEx(ERR, "Key version number must be 0 to 127");
        goto out;
    }

    // keys[1..3] = ENC, MAC, DEK, the GP test key when none given
    if (key_len[0] == 0 && key_len[1] == 0 && key_len[2] == 0 && key_len[3] == 0) {
        for (int i = 0; i < GP_KEY_LEN; i++) {
            keys[0][i] = 0x40 + i;
        }
        key_len[0] = GP_KEY_LEN;
    }

    if (key_len[0]) {
        if (key_len[0] != GP_KEY_LEN || key_len[1] || key_len[2] || key_len[3]) {
            PrintAndLogEx(ERR, "Use a 16 byte --key, or --enc, --mac and --dek");
            goto out;
        }
        for (int k = 1; k < 4; k++) {
            memcpy(keys[k], keys[0], GP_KEY_LEN);
        }
    } else if (key_len[1] != GP_KEY_LEN || key_len[2] != GP_KEY_LEN || key_len[3] != GP_KEY_LEN) {
        PrintAndLogEx(ERR, "--enc, --mac and --dek must all be 16 bytes");
        goto out;
    }

    if (kdf_str_len) {
        for (int k = 0; k < GP_KDF_COUNT; k++) {
            if (strcmp(kdf_str, gp_kdf_names[k]) == 0) {
                p.kdf = k;
            }
        }

        if (p.kdf < 0) {
            PrintAndLogEx(ERR, "Unknown diversification `%s`", kdf_str);
            goto out;
        }
    }

    bool restore_apdu_logging = GetAPDULogging();
    SetAPDULogging(apdu_log);
    ret = gp_open_session(wired ? CC_CONTACT : CC_CONTACTLESS, &p);
    SetAPDULogging(restore_apdu_logging);

out:
    mbedtls_platform_zeroize(keys, sizeof(keys));
    return ret;
}

static int CmdHFGPSession(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp session",
                  "Show the client side secure channel state, or close it.\n"
                  "Running another hf gp command ends the session.",
                  "hf gp session\n"
                  "hf gp session -c     -> close and switch the field off");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("c", "close", "Close the session"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool close_session = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    if (gp_sc.active == false) {
        PrintAndLogEx(INFO, "Secure channel........ " _YELLOW_("closed"));
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Secure channel........ " _GREEN_("open"));
    PrintAndLogEx(INFO, "Interface............. %s", (gp_sc.channel == CC_CONTACT) ? "contact" : "contactless");
    PrintAndLogEx(INFO, "Protocol.............. SCP%02X i=%02X%s", gp_sc.scp, gp_sc.i,
                  (gp_sc.scp == 0x03 && gp_sc.mac_len == 16) ? " S16" : "");
    PrintAndLogEx(INFO, "Key version........... %02X", gp_sc.kvn);
    PrintAndLogEx(INFO, "Security level........ %02X", gp_sc.sl);
    if (gp_sc.scp == 0x02) {
        PrintAndLogEx(INFO, "Sequence counter...... %02X%02X", gp_sc.ssc[0], gp_sc.ssc[1]);
    }

    if (close_session) {
        gp_session_close();
        PrintAndLogEx(SUCCESS, "Secure channel closed");
    }
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// Offline tests, a scripted card replays the expected APDUs
//-----------------------------------------------------------------------------

typedef struct {
    const char *cmd;
    const char *resp;   // data || SW
} gp_test_step_t;

static struct {
    const gp_test_step_t *steps;
    size_t count;
    size_t pos;
    bool ok;
} gp_test_card;

static int gp_test_exchange(Iso7816CommandChannel channel, bool activate_field, bool leave_field_on,
                            sAPDU_t apdu, bool include_le, uint16_t le, uint8_t *result,
                            size_t max_result_len, size_t *result_len, uint16_t *sw) {
    (void)channel;
    (void)activate_field;
    (void)leave_field_on;
    *result_len = 0;
    *sw = 0;

    uint8_t got[APDU_RES_LEN], want[APDU_RES_LEN];
    int got_len = 0;
    if (gp_test_card.pos >= gp_test_card.count ||
            APDUEncodeS(&apdu, false, include_le ? (le ? le : 0x100) : 0, got, &got_len)) {
        gp_test_card.ok = false;
        return PM3_ECARDEXCHANGE;
    }

    const gp_test_step_t *s = &gp_test_card.steps[gp_test_card.pos++];
    int want_len = hex_to_bytes(s->cmd, want, sizeof(want));
    if (want_len != got_len || memcmp(want, got, got_len) != 0) {
        PrintAndLogEx(DEBUG, "expected %s", s->cmd);
        PrintAndLogEx(DEBUG, "got      %s", sprint_hex_inrow(got, got_len));
        gp_test_card.ok = false;
        return PM3_ECARDEXCHANGE;
    }

    int rlen = hex_to_bytes(s->resp, result, max_result_len);
    if (rlen < 2) {
        gp_test_card.ok = false;
        return PM3_ECARDEXCHANGE;
    }
    *result_len = rlen - 2;
    *sw = (result[rlen - 2] << 8) | result[rlen - 1];
    return PM3_SUCCESS;
}

#define GP_T_SELECT     "00A4040008A00000015100000000"
#define GP_T_CRD        "80CA006600"

// one session from SELECT to a protected GET STATUS, false on any difference
static bool gp_test_session(const char *name, const gp_test_step_t *steps, size_t count, const uint8_t *host,
                            uint8_t sl, bool s16, const char *plain, int expect_res) {
    uint8_t key[GP_KEY_LEN * 3];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = 0x40 + (i % GP_KEY_LEN);
    }
    gp_auth_param_t p = {
        .aid = gp_isd_aid, .aid_len = sizeof(gp_isd_aid), .key = key,
        .sl = sl, .i = -1, .kdf = -1, .s16 = s16,
    };

    gp_test_card.steps = steps;
    gp_test_card.count = count;
    gp_test_card.pos = 0;
    gp_test_card.ok = true;
    gp_test_challenge = host;

    bool passed = gp_open_session(CC_CONTACTLESS, &p) == PM3_SUCCESS && gp_sc.active;
    if (passed) {
        uint8_t data[] = {0x4F, 0x00};
        uint8_t resp[APDU_RES_LEN] = {0}, want[APDU_RES_LEN] = {0};
        size_t resp_len = 0;
        uint16_t sw = 0;
        int res = gp_sc_exchange(0x80, 0xF2, 0x40, 0x02, data, sizeof(data), true, resp, sizeof(resp), &resp_len, &sw);
        passed = (res == expect_res);
        if (expect_res == PM3_SUCCESS) {
            int want_len = hex_to_bytes(plain, want, sizeof(want));
            passed &= gp_sc.active && sw == ISO7816_OK && (int)resp_len == want_len && memcmp(resp, want, resp_len) == 0;
        } else {
            passed &= (gp_sc.active == false);
        }
    }
    passed &= gp_test_card.ok && gp_test_card.pos == count;

    gp_test_challenge = NULL;
    gp_session_clear();
    PrintAndLogEx(passed ? SUCCESS : FAILED, "%-36s ( %s )", name, passed ? _GREEN_("ok") : _RED_("fail"));
    return passed;
}

static int CmdHFGPTest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf gp test",
                  "Offline tests of the secure channel against independently computed vectors.\n"
                  "No card is needed, nothing is sent.",
                  "hf gp test");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    static const uint8_t host8[] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7};
    static const uint8_t host16[] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                     0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
                                    };

    static const gp_test_step_t scp02_sl03[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000008A0A1A2A3A4A5A6A700", "000102030405060708092002002A1122334455666035A22C63934E2E9000"},
        {"8482030010CF548BE66072863AB7C5FCEAB7B83EB8", "9000"},
        {"84F2400210C982CB827289DD96E808660C2C682FAA00", "E3054F03A000009000"},
    };
    static const gp_test_step_t scp02_sl13[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000008A0A1A2A3A4A5A6A700", "000102030405060708092002002A1122334455666035A22C63934E2E9000"},
        {"8482130010CF548BE66072863A6C8D967E9628AF84", "9000"},
        {"84F2400210C982CB827289DD96315F9A61AA95C4CE00", "E3054F03A00000EC37B3F44D4165159000"},
    };
    static const gp_test_step_t scp02_bad_rmac[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000008A0A1A2A3A4A5A6A700", "000102030405060708092002002A1122334455666035A22C63934E2E9000"},
        {"8482130010CF548BE66072863A6C8D967E9628AF84", "9000"},
        {"84F2400210C982CB827289DD96315F9A61AA95C4CE00", "E3054F03A00000EC37B3F44D4165149000"},
    };
    // card cryptogram changed: no EXTERNAL AUTHENTICATE may follow
    static const gp_test_step_t scp02_bad_card[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000008A0A1A2A3A4A5A6A700", "000102030405060708092002002A1122334455666035A22C63934E2F9000"},
    };
    static const gp_test_step_t scp03_s8[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000008A0A1A2A3A4A5A6A700", "00010203040506070809300360C0C1C2C3C4C5C6C7BBEC6D0BCAA97C5E9000"},
        {"848233001040E9E72167DCD8677194A84C7183DB18", "9000"},
        {"84F240021897EE06D39796F86A5AA18AC87FB54CB397E56A1779314C0D00", "CBAF319B87B4780597667A2FDFFDC1E586CC02D4DD99C9949000"},
    };
    static const gp_test_step_t scp03_s16[] = {
        {GP_T_SELECT, "9000"},
        {GP_T_CRD, "6A88"},
        {"8050000010A0A1A2A3A4A5A6A7A8A9AAABACADAEAF00", "00010203040506070809300361C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF650F4664C6A7D37807C7D1E7063344779000"},
        {"8482130020698D468AF05FE426F8770CB395B20BAF06D52B25E5A2F2FE8A17E7FD49316898", "9000"},
        {"84F2400220EED197912A9E55B57A9DAE0F65A685626C744E46A48797A5B502E256B4DEA4C500", "E3054F03A0000009E8B73A1D0F3DF7D927DBEA23D9255C9000"},
    };

    gp_exchange_fn saved = gp_exchange;
    gp_exchange = gp_test_exchange;
    gp_offline = true;
    gp_session_clear();

    bool passed = true;
    passed &= gp_test_session("SCP02 C-DEC C-MAC", scp02_sl03, ARRAYLEN(scp02_sl03), host8, 0x03, false, "E3054F03A00000", PM3_SUCCESS);
    passed &= gp_test_session("SCP02 C-DEC C-MAC R-MAC", scp02_sl13, ARRAYLEN(scp02_sl13), host8, 0x13, false, "E3054F03A00000", PM3_SUCCESS);
    passed &= gp_test_session("SCP02 R-MAC mismatch closes session", scp02_bad_rmac, ARRAYLEN(scp02_bad_rmac), host8, 0x13, false, NULL, PM3_ESOFT);
    passed &= gp_test_session("SCP03 S8 C-DEC C-MAC R-ENC R-MAC", scp03_s8, ARRAYLEN(scp03_s8), host8, 0x33, false, "E3054F03A00000", PM3_SUCCESS);
    passed &= gp_test_session("SCP03 S16 C-DEC C-MAC R-MAC", scp03_s16, ARRAYLEN(scp03_s16), host16, 0x13, true, "E3054F03A00000", PM3_SUCCESS);

    // wrong cryptogram must stop before EXTERNAL AUTHENTICATE
    {
        uint8_t key[GP_KEY_LEN * 3];
        for (size_t i = 0; i < sizeof(key); i++) {
            key[i] = 0x40 + (i % GP_KEY_LEN);
        }
        gp_auth_param_t p = {
            .aid = gp_isd_aid, .aid_len = sizeof(gp_isd_aid), .key = key,
            .sl = 0x03, .i = -1, .kdf = -1,
        };
        gp_test_card.steps = scp02_bad_card;
        gp_test_card.count = ARRAYLEN(scp02_bad_card);
        gp_test_card.pos = 0;
        gp_test_card.ok = true;
        gp_test_challenge = host8;
        bool ok = gp_open_session(CC_CONTACTLESS, &p) != PM3_SUCCESS && gp_sc.active == false &&
                  gp_test_card.ok && gp_test_card.pos == ARRAYLEN(scp02_bad_card);
        gp_test_challenge = NULL;
        PrintAndLogEx(ok ? SUCCESS : FAILED, "%-36s ( %s )", "Wrong card cryptogram stops", ok ? _GREEN_("ok") : _RED_("fail"));
        passed &= ok;
    }

    gp_exchange = saved;
    gp_offline = false;
    gp_session_clear();

    // static key diversification
    {
        uint8_t key[GP_KEY_LEN], kdd[10], out[GP_KEY_LEN], want[GP_KEY_LEN];
        for (int i = 0; i < GP_KEY_LEN; i++) {
            key[i] = 0x40 + i;
        }
        for (int i = 0; i < 10; i++) {
            kdd[i] = i;
        }
        bool ok = gp_diversify(key, kdd, 1, GP_KDF_EMV, out) == PM3_SUCCESS &&
                  hex_to_bytes("0EF59FCBF8019B62E62AF6EA20B8BF25", want, sizeof(want)) == GP_KEY_LEN &&
                  memcmp(out, want, GP_KEY_LEN) == 0;
        ok &= gp_diversify(key, kdd, 1, GP_KDF_KDF3, out) == PM3_SUCCESS &&
              hex_to_bytes("808BC985A1069AD2A9AC94E0FE7B8843", want, sizeof(want)) == GP_KEY_LEN &&
              memcmp(out, want, GP_KEY_LEN) == 0;
        PrintAndLogEx(ok ? SUCCESS : FAILED, "%-36s ( %s )", "EMV and KDF3 diversification", ok ? _GREEN_("ok") : _RED_("fail"));
        passed &= ok;
    }

    // SCP and i from Card Recognition Data (JCOP3)
    {
        uint8_t crd[96];
        uint8_t scp = 0, i = 0;
        int len = hex_to_bytes("664D734B06072A864886FC6B01600B06092A864886FC6B020203630906072A864886FC6B03"
                               "640B06092A864886FC6B040255650D060B2A864886FC6B0507020000660C060A2B060104012A026E0103",
                               crd, sizeof(crd));
        bool ok = len > 0 && gp_crd_scp(crd, len, &scp, &i) && scp == 2 && i == 0x55;
        PrintAndLogEx(ok ? SUCCESS : FAILED, "%-36s ( %s )", "Card Recognition Data SCP", ok ? _GREEN_("ok") : _RED_("fail"));
        passed &= ok;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(passed ? SUCCESS : FAILED, "Tests ( %s )", passed ? _GREEN_("ok") : _RED_("fail"));
    return passed ? PM3_SUCCESS : PM3_ESOFT;
}

static command_t CommandTable[] = {
    {"-----------", CmdHelp,     AlwaysAvailable, "----------------------- " _CYAN_("General") " -----------------------"},
    {"help",        CmdHelp,     AlwaysAvailable, "This help"},
    {"-----------", CmdHelp,     IfPm3Iso14443,   "--------------------- " _CYAN_("Operations") " ----------------------"},
    {"aids",        CmdHFGPAids, IfPm3Iso14443,   "Find applet AIDs via partial SELECT walk"},
    {"info",        CmdHFGPInfo, IfPm3Iso14443,   "Read card info without authentication"},
    {"crs",         CmdHFGPCrs,  IfPm3Iso14443,   "List contactless applets via the CRS registry"},
    {"transit",     CmdHFGPTransit, AlwaysAvailable, "{ China transit CPU cards... }"},
    {"-----------", CmdHelp,     IfPm3Iso14443,   "------------------- " _CYAN_("Secure channel") " -------------------"},
    {"auth",        CmdHFGPAuth, IfPm3Iso14443,   "Open an SCP02 / SCP03 secure channel"},
    {"session",     CmdHFGPSession, AlwaysAvailable, "Show or close the secure channel"},
    {"test",        CmdHFGPTest, AlwaysAvailable, "Offline secure channel tests"},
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
