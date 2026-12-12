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
// EMV core functions
//-----------------------------------------------------------------------------

#include "emvcore.h"
#include <string.h>
#include "commonutil.h"     // ARRAYLEN
#include "comms.h"          // DropField
#include "cmdparser.h"
#include "cmdsmartcard.h"   // ExchangeAPDUSC
#include "ui.h"
#include "cmdhf14a.h"
#include "cmdhf14b.h"
#include "dol.h"
#include "emv_tags.h"
#include "emvjson.h"
#include "util_posix.h"
#include "protocols.h"      // ISO7816 APDU return codes

static const char *emv_directory_name(uint8_t number) {
    if (number == 1)
        return EMV_PSE_NAME;
    if (number == 2)
        return EMV_PPSE_NAME;
    return NULL;
}

const char *TransactionTypeStr[] = {
    "MSD",
    "VSDC",
    "qVCDCMCHIP",
    "CDA"
};

typedef struct {
    enum CardPSVendor vendor;
    const char *aid;
} AIDList_t;

static const AIDList_t AIDlist [] = {
    // Visa International
    { CV_VISA, "A00000000305076010" },           // VISA ELO Credit
    { CV_VISA, "A0000000031010" },               // VISA Debit/Credit (Classic)
    { CV_VISA, "A000000003101001" },             // VISA Credit
    { CV_VISA, "A000000003101002" },             // VISA Debit
    { CV_VISA, "A0000000032010" },               // VISA Electron
    { CV_VISA, "A0000000032020" },               // VISA
    { CV_VISA, "A0000000033010" },               // VISA Interlink
    { CV_VISA, "A0000000034010" },               // VISA Specific
    { CV_VISA, "A0000000035010" },               // VISA Specific
    { CV_VISA, "A0000000036010" },               // Domestic Visa Cash Stored Value
    { CV_VISA, "A0000000036020" },               // International Visa Cash Stored Value
    { CV_VISA, "A0000000038002" },               // VISA Auth, VisaRemAuthen EMV-CAP (DPA)
    { CV_VISA, "A0000000038010" },               // VISA Plus
    { CV_VISA, "A0000000039010" },               // VISA Loyalty
    { CV_VISA, "A000000003999910" },             // VISA Proprietary ATM
    // Visa USA
    { CV_VISA, "A000000098" },                   // Debit Card
    { CV_VISA, "A0000000980848" },               // Debit Card
    // Mastercard International
    { CV_MASTERCARD, "A00000000401" },           // MasterCard PayPass
    { CV_MASTERCARD, "A0000000041010" },         // MasterCard Credit
    { CV_MASTERCARD, "A00000000410101213" },     // MasterCard Credit
    { CV_MASTERCARD, "A00000000410101215" },     // MasterCard Credit
    { CV_MASTERCARD, "A0000000042010" },         // MasterCard Specific
    { CV_MASTERCARD, "A0000000043010" },         // MasterCard Specific
    { CV_MASTERCARD, "A0000000043060" },         // Maestro (Debit)
    { CV_MASTERCARD, "A000000004306001" },       // Maestro (Debit)
    { CV_MASTERCARD, "A0000000044010" },         // MasterCard Specific
    { CV_MASTERCARD, "A0000000045010" },         // MasterCard Specific
    { CV_MASTERCARD, "A0000000046000" },         // Cirrus
    { CV_MASTERCARD, "A0000000048002" },         // SecureCode Auth EMV-CAP
    { CV_MASTERCARD, "A0000000049999" },         // MasterCard PayPass
    { CV_MASTERCARD, "B012345678" },             // Maestro TEST Used for development
    // American Express
    { CV_AMERICANEXPRESS, "A000000025" },
    { CV_AMERICANEXPRESS, "A0000000250000" },
    { CV_AMERICANEXPRESS, "A00000002501" },
    { CV_AMERICANEXPRESS, "A000000025010402" },
    { CV_AMERICANEXPRESS, "A000000025010701" },
    { CV_AMERICANEXPRESS, "A000000025010801" },
    // Groupement des Cartes Bancaires "CB"
    { CV_CB, "A0000000421010" },                 // Cartes Bancaire EMV Card
    { CV_CB, "A0000000422010" },
    { CV_CB, "A0000000423010" },
    { CV_CB, "A0000000424010" },
    { CV_CB, "A0000000425010" },
    // JCB CO., LTD.
    { CV_JCB, "A00000006510" },                  // JCB
    { CV_JCB, "A0000000651010" },                // JCB J Smart Credit
    // Switch Card Services Ltd.
    { CV_SWITCH, "A0000000050001" },             // Maestro UK
    { CV_SWITCH, "A0000000050002" },             // Solo
    // Diners Club International Ltd.
    { CV_DINERS, "A0000001523010" },             // Discover, Pulse D Pas Discover Card
    { CV_DINERS, "A0000001524010" },             // Discover, Discover Debit Common Card
    // Other
    { CV_OTHER, "A00000002401" },                // Midland Bank Plc - Self Service
    { CV_OTHER, "A0000000291010" },              // LINK Interchange Network Ltd - Link / American Express
    { CV_OTHER, "A00000006900" },                // Société Européenne de Monnaie Electronique SEME - Moneo
    { CV_OTHER, "A000000077010000021000000000003B" },  // Oberthur Technologies France - Visa AEPN
    { CV_OTHER, "A0000001211010" },              // PBS Danmark A/S - Denmark - Dankort (VISA GEM Vision) - Danish domestic debit card
    { CV_OTHER, "A0000001410001" },              // Associazione Bancaria Italiana - Italy - PagoBANCOMAT - CoGeBan Consorzio BANCOMAT (Italian domestic debit card)
    { CV_OTHER, "A0000001544442" },              // Banricompras Debito - Banrisul - Banco do Estado do Rio Grande do SUL - S.A.
    { CV_OTHER, "A000000172950001" },            // Financial Information Service Co. Ltd. - Taiwan - BAROC Financial Application Taiwan- The Bankers Association of the Republic of China
    { CV_OTHER, "A0000001850002" },              // Post Office Limited - United Kingdom - UK Post Office Account card
    { CV_OTHER, "A0000002281010" },              // Saudi Arabian Monetary Agency (SAMA) - Kingdom of Saudi Arabia - SPAN (M/Chip) - SPAN2 (Saudi Payments Network) - Saudi Arabia domestic credit/debit card (Saudi Arabia Monetary Agency)
    { CV_OTHER, "A0000002282010" },              // Saudi Arabian Monetary Agency (SAMA) - Kingdom of Saudi Arabia - SPAN (VIS) - SPAN2 (Saudi Payments Network) - Saudi Arabia domestic credit/debit card (Saudi Arabia Monetary Agency)
    { CV_OTHER, "A0000002771010" },              // Interac Association - Canada - INTERAC - Canadian domestic credit/debit card
    { CV_OTHER, "A00000031510100528" },          // Currence Holding/PIN BV - The Netherlands- Currence PuC
    { CV_OTHER, "A0000003156020" },              // Currence Holding/PIN BV - The Netherlands - Chipknip
    { CV_OTHER, "A0000003591010028001" },        // Euro Alliance of Payment Schemes s.c.r.l. (EAPS) - Belgium - Girocard EAPS - ZKA (Germany)
    { CV_OTHER, "A0000003710001" },              // Verve - Nigeria - InterSwitch Verve Card - Nigerian local switch company
    { CV_OTHER, "A0000004540010" },              // eTranzact - Nigeria - Etranzact Genesis Card - Nigerian local switch company
    { CV_OTHER, "A0000004540011" },              // eTranzact - Nigeria - Etranzact Genesis Card 2 - Nigerian local switch company
    { CV_OTHER, "A0000004766C" },                // Google - United States - GOOGLE_PAYMENT_AID
    { CV_OTHER, "A0000005241010" },              // RuPay - India - RuPay - RuPay (India)
    { CV_OTHER, "A0000006723010" },              // TROY - Turkey - TROY chip credit card - Turkey's Payment Method
    { CV_OTHER, "A0000006723020" },              // TROY - Turkey - TROY chip debit card - Turkey's Payment Method
    { CV_OTHER, "A0000007705850" },              // Indian Oil Corporation Limited - India - XTRAPOWER Fleet Card Program - Indian Oil’s Pre Paid Program
    { CV_OTHER, "D27600002545500100" },          // ZKA - Germany - Girocard - ZKA Girocard (Geldkarte) (Germany)
    { CV_OTHER, "D4100000030001" },              // KS X 6923/6924 (T-Money, South Korea and Snapper+, Wellington, New Zealand)
    { CV_OTHER, "D5280050218002" },              // The Netherlands - ? - (Netherlands)
    { CV_OTHER, "D5780000021010" },              // Bankaxept    Norway  Bankaxept   Norwegian domestic debit card
    { CV_OTHER, "F0000000030001" },              // BRADESCO - Brazilian Bank Banco Bradesco
    { CV_OTHER, "A0000008381010" },              // SL Resekort - Swedish domestic transportation card with payment
};

enum CardPSVendor GetCardPSVendor(const uint8_t *AID, size_t AIDlen) {
    char buf[100] = {0};
    if (AIDlen < 1)
        return CV_NA;

    hex_to_buffer((uint8_t *)buf, AID, AIDlen, sizeof(buf) - 1, 0, 0, true);

    for (int i = 0; i < ARRAYLEN(AIDlist); i ++) {
        if (strncmp(AIDlist[i].aid, buf, strlen(AIDlist[i].aid)) == 0) {
            return AIDlist[i].vendor;
        }
    }

    return CV_NA;
}

static void emv_print_cb(void *data, const struct tlv *tlv, int level, bool is_leaf) {
    emv_tag_dump(tlv, level);
    if (is_leaf) {
        print_buffer(tlv->value, tlv->len, level);
    }
}

bool TLVPrintFromBuffer(uint8_t *data, int datalen) {
    struct tlvdb *t = tlvdb_parse_multi(data, datalen);
    if (t) {
        PrintAndLogEx(INFO, "-------------------- " _CYAN_("TLV decoded") " --------------------");

        tlvdb_visit(t, emv_print_cb, NULL, 0);
        tlvdb_free(t);
        return true;
    } else {
        PrintAndLogEx(WARNING, "TLV ERROR: Can't parse response as TLV tree.");
    }
    return false;
}

void TLVPrintFromTLVLev(struct tlvdb *tlv, int level) {
    if (tlv == NULL)
        return;

    tlvdb_visit(tlv, emv_print_cb, NULL, level);
}

void TLVPrintFromTLV(struct tlvdb *tlv) {
    TLVPrintFromTLVLev(tlv, 0);
}

#define AIDLIST_MAX_ROWS  32
#define AIDLIST_MAX_CELL  66

typedef struct {
    char aid[AIDLIST_MAX_CELL];
    char prio[8];
    char name[AIDLIST_MAX_CELL];
} aidlist_row_t;

// A rule of '-' the width of one padded column, plus its trailing '+'.
static void aidlist_rule(char *dst, size_t dstlen, size_t w_aid, size_t w_prio, size_t w_name) {
    const size_t widths[3] = { w_aid, w_prio, w_name };
    size_t pos = 0;

    if (dstlen == 0) {
        return;
    }

    dst[pos++] = '+';
    for (size_t c = 0; c < 3; c++) {
        // memset, not a byte loop: gcc's AVX2 vectorized loop trips -Wstringop-overflow
        size_t n = widths[c] + 2;
        size_t room = (pos + 2 < dstlen) ? dstlen - pos - 2 : 0;
        if (n > room) {
            n = room;
        }
        memset(dst + pos, '-', n);
        pos += n;
        if (pos + 1 < dstlen) {
            dst[pos++] = '+';
        }
    }
    dst[pos] = 0;
}

void EMVPrintApplications(const emv_application_t *apps) {
    aidlist_row_t rows[AIDLIST_MAX_ROWS];
    size_t n = 0;

    // Collect first: the column widths come from the data.
    for (; apps && n < ARRAYLEN(rows); apps = apps->next, n++) {
        snprintf(rows[n].aid, sizeof(rows[n].aid), "%s", sprint_hex_inrow(apps->aid, apps->aid_len));
        snprintf(rows[n].name, sizeof(rows[n].name), "%s", apps->label);
        if (apps->has_priority)
            snprintf(rows[n].prio, sizeof(rows[n].prio), "%02X", apps->priority);
        else
            snprintf(rows[n].prio, sizeof(rows[n].prio), "-");
    }

    if (n == 0) {
        PrintAndLogEx(INFO, "No applications found");
        return;
    }

    size_t w_aid  = strlen("AID");
    size_t w_prio = strlen("Priority");
    size_t w_name = strlen("Name");

    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(rows[i].aid);
        if (l > w_aid) {
            w_aid = l;
        }
        l = strlen(rows[i].name);
        if (l > w_name) {
            w_name = l;
        }
    }

    char rule[AIDLIST_MAX_CELL * 3 + 16];
    aidlist_rule(rule, sizeof(rule), w_aid, w_prio, w_name);

    PrintAndLogEx(INFO, "%s", rule);
    PrintAndLogEx(INFO, "| %-*s | %-*s | %-*s |",
                  (int)w_aid, "AID", (int)w_prio, "Priority", (int)w_name, "Name");
    PrintAndLogEx(INFO, "%s", rule);

    for (size_t i = 0; i < n; i++) {
        PrintAndLogEx(INFO, "| " _YELLOW_("%-*s") " | %-*s | " _CYAN_("%-*s") " |",
                      (int)w_aid, rows[i].aid,
                      (int)w_prio, rows[i].prio,
                      (int)w_name, rows[i].name);
    }

    PrintAndLogEx(INFO, "%s", rule);

    if (apps) {
        PrintAndLogEx(INFO, "( showing first %d applications )", AIDLIST_MAX_ROWS);
    }
}

struct tlvdb *GetPANFromTrack2(const struct tlv *track2) {
    char track2Hex[200] = {0};
    uint8_t PAN[100] = {0};
    int PANlen = 0;
    char *tmp = track2Hex;

    if (!track2)
        return NULL;

    for (int i = 0; i < track2->len; ++i, tmp += 2)
        snprintf(tmp, sizeof(track2Hex) - (tmp - track2Hex), "%02x", (unsigned int)track2->value[i]);

    int posD = strchr(track2Hex, 'd') - track2Hex;
    if (posD < 1)
        return NULL;

    track2Hex[posD] = 0;
    if (strlen(track2Hex) % 2) {
        track2Hex[posD] = 'F';
        track2Hex[posD + 1] = '\0';
    }

    param_gethex_to_eol(track2Hex, 0, PAN, sizeof(PAN), &PANlen);

    return tlvdb_fixed(0x5a, PANlen, PAN);
}

struct tlvdb *GetdCVVRawFromTrack2(const struct tlv *track2) {
    char track2Hex[200] = {0};
    char dCVVHex[100] = {0};
    uint8_t dCVV[100] = {0};
    int dCVVlen = 0;
    const int PINlen = 5; // must calculated from 9F67 MSD Offset but i have not seen this tag)
    char *tmp = track2Hex;

    if (!track2)
        return NULL;

    for (int i = 0; i < track2->len; ++i, tmp += 2)
        snprintf(tmp, sizeof(track2Hex) - (tmp - track2Hex), "%02x", (unsigned int)track2->value[i]);

    int posD = strchr(track2Hex, 'd') - track2Hex;
    if (posD < 1)
        return NULL;

    memset(dCVVHex, '0', 32);
    // ATC
    memcpy(dCVVHex + 0, track2Hex + posD + PINlen + 11, 4);
    // PAN 5 hex
    memcpy(dCVVHex + 4, track2Hex, 5);
    // expire date
    memcpy(dCVVHex + 9, track2Hex + posD + 1, 4);
    // service code
    memcpy(dCVVHex + 13, track2Hex + posD + 5, 3);

    param_gethex_to_eol(dCVVHex, 0, dCVV, sizeof(dCVV), &dCVVlen);

    return tlvdb_fixed(0x02, dCVVlen, dCVV);
}

static int EMVExchangeEx(Iso7816CommandChannel channel, bool ActivateField, bool LeaveFieldON, sAPDU_t apdu, bool IncludeLe, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    uint16_t status = 0;
    int res = Iso7816ExchangeEx(channel, ActivateField, LeaveFieldON, apdu, IncludeLe, 0, Result, MaxResultLen, ResultLen, &status);
    if (sw)
        *sw = status;
    // add to tlv tree
    if (res == PM3_SUCCESS && status == ISO7816_OK && tlv) {
        struct tlvdb *t = tlvdb_parse_emv(Result, *ResultLen);
        tlvdb_add(tlv, t);
    }
    return res;
}

int EMVExchange(Iso7816CommandChannel channel, bool LeaveFieldON, sAPDU_t apdu, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    int res = Iso7816Exchange(channel, LeaveFieldON, apdu, Result, MaxResultLen, ResultLen, sw);
    // add to tlv tree
    if ((res == PM3_SUCCESS) && tlv) {
        struct tlvdb *t = tlvdb_parse_multi(Result, *ResultLen);
        tlvdb_add(tlv, t);
    }
    return res;
}

int EMVResponseStatus(int res, uint16_t sw) {
    // ISO7816 reports rejected status words differently with APDU logging on.
    if (res != PM3_SUCCESS && res != ISO7816_ERR_STATUS)
        return res;
    if (!sw)
        return PM3_EWRONGANSWER;
    return sw == ISO7816_OK ? res : PM3_EAPDU_FAIL;
}

int EMVSelect(Iso7816CommandChannel channel, bool ActivateField, bool LeaveFieldON, uint8_t *AID, size_t AIDLen, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    uint16_t status = 0;
    int res = Iso7816Select(channel, ActivateField, LeaveFieldON, AID, AIDLen, Result, MaxResultLen, ResultLen, &status);
    if (sw)
        *sw = status;

    res = EMVResponseStatus(res, status);
    if (!status && (res == PM3_EWRONGANSWER || res == ISO7816_ERR_SHORT_REPLY))
        PrintAndLogEx(WARNING, "SELECT returned no valid status word (error %d)", res);

    // add to tlv tree
    if ((res == PM3_SUCCESS) && tlv) {
        struct tlvdb *t = tlvdb_parse_emv(Result, *ResultLen);
        if (!t)
            return PM3_EWRONGANSWER;
        tlvdb_add(tlv, t);
    }
    return res;
}

int EMVSelectPSE(Iso7816CommandChannel channel, bool ActivateField, bool LeaveFieldON, uint8_t PSENum, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw) {
    *ResultLen = 0;
    const char *name = emv_directory_name(PSENum);
    if (!name)
        return PM3_EINVARG;

    uint8_t buf[EMV_AID_MAX_LEN];
    size_t len = strlen(name);
    memcpy(buf, name, len);
    return EMVSelect(channel, ActivateField, LeaveFieldON, buf, len, Result, MaxResultLen, ResultLen, sw, NULL);
}

bool EMVDirectoryMatches(struct tlvdb *fci, uint8_t number) {
    const char *expected = emv_directory_name(number);
    const struct tlv *format = tlvdb_get_tlv(fci);
    if (!expected || !format || format->tag != 0x6f)
        return false;

    // Book B v2.12, Table 3-2 note 6: PPSE DF Name is optional for readers.
    if (number == 2 && !tlvdb_find(tlvdb_elm_get_children(fci), 0x84))
        return tlvdb_find_path(fci, (tlv_tag_t[]) {0x6f, 0xa5, 0xbf0c, 0}) != NULL;

    const struct tlv *name = EMVApplicationName(fci);
    return name && name->len == strlen(expected) && memcmp(name->value, expected, name->len) == 0;
}

static const struct tlv *emv_entry_field(struct tlvdb *entry, tlv_tag_t tag) {
    return tlvdb_get_tlv(tlvdb_find(tlvdb_elm_get_children(entry), tag));
}

static bool emv_valid_aid(const struct tlv *aid) {
    return aid && aid->len >= EMV_AID_MIN_LEN && aid->len <= EMV_AID_MAX_LEN;
}

static struct tlvdb *emv_ppse_entries(struct tlvdb *directory) {
    return tlvdb_find_path(directory, (tlv_tag_t[]) {0x6f, 0xa5, 0xbf0c, 0x61, 0x00});
}

void EMVFreeApplications(emv_application_t *apps) {
    while (apps) {
        emv_application_t *next = apps->next;
        free(apps);
        apps = next;
    }
}

const struct tlv *EMVApplicationName(const struct tlvdb *fci) {
    const struct tlv *format = tlvdb_get_tlv(fci);
    if (!format || format->tag != 0x6f)
        return NULL;

    struct tlvdb *df_name = tlvdb_find(tlvdb_elm_get_children(fci), 0x84);
    const struct tlv *name = tlvdb_get_tlv(df_name);
    return emv_valid_aid(name) && !tlvdb_find_next(df_name, 0x84) ? name : NULL;
}

// The RF layer can return an APDU error before a status word arrives.
static int emv_discovery_status(int res, uint16_t sw) {
    return res == PM3_EAPDU_FAIL && !sw ? PM3_ECARDEXCHANGE : res;
}

bool EMVRetryProbe(int res, int attempt) {
    return attempt == 0 && (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == ISO7816_ERR_SHORT_REPLY);
}

static int emv_new_application(const struct tlv *df_name, struct tlvdb *entry, struct tlvdb *properties,
                               emv_application_t **result) {
    emv_application_t *app = calloc(1, sizeof(*app));
    if (!app)
        return PM3_EMALLOC;

    app->aid_len = df_name->len;
    memcpy(app->aid, df_name->value, app->aid_len);

    const struct tlv *label = entry ? emv_entry_field(entry, 0x50) : NULL;
    if ((!label || !label->len) && properties)
        label = emv_entry_field(properties, 0x50);
    if (label && label->len < sizeof(app->label))
        snprintf(app->label, sizeof(app->label), "%s", sprint_ascii(label->value, label->len));

    const struct tlv *priority = NULL;
    if (entry)
        priority = emv_entry_field(entry, 0x87);
    else if (properties)
        priority = emv_entry_field(properties, 0x87);
    if (priority && priority->len == 1) {
        app->priority = priority->value[0];
        app->has_priority = true;
    }

    *result = app;
    return PM3_SUCCESS;
}

static int emv_probe_application(Iso7816CommandChannel channel, bool activate, const uint8_t *aid, size_t aid_len,
                                 struct tlvdb *entry, bool decode_tlv, emv_application_t **result, uint16_t *sw) {
    uint8_t data[APDU_RES_LEN] = {0};
    size_t len = 0;
    int res = EMVSelect(channel, activate, true, (uint8_t *)aid, aid_len, data, sizeof(data), &len, sw, NULL);
    if (res != PM3_SUCCESS)
        return emv_discovery_status(res, *sw);

    struct tlvdb *fci = tlvdb_parse_emv(data, len);
    const struct tlv *df_name = EMVApplicationName(fci);
    if (!df_name ||
            (entry && (df_name->len != aid_len || memcmp(df_name->value, aid, aid_len)))) {
        PrintAndLogEx(WARNING, "Invalid SELECT response for %s (%04X). Missing or mismatched DF name",
                      sprint_hex_inrow(aid, aid_len), *sw);
        tlvdb_free(fci);
        return PM3_ENODATA;
    }

    struct tlvdb *properties = tlvdb_find(tlvdb_elm_get_children(fci), 0xa5);
    res = emv_new_application(df_name, entry, properties, result);
    if (res == PM3_SUCCESS && decode_tlv) {
        PrintAndLogEx(SUCCESS, "%s:", sprint_hex_inrow(df_name->value, df_name->len));
        TLVPrintFromTLV(fci);
    }
    tlvdb_free(fci);
    return res;
}

static void emv_append_application(emv_application_t **apps, emv_application_t *app) {
    while (*apps)
        apps = &(*apps)->next;
    *apps = app;
}

static void emv_set_ppse_kernel(emv_application_t *app, struct tlvdb *entry) {
    app->from_ppse = true;
    struct tlvdb *field = tlvdb_find(tlvdb_elm_get_children(entry), 0x9f2a);
    const struct tlv *kernel = tlvdb_get_tlv(field);
    if (!kernel)
        return;

    bool duplicate = tlvdb_find_next(field, 0x9f2a) != NULL;
    app->has_kernel_id = kernel->len || duplicate;
    if (duplicate || !kernel->len || kernel->len == 2 || kernel->len > sizeof(app->kernel_id))
        return;

    app->kernel_id_len = kernel->len;
    memcpy(app->kernel_id, kernel->value, kernel->len);
}

static int emv_directory_candidates(Iso7816CommandChannel channel, bool ppse, bool decode_tlv, struct tlvdb *entry,
                                    emv_application_t **apps, emv_select_rejection_t *rejection) {
    bool found = false;
    for (; entry; entry = tlvdb_find_next(entry, 0x61)) {
        const struct tlv *aid = emv_entry_field(entry, 0x4f);
        if (!emv_valid_aid(aid))
            continue;

        emv_application_t *app = NULL;
        uint16_t sw = 0;
        int res = emv_probe_application(channel, false, aid->value, aid->len, entry, decode_tlv, &app, &sw);
        if (res == PM3_EAPDU_FAIL) {
            if (rejection && !rejection->sw && sw) {
                memcpy(rejection->aid, aid->value, aid->len);
                rejection->aid_len = aid->len;
                rejection->sw = sw;
            }
            continue;
        }
        if (res == PM3_ENODATA)
            continue;
        if (res != PM3_SUCCESS)
            return res;

        if (ppse)
            emv_set_ppse_kernel(app, entry);
        emv_append_application(apps, app);
        found = true;
    }
    return found ? PM3_SUCCESS : PM3_ENODATA;
}

static int emv_search_directory(Iso7816CommandChannel channel, bool ActivateField, uint8_t PSENum, bool decodeTLV,
                                emv_application_t **apps, bool quiet, emv_select_rejection_t *rejection) {
    uint8_t data[APDU_RES_LEN] = {0};
    size_t datalen = 0;
    uint16_t sw = 0;
    int res;
    const char *PSE_or_PPSE = PSENum == 1 ? "PSE" : "PPSE";

    if (rejection)
        rejection->directory = PSENum;

    // select PPSE
    res = EMVSelectPSE(channel, ActivateField, true, PSENum, data, sizeof(data), &datalen, &sw);
    res = emv_discovery_status(res, sw);

    if (res == PM3_SUCCESS) {
        struct tlvdb *t = tlvdb_parse_emv(data, datalen);
        res = PM3_ENODATA;
        if (EMVDirectoryMatches(t, PSENum)) {
            // PSE/PPSE with SFI
            struct tlvdb *tsfi = tlvdb_find_path(t, (tlv_tag_t[]) {0x6f, 0xa5, 0x88, 0x00});
            if (tsfi) {
                uint8_t sfidata[0x11][APDU_RES_LEN];
                size_t sfidatalen[0x11] = {0};
                uint8_t sfin = 0;
                tlv_get_uint8(tlvdb_get_tlv(tsfi), &sfin);
                PrintAndLogEx(INFO, "%s directory SFI: 0x%02X", PSE_or_PPSE, sfin);

                for (uint8_t ui = 0x01; ui <= 0x10; ui++) {
                    PrintAndLogEx(INFO, "  %s record %u", PSE_or_PPSE, ui);
                    int record_res = EMVReadRecord(channel, true, sfin, ui, sfidata[ui], APDU_RES_LEN, &sfidatalen[ui], &sw, NULL);

                    // end of records
                    if (sw == 0x6a83) {
                        sfidatalen[ui] = 0;
                        PrintAndLogEx(INFO, "%s directory: end of records", PSE_or_PPSE);
                        break;
                    }

                    // error catch!
                    if (record_res != PM3_SUCCESS || sw != ISO7816_OK) {
                        sfidatalen[ui] = 0;
                        res = sw ? PM3_EAPDU_FAIL : emv_discovery_status(record_res, sw);
                        if (!quiet && res != PM3_ECARDEXCHANGE)
                            PrintAndLogEx(FAILED, "Read %s record %u failed (error %d, status %04x)", PSE_or_PPSE, ui, res, sw);
                        break;
                    }

                    if (decodeTLV) {
                        TLVPrintFromBuffer(sfidata[ui], sfidatalen[ui]);
                    }
                }

                for (uint8_t ui = 0x01; ui <= 0x10 && (res == PM3_SUCCESS || res == PM3_ENODATA); ui++) {
                    if (!sfidatalen[ui])
                        continue;

                    struct tlvdb *record = tlvdb_parse_emv(sfidata[ui], sfidatalen[ui]);
                    struct tlvdb *entry = tlvdb_find_path(record, (tlv_tag_t[]) {0x70, 0x61, 0x00});
                    int selected = emv_directory_candidates(channel, PSENum == 2, decodeTLV, entry, apps, rejection);
                    tlvdb_free(record);
                    if (selected != PM3_ENODATA)
                        res = selected;
                }
            }


            // PSE/PPSE plain (wo SFI)
            if (res == PM3_SUCCESS || res == PM3_ENODATA) {
                struct tlvdb *entry = emv_ppse_entries(t);
                int selected = emv_directory_candidates(channel, PSENum == 2, decodeTLV, entry, apps, rejection);
                if (selected != PM3_ENODATA)
                    res = selected;
            }

            if (res == PM3_ENODATA && !quiet)
                PrintAndLogEx(FAILED, "%s has no selectable applications.", PSE_or_PPSE);
        } else {
            res = PM3_EWRONGANSWER;
            if (!quiet)
                PrintAndLogEx(WARNING, "%s SELECT response did not name the requested directory", PSE_or_PPSE);
        }
        tlvdb_free(t);
    } else if (!quiet && res != PM3_ECARDEXCHANGE) {
        if (sw)
            PrintAndLogEx(ERR, "%s SELECT failed: %04x - %s", PSE_or_PPSE, sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
        else
            PrintAndLogEx(ERR, "%s SELECT failed. Error: %d", PSE_or_PPSE, res);

        // an empty slot and a card that is simply not an EMV card both land
        // here, so ask the module which one it is
        if (!sw && (channel == CC_CONTACT)) {
            smart_card_atr_t atr;
            if (smart_select(false, &atr)) {
                PrintAndLogEx(HINT, "Hint: Is this an EMV card? Try `" _YELLOW_("smart info") "`");
            } else {
                PrintAndLogEx(HINT, "Hint: Is a card in the slot? Try `" _YELLOW_("smart info") "`");
            }
        }
    }

    return res;
}

// quiet: the caller has a fallback lined up, so a failure here is a probe
// rather than a problem and should not be reported as one.
int EMVSearchPSE(Iso7816CommandChannel channel, bool ActivateField, bool LeaveFieldON, uint8_t PSENum, bool decodeTLV,
                 emv_application_t **apps, bool quiet, emv_select_rejection_t *rejection) {
    emv_application_t *found = NULL;
    emv_select_rejection_t rejected = {0};
    int res = emv_search_directory(channel, ActivateField, PSENum, decodeTLV, &found, quiet, &rejected);
    if (res == PM3_ECARDEXCHANGE) {
        // Reactivation loses the selected directory. Restart with a fresh list.
        EMVFreeApplications(found);
        found = NULL;
        rejected = (emv_select_rejection_t) {0};
        res = emv_search_directory(channel, true, PSENum, decodeTLV, &found, quiet, &rejected);
    }

    if (res == PM3_SUCCESS)
        emv_append_application(apps, found);
    else
        EMVFreeApplications(found);
    if (!quiet && res == PM3_ECARDEXCHANGE)
        PrintAndLogEx(FAILED, "%s search stopped without a status word", PSENum == 1 ? "PSE" : "PPSE");
    if (rejection && !rejection->sw && rejected.sw)
        *rejection = rejected;
    if (!LeaveFieldON)
        DropFieldEx(channel);
    return res;
}

int EMVSearch(Iso7816CommandChannel channel, bool ActivateField, bool LeaveFieldON, bool decodeTLV, emv_application_t **apps, bool verbose) {
    uint8_t aidbuf[APDU_AID_LEN] = {0};
    int aidlen = 0;
    bool found = false;
    int res = PM3_SUCCESS;
    for (size_t i = 0; i < ARRAYLEN(AIDlist); i++) {
        if (kbd_enter_pressed()) {
            PrintAndLogEx(WARNING, "\naborted via keyboard!");
            res = PM3_EOPABORTED;
            break;
        }

        param_gethex_to_eol(AIDlist[i].aid, 0, aidbuf, sizeof(aidbuf), &aidlen);
        emv_application_t *app = NULL;
        uint16_t sw = 0;
        res = emv_probe_application(channel, i == 0 && ActivateField, aidbuf, aidlen, NULL, decodeTLV, &app, &sw);
        if (EMVRetryProbe(res, 0))
            res = emv_probe_application(channel, true, aidbuf, aidlen, NULL, decodeTLV, &app, &sw);
        if (res == PM3_EAPDU_FAIL || res == PM3_ENODATA) {
            res = PM3_SUCCESS;
            continue;
        }
        if (res != PM3_SUCCESS) {
            if (verbose)
                PrintAndLogEx(WARNING, "SELECT failed for %s (error %d)", AIDlist[i].aid, res);
            break;
        }

        emv_append_application(apps, app);
        found = true;
    }

    if (!LeaveFieldON)
        DropFieldEx(channel);

    if (res != PM3_SUCCESS)
        return res;
    return found ? PM3_SUCCESS : PM3_ENODATA;
}

const emv_application_t *EMVChooseApplication(const emv_application_t *apps) {
    const emv_application_t *selected = NULL;
    unsigned int best = 0x100;
    for (; apps; apps = apps->next) {
        if (!selected || (apps->has_priority && apps->priority < best)) {
            selected = apps;
            if (apps->has_priority)
                best = apps->priority;
        }
    }
    return selected;
}

int EMVSelectApplication(const emv_application_t *apps, uint8_t *AID, size_t *AIDlen) {
    const emv_application_t *selected = EMVChooseApplication(apps);
    *AIDlen = 0;
    if (!selected)
        return PM3_ENODATA;

    memcpy(AID, selected->aid, selected->aid_len);
    *AIDlen = selected->aid_len;
    return PM3_SUCCESS;
}

int EMVGPO(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t *PDOL, size_t PDOLLen, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    return EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x80, 0xa8, 0x00, 0x00, PDOLLen, PDOL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
}

int EMVReadRecord(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t SFI, uint8_t SFIrec, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    int res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x00, 0xb2, SFIrec, (SFI << 3) | 0x04, 0, NULL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
    if (*sw == 0x6700 || *sw == 0x6f00) {
        PrintAndLogEx(INFO, ">>> trying to reissue command without Le...");
        res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x00, 0xb2, SFIrec, (SFI << 3) | 0x04, 0, NULL}, false, Result, MaxResultLen, ResultLen, sw, tlv);
    }
    return res;
}

// Book 3 v4.4, Annex A: YYMMDD, packed numeric.
bool EMVDateValid(const struct tlv *date) {
    if (date->len != 3)
        return false;

    unsigned int decimal[3];
    for (size_t i = 0; i < ARRAYLEN(decimal); i++) {
        uint8_t tens = date->value[i] >> 4;
        uint8_t units = date->value[i] & 0x0f;
        if (tens > 9 || units > 9)
            return false;
        decimal[i] = 10 * tens + units;
    }

    static const uint8_t days_in_month[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    unsigned int month = decimal[1];
    if (!month || month > ARRAYLEN(days_in_month))
        return false;

    unsigned int days = days_in_month[month - 1] + (month == 2 && decimal[0] % 4 == 0);
    return decimal[2] && decimal[2] <= days;
}

int EMVGetData(Iso7816CommandChannel channel, bool LeaveFieldON, uint16_t foo, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    return EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x80, 0xCA, ((foo >> 8) & 0xFF), (foo & 0xFF), 0, NULL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
}

int EMVAC(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t RefControl, uint8_t *CDOL, size_t CDOLLen, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    return EMVExchange(channel, LeaveFieldON, (sAPDU_t) {0x80, 0xae, RefControl, 0x00, CDOLLen, CDOL}, Result, MaxResultLen, ResultLen, sw, tlv);
}

int EMVGenerateChallenge(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    int res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x00, 0x84, 0x00, 0x00, 0x00, NULL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
    if (*sw == 0x6700 || *sw == 0x6f00) {
        PrintAndLogEx(INFO, ">>> trying to reissue command without Le...");
        res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x00, 0x84, 0x00, 0x00, 0x00, NULL}, false, Result, MaxResultLen, ResultLen, sw, tlv);
    }
    return res;
}

int EMVInternalAuthenticate(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t *DDOL, size_t DDOLLen, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    return EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x00, 0x88, 0x00, 0x00, DDOLLen, DDOL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
}

int MSCComputeCryptoChecksum(Iso7816CommandChannel channel, bool LeaveFieldON, uint8_t *UDOL, uint8_t UDOLlen, uint8_t *Result, size_t MaxResultLen, size_t *ResultLen, uint16_t *sw, struct tlvdb *tlv) {
    int res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x80, 0x2a, 0x8e, 0x80, UDOLlen, UDOL}, true, Result, MaxResultLen, ResultLen, sw, tlv);
    if (*sw == 0x6700 || *sw == 0x6f00) {
        PrintAndLogEx(INFO, ">>> trying to reissue command without Le...");
        res = EMVExchangeEx(channel, false, LeaveFieldON, (sAPDU_t) {0x80, 0x2a, 0x8e, 0x80, UDOLlen, UDOL}, false, Result, MaxResultLen, ResultLen, sw, tlv);
    }
    return res;
}

// Authentication
struct emv_pk *get_ca_pk(struct tlvdb *db) {
    const struct tlv *df_tlv = tlvdb_get(db, 0x84, NULL);
    const struct tlv *caidx_tlv = tlvdb_get(db, 0x8f, NULL);

    if (!df_tlv || !caidx_tlv || df_tlv->len < 6 || caidx_tlv->len != 1)
        return NULL;

    PrintAndLogEx(INFO, "CA public key index 0x%0x", caidx_tlv->value[0]);
    return emv_pk_get_ca_pk(df_tlv->value, caidx_tlv->value[0]);
}

int trSDA(struct tlvdb *tlv) {

    struct emv_pk *pk = get_ca_pk(tlv);
    if (!pk) {
        PrintAndLogEx(ERR, "Error: Key not found, exiting");
        return 2;
    }

    struct emv_pk *issuer_pk = emv_pki_recover_issuer_cert(pk, tlv);
    if (!issuer_pk) {
        emv_pk_free(pk);
        PrintAndLogEx(ERR, "Error: Issuer certificate not found, exiting");
        return 2;
    }

    PrintAndLogEx(SUCCESS, "Issuer Public key recovered  RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(issuer_pk->rid, 5),
                  issuer_pk->index,
                  sprint_hex(issuer_pk->serial, 3)
                 );

    const struct tlv *sda_tlv = tlvdb_get(tlv, 0x21, NULL);
    if (!sda_tlv || sda_tlv->len < 1) {
        emv_pk_free(issuer_pk);
        emv_pk_free(pk);
        PrintAndLogEx(WARNING, "Can't find input list for Offline Data Authentication, exiting");
        return 3;
    }

    struct tlvdb *dac_db = emv_pki_recover_dac(issuer_pk, tlv, sda_tlv);
    if (dac_db) {
        const struct tlv *dac_tlv = tlvdb_get(dac_db, 0x9f45, NULL);
        PrintAndLogEx(INFO, "SDA verified ( %s ) (Data Authentication Code: %02hhx:%02hhx)", _GREEN_("ok"), dac_tlv->value[0], dac_tlv->value[1]);
        tlvdb_add(tlv, dac_db);
    } else {
        emv_pk_free(issuer_pk);
        emv_pk_free(pk);
        PrintAndLogEx(ERR, "SSAD verify error");
        return 4;
    }

    emv_pk_free(issuer_pk);
    emv_pk_free(pk);
    return 0;
}

static const unsigned char default_ddol_value[] = {0x9f, 0x37, 0x04};
static struct tlv default_ddol_tlv = {.tag = 0x9f49, .len = 3, .value = default_ddol_value };

int trDDA(Iso7816CommandChannel channel, bool decodeTLV, struct tlvdb *tlv) {
    struct emv_pk *pk = get_ca_pk(tlv);
    if (!pk) {
        PrintAndLogEx(ERR, "Error: Key not found, exiting");
        return 2;
    }

    const struct tlv *sda_tlv = tlvdb_get(tlv, 0x21, NULL);
    /* if (!sda_tlv || sda_tlv->len < 1) { it may be 0!!!!
            emv_pk_free(pk);
            PrintAndLogEx(ERR, "Error: Can't find input list for Offline Data Authentication, exiting");
            return 3;
        }
    */
    struct emv_pk *issuer_pk = emv_pki_recover_issuer_cert(pk, tlv);
    if (!issuer_pk) {
        emv_pk_free(pk);
        PrintAndLogEx(ERR, "Error: Issuer certificate not found, exiting");
        return 2;
    }

    PrintAndLogEx(SUCCESS, "Issuer Public key recovered  RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(issuer_pk->rid, 5),
                  issuer_pk->index,
                  sprint_hex(issuer_pk->serial, 3)
                 );

    struct emv_pk *icc_pk = emv_pki_recover_icc_cert(issuer_pk, tlv, sda_tlv);
    if (!icc_pk) {
        emv_pk_free(pk);
        emv_pk_free(issuer_pk);
        PrintAndLogEx(ERR, "Error: ICC certificate not found, exiting");
        return 2;
    }

    PrintAndLogEx(SUCCESS, "ICC Public key recovered. RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(icc_pk->rid, 5),
                  icc_pk->index,
                  sprint_hex(icc_pk->serial, 3)
                 );

    if (tlvdb_get(tlv, 0x9f2d, NULL)) {
        struct emv_pk *icc_pe_pk = emv_pki_recover_icc_pe_cert(issuer_pk, tlv);
        if (!icc_pe_pk) {
            PrintAndLogEx(WARNING, "WARNING: ICC PE Public key recover error");
        } else {
            PrintAndLogEx(SUCCESS, "ICC PE Public key recovered. RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                          sprint_hex(icc_pe_pk->rid, 5),
                          icc_pe_pk->index,
                          sprint_hex(icc_pe_pk->serial, 3)
                         );
        }
    } else {
        PrintAndLogEx(INFO, "ICC PE Public Key (PIN Encipherment Public Key Certificate) not found.\n");
    }

    // 9F4B: Signed Dynamic Application Data
    const struct tlv *sdad_tlv = tlvdb_get(tlv, 0x9f4b, NULL);
    // DDA with internal authenticate OR fDDA with filled 0x9F4B tag (GPO result)
    // EMV kernel3 v2.4, contactless book C-3, C.1., page 147
    if (sdad_tlv) {
        PrintAndLogEx(INFO, "* * Got Signed Dynamic Application Data (9F4B) form GPO. Maybe fDDA...");

        struct tlvdb *atc_db = emv_pki_recover_atc_ex(icc_pk, tlv, true);
        if (!atc_db) {
            PrintAndLogEx(ERR, "Error: Can't recover IDN (ICC Dynamic Number)");
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 8;
        }

        // 9f36 Application Transaction Counter (ATC)
        const struct tlv *atc_tlv = tlvdb_get(atc_db, 0x9f36, NULL);
        if (atc_tlv) {
            PrintAndLogEx(INFO, "ATC (Application Transaction Counter) [%zu] %s", atc_tlv->len, sprint_hex_inrow(atc_tlv->value, atc_tlv->len));

            const struct tlv *core_atc_tlv = tlvdb_get(tlv, 0x9f36, NULL);
            if (tlv_equal(core_atc_tlv, atc_tlv)) {
                PrintAndLogEx(SUCCESS, "ATC check OK.");
                PrintAndLogEx(SUCCESS, "fDDA (fast DDA) verified OK.");
            } else {
                PrintAndLogEx(WARNING, "Error: fDDA verified, but ATC in the certificate and ATC in the record not the same.");
            }
        } else {
            PrintAndLogEx(WARNING, "ERROR: fDDA (fast DDA) verify error");
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            tlvdb_free(atc_db);
            return 9;
        }
        tlvdb_free(atc_db);

    } else {
        uint8_t buf[APDU_RES_LEN] = {0};
        size_t len = 0;
        uint16_t sw = 0;
        struct tlvdb *dac_db = emv_pki_recover_dac(issuer_pk, tlv, sda_tlv);
        if (dac_db) {
            const struct tlv *dac_tlv = tlvdb_get(dac_db, 0x9f45, NULL);
            PrintAndLogEx(INFO, "SDAD verified ( %s ) (Data Authentication Code: %02hhx:%02hhx)\n", _GREEN_("ok"), dac_tlv->value[0], dac_tlv->value[1]);
            tlvdb_add(tlv, dac_db);
        } else {
            PrintAndLogEx(ERR, "Error: SSAD verify error");
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 4;
        }

        PrintAndLogEx(INFO, "* Calc DDOL");
        const struct tlv *ddol_tlv = tlvdb_get(tlv, 0x9f49, NULL);
        if (!ddol_tlv) {
            ddol_tlv = &default_ddol_tlv;
            PrintAndLogEx(INFO, "DDOL [9f49] not found. Using default DDOL");
        }

        struct tlv *ddol_data_tlv = dol_process(ddol_tlv, tlv, 0);
        if (!ddol_data_tlv) {
            PrintAndLogEx(ERR, "Error: Can't create DDOL TLV");
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 5;
        }

        PrintAndLogEx(INFO, "DDOL data[%zu]: %s", ddol_data_tlv->len, sprint_hex(ddol_data_tlv->value, ddol_data_tlv->len));

        PrintAndLogEx(INFO, "* Internal Authenticate");
        int res = EMVInternalAuthenticate(channel, true, (uint8_t *)ddol_data_tlv->value, ddol_data_tlv->len, buf, sizeof(buf), &len, &sw, NULL);
        if (res) {
            PrintAndLogEx(ERR, "Internal Authenticate error(%d): %4x, exiting..", res, sw);
            free(ddol_data_tlv);
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 6;
        }

        struct tlvdb *dda_db = NULL;
        if (buf[0] == 0x80) {
            if (len < 3) {
                PrintAndLogEx(WARNING, "Warning: Internal Authenticate format1 parsing error. length=%zu", len);
            } else {
                // parse response 0x80
                struct tlvdb *t80 = tlvdb_parse_multi(buf, len);
                const struct tlv *t80tlv = tlvdb_get_tlv(t80);

                // 9f4b Signed Dynamic Application Data
                dda_db = tlvdb_fixed(0x9f4b, t80tlv->len, t80tlv->value);
                tlvdb_add(tlv, dda_db);

                tlvdb_free(t80);

                if (decodeTLV) {
                    PrintAndLogEx(INFO, "* * Decode response format 1:");
                    TLVPrintFromTLV(dda_db);
                }
            }
        } else {
            dda_db = tlvdb_parse_multi(buf, len);
            if (!dda_db) {
                PrintAndLogEx(ERR, "Error: Can't parse Internal Authenticate result as TLV");
                free(ddol_data_tlv);
                emv_pk_free(pk);
                emv_pk_free(issuer_pk);
                emv_pk_free(icc_pk);
                return 7;
            }
            tlvdb_add(tlv, dda_db);

            if (decodeTLV)
                TLVPrintFromTLV(dda_db);
        }

        struct tlvdb *idn_db = emv_pki_recover_idn_ex(icc_pk, dda_db, ddol_data_tlv, true);
        free(ddol_data_tlv);
        if (!idn_db) {
            PrintAndLogEx(ERR, "Error: Can't recover IDN (ICC Dynamic Number)");
            tlvdb_free(dda_db);
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 8;
        }
        tlvdb_free(dda_db);

        // 9f4c ICC Dynamic Number
        const struct tlv *idn_tlv = tlvdb_get(idn_db, 0x9f4c, NULL);
        if (idn_tlv) {
            PrintAndLogEx(INFO, "IDN (ICC Dynamic Number) [%zu] %s", idn_tlv->len, sprint_hex_inrow(idn_tlv->value, idn_tlv->len));
            PrintAndLogEx(INFO, "DDA verified OK.");
            tlvdb_add(tlv, idn_db);
            tlvdb_free(idn_db);
        } else {
            PrintAndLogEx(ERR, "DDA verify error");
            tlvdb_free(idn_db);

            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 9;
        }
    }

    emv_pk_free(pk);
    emv_pk_free(issuer_pk);
    emv_pk_free(icc_pk);
    return 0;
}

int trCDA(struct tlvdb *tlv, struct tlvdb *ac_tlv, struct tlv *pdol_data_tlv, struct tlv *ac_data_tlv) {

    struct emv_pk *pk = get_ca_pk(tlv);
    if (!pk) {
        PrintAndLogEx(ERR, "Error: Key not found, exiting");
        return 2;
    }

    const struct tlv *sda_tlv = tlvdb_get(tlv, 0x21, NULL);
    if (!sda_tlv || sda_tlv->len < 1) {
        PrintAndLogEx(ERR, "Error: Can't find input list for Offline Data Authentication, exiting");
        emv_pk_free(pk);
        return 3;
    }

    struct emv_pk *issuer_pk = emv_pki_recover_issuer_cert(pk, tlv);
    if (!issuer_pk) {
        PrintAndLogEx(ERR, "Error: Issuer certificate not found, exiting");
        emv_pk_free(pk);
        return 2;
    }

    PrintAndLogEx(SUCCESS, "Issuer Public key recovered  RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(issuer_pk->rid, 5),
                  issuer_pk->index,
                  sprint_hex(issuer_pk->serial, 3)
                 );

    struct emv_pk *icc_pk = emv_pki_recover_icc_cert(issuer_pk, tlv, sda_tlv);
    if (!icc_pk) {
        PrintAndLogEx(ERR, "Error: ICC certificate not found, exiting");
        emv_pk_free(pk);
        emv_pk_free(issuer_pk);
        return 2;
    }

    PrintAndLogEx(SUCCESS, "ICC Public key recovered. RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(icc_pk->rid, 5),
                  icc_pk->index,
                  sprint_hex(icc_pk->serial, 3)
                 );

    // Signed Static Application Data (SSAD) check
    const struct tlv *ssad_tlv = tlvdb_get(tlv, 0x93, NULL);
    if (ssad_tlv && ssad_tlv->len > 1) {
        struct tlvdb *dac_db = emv_pki_recover_dac(issuer_pk, tlv, sda_tlv);
        if (dac_db) {
            const struct tlv *dac_tlv = tlvdb_get(dac_db, 0x9f45, NULL);
            PrintAndLogEx(SUCCESS, "Signed Static Application Data (SSAD) verified ( %s ) (%02hhx:%02hhx)", _GREEN_("ok"), dac_tlv->value[0], dac_tlv->value[1]);
            tlvdb_add(tlv, dac_db);
        } else {
            PrintAndLogEx(ERR, "Error: Signed Static Application Data (SSAD) verify error");
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            emv_pk_free(icc_pk);
            return 4;
        }
    }

    PrintAndLogEx(INFO, "* * Check Signed Dynamic Application Data (SDAD)");
    struct tlvdb *idn_db = emv_pki_perform_cda_ex(icc_pk, tlv, ac_tlv,
                                                  pdol_data_tlv, // pdol
                                                  ac_data_tlv,   // cdol1
                                                  NULL,          // cdol2
                                                  true);
    if (idn_db) {
        const struct tlv *idn_tlv = tlvdb_get(idn_db, 0x9f4c, NULL);
        PrintAndLogEx(INFO, "IDN (ICC Dynamic Number) [%zu] %s", idn_tlv->len, sprint_hex_inrow(idn_tlv->value, idn_tlv->len));
        PrintAndLogEx(SUCCESS, "CDA verified ( %s )", _GREEN_("ok"));
        tlvdb_add(tlv, idn_db);
    } else {
        PrintAndLogEx(ERR, "ERROR: CDA verify error");
    }

    emv_pk_free(pk);
    emv_pk_free(issuer_pk);
    emv_pk_free(icc_pk);
    return 0;
}

int RecoveryCertificates(struct tlvdb *tlvRoot, json_t *root) {
    struct emv_pk *pk = get_ca_pk(tlvRoot);
    if (!pk) {
        PrintAndLogEx(ERR, "ERROR: Key not found, exiting");
        return 1;
    }

    struct emv_pk *issuer_pk = emv_pki_recover_issuer_cert(pk, tlvRoot);
    if (!issuer_pk) {
        emv_pk_free(pk);
        PrintAndLogEx(WARNING, "WARNING: Issuer certificate not found, exiting");
        return 2;
    }

    PrintAndLogEx(SUCCESS, "Issuer Public key recovered  RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(issuer_pk->rid, 5),
                  issuer_pk->index,
                  sprint_hex(issuer_pk->serial, 3)
                 );

    JsonSaveBufAsHex(root, "$.ApplicationData.RID", issuer_pk->rid, 5);

    char *issuer_pk_c = emv_pk_dump_pk(issuer_pk);
    JsonSaveStr(root, "$.ApplicationData.IssuerPublicKeyDec", issuer_pk_c);
    JsonSaveBufAsHex(root, "$.ApplicationData.IssuerPublicKeyModulus", issuer_pk->modulus, issuer_pk->mlen);
    free(issuer_pk_c);

    const struct tlv *sda_tlv = tlvdb_get(tlvRoot, 0x21, NULL);
    struct emv_pk *icc_pk = emv_pki_recover_icc_cert(issuer_pk, tlvRoot, sda_tlv);
    if (!icc_pk) {
        emv_pk_free(pk);
        emv_pk_free(issuer_pk);
        PrintAndLogEx(WARNING, "WARNING: ICC certificate not found, exiting");
        return 2;
    }

    PrintAndLogEx(SUCCESS, "ICC Public key recovered     RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                  sprint_hex(icc_pk->rid, 5),
                  icc_pk->index,
                  sprint_hex(icc_pk->serial, 3)
                 );

    char *icc_pk_c = emv_pk_dump_pk(icc_pk);
    JsonSaveStr(root, "$.ApplicationData.ICCPublicKeyDec", icc_pk_c);
    JsonSaveBufAsHex(root, "$.ApplicationData.ICCPublicKeyModulus", icc_pk->modulus, icc_pk->mlen);
    free(icc_pk_c);
    return 0;
}
