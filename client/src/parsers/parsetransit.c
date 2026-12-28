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
// Transit card parsers, shared helpers and per technology dispatch
//-----------------------------------------------------------------------------

#include "parsetransit.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "commonutil.h"         // num_to_bytes
#include "fileutils.h"          // loadFileJSONrootArray
#include "jansson.h"
#include "ui.h"                 // PrintAndLogEx

#include "parsebip.h"
#include "parseallinone.h"
#include "parseandalucia.h"
#include "parseaic.h"
#include "parseaime.h"
#include "parsebanapass.h"
#include "parsebangkokmrt.h"
#include "parsebambu.h"
#include "parsedisneyinfinity.h"
#include "parseskylanders.h"
#include "parsesonicare.h"
#include "parsecharlie.h"
#include "parsechina.h"
#include "parsecifial.h"
#include "parsecsc.h"
#include "parseclipper.h"
#include "parseeasycard.h"
#include "parseerg.h"
#include "parsegautrain.h"
#include "parseholo.h"
#include "parseintercode.h"
#include "parseintercodemfdes.h"
#include "parseintertic.h"
#include "parseitso.h"
#include "parsebilheteunico.h"
#include "parsebonobus.h"
#include "parsehsl.h"
#include "parsehotel.h"
#include "parsehworld.h"
#include "parsehi.h"
#include "parseicash.h"
#include "parseintercard.h"
#include "parsekazan.h"
#include "parsekyiv.h"
#include "parseleap.h"
#include "parseorca.h"
#include "parseoyster.h"
#include "parsetampere.h"
#include "parsetouchngo.h"
#include "parseyargor.h"
#include "parseedy.h"
#include "parsefcf.h"
#include "parseunivcoop.h"
#include "parsedocard.h"
#include "parsejpbus.h"
#include "parsekmt.h"
#include "parsenanaco.h"
#include "parsentasu.h"
#include "parseokica.h"
#include "parserapica.h"
#include "parsewaon.h"
#include "parselisboaviva.h"
#include "parsemagnacarta.h"
#include "parsemetromoney.h"
#include "parsemetroq.h"
#include "parsemicroel.h"
#include "parsemizip.h"
#include "parsemobib.h"
#include "parsemrtul.h"
#include "parsemyki.h"
#include "parsenatbieb.h"
#include "parsenextfare.h"
#include "parsenextfareul.h"
#include "parsenol.h"
#include "parseoctopus.h"
#include "parseopal.h"
#include "parseopus.h"
#include "parseotago.h"
#include "parseovc.h"
#include "parsepisa.h"
#include "parseplantain.h"
#include "parseppk.h"
#include "parseravkav.h"
#include "parserenfe.h"
#include "parsericaricami.h"
#include "parsesalto.h"
#include "parseselecta.h"
#include "parsesmartrider.h"
#include "parsesocialmoscow.h"
#include "parsesuica.h"
#include "parsetmobilitat.h"
#include "parsetroika.h"
#include "parsetrea.h"
#include "parsetrt.h"
#include "parsevenezia.h"
#include "parsewarsaw.h"
#include "parsewashcity.h"
#include "parseumarsh.h"
#include "parseventra.h"
#include "parsezolotayakorona.h"
#include "parsetransitmfc.h"

#define TRANSIT_LABEL_WIDTH     17

//-----------------------------------------------------------------------------
// Bit and byte access
//-----------------------------------------------------------------------------

uint64_t transit_bits_be(const uint8_t *buf, size_t buflen, size_t off, uint8_t n) {
    uint64_t v = 0;
    for (uint8_t k = 0; k < n && k < 64; k++) {
        size_t b = off + k;
        uint8_t bit = 0;
        if (buf != NULL && (b >> 3) < buflen) {
            bit = (buf[b >> 3] >> (7 - (b & 7))) & 1;
        }
        v = (v << 1) | bit;
    }
    return v;
}

uint64_t transit_bits_le(const uint8_t *buf, size_t buflen, size_t off, uint8_t n) {
    uint64_t v = 0;
    for (uint8_t k = 0; k < n && k < 64; k++) {
        size_t b = off + k;
        if (buf != NULL && (b >> 3) < buflen && ((buf[b >> 3] >> (b & 7)) & 1)) {
            v |= (uint64_t)1 << k;
        }
    }
    return v;
}

void transit_set_bits_be(uint8_t *buf, size_t buflen, size_t off, uint8_t n, uint64_t v) {
    for (uint8_t k = 0; k < n && k < 64; k++) {
        size_t b = off + k;
        if ((b >> 3) >= buflen) {
            return;
        }
        uint8_t mask = (uint8_t)(1 << (7 - (b & 7)));
        if ((v >> (n - 1 - k)) & 1) {
            buf[b >> 3] |= mask;
        } else {
            buf[b >> 3] &= (uint8_t)~mask;
        }
    }
}

void transit_set_bits_le(uint8_t *buf, size_t buflen, size_t off, uint8_t n, uint64_t v) {
    for (uint8_t k = 0; k < n && k < 64; k++) {
        size_t b = off + k;
        if ((b >> 3) >= buflen) {
            return;
        }
        uint8_t mask = (uint8_t)(1 << (b & 7));
        if ((v >> k) & 1) {
            buf[b >> 3] |= mask;
        } else {
            buf[b >> 3] &= (uint8_t)~mask;
        }
    }
}

int64_t transit_sign_extend(uint64_t v, uint8_t n) {
    if (n == 0 || n >= 64) {
        return (int64_t)v;
    }
    uint64_t m = (uint64_t)1 << (n - 1);
    v &= ((uint64_t)1 << n) - 1;
    return (int64_t)((v ^ m) - m);
}

bool transit_is_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i]) {
            return false;
        }
    }
    return true;
}

int transit_luhn(const char *digits) {
    int sum = 0;
    size_t n = strlen(digits);
    for (size_t i = 0; i < n; i++) {
        int d = digits[n - 1 - i] - '0';
        if ((i & 1) == 0) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
    }
    return (10 - (sum % 10)) % 10;
}

int transit_bcd(uint8_t b) {
    if ((b >> 4) > 9 || (b & 0x0F) > 9) {
        return -1;
    }
    return ((b >> 4) * 10) + (b & 0x0F);
}

//-----------------------------------------------------------------------------
// Formatting
//-----------------------------------------------------------------------------

// Howard Hinnant's days_from_civil and its inverse
void transit_civil_from_days(int32_t z, int *year, unsigned *month, unsigned *day) {
    z += 719468;
    int32_t era = ((z >= 0) ? z : (z - 146096)) / 146097;
    uint32_t doe = (uint32_t)(z - (era * 146097));
    uint32_t yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
    int32_t y = (int32_t)yoe + (era * 400);
    uint32_t doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
    uint32_t mp = ((5 * doy) + 2) / 153;
    *day = doy - (((153 * mp) + 2) / 5) + 1;
    *month = (mp < 10) ? (mp + 3) : (mp - 9);
    *year = y + ((*month <= 2) ? 1 : 0);
}

int32_t transit_days_from_civil(int year, unsigned month, unsigned day) {
    int32_t y = year - ((month <= 2) ? 1 : 0);
    int32_t era = ((y >= 0) ? y : (y - 399)) / 400;
    uint32_t yoe = (uint32_t)(y - (era * 400));
    uint32_t doy = ((153 * ((month > 2) ? (month - 3) : (month + 9))) + 2) / 5 + day - 1;
    uint32_t doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
    return (era * 146097) + (int32_t)doe - 719468;
}

void transit_date_str(char *out, size_t outlen, int32_t days) {
    int y;
    unsigned m, d;
    transit_civil_from_days(days, &y, &m, &d);
    snprintf(out, outlen, "%04d-%02u-%02u", y, m, d);
}

void transit_datetime_str(char *out, size_t outlen, int64_t secs) {
    int64_t days = secs / 86400;
    int64_t rem = secs % 86400;
    if (rem < 0) {
        rem += 86400;
        days--;
    }
    int y;
    unsigned m, d;
    transit_civil_from_days((int32_t)days, &y, &m, &d);
    snprintf(out, outlen, "%04d-%02u-%02u %02u:%02u:%02u", y, m, d,
             (unsigned)(rem / 3600), (unsigned)((rem / 60) % 60), (unsigned)(rem % 60));
}

void transit_money_str(char *out, size_t outlen, int64_t minor, uint8_t decimals, const char *currency) {
    const char *sign = (minor < 0) ? "-" : "";
    uint64_t a = (minor < 0) ? (uint64_t)(-(minor + 1)) + 1 : (uint64_t)minor;
    const char *cur = (currency != NULL) ? currency : "";
    const char *sep = (cur[0] != '\0') ? " " : "";

    if (decimals == 0) {
        snprintf(out, outlen, "%s%" PRIu64 "%s%s", sign, a, sep, cur);
        return;
    }

    uint64_t div = 1;
    for (uint8_t i = 0; i < decimals; i++) {
        div *= 10;
    }
    snprintf(out, outlen, "%s%" PRIu64 ".%0*" PRIu64 "%s%s", sign, a / div, (int)decimals, a % div, sep, cur);
}

//-----------------------------------------------------------------------------
// Printing
//-----------------------------------------------------------------------------

#define TRANSIT_BANNER_WIDTH    60

void transit_print_section(const char *title) {
    static const char dashes[] = "------------------------------------------------------------";
    int pad = TRANSIT_BANNER_WIDTH - 5 - (int)strlen(title);
    if (pad < 3) {
        pad = 3;
    }
    PrintAndLogEx(INFO, "--- " _CYAN_("%s") " %.*s", title, pad, dashes);
}

void transit_print_header(const char *title) {
    PrintAndLogEx(NORMAL, "");
    transit_print_section(title);
}

void transit_print_kv(const char *label, const char *fmt, ...) {
    char lbl[TRANSIT_LABEL_WIDTH + 1];
    size_t n = strlen(label);
    if (n > TRANSIT_LABEL_WIDTH) {
        n = TRANSIT_LABEL_WIDTH;
    }
    memcpy(lbl, label, n);
    memset(lbl + n, '.', TRANSIT_LABEL_WIDTH - n);
    lbl[TRANSIT_LABEL_WIDTH] = '\0';

    char val[256];
    va_list args;
    va_start(args, fmt);
    vsnprintf(val, sizeof(val), fmt, args);
    va_end(args);

    PrintAndLogEx(SUCCESS, "%s %s", lbl, val);
}

// longest selftest label, plus three dots
#define TRANSIT_CHECK_WIDTH     33

static void transit_check_print(const char *what, const char *got, bool ok) {
    char lbl[TRANSIT_CHECK_WIDTH + 4];
    size_t n = strlen(what);
    if (n > TRANSIT_CHECK_WIDTH - 3) {
        n = TRANSIT_CHECK_WIDTH - 3;
    }
    memcpy(lbl, what, n);
    memset(lbl + n, '.', TRANSIT_CHECK_WIDTH - n);
    lbl[TRANSIT_CHECK_WIDTH] = '\0';
    PrintAndLogEx(INFO, "  %s %s ( %s )", lbl, got, ok ? _GREEN_("ok") : _RED_("fail"));
}

bool transit_check(const char *what, uint64_t got, uint64_t want) {
    bool ok = (got == want);
    char buf[24];
    snprintf(buf, sizeof(buf), "%" PRIu64, got);
    transit_check_print(what, buf, ok);
    return ok;
}

bool transit_check_str(const char *what, const char *got, const char *want) {
    bool ok = (got != NULL && want != NULL && strcmp(got, want) == 0);
    transit_check_print(what, got ? got : "(null)", ok);
    return ok;
}

int transit_selftest_result(const char *name, bool ok) {
    PrintAndLogEx(INFO, "%s selftest ( %s )", name, ok ? _GREEN_("ok") : _RED_("fail"));
    return ok ? PM3_SUCCESS : PM3_ESOFT;
}

//-----------------------------------------------------------------------------
// Lookup tables in resources, loaded once per file
//-----------------------------------------------------------------------------

#define TRANSIT_TABLES              64

static struct {
    char path[32];
    json_t *root;               // NULL when the file did not load
} transit_table_cache[TRANSIT_TABLES];

const json_t *transit_table(const char *path) {
    if (path == NULL) {
        return NULL;
    }

    size_t i = 0;
    for (; i < ARRAYLEN(transit_table_cache) && transit_table_cache[i].path[0] != 0; i++) {
        if (strcmp(transit_table_cache[i].path, path) == 0) {
            return transit_table_cache[i].root;
        }
    }

    if (i >= ARRAYLEN(transit_table_cache) || strlen(path) >= sizeof(transit_table_cache[i].path)) {
        return NULL;
    }

    json_t *root = NULL;
    if (loadFileJSONrootArray(path, (void **)&root, false) != PM3_SUCCESS) {
        root = NULL;
    }

    snprintf(transit_table_cache[i].path, sizeof(transit_table_cache[i].path), "%s", path);
    transit_table_cache[i].root = root;
    return root;
}

const char *transit_table_field(const char *path, const char *id, const char *field) {
    if (id == NULL || field == NULL) {
        return NULL;
    }

    const json_t *root = transit_table(path);
    for (size_t i = 0; root != NULL && i < json_array_size(root); i++) {
        const json_t *e = json_array_get(root, i);
        const char *sid = json_string_value(json_object_get(e, "id"));
        if (sid != NULL && strcmp(sid, id) == 0) {
            return json_string_value(json_object_get(e, field));
        }
    }
    return NULL;
}

const char *transit_station_field(const char *network, const char *id, const char *field) {
    if (network == NULL) {
        return NULL;
    }

    char path[32];
    snprintf(path, sizeof(path), "stations/%s", network);
    return transit_table_field(path, id, field);
}

//-----------------------------------------------------------------------------
// FeliCa and Calypso lookups
//-----------------------------------------------------------------------------

const transit_felica_system_t *transit_felica_find_system(const transit_felica_card_t *card, uint16_t system_code) {
    if (card == NULL || card->systems == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < card->system_count; i++) {
        if (card->systems[i].system_code == system_code) {
            return &card->systems[i];
        }
    }
    return NULL;
}

const transit_felica_service_t *transit_felica_find_service(const transit_felica_system_t *sys, uint16_t code) {
    if (sys == NULL || sys->services == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < sys->service_count; i++) {
        if (sys->services[i].code == code && sys->services[i].blocks != NULL) {
            return &sys->services[i];
        }
    }
    return NULL;
}

static int transit_helpers_selftest(void) {
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing transit helpers");

    const uint8_t b[] = { 0xA5, 0x3C };
    bool ok = true;
    ok &= transit_check("bits be 4..11", transit_bits_be(b, sizeof(b), 4, 8), 0x53);
    ok &= transit_check("bits le 4..11", transit_bits_le(b, sizeof(b), 4, 8), 0xCA);
    ok &= transit_check("bits be past end", transit_bits_be(b, sizeof(b), 12, 8), 0xC0);
    ok &= transit_check("sign extend 0xFFF/12", (uint64_t)transit_sign_extend(0xFFF, 12), (uint64_t) -1);

    uint8_t w[2] = {0};
    transit_set_bits_be(w, sizeof(w), 4, 8, 0x53);
    transit_set_bits_le(w, sizeof(w), 4, 4, 0xA);
    transit_set_bits_be(w, sizeof(w), 12, 4, 0xC);
    ok &= transit_check("set bits round trip", ((uint64_t)w[0] << 8) | w[1], 0xA53C);

    char s[40];
    transit_date_str(s, sizeof(s), TRANSIT_DAYS_TO_1997);
    ok &= transit_check_str("EN 1545 epoch", s, "1997-01-01");
    ok &= transit_check("days from civil 2000-03-01", (uint64_t)transit_days_from_civil(2000, 3, 1), 11017);
    transit_datetime_str(s, sizeof(s), 951782400 + 3723);
    ok &= transit_check_str("datetime", s, "2000-02-29 01:02:03");
    transit_money_str(s, sizeof(s), -1234, 2, "AUD");
    ok &= transit_check_str("money -12.34", s, "-12.34 AUD");
    transit_money_str(s, sizeof(s), 5, 2, NULL);
    ok &= transit_check_str("money 0.05", s, "0.05");
    transit_money_str(s, sizeof(s), 210, 0, "JPY");
    ok &= transit_check_str("money JPY", s, "210 JPY");
    return transit_selftest_result("Transit helpers", ok);
}


//-----------------------------------------------------------------------------
// Identification output
//-----------------------------------------------------------------------------

static void transit_ident_add(transit_idents_t *ids, const char *name, const char *region, const char *hint, transit_id_t id) {
    if (id == TRANSIT_ID_NONE || ids->count >= TRANSIT_MAX_IDENTS) {
        return;
    }
    transit_ident_t *t = &ids->ident[ids->count++];
    t->name = name;
    t->region = region;
    t->hint = hint;
    t->possible = (id == TRANSIT_ID_POSSIBLE);
}

void transit_print_idents(const transit_idents_t *ids) {
    for (uint8_t i = 0; ids != NULL && i < ids->count; i++) {
        const transit_ident_t *t = &ids->ident[i];
        if (t->possible) {
            transit_print_kv("Transit", "Possible " _YELLOW_("%s") " ( %s )", t->name, t->region);
        } else {
            transit_print_kv("Transit", _GREEN_("%s") " ( %s )", t->name, t->region);
        }
    }
}

void transit_print_ident_hints(const transit_idents_t *ids, const char *current_cmd) {
    for (uint8_t i = 0; ids != NULL && i < ids->count; i++) {
        const char *hint = ids->ident[i].hint;
        if (hint == NULL || (current_cmd != NULL && strcmp(hint, current_cmd) == 0)) {
            continue;
        }
        bool seen = false;
        for (uint8_t j = 0; j < i; j++) {
            seen |= (ids->ident[j].hint != NULL && strcmp(ids->ident[j].hint, hint) == 0);
        }
        if (seen == false) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("%s") "` to decode", hint);
        }
    }
}

bool transit_check_ident(const char *what, const transit_idents_t *ids, const char *name, transit_id_t want) {
    transit_id_t got = TRANSIT_ID_NONE;
    for (uint8_t i = 0; ids != NULL && i < ids->count; i++) {
        if (strcmp(ids->ident[i].name, name) == 0) {
            got = ids->ident[i].possible ? TRANSIT_ID_POSSIBLE : TRANSIT_ID_MATCH;
        }
    }
    return transit_check(what, got, want);
}

//-----------------------------------------------------------------------------
// MIFARE Classic key sets, matched against a dump or the keys an info command found
//-----------------------------------------------------------------------------

typedef bool (*transit_mfc_has_key_fn)(const void *ctx, uint8_t sector, uint8_t keytype, uint64_t key);

typedef struct {
    const uint8_t *dump;
    size_t dumplen;
} transit_mfc_dumpref_t;

static bool transit_mfc_dump_has(const void *ctx, uint8_t sector, uint8_t keytype, uint64_t key) {
    const transit_mfc_dumpref_t *d = ctx;
    if (keytype != TRANSIT_MFC_KEY_B && transit_mfc_key(d->dump, d->dumplen, sector, false) == key) {
        return true;
    }
    return (keytype != TRANSIT_MFC_KEY_A) && (transit_mfc_key(d->dump, d->dumplen, sector, true) == key);
}

static bool transit_mfc_info_has(const void *ctx, uint8_t sector, uint8_t keytype, uint64_t key) {
    const transit_mfc_info_t *info = ctx;
    for (uint8_t t = 0; t < 2; t++) {
        if ((keytype == t || keytype == TRANSIT_MFC_KEY_AB) && info->found[sector][t] && info->key[sector][t] == key) {
            return true;
        }
    }
    return false;
}

static bool transit_mfc_keyset_match(const transit_mfc_keyset_t *ks, transit_mfc_has_key_fn has, const void *ctx) {
    if (ks == NULL || ks->count == 0) {
        return false;
    }
    uint64_t listed = 0, matched = 0;
    for (uint8_t i = 0; i < ks->count; i++) {
        const transit_mfc_key_t *k = &ks->keys[i];
        if (k->sector >= TRANSIT_MFC_MAX_SECTORS) {
            return false;
        }
        uint64_t bit = 1ULL << k->sector;
        listed |= bit;
        if ((matched & bit) == 0 && has(ctx, k->sector, k->keytype, k->key)) {
            matched |= bit;
        }
    }
    return ks->any_sector ? (matched != 0) : (matched == listed);
}

bool transit_mfc_keyset_match_dump(const transit_mfc_keyset_t *ks, const uint8_t *dump, size_t dumplen) {
    transit_mfc_dumpref_t d = { dump, dumplen };
    return (dump != NULL) && transit_mfc_keyset_match(ks, transit_mfc_dump_has, &d);
}

bool transit_mfc_keyset_match_info(const transit_mfc_keyset_t *ks, const transit_mfc_info_t *info) {
    return (info != NULL) && transit_mfc_keyset_match(ks, transit_mfc_info_has, info);
}

uint8_t transit_mfc_uid_len(const uint8_t *dump, size_t dumplen) {
    if (dump == NULL || dumplen < 16) {
        return 0;
    }
    return ((dump[0] ^ dump[1] ^ dump[2] ^ dump[3]) == dump[4]) ? 4 : 7;
}

//-----------------------------------------------------------------------------
// DESFire application list
//-----------------------------------------------------------------------------

void transit_mfdes_info_from_dump(const desfire_dump_t *dump, transit_mfdes_info_t *info) {
    memset(info, 0, sizeof(*info));
    if (dump == NULL) {
        return;
    }
    info->aids_known = true;
    for (uint8_t i = 0; i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        info->aids[info->aidcount++] = dump->app[i].aid;
    }
    info->card = &dump->card_info;
}

bool transit_mfdes_info_has_aid(const transit_mfdes_info_t *info, uint32_t aid) {
    for (uint8_t i = 0; info != NULL && i < info->aidcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        if (info->aids[i] == aid) {
            return true;
        }
    }
    return false;
}

const desfire_dump_app_t *transit_mfdes_app(const desfire_dump_t *dump, uint32_t aid) {
    for (uint8_t i = 0; dump != NULL && i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        if (dump->app[i].aid == aid) {
            return &dump->app[i];
        }
    }
    return NULL;
}

const desfire_dump_file_t *transit_mfdes_file(const desfire_dump_app_t *app, uint8_t fid) {
    for (uint8_t i = 0; app != NULL && i < app->filecount && i < DESFIRE_MAX_FILE_COUNT; i++) {
        if (app->files[i].num == fid) {
            return &app->files[i];
        }
    }
    return NULL;
}

const uint8_t *transit_mfdes_file_data(const desfire_dump_t *dump, uint32_t aid, uint8_t fid, uint32_t minlen, uint32_t *len) {
    const desfire_dump_file_t *f = transit_mfdes_file(transit_mfdes_app(dump, aid), fid);
    if (f == NULL || f->read_ok == false || f->data == NULL || f->datalen < minlen) {
        return NULL;
    }
    if (len != NULL) {
        *len = f->datalen;
    }
    return f->data;
}

//-----------------------------------------------------------------------------
// Dispatch tables, one row per card system, NULL name ends a table.
// A row without detect only identifies.
//-----------------------------------------------------------------------------

#define TRANSIT_HINT_MFC        "hf mf autopwn"
#define TRANSIT_HINT_MFDES      "hf mfdes dump --no-auth"
#define TRANSIT_HINT_MFDES_INFO "hf mfdes info"
#define TRANSIT_HINT_MFU        "hf mfu dump"
#define TRANSIT_HINT_ST25TB     "hf 14b dump"
#define TRANSIT_HINT_FELICA     "hf felica dump"
#define TRANSIT_HINT_CALYPSO    "hf calypso info"

typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const uint8_t *dump, size_t dumplen);
    int (*parse)(const uint8_t *dump, size_t dumplen);
    int (*selftest)(void);
    const transit_mfc_keyset_t *keyset;                 // identify by sector keys
    transit_id_t (*identify)(const transit_mfc_info_t *info);
} transit_mfc_parser_t;

typedef struct {
    const char *name;
    const char *region;
    const char *hint;
    bool (*detect)(const desfire_dump_t *dump);
    int (*parse)(const desfire_dump_t *dump);
    int (*selftest)(void);
    transit_id_t (*identify)(const transit_mfdes_info_t *info);
    const transit_mfdes_file_t *summary;                // free files with card number, balance
    uint8_t summary_count;
} transit_mfdes_parser_t;

// Info commands read the same data as a dump, id_level is what a detect hit is worth
typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const uint8_t *data, size_t datalen);
    int (*parse)(const uint8_t *data, size_t datalen);
    int (*selftest)(void);
    transit_id_t id_level;
} transit_mfu_parser_t;

typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const uint8_t *data, size_t datalen, const uint8_t *uid);
    int (*parse)(const uint8_t *data, size_t datalen, const uint8_t *uid);
    int (*selftest)(void);
    transit_id_t id_level;
} transit_st25tb_parser_t;

typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const transit_felica_card_t *card);
    int (*parse)(const transit_felica_card_t *card);
    int (*selftest)(void);
    transit_id_t (*identify)(const uint16_t *system_codes, size_t count);
} transit_felica_parser_t;

typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const transit_calypso_card_t *card);
    int (*parse)(const transit_calypso_card_t *card);
    int (*selftest)(void);
    transit_id_t id_level;
} transit_calypso_parser_t;

typedef struct {
    const char *name;
    const char *region;
    bool (*detect)(const transit_china_card_t *card);
    int (*parse)(const transit_china_card_t *card);
    int (*selftest)(void);
    transit_id_t id_level;
} transit_china_parser_t;

static const transit_mfc_parser_t mfc_parsers[] = {
    {"Aime", "SEGA arcade card", is_valid_aime_card, aime_parser_parse, aime_selftest, &aime_keyset, NULL},
    {"Andalucia", "Consorcio de Transportes, Andalucia, Spain", is_valid_andalucia_card, andalucia_parser_parse, andalucia_selftest, &andalucia_keyset, NULL},
    {"Banapass", "Bandai Namco arcade card", is_valid_banapass_card, banapass_parser_parse, banapass_selftest, &banapass_keyset, NULL},
    {"Bangkok MRT", "Bangkok, Thailand", is_valid_bangkokmrt_card, bangkokmrt_parser_parse, bangkokmrt_selftest, &bangkokmrt_keyset, NULL},
    {"Bambu Lab", "Filament spool tag", is_valid_bambu_card, bambu_parser_parse, bambu_selftest, NULL, NULL},
    {"Bilhete Unico", "Sao Paulo, Brazil", is_valid_bilhete_card, bilhete_parser_parse, bilhete_selftest, NULL, NULL},
    {"Bip!", "Santiago, Chile", is_valid_bip_card, bip_parser_parse, bip_selftest, &bip_keyset, NULL},
    {"Bonobus", "Cadiz, Spain", is_valid_bonobus_card, bonobus_parser_parse, bonobus_selftest, &bonobus_keyset, NULL},
    {"Disney Infinity", "Toy figure", is_valid_disneyinfinity_card, disneyinfinity_parser_parse, disneyinfinity_selftest, NULL, NULL},
    {"CharlieCard", "MBTA, Boston", is_valid_charlie_card, charlie_parser_parse, charlie_selftest, &charlie_keyset, NULL},
    {"Dutch library pass", "public libraries, Netherlands", is_valid_natbieb_card, natbieb_parser_parse, natbieb_selftest, &natbieb_keyset, NULL},
    {"EasyCard", "Taipei, Taiwan", is_valid_easycard_card, easycard_parser_parse, easycard_selftest, NULL, easycard_identify},
    {"ERG", "Christchurch Metrocard / Manly Fast Ferry", is_valid_erg_card, erg_parser_parse, erg_selftest, NULL, erg_identify},
    {"Gautrain", "Gauteng, South Africa", is_valid_gautrain_card, gautrain_parser_parse, gautrain_selftest, NULL, gautrain_identify},
    {"HI! card", "location unknown", is_valid_hi_card, hi_parser_parse, hi_selftest, &hi_keyset, NULL},
    {"Hotel key", "Saflok / Onity / VingCard", is_valid_hotel_card, hotel_parser_parse, hotel_selftest, &hotel_keyset, NULL},
    {"H World", "hotel key, China", is_valid_hworld_card, hworld_parser_parse, hworld_selftest, &hworld_keyset, NULL},
    {"Cifial", "hotel key", is_valid_cifial_card, cifial_parser_parse, cifial_selftest, NULL, NULL},
    {"CSC Service Works", "laundry, USA", is_valid_csc_card, csc_parser_parse, csc_selftest, NULL, NULL},
    {"Kazan", "Kazan, Russia", is_valid_kazan_card, kazan_parser_parse, kazan_selftest, &kazan_keyset, NULL},
    {"KomuterLink", "KTM Komuter, Malaysia", is_valid_komuterlink_card, komuterlink_parser_parse, komuterlink_selftest, NULL, komuterlink_identify},
    {"Kyiv Metro", "Kyiv, Ukraine", is_valid_kyiv_card, kyiv_parser_parse, kyiv_selftest, &kyiv_keyset, NULL},
    {"Metromoney", "Tbilisi, Georgia", is_valid_metromoney_card, metromoney_parser_parse, metromoney_selftest, &metromoney_keyset, NULL},
    {"Metro Q", "Houston, USA", is_valid_metroq_card, metroq_parser_parse, metroq_selftest, NULL, metroq_identify},
    {"Microel", "vending, Italy", is_valid_microel_card, microel_parser_parse, microel_selftest, NULL, microel_identify},
    {"MiZIP", "vending / laundry", is_valid_mizip_card, mizip_parser_parse, mizip_selftest, NULL, NULL},
    {"Moscow Social card", "Moscow, Russia", is_valid_socialmoscow_card, socialmoscow_parser_parse, socialmoscow_selftest, &socialmoscow_keyset, NULL},
    {"Nextfare", "Cubic, Brisbane / Los Angeles / Minneapolis", is_valid_nextfare_card, nextfare_parser_parse, nextfare_selftest, NULL, nextfare_identify},
    {"Otago GoCard", "Dunedin / Queenstown, New Zealand", is_valid_otago_card, otago_parser_parse, otago_selftest, NULL, otago_identify},
    {"OV-chipkaart", "Netherlands", is_valid_ovc_card, ovc_parser_parse, ovc_selftest, NULL, ovc_identify},
    {"Oyster", "Transport for London", is_valid_oyster_card, oyster_parser_parse, oyster_selftest, NULL, oyster_identify},
    {"Podorozhnik", "Saint Petersburg, Russia", is_valid_plantain_card, plantain_parser_parse, plantain_selftest, &plantain_keyset, NULL},
    {"RENFE Regular", "Renfe, Spain", is_valid_renfe_regular_card, renfe_regular_parser_parse, renfe_regular_selftest, &renfe_regular_keyset, NULL},
    {"RENFE Suma 10", "Renfe Cercanias, Spain", is_valid_renfe_card, renfe_parser_parse, renfe_selftest, &renfe_keyset, NULL},
    {"SALTO", "access control", is_valid_salto_card, salto_parser_parse, salto_selftest, &salto_keyset, NULL},
    {"SevPPK", "Northern suburban rail, Russia", is_valid_sevppk_card, sevppk_parser_parse, sevppk_selftest, &sevppk_keyset, NULL},
    {"SKPPK", "North Caucasus suburban rail, Russia", is_valid_skppk_card, skppk_parser_parse, skppk_selftest, &skppk_keyset, NULL},
    {"SZPPK", "North-West suburban rail, Russia", is_valid_szppk_card, szppk_parser_parse, szppk_selftest, &szppk_keyset, NULL},
    {"TREA / Washtec", "car wash, Italy", is_valid_trea_card, trea_parser_parse, trea_selftest, NULL, NULL},
    {"RicaricaMi", "Milan, Italy", is_valid_ricaricami_card, ricaricami_parser_parse, ricaricami_selftest, NULL, ricaricami_identify},
    {"Selecta France", "vending, France", is_valid_selecta_card, selecta_parser_parse, selecta_selftest, NULL, selecta_identify},
    {"Skylanders", "Toy figure", is_valid_skylanders_card, skylanders_parser_parse, skylanders_selftest, &skylanders_keyset, NULL},
    {"SmartRider", "Transperth, Perth", is_valid_smartrider_card, smartrider_parser_parse, smartrider_selftest, &smartrider_keyset, NULL},
    {"Touch 'n Go", "Malaysia", is_valid_touchngo_card, touchngo_parser_parse, touchngo_selftest, NULL, touchngo_identify},
    {"Troika", "Moscow, Russia", is_valid_troika_card, troika_parser_parse, troika_selftest, &troika_keyset, NULL},
    {"Umarsh", "Russia", is_valid_umarsh_card, umarsh_parser_parse, umarsh_selftest, NULL, NULL},
    {"BUSIT", "Waikato / Rotorua SmartRide, New Zealand", is_valid_waikato_card, waikato_parser_parse, waikato_selftest, NULL, waikato_identify},
    {"Warsaw", "Warszawska Karta Miejska, Poland", is_valid_warsaw_card, warsaw_parser_parse, warsaw_selftest, NULL, warsaw_identify},
    {"WashCity", "car wash, Europe", is_valid_washcity_card, washcity_parser_parse, washcity_selftest, &washcity_keyset, NULL},
    {"YarGorTrans", "Yaroslavl, Russia", is_valid_yargor_card, yargor_parser_parse, yargor_selftest, NULL, NULL},
    {"Zolotaya Korona", "Russia", is_valid_zolotayakorona_card, zolotayakorona_parser_parse, zolotayakorona_selftest, NULL, zolotayakorona_identify},
    {"Zolotaya Korona Online", "Russia", is_valid_zkonline_card, zkonline_parser_parse, zkonline_selftest, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL, NULL, NULL}
};

static const transit_mfdes_file_t clipper_summary[] = {
    {CLIPPER_AID_CARD, CLIPPER_FID_IDENTITY}, {CLIPPER_AID_CARD, CLIPPER_FID_ECASH},
    {CLIPPER_AID_MOBILE, CLIPPER_FID_IDENTITY}, {CLIPPER_AID_MOBILE, CLIPPER_FID_ECASH},
};
static const transit_mfdes_file_t holo_summary[] = { {HOLO_AID, HOLO_FID_ID}, {HOLO_AID, HOLO_FID_TIME} };
static const transit_mfdes_file_t itso_summary[] = { {ITSO_AID, ITSO_FID_SHELL} };
static const transit_mfdes_file_t myki_summary[] = { {MYKI_AID_1, MYKI_FID_SERIAL} };
static const transit_mfdes_file_t nol_summary[] = { {NOL_AID_SERIAL, NOL_FID_SERIAL} };
static const transit_mfdes_file_t opal_summary[] = { {OPAL_AID, OPAL_FID_CARD} };
static const transit_mfdes_file_t orca_summary[] = { {ORCA_AID_INFO, ORCA_FID_SERIAL}, {ORCA_AID, ORCA_FID_BALANCE} };
static const transit_mfdes_file_t magnacarta_summary[] = { {MAGNACARTA_AID, MAGNACARTA_FID_BALANCE} };
static const transit_mfdes_file_t tampere_summary[] = { {TAMPERE_AID, TAMPERE_FID_SERIAL}, {TAMPERE_AID, TAMPERE_FID_VALUE} };
static const transit_mfdes_file_t hsl_summary[] = {
    {HSL_AID_V1, HSL_FID_INFO}, {HSL_AID_V1, HSL_FID_PURSE}, {HSL_AID_V2, HSL_FID_INFO}, {HSL_AID_V2, HSL_FID_PURSE},
    {HSL_AID_WALTTI, HSL_FID_INFO}, {HSL_AID_WALTTI, HSL_FID_PURSE},
};
static const transit_mfdes_file_t intercard_summary[] = { {INTERCARD_AID, INTERCARD_FID_BALANCE} };
static const transit_mfdes_file_t icash_summary[] = { {ICASH_AID, ICASH_FID_NUMBER}, {ICASH_AID, ICASH_FID_BALANCE} };

static const transit_mfdes_parser_t mfdes_parsers[] = {
    {"Clipper", "San Francisco Bay Area", TRANSIT_HINT_MFDES, is_valid_clipper_card, clipper_parser_parse, clipper_selftest, clipper_identify, clipper_summary, ARRAYLEN(clipper_summary)},
    {"Hafilat", "Abu Dhabi, UAE", TRANSIT_HINT_MFDES, is_valid_hafilat_card, hafilat_parser_parse, hafilat_selftest, hafilat_identify, NULL, 0},
    // everything decoded is in file 00, which info already reads
    {"HOLO", "Honolulu, Hawaii", TRANSIT_HINT_MFDES_INFO, is_valid_holo_card, holo_parser_parse, holo_selftest, holo_identify, holo_summary, ARRAYLEN(holo_summary)},
    {"HSL", "Helsinki / Waltti, Finland", TRANSIT_HINT_MFDES, is_valid_hsl_card, hsl_parser_parse, hsl_selftest, hsl_identify, hsl_summary, ARRAYLEN(hsl_summary)},
    {"iCash 2.0", "Taiwan", TRANSIT_HINT_MFDES, is_valid_icash_card, icash_parser_parse, icash_selftest, icash_identify, icash_summary, ARRAYLEN(icash_summary)},
    {"Intercard", "Germany / Switzerland", TRANSIT_HINT_MFDES, is_valid_intercard_card, intercard_parser_parse, intercard_selftest, intercard_identify, intercard_summary, ARRAYLEN(intercard_summary)},
    {"ITSO", "United Kingdom", TRANSIT_HINT_MFDES, is_valid_itso_card, itso_parser_parse, itso_selftest, itso_identify, itso_summary, ARRAYLEN(itso_summary)},
    {"Leap", "Dublin, Ireland", TRANSIT_HINT_MFDES, is_valid_leap_card, leap_parser_parse, leap_selftest, leap_identify, NULL, 0},
    {"MagnaCarta", "Germany", TRANSIT_HINT_MFDES, is_valid_magnacarta_card, magnacarta_parser_parse, magnacarta_selftest, magnacarta_identify, magnacarta_summary, ARRAYLEN(magnacarta_summary)},
    {"metroCARD", "Adelaide, Australia", TRANSIT_HINT_MFDES, is_valid_adelaide_card, adelaide_parser_parse, adelaide_selftest, adelaide_identify, NULL, 0},
    {"myki", "Melbourne, Australia", TRANSIT_HINT_MFDES, is_valid_myki_card, myki_parser_parse, myki_selftest, myki_identify, myki_summary, ARRAYLEN(myki_summary)},
    {"nol", "Dubai, UAE", TRANSIT_HINT_MFDES, is_valid_nol_card, nol_parser_parse, nol_selftest, nol_identify, nol_summary, ARRAYLEN(nol_summary)},
    {"Opal", "Sydney, Australia", TRANSIT_HINT_MFDES, is_valid_opal_card, opal_parser_parse, opal_selftest, opal_identify, opal_summary, ARRAYLEN(opal_summary)},
    {"ORCA", "Seattle, Washington", TRANSIT_HINT_MFDES, is_valid_orca_card, orca_parser_parse, orca_selftest, orca_identify, orca_summary, ARRAYLEN(orca_summary)},
    // card number is in the ATS, balance and trips need keys
    {"T-Mobilitat", "Barcelona, Spain", "hf mfdes info", is_valid_tmobilitat_card, tmobilitat_parser_parse, tmobilitat_selftest, tmobilitat_identify, NULL, 0},
    {"Tampere", "Tampere, Finland", TRANSIT_HINT_MFDES, is_valid_tampere_card, tampere_parser_parse, tampere_selftest, tampere_identify, tampere_summary, ARRAYLEN(tampere_summary)},
    {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0}
};

static const transit_mfu_parser_t mfu_parsers[] = {
    {"Troika Ultralight", "Moscow, Russia", is_valid_troika_ul_card, troika_ul_parser_parse, troika_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"TRT", "Tianjin Metro, China", is_valid_trt_card, trt_parser_parse, trt_selftest, TRANSIT_ID_POSSIBLE},
    {"Ventra", "Chicago Transit Authority", is_valid_ventra_card, ventra_parser_parse, ventra_selftest, TRANSIT_ID_POSSIBLE},
    {"Venezia Unica", "Venice, Italy", is_valid_venezia_ul_card, venezia_ul_parser_parse, venezia_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"Pisa Carta Mobile", "Pisa, Italy", is_valid_pisa_ul_card, pisa_ul_parser_parse, pisa_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"Compass", "TransLink, Vancouver", is_valid_compass_card, compass_parser_parse, compass_selftest, TRANSIT_ID_POSSIBLE},
    {"Clipper Ultralight", "San Francisco Bay Area", is_valid_clipper_ul_card, clipper_ul_parser_parse, clipper_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"Nextfare Ultralight", "unknown issuer", is_valid_nextfare_ul_card, nextfare_ul_parser_parse, nextfare_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"OV-chipkaart single-use", "Netherlands", is_valid_ovc_ul_card, ovc_ul_parser_parse, ovc_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"MRT Ultralight", "location unknown", is_valid_mrt_ul_card, mrt_ul_parser_parse, mrt_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"HSL Ultralight", "Helsinki / Tampere, Finland", is_valid_hsl_ul_card, hsl_ul_parser_parse, hsl_ul_selftest, TRANSIT_ID_POSSIBLE},
    {"Philips Sonicare", "Toothbrush head", is_valid_sonicare_card, sonicare_parser_parse, sonicare_selftest, TRANSIT_ID_MATCH},
    {"All-In-One", "Ride pass, location unknown", is_valid_allinone_card, allinone_parser_parse, allinone_selftest, TRANSIT_ID_POSSIBLE},
    {NULL, NULL, NULL, NULL, NULL, TRANSIT_ID_NONE}
};

static const transit_st25tb_parser_t st25tb_parsers[] = {
    {"Intertic", "France / Morocco", is_valid_intertic_card, intertic_parser_parse, intertic_selftest, TRANSIT_ID_POSSIBLE},
    {NULL, NULL, NULL, NULL, NULL, TRANSIT_ID_NONE}
};

static const transit_felica_parser_t felica_parsers[] = {
    {"Japan IC", "Suica / PASMO / ICOCA ..., Japan", is_valid_suica_card, suica_parser_parse, suica_selftest, suica_identify},
    {"Japan regional bus", "RYUTO / NorucA / NicoPa / emica / CI-CA, Japan", is_valid_jpbus_card, jpbus_parser_parse, jpbus_selftest, jpbus_identify},
    {"Octopus", "Hong Kong", is_valid_octopus_card, octopus_parser_parse, octopus_selftest, octopus_identify},
    {"Shenzhen Tong", "Shenzhen, China", NULL, NULL, NULL, szt_identify},
    {"Kartu Multi Trip", "KRL Commuterline, Jakarta", is_valid_kmt_card, kmt_parser_parse, kmt_selftest, kmt_identify},
    {"nanaco", "Seven & i e-money, Japan", is_valid_nanaco_card, nanaco_parser_parse, nanaco_selftest, nanaco_identify},
    {"WAON", "AEON e-money, Japan", is_valid_waon_card, waon_parser_parse, waon_selftest, waon_identify},
    {"N+ Card", "Nagasaki, Japan", is_valid_ntasu_card, ntasu_parser_parse, ntasu_selftest, ntasu_identify},
    {"Rapica", "Kagoshima, Japan", is_valid_rapica_card, rapica_parser_parse, rapica_selftest, rapica_identify},
    {"DO! card", "Asahikawa, Japan", is_valid_docard_card, docard_parser_parse, docard_selftest, docard_identify},
    {"OKICA", "Okinawa, Japan", is_valid_okica_card, okica_parser_parse, okica_selftest, okica_identify},
    {"Edy", "Japan", is_valid_edy_card, edy_parser_parse, edy_selftest, edy_identify},
    {"Amusement IC", "Arcade card, Japan", is_valid_aic_card, aic_parser_parse, aic_selftest, aic_identify},
    {"FCF Campus Card", "University student ID, Japan", is_valid_fcf_card, fcf_parser_parse, fcf_selftest, fcf_identify},
    {"University CO-OP", "Campus e-money, Japan", is_valid_univcoop_card, univcoop_parser_parse, univcoop_selftest, univcoop_identify},
    {NULL, NULL, NULL, NULL, NULL, NULL}
};

static const transit_calypso_parser_t calypso_parsers[] = {
    {"Navigo", "Ile-de-France Mobilites, Paris", is_valid_navigo_card, navigo_parser_parse, navigo_selftest, TRANSIT_ID_MATCH},
    {"Intercode", "France", is_valid_intercode_card, intercode_parser_parse, intercode_selftest, TRANSIT_ID_MATCH},
    {"Opus", "Montreal / Quebec", is_valid_opus_card, opus_parser_parse, opus_selftest, TRANSIT_ID_MATCH},
    {"Rav-Kav", "Israel", is_valid_ravkav_card, ravkav_parser_parse, ravkav_selftest, TRANSIT_ID_MATCH},
    {"MOBIB", "Brussels, Belgium", is_valid_mobib_card, mobib_parser_parse, mobib_selftest, TRANSIT_ID_MATCH},
    {"Lisboa Viva", "Lisbon, Portugal", is_valid_lisboaviva_card, lisboaviva_parser_parse, lisboaviva_selftest, TRANSIT_ID_MATCH},
    {"Venezia Unica", "Venice, Italy", is_valid_venezia_card, venezia_parser_parse, venezia_selftest, TRANSIT_ID_MATCH},
    {"Pisa Carta Mobile", "Pisa, Italy", is_valid_pisa_card, pisa_parser_parse, pisa_selftest, TRANSIT_ID_MATCH},
    {NULL, NULL, NULL, NULL, NULL, TRANSIT_ID_NONE}
};

static const transit_china_parser_t china_parsers[] = {
    {"China T-Union", "China, nationwide", is_valid_tunion_card, tunion_parser_parse, tunion_selftest, TRANSIT_ID_MATCH},
    {"City Union", "China, Shanghai and other cities", is_valid_cityunion_card, cityunion_parser_parse, cityunion_selftest, TRANSIT_ID_MATCH},
    {"Beijing Yikatong", "Beijing, China", is_valid_beijing_card, beijing_parser_parse, beijing_selftest, TRANSIT_ID_MATCH},
    {"Wuhan Tong", "Wuhan, China", is_valid_wuhantong_card, wuhantong_parser_parse, wuhantong_selftest, TRANSIT_ID_MATCH},
    {"Shenzhen Tong", "Shenzhen, China", is_valid_szt_cpu_card, szt_cpu_parser_parse, szt_cpu_selftest, TRANSIT_ID_MATCH},
    {NULL, NULL, NULL, NULL, NULL, TRANSIT_ID_NONE}
};

// Runs every self test of a table, all of them even after a failure
#define TRANSIT_RUN_SELFTESTS(table) do { \
        bool ok = (transit_helpers_selftest() == PM3_SUCCESS); \
        int cnt = 0; \
        for (size_t i = 0; table[i].name != NULL; i++) { \
            if (table[i].selftest != NULL) { \
                ok &= (table[i].selftest() == PM3_SUCCESS); \
                cnt++; \
            } \
        } \
        PrintAndLogEx(INFO, ""); \
        PrintAndLogEx(INFO, "%d transit parser selftest(s)", cnt); \
        return transit_selftest_result("Transit", ok); \
    } while (0)

// Runs the parser of every row whose detect matches
#define TRANSIT_RUN_PARSERS(table, valid, ...) do { \
        int hits = 0; \
        for (size_t i = 0; (valid) && table[i].name != NULL; i++) { \
            if (table[i].detect != NULL && table[i].detect(__VA_ARGS__)) { \
                (void)table[i].parse(__VA_ARGS__); \
                hits++; \
            } \
        } \
        return hits; \
    } while (0)

int transit_mfc_parse(const uint8_t *dump, size_t dumplen) {
    TRANSIT_RUN_PARSERS(mfc_parsers, dump != NULL, dump, dumplen);
}

static bool transit_mfc_probe_selftest(void);

int transit_mfc_selftest(void) {
    if (transit_mfc_probe_selftest() == false) {
        return transit_selftest_result("Transit", false);
    }
    TRANSIT_RUN_SELFTESTS(mfc_parsers);
}

// A keyset's signature: all keys with any_sector, else the keys of its first listed sector
static bool transit_mfc_is_signature(const transit_mfc_keyset_t *ks, uint8_t k) {
    return ks->any_sector || (ks->keys[k].sector == ks->keys[0].sector);
}

static bool transit_mfc_keytype_ok(const transit_mfc_key_t *e, uint8_t keytype) {
    return (e->keytype == keytype) || (e->keytype == TRANSIT_MFC_KEY_AB);
}

size_t transit_mfc_signature_keys(uint8_t sector, uint8_t keytype, uint8_t *keys, size_t maxkeys) {
    size_t n = 0;
    for (size_t i = 0; mfc_parsers[i].name != NULL; i++) {
        const transit_mfc_keyset_t *ks = mfc_parsers[i].keyset;
        for (uint8_t k = 0; ks != NULL && k < ks->count && n < maxkeys; k++) {
            const transit_mfc_key_t *e = &ks->keys[k];
            if (e->sector != sector || transit_mfc_keytype_ok(e, keytype) == false || transit_mfc_is_signature(ks, k) == false) {
                continue;
            }
            bool dup = false;
            for (size_t j = 0; j < n; j++) {
                dup |= (bytes_to_num(keys + (j * 6), 6) == e->key);
            }
            if (dup == false) {
                num_to_bytes(e->key, 6, keys + (n * 6));
                n++;
            }
        }
    }
    return n;
}

static bool transit_mfc_probe_one(transit_mfc_info_t *info, uint8_t sector, uint8_t keytype, const uint8_t *keys, size_t n,
                                  transit_mfc_check_fn check, void *ctx) {
    uint64_t found = 0;
    if (n == 0 || check(ctx, sector, keytype, keys, n, &found) == false) {
        return false;
    }
    info->found[sector][keytype] = true;
    info->key[sector][keytype] = found;
    return true;
}

void transit_mfc_probe(transit_mfc_info_t *info, uint8_t sectors, transit_mfc_check_fn check, void *ctx) {

    sectors = MIN(sectors, TRANSIT_MFC_MAX_SECTORS);

    // stage 1, one key A check per sector with the parsers' signature keys.
    // Signatures are A or A/B keys, so key A holds one of them on a real card.
    for (uint8_t s = 0; s < sectors; s++) {
        if (info->found[s][TRANSIT_MFC_KEY_A]) {
            continue;
        }
        uint8_t keys[16 * 6];
        size_t n = transit_mfc_signature_keys(s, TRANSIT_MFC_KEY_A, keys, 16);
        (void)transit_mfc_probe_one(info, s, TRANSIT_MFC_KEY_A, keys, n, check, ctx);
    }

    // stage 2, the remaining keys of parsers whose signature matched
    for (size_t i = 0; mfc_parsers[i].name != NULL; i++) {
        const transit_mfc_keyset_t *ks = mfc_parsers[i].keyset;
        bool hit = false;
        for (uint8_t k = 0; ks != NULL && k < ks->count && hit == false; k++) {
            const transit_mfc_key_t *e = &ks->keys[k];
            for (uint8_t t = 0; t < 2 && e->sector < sectors; t++) {
                hit |= transit_mfc_is_signature(ks, k) && transit_mfc_keytype_ok(e, t) &&
                       info->found[e->sector][t] && (info->key[e->sector][t] == e->key);
            }
        }
        for (uint8_t k = 0; hit && k < ks->count; k++) {
            const transit_mfc_key_t *e = &ks->keys[k];
            for (uint8_t t = 0; t < 2 && e->sector < sectors; t++) {
                if (transit_mfc_keytype_ok(e, t) == false) {
                    continue;
                }
                if (info->found[e->sector][t]) {
                    if (info->key[e->sector][t] == e->key) {
                        break;
                    }
                    continue;
                }
                uint8_t key[6];
                num_to_bytes(e->key, 6, key);
                if (transit_mfc_probe_one(info, e->sector, t, key, 1, check, ctx)) {
                    break;
                }
            }
        }
    }
}

typedef struct {
    const uint8_t *dump;
    size_t dumplen;
    uint32_t calls;
} transit_mfc_dump_ctx_t;

// key check against a dump's sector trailers, for the self tests
static bool transit_mfc_dump_check(void *ctx, uint8_t sector, uint8_t keytype, const uint8_t *keys, size_t n, uint64_t *found) {
    transit_mfc_dump_ctx_t *d = (transit_mfc_dump_ctx_t *)ctx;
    d->calls++;
    uint64_t have = transit_mfc_key(d->dump, d->dumplen, sector, keytype == TRANSIT_MFC_KEY_B);
    if (transit_mfc_block(d->dump, d->dumplen, sector, 0) == NULL) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (bytes_to_num(keys + (i * 6), 6) == have) {
            *found = have;
            return true;
        }
    }
    return false;
}

static uint32_t transit_mfc_info_probe_dump(const uint8_t *dump, size_t dumplen, transit_mfc_info_t *info) {
    memset(info, 0, sizeof(*info));
    transit_mfc_dump_ctx_t ctx = { dump, dumplen, 0 };
    transit_mfc_probe(info, TRANSIT_MFC_MAX_SECTORS, transit_mfc_dump_check, &ctx);
    info->block1 = transit_mfc_block(dump, dumplen, 0, 1);
    info->uidlen = transit_mfc_uid_len(dump, dumplen);
    info->uid = (info->uidlen > 0) ? dump : NULL;
    return ctx.calls;
}

// Probe cost: a foreign card costs one check per signature slot, a match only adds its own keys
static bool transit_mfc_probe_selftest(void) {
    uint32_t slots = 0;
    for (uint8_t s = 0; s < TRANSIT_MFC_MAX_SECTORS; s++) {
        uint8_t keys[16 * 6];
        slots += (transit_mfc_signature_keys(s, TRANSIT_MFC_KEY_A, keys, 16) > 0);
    }

    uint8_t dump[1024];
    memset(dump, 0, sizeof(dump));
    transit_mfc_info_t info;
    transit_idents_t ids;
    uint32_t calls = transit_mfc_info_probe_dump(dump, sizeof(dump), &info);
    bool ok = transit_check("probe checks, foreign card", calls, slots);
    ok &= transit_check("foreign card not identified", transit_mfc_identify(&info, &ids), 0);

    // Bip! keys, sector 0 is its signature, sector 1 the confirmation
    transit_mfc_set_key(dump, sizeof(dump), 0, false, 0x3A42F33AF429);
    transit_mfc_set_key(dump, sizeof(dump), 0, true, 0x1FC235AC1309);
    transit_mfc_set_key(dump, sizeof(dump), 1, false, 0x6338A371C0ED);
    transit_mfc_set_key(dump, sizeof(dump), 1, true, 0x243F160918D1);
    calls = transit_mfc_info_probe_dump(dump, sizeof(dump), &info);
    ok &= transit_check("probe checks, Bip!", calls, slots + 3);
    transit_mfc_identify(&info, &ids);
    ok &= transit_check_ident("Bip! via probe", &ids, "Bip!", TRANSIT_ID_MATCH);
    return ok;
}

int transit_mfc_identify(const transit_mfc_info_t *info, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; info != NULL && mfc_parsers[i].name != NULL; i++) {
        transit_id_t id = TRANSIT_ID_NONE;
        if (transit_mfc_keyset_match_info(mfc_parsers[i].keyset, info)) {
            id = TRANSIT_ID_MATCH;
        } else if (mfc_parsers[i].identify != NULL) {
            id = mfc_parsers[i].identify(info);
        }
        transit_ident_add(ids, mfc_parsers[i].name, mfc_parsers[i].region, TRANSIT_HINT_MFC, id);
    }
    return ids->count;
}

bool transit_mfc_check_identify(const char *what, const uint8_t *dump, size_t dumplen, const char *name, transit_id_t want) {
    transit_mfc_info_t info;
    (void)transit_mfc_info_probe_dump(dump, dumplen, &info);
    transit_idents_t ids;
    transit_mfc_identify(&info, &ids);
    return transit_check_ident(what, &ids, name, want);
}

int transit_mfdes_parse(const desfire_dump_t *dump) {
    TRANSIT_RUN_PARSERS(mfdes_parsers, dump != NULL, dump);
}

int transit_mfdes_selftest(void) {
    TRANSIT_RUN_SELFTESTS(mfdes_parsers);
}

int transit_mfdes_identify(const transit_mfdes_info_t *info, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; info != NULL && mfdes_parsers[i].name != NULL; i++) {
        transit_ident_add(ids, mfdes_parsers[i].name, mfdes_parsers[i].region, mfdes_parsers[i].hint, mfdes_parsers[i].identify(info));
    }
    return ids->count;
}

bool transit_mfdes_check_identify(const char *what, const desfire_dump_t *dump, const char *name, transit_id_t want) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    transit_idents_t ids;
    transit_mfdes_identify(&info, &ids);
    return transit_check_ident(what, &ids, name, want);
}

size_t transit_mfdes_summary_files(const transit_mfdes_info_t *info, transit_mfdes_file_t *files, size_t maxfiles) {
    size_t n = 0;
    for (size_t i = 0; info != NULL && mfdes_parsers[i].name != NULL; i++) {
        if (mfdes_parsers[i].identify(info) != TRANSIT_ID_MATCH) {
            continue;
        }
        for (uint8_t k = 0; k < mfdes_parsers[i].summary_count && n < maxfiles; k++) {
            if (transit_mfdes_info_has_aid(info, mfdes_parsers[i].summary[k].aid)) {
                files[n++] = mfdes_parsers[i].summary[k];
            }
        }
    }
    return n;
}

int transit_mfu_parse(const uint8_t *data, size_t datalen) {
    TRANSIT_RUN_PARSERS(mfu_parsers, data != NULL, data, datalen);
}

int transit_mfu_selftest(void) {
    TRANSIT_RUN_SELFTESTS(mfu_parsers);
}

int transit_mfu_identify(const uint8_t *data, size_t datalen, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; data != NULL && mfu_parsers[i].name != NULL; i++) {
        if (mfu_parsers[i].detect(data, datalen)) {
            transit_ident_add(ids, mfu_parsers[i].name, mfu_parsers[i].region, TRANSIT_HINT_MFU, mfu_parsers[i].id_level);
        }
    }
    return ids->count;
}

int transit_st25tb_parse(const uint8_t *data, size_t datalen, const uint8_t *uid) {
    TRANSIT_RUN_PARSERS(st25tb_parsers, data != NULL, data, datalen, uid);
}

int transit_st25tb_selftest(void) {
    TRANSIT_RUN_SELFTESTS(st25tb_parsers);
}

int transit_st25tb_identify(const uint8_t *data, size_t datalen, const uint8_t *uid, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; data != NULL && st25tb_parsers[i].name != NULL; i++) {
        if (st25tb_parsers[i].detect(data, datalen, uid)) {
            transit_ident_add(ids, st25tb_parsers[i].name, st25tb_parsers[i].region, TRANSIT_HINT_ST25TB, st25tb_parsers[i].id_level);
        }
    }
    return ids->count;
}

int transit_felica_parse(const transit_felica_card_t *card) {
    TRANSIT_RUN_PARSERS(felica_parsers, card != NULL, card);
}

int transit_felica_selftest(void) {
    TRANSIT_RUN_SELFTESTS(felica_parsers);
}

bool transit_felica_has_system_code(const uint16_t *system_codes, size_t count, uint16_t code) {
    for (size_t i = 0; system_codes != NULL && i < count; i++) {
        if (system_codes[i] == code) {
            return true;
        }
    }
    return false;
}

bool transit_felica_check_identify(const char *what, uint16_t system_code, const char *name, transit_id_t want) {
    // common area first, as a card lists it
    const uint16_t codes[] = { 0xFE00, system_code };
    transit_idents_t ids;
    transit_felica_identify(codes, ARRAYLEN(codes), &ids);
    return transit_check_ident(what, &ids, name, want);
}

int transit_felica_identify(const uint16_t *system_codes, size_t count, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; system_codes != NULL && felica_parsers[i].name != NULL; i++) {
        transit_ident_add(ids, felica_parsers[i].name, felica_parsers[i].region, TRANSIT_HINT_FELICA, felica_parsers[i].identify(system_codes, count));
    }
    return ids->count;
}

int transit_calypso_parse(const transit_calypso_card_t *card) {
    TRANSIT_RUN_PARSERS(calypso_parsers, card != NULL, card);
}

int transit_calypso_selftest(void) {
    TRANSIT_RUN_SELFTESTS(calypso_parsers);
}

int transit_calypso_identify(const transit_calypso_card_t *card, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; card != NULL && calypso_parsers[i].name != NULL; i++) {
        if (calypso_parsers[i].detect(card)) {
            transit_ident_add(ids, calypso_parsers[i].name, calypso_parsers[i].region, TRANSIT_HINT_CALYPSO, calypso_parsers[i].id_level);
        }
    }
    return ids->count;
}

bool transit_mfu_check_identify(const char *what, const uint8_t *data, size_t datalen, const char *name, transit_id_t want) {
    transit_idents_t ids;
    transit_mfu_identify(data, datalen, &ids);
    return transit_check_ident(what, &ids, name, want);
}

bool transit_st25tb_check_identify(const char *what, const uint8_t *data, size_t datalen, const char *name, transit_id_t want) {
    transit_idents_t ids;
    transit_st25tb_identify(data, datalen, NULL, &ids);
    return transit_check_ident(what, &ids, name, want);
}

bool transit_calypso_check_identify(const char *what, const transit_calypso_card_t *card, const char *name, transit_id_t want) {
    transit_idents_t ids;
    transit_calypso_identify(card, &ids);
    return transit_check_ident(what, &ids, name, want);
}

int transit_china_parse(const transit_china_card_t *card) {
    TRANSIT_RUN_PARSERS(china_parsers, card != NULL, card);
}

int transit_china_selftest(void) {
    TRANSIT_RUN_SELFTESTS(china_parsers);
}

int transit_china_identify(const transit_china_card_t *card, transit_idents_t *ids) {
    memset(ids, 0, sizeof(*ids));
    for (size_t i = 0; card != NULL && china_parsers[i].name != NULL; i++) {
        if (china_parsers[i].detect(card)) {
            transit_ident_add(ids, china_parsers[i].name, china_parsers[i].region, NULL, china_parsers[i].id_level);
        }
    }
    return ids->count;
}

bool transit_china_check_identify(const char *what, const transit_china_card_t *card, const char *name, transit_id_t want) {
    transit_idents_t ids;
    transit_china_identify(card, &ids);
    return transit_check_ident(what, &ids, name, want);
}
