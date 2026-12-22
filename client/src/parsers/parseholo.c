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
// HOLO (Honolulu) MIFARE DESFire files: file 00 has an HNL1 ID record with a
// serial at 08-0D, card-number suffix at 0E-0F, and a DER ECDSA signature at
// 1C. File 01 has a big-endian Unix timestamp at 08-0B.
// The P-192/SHA-256 signature covers the 7-byte UID and record bytes 00-1B.
// It binds the record to a UID; UID emulation can still replay both, so a valid
// signature alone does not authenticate the physical chip.
//-----------------------------------------------------------------------------

#include "parseholo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "commonutil.h"         // ARRAYLEN
#include "ui.h"                 // PrintAndLogEx
#include "util.h"               // sprint_hex_inrow
#include "crypto/libpcrypto.h"  // ecdsa_signature_verify
#include "parsetransit.h"

#define HOLO_UID_LEN            7
#define HOLO_OFF_UNKNOWN        0x05    // 3 bytes, meaning unknown
#define HOLO_OFF_TIME           0x08    // file 01, 4 byte big endian Unix time
#define HOLO_OFF_SERIAL         0x08    // 6 bytes, see the layout above
#define HOLO_OFF_LAST4          0x0E    // 2 BCD bytes
#define HOLO_FIELDS_LEN         0x10    // the record must reach this far to decode the fields
#define HOLO_HEADER_LEN         0x1C    // signed part of the record
#define HOLO_SIG_MAXLEN         56      // DER of two 24 byte integers, with room for sign bytes
#define HOLO_KEY_LEN            49      // uncompressed point on P-192
#define HOLO_COLLAPSE_MIN       8       // a field this long of one repeated byte is printed as a count

// Issuer public key, uncompressed point on P-192
static const uint8_t holo_issuer_key[HOLO_KEY_LEN] = {
    0x04,
    0x23, 0x4D, 0x46, 0xE1, 0x0F, 0x8A, 0x54, 0x61, 0x6C, 0x35, 0xF7, 0x6F,
    0x41, 0xE6, 0xCE, 0x46, 0xD1, 0x05, 0x19, 0x0A, 0xF6, 0x7F, 0xD3, 0x7A,
    0x93, 0x61, 0x21, 0x9C, 0x96, 0x1D, 0x7E, 0x01, 0xA4, 0x14, 0x4A, 0xEA,
    0x09, 0x58, 0x30, 0x49, 0x64, 0x96, 0xB0, 0x23, 0xE9, 0x2D, 0xC9, 0x61
};

// The name of the issuer key in the output.  Only HOLO can sign a record for
// that key, so the self test hands the parse and verify calls a test key of its
// own instead
#define HOLO_ISSUER_KEY_NAME    "HOLO issuer key"

typedef enum {
    HOLO_SIG_VALID = 0,
    HOLO_SIG_INVALID,           // the signature does not verify
    HOLO_SIG_NO_UID,            // UID unknown, so there is nothing to check against
    HOLO_SIG_BAD_LAYOUT,        // no DER signature where the record should have one
} holo_sig_t;

//-----------------------------------------------------------------------------
// Dump access
//-----------------------------------------------------------------------------

static const desfire_dump_app_t *holo_find_app(const desfire_dump_t *dump) {
    if (dump == NULL) {
        return NULL;
    }
    for (uint8_t i = 0; i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        if (dump->app[i].aid == HOLO_AID) {
            return &dump->app[i];
        }
    }
    return NULL;
}

// File contents when read and at least minlen long, NULL otherwise
static const uint8_t *holo_file_data(const desfire_dump_app_t *app, uint8_t fid, uint32_t minlen, uint32_t *len) {
    for (uint8_t i = 0; i < app->filecount && i < DESFIRE_MAX_FILE_COUNT; i++) {
        const desfire_dump_file_t *f = &app->files[i];
        if (f->num != fid) {
            continue;
        }
        if (f->read_ok == false || f->data == NULL || f->datalen < minlen) {
            return NULL;
        }
        if (len != NULL) {
            *len = f->datalen;
        }
        return f->data;
    }
    return NULL;
}

// File 01's timestamp in Unix seconds.  False when the file wasn't read
static bool holo_timestamp(const desfire_dump_app_t *app, uint32_t *secs) {
    const uint8_t *d = holo_file_data(app, HOLO_FID_TIME, HOLO_OFF_TIME + 4, NULL);
    if (d == NULL) {
        return false;
    }
    const uint8_t *t = d + HOLO_OFF_TIME;
    *secs = ((uint32_t)t[0] << 24) | ((uint32_t)t[1] << 16) | ((uint32_t)t[2] << 8) | t[3];
    return true;
}

// The 7 byte UID: from the anticollision when there was one, otherwise from
// GetVersion, whose third frame starts with the UID.  False when neither is known.
static bool holo_get_uid(const desfire_dump_t *dump, uint8_t *uid) {
    if (dump->card_info.uidlen == HOLO_UID_LEN) {
        memcpy(uid, dump->card_info.uid, HOLO_UID_LEN);
        return true;
    }
    if (dump->versionprodlen >= HOLO_UID_LEN) {
        memcpy(uid, dump->versionprod, HOLO_UID_LEN);
        return true;
    }
    return false;
}

//-----------------------------------------------------------------------------
// Card serial and card number
//-----------------------------------------------------------------------------

// BCD bytes as a digit string.  False when a nibble isn't 0..9, so the bytes
// can't be what the card prints
static bool holo_bcd_str(const uint8_t *b, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) {
        uint8_t hi = b[i] >> 4;
        uint8_t lo = b[i] & 0x0F;
        if (hi > 9 || lo > 9) {
            return false;
        }
        out[i * 2] = (char)('0' + hi);
        out[i * 2 + 1] = (char)('0' + lo);
    }
    out[n * 2] = '\0';
    return true;
}

// The 13 digit serial printed on the back: 6 BCD digits, then a 24 bit
// number as at least 7 decimal digits.  A 24 bit number can reach 8 digits
// (16777215), so out needs 15 bytes.  False when the BCD part isn't BCD
static bool holo_serial_str(const uint8_t *rec, char *out) {
    if (holo_bcd_str(rec + HOLO_OFF_SERIAL, 3, out) == false) {
        return false;
    }
    const uint8_t *n = rec + HOLO_OFF_SERIAL + 3;
    uint32_t num = ((uint32_t)n[0] << 16) | ((uint32_t)n[1] << 8) | n[2];
    snprintf(out + 6, 9, "%07u", (unsigned int)num);
    return true;
}

//-----------------------------------------------------------------------------
// Fields whose meaning isn't known
//-----------------------------------------------------------------------------

// What the four cards seen held in the non zero unknown fields
static const uint8_t holo_seen_05_07[3] = { 0x01, 0x00, 0x00 };
static const uint8_t holo_seen_f1_00[1] = { 0x01 };

#define HOLO_HEX_MAX            48      // bytes shown per raw field, longer ones end in "..."

// Bytes as spaced hex, "01 00 00".  out needs HOLO_HEX_MAX * 3 + 4 bytes
static void holo_hex(const uint8_t *d, size_t n, char *out) {
    static const char digit[] = "0123456789ABCDEF";
    size_t shown = n;
    if (shown > HOLO_HEX_MAX) {
        shown = HOLO_HEX_MAX;
    }
    char *o = out;
    for (size_t i = 0; i < shown; i++) {
        if (i > 0) {
            *o++ = ' ';
        }
        *o++ = digit[d[i] >> 4];
        *o++ = digit[d[i] & 0x0F];
    }
    if (shown < n) {
        memcpy(o, " ...", 4);
        o += 4;
    }
    *o = '\0';
}

// A field whose meaning isn't known, shown raw and set against what the four
// cards seen held there:  all zero when seen is NULL, else the bytes in seen.
// A card that differs is flagged, since that is where a meaning may show up.
//
// Padding runs to tens of bytes, and a line of hex zeros tells the reader
// nothing a count doesn't, so a long field of one repeated byte is collapsed
static void holo_print_unknown(const char *label, const uint8_t *d, size_t n, const uint8_t *seen) {
    if (n == 0) {
        return;
    }
    bool same = true;
    for (size_t i = 0; i < n; i++) {
        if (d[i] != ((seen != NULL) ? seen[i] : 0)) {
            same = false;
            break;
        }
    }

    if (same && seen == NULL && n >= HOLO_COLLAPSE_MIN) {
        transit_print_kv(label, "%zu bytes, all %02X ( unknown )", n, d[0]);
        return;
    }

    char hex[HOLO_HEX_MAX * 3 + 4];
    holo_hex(d, n, hex);
    if (same == false) {
        transit_print_kv(label, "%s ( unknown, " _YELLOW_("differs from the cards seen") " )", hex);
    } else if (seen == NULL) {
        transit_print_kv(label, "%s ( unknown, observed 0 )", hex);
    } else {
        transit_print_kv(label, "%s ( unknown, same on every card seen )", hex);
    }
}

//-----------------------------------------------------------------------------
// Signature
//-----------------------------------------------------------------------------

// Checks the signature of a file 00 record against the card's UID, with the
// public key it should have been signed by
static holo_sig_t holo_check_signature(const uint8_t *pubkey, const uint8_t *uid, const uint8_t *rec, uint32_t reclen) {

    if (uid == NULL) {
        return HOLO_SIG_NO_UID;
    }

    // the signature is a DER SEQUENCE right after the header
    if (reclen < HOLO_HEADER_LEN + 2 || rec[HOLO_HEADER_LEN] != 0x30) {
        return HOLO_SIG_BAD_LAYOUT;
    }
    size_t siglen = 2 + rec[HOLO_HEADER_LEN + 1];
    if (siglen > HOLO_SIG_MAXLEN || HOLO_HEADER_LEN + siglen > reclen) {
        return HOLO_SIG_BAD_LAYOUT;
    }

    // signed message: UID || header.  Local copies, the verify call takes non const buffers
    uint8_t msg[HOLO_UID_LEN + HOLO_HEADER_LEN];
    memcpy(msg, uid, HOLO_UID_LEN);
    memcpy(msg + HOLO_UID_LEN, rec, HOLO_HEADER_LEN);

    uint8_t sig[HOLO_SIG_MAXLEN];
    memcpy(sig, rec + HOLO_HEADER_LEN, siglen);

    uint8_t key[HOLO_KEY_LEN];
    memcpy(key, pubkey, sizeof(key));

    // hash = true: SHA-256 of the message, cut to the curve's 192 bits by mbedtls
    int res = ecdsa_signature_verify(MBEDTLS_ECP_DP_SECP192R1, key, msg, sizeof(msg), sig, siglen, true);
    return (res == 0) ? HOLO_SIG_VALID : HOLO_SIG_INVALID;
}

//-----------------------------------------------------------------------------
// Detection and output
//-----------------------------------------------------------------------------

transit_id_t holo_identify(const transit_mfdes_info_t *info) {
    return transit_mfdes_info_has_aid(info, HOLO_AID) ? TRANSIT_ID_MATCH : TRANSIT_ID_NONE;
}

bool is_valid_holo_card(const desfire_dump_t *dump) {
    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    return holo_identify(&info) == TRANSIT_ID_MATCH;
}

// The parse, with the key the signature is checked against and the name the
// output calls it by.  Only the self test passes anything but the issuer key
static int holo_parse_with_key(const desfire_dump_t *dump, const uint8_t *pubkey, const char *keyname) {

    const desfire_dump_app_t *app = holo_find_app(dump);
    if (app == NULL) {
        return PM3_EINVARG;
    }

    transit_print_header("HOLO");
    transit_print_kv("Issuer", "City and County of Honolulu ( INIT )");
    transit_print_kv("Application", "%06X", app->aid);

    uint32_t len = 0;
    const uint8_t *rec = holo_file_data(app, HOLO_FID_ID, 5, &len);
    if (rec == NULL) {
        PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes dump --no-auth") "`");
        return PM3_SUCCESS;
    }

    // File 00, every byte in order: the decoded fields, and the rest raw
    transit_print_section("File 00, ID record");

    if (memcmp(rec + 1, "HNL1", 4) != 0) {
        transit_print_kv("ID record", _RED_("not a HNL1 record"));
        return PM3_SUCCESS;
    }
    transit_print_kv("ID record", "HNL1, format %02X ( 00-04 )", rec[0]);

    if (len >= HOLO_FIELDS_LEN) {
        holo_print_unknown("Bytes 05-07", rec + HOLO_OFF_UNKNOWN, 3, holo_seen_05_07);

        char digits[16];
        if (holo_serial_str(rec, digits)) {
            transit_print_kv("Card serial", _YELLOW_("%s") " ( 08-0D )", digits);
        } else {
            transit_print_kv("Card serial", _RED_("not BCD") " ( 08-0D: %s )", sprint_hex_inrow(rec + HOLO_OFF_SERIAL, 6));
        }

        if (holo_bcd_str(rec + HOLO_OFF_LAST4, 2, digits)) {
            // the last of the 4 is the Luhn check digit of the full printed
            // number, which can't be checked without all 19 digits
            transit_print_kv("Card number", "... " _YELLOW_("%s") " ( 0E-0F, last 4 digits, the rest is only printed on the card; the last is its Luhn check digit )", digits);
        } else {
            transit_print_kv("Card number", _RED_("not BCD") " ( 0E-0F: %s )", sprint_hex_inrow(rec + HOLO_OFF_LAST4, 2));
        }
    }

    if (len >= HOLO_HEADER_LEN) {
        holo_print_unknown("Bytes 10-1B", rec + HOLO_FIELDS_LEN, HOLO_HEADER_LEN - HOLO_FIELDS_LEN, NULL);
    }

    // where the DER signature ends, so the bytes after it can be shown too
    uint32_t sig_end = HOLO_HEADER_LEN;
    if (len >= HOLO_HEADER_LEN + 2 && rec[HOLO_HEADER_LEN] == 0x30) {
        sig_end = HOLO_HEADER_LEN + 2 + rec[HOLO_HEADER_LEN + 1];
        if (sig_end > len) {
            sig_end = len;
        }
    }

    uint8_t uid[HOLO_UID_LEN];
    bool have_uid = holo_get_uid(dump, uid);
    holo_sig_t sig_status = holo_check_signature(pubkey, have_uid ? uid : NULL, rec, len);
    if (sig_status == HOLO_SIG_BAD_LAYOUT) {
        sig_end = HOLO_HEADER_LEN;
    }

    switch (sig_status) {
        case HOLO_SIG_VALID:
            transit_print_kv("Signature", _GREEN_("valid") " ( %02X-%02X, %s, P-192, covers UID %s )",
                             HOLO_HEADER_LEN, (unsigned int)(sig_end - 1), keyname, sprint_hex_inrow(uid, HOLO_UID_LEN));
            break;
        case HOLO_SIG_INVALID:
            transit_print_kv("Signature", _RED_("invalid") " for UID %s, record or UID does not match issuer signature ( %02X-%02X )",
                             sprint_hex_inrow(uid, HOLO_UID_LEN), HOLO_HEADER_LEN, (unsigned int)(sig_end - 1));
            break;
        case HOLO_SIG_NO_UID:
            transit_print_kv("Signature", _YELLOW_("not checked") ", card UID unknown");
            break;
        case HOLO_SIG_BAD_LAYOUT:
            transit_print_kv("Signature", _YELLOW_("not checked") ", no signature at offset %02X", HOLO_HEADER_LEN);
            break;
    }

    if (sig_end < len) {
        char label[24];    // "Bytes " plus two 8 digit hex values, the most the compiler assumes
        snprintf(label, sizeof(label), "Bytes %02X-%02X", (unsigned int)sig_end, (unsigned int)(len - 1));
        holo_print_unknown(label, rec + sig_end, len - sig_end, NULL);
    }

    // File 01, every byte in order
    uint32_t len1 = 0;
    const uint8_t *f1 = holo_file_data(app, HOLO_FID_TIME, 1, &len1);
    if (f1 == NULL) {
        return PM3_SUCCESS;
    }
    transit_print_section("File 01");

    holo_print_unknown("Byte 00", f1, 1, holo_seen_f1_00);
    if (len1 >= HOLO_OFF_TIME) {
        holo_print_unknown("Bytes 01-07", f1 + 1, HOLO_OFF_TIME - 1, NULL);
    }

    uint32_t secs = 0;
    if (holo_timestamp(app, &secs)) {
        if (secs == 0) {
            transit_print_kv("Timestamp", "none written ( 08-0B )");
        } else {
            char ts[32];
            transit_datetime_str(ts, sizeof(ts), secs);
            transit_print_kv("Timestamp", _YELLOW_("%s") " UTC ( 08-0B, first or last use is not known )", ts);
        }
    }

    if (len1 > HOLO_OFF_TIME + 4) {
        char label[24];    // "Bytes " plus two 8 digit hex values, the most the compiler assumes
        snprintf(label, sizeof(label), "Bytes %02X-%02X", (unsigned int)(HOLO_OFF_TIME + 4), (unsigned int)(len1 - 1));
        holo_print_unknown(label, f1 + HOLO_OFF_TIME + 4, len1 - HOLO_OFF_TIME - 4, NULL);
    }
    return PM3_SUCCESS;
}

int holo_parser_parse(const desfire_dump_t *dump) {
    return holo_parse_with_key(dump, holo_issuer_key, HOLO_ISSUER_KEY_NAME);
}

//-----------------------------------------------------------------------------
// Self test, a synthetic card
//
// No real card data:  the UID, serial, card number and timestamp are made up.
// The record is signed with a test key, because only HOLO can sign for the
// issuer key, and that key is passed to the verify and parse calls in the
// issuer key's place.  Its private half is SHA-256("HOLO parser self test key") mod n
// on P-192, so the vector can be made again.  The issuer key itself is checked
// for being a valid P-192 point here, and against real cards by hand.
//-----------------------------------------------------------------------------

// Uncompressed P-192 public key of the test key
static const uint8_t holo_test_key[HOLO_KEY_LEN] = {
    0x04, 0xCC, 0x82, 0xFA, 0x52, 0x8D, 0x33, 0x9B, 0x63, 0x70, 0x36, 0xEE,
    0xD9, 0x0A, 0x38, 0xFF, 0xE5, 0x99, 0x61, 0x5F, 0xBD, 0xE3, 0xB1, 0xBC,
    0x6E, 0xEA, 0x4D, 0x5C, 0xBC, 0x24, 0x98, 0x27, 0xC4, 0xB7, 0x41, 0xC3,
    0x87, 0x11, 0xD4, 0x11, 0xE0, 0x68, 0x10, 0xDA, 0x5A, 0x8D, 0xA5, 0x44,
    0xF7
};

// True when key is an uncompressed point on P-192
static bool holo_key_on_curve(const uint8_t *key, size_t keylen) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP192R1) == 0) &&
              (mbedtls_ecp_point_read_binary(&grp, &q, key, keylen) == 0) &&
              (mbedtls_ecp_check_pubkey(&grp, &q) == 0);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

static void holo_test_file(desfire_dump_file_t *f, uint8_t fid, uint8_t *data, uint32_t len) {
    f->num = fid;
    f->read_ok = true;
    f->data = data;
    f->datalen = len;
}

int holo_selftest(void) {

    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "Testing HOLO decode");

    static const uint8_t uid[HOLO_UID_LEN] = { 0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6 };

    // serial 101000 + 0x01E240 = 1010000123456, card number ending 1234.  The
    // s half of the signature has its top bit set, so DER pads it to 25 bytes
    // and the signature runs to 0x52, as on some real cards
    static uint8_t record[96] = {
        0x01, 0x48, 0x4E, 0x4C, 0x31, 0x01, 0x00, 0x00, 0x10, 0x10, 0x00, 0x01, 0xE2, 0x40, 0x12, 0x34,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x35, 0x02, 0x18,
        0x15, 0xCC, 0xA0, 0x0E, 0xCA, 0x4E, 0x6E, 0x05, 0x5D, 0x01, 0x11, 0x10, 0xBE, 0xAB, 0x8C, 0xAA,
        0x56, 0x3A, 0xA1, 0xB1, 0x5B, 0x6A, 0x07, 0x14, 0x02, 0x19, 0x00, 0xB9, 0x5A, 0x85, 0xF8, 0xE2,
        0x00, 0xF6, 0x54, 0xE6, 0xB4, 0xC0, 0xF8, 0x37, 0x50, 0x3E, 0x3A, 0x72, 0x01, 0x62, 0xCB, 0x91,
        0x35, 0x14, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    // timestamp 0x5F5E1000 = 1600000000 = 2020-09-13 12:26:40 UTC
    static uint8_t timefile[48] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5F, 0x5E, 0x10, 0x00
    };

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        return PM3_EMALLOC;
    }
    memcpy(dump->card_info.uid, uid, sizeof(uid));
    dump->card_info.uidlen = sizeof(uid);
    dump->appcount = 1;
    desfire_dump_app_t *app = &dump->app[0];
    app->aid = HOLO_AID;
    app->filecount = 2;
    holo_test_file(&app->files[0], HOLO_FID_ID, record, sizeof(record));
    holo_test_file(&app->files[1], HOLO_FID_TIME, timefile, sizeof(timefile));

    bool ok = true;
    ok &= transit_check("detected", is_valid_holo_card(dump), true);
    ok &= transit_mfdes_check_identify("identify", dump, "HOLO", TRANSIT_ID_MATCH);

    transit_mfdes_info_t info;
    transit_mfdes_info_from_dump(dump, &info);
    transit_mfdes_file_t sf[2];
    ok &= transit_check("summary files", transit_mfdes_summary_files(&info, sf, ARRAYLEN(sf)), 2);

    char digits[16];
    ok &= transit_check("serial decodes", holo_serial_str(record, digits), true);
    ok &= transit_check_str("serial", digits, "1010000123456");
    ok &= transit_check("last 4 decode", holo_bcd_str(record + HOLO_OFF_LAST4, 2, digits), true);
    ok &= transit_check_str("last 4", digits, "1234");
    ok &= transit_check("check digit", (uint64_t)(digits[3] - '0'), 4);

    uint32_t secs = 0;
    ok &= transit_check("timestamp read", holo_timestamp(app, &secs), true);
    char ts[32];
    transit_datetime_str(ts, sizeof(ts), secs);
    ok &= transit_check_str("timestamp", ts, "2020-09-13 12:26:40");

    ok &= transit_check("05-07 as seen", memcmp(record + HOLO_OFF_UNKNOWN, holo_seen_05_07, 3) == 0, true);
    char hex[HOLO_HEX_MAX * 3 + 4];
    holo_hex(record + HOLO_OFF_UNKNOWN, 3, hex);
    ok &= transit_check_str("raw hex", hex, "01 00 00");

    static const uint8_t not_bcd[] = { 0x9A };
    ok &= transit_check("non BCD rejected", holo_bcd_str(not_bcd, 1, digits), false);

    // the issuer key:  a typo in it would leave it off the curve
    ok &= transit_check("issuer key on P-192", holo_key_on_curve(holo_issuer_key, sizeof(holo_issuer_key)), true);
    ok &= transit_check("test record, issuer key", holo_check_signature(holo_issuer_key, uid, record, sizeof(record)), HOLO_SIG_INVALID);

    // the signature checks themselves, against the test key.  Compared here
    // rather than passed as the wanted value, so the line reads 1 and not 0
    ok &= transit_check("signature valid", holo_check_signature(holo_test_key, uid, record, sizeof(record)) == HOLO_SIG_VALID, true);

    // one changed bit in the signed header
    record[0x0F] ^= 0x01;
    ok &= transit_check("altered record rejected", holo_check_signature(holo_test_key, uid, record, sizeof(record)), HOLO_SIG_INVALID);
    record[0x0F] ^= 0x01;

    // the same record on another chip
    uint8_t other_uid[HOLO_UID_LEN];
    memcpy(other_uid, uid, sizeof(other_uid));
    other_uid[6] ^= 0x01;
    ok &= transit_check("other UID rejected", holo_check_signature(holo_test_key, other_uid, record, sizeof(record)), HOLO_SIG_INVALID);

    ok &= transit_check("no UID", holo_check_signature(holo_test_key, NULL, record, sizeof(record)), HOLO_SIG_NO_UID);

    app->aid = 0x534531;
    ok &= transit_check("other AID rejected", is_valid_holo_card(dump), false);
    ok &= transit_mfdes_check_identify("not identified", dump, "HOLO", TRANSIT_ID_NONE);
    app->aid = HOLO_AID;

    if (ok) {
        holo_parse_with_key(dump, holo_test_key, "self test key");
    }

    free(dump);
    return transit_selftest_result("HOLO", ok);
}
