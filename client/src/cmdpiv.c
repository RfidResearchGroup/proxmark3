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
// PIV commands
//-----------------------------------------------------------------------------

#include "cmdpiv.h"

#include "comms.h" // DropField
#include "cmdsmartcard.h" // smart_select
#include "cmdtrace.h"
#include "cliparser.h"
#include "cmdparser.h"
#include "commonutil.h"  // Mem[LB]eToUintXByte
#include "emv/tlv.h"
#include "proxmark3.h"
#include "cmdhf14a.h"
#include "fileutils.h"
#include "crypto/asn1utils.h"
#include "crypto/libpcrypto.h"
#include <mbedtls/x509_crt.h>
#include "protocols.h"

static int CmdHelp(const char *Cmd);

static uint8_t PIV_APPLET[9] = "\xA0\x00\x00\x03\x08\x00\x00\x10\x00";

enum piv_condition_t {
    PIV_MANDATORY,
    PIV_CONDITIONAL,
    PIV_OPTIONAL,
    PIV_INVALID = 0xff,
};

struct piv_container {
    uint32_t id;
    const uint8_t *tlv_tag;  // tag is between 1 and 3 bytes.
    size_t len;  // length of the hex-form if the tag (i.e. twice the byte size) for pretty printing
    enum piv_condition_t cond;
    const char *name;
};

#define PIV_TAG_ID(x) ((const uint8_t *)(x))
#define PIV_CONTAINER_FINISH { (~0), NULL, 0, PIV_INVALID, NULL }

// Source: SP800-73-4, Annex A
// https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-73-4.pdf
static const struct piv_container PIV_CONTAINERS[] = {
    {0xDB00, PIV_TAG_ID("\x5F\xC1\x07"), 3, PIV_MANDATORY,   "Card Capability Container"},
    {0x3000, PIV_TAG_ID("\x5F\xC1\x02"), 3, PIV_MANDATORY,   "Card Holder Unique Identifier"},
    {0x0101, PIV_TAG_ID("\x5F\xC1\x05"), 3, PIV_MANDATORY,   "X.509 Certificate for PIV Authentication (key ref 9A)"},
    {0x6010, PIV_TAG_ID("\x5F\xC1\x03"), 3, PIV_MANDATORY,   "Cardholder Fingerprints"},
    {0x9000, PIV_TAG_ID("\x5F\xC1\x06"), 3, PIV_MANDATORY,   "Security Object"},
    {0x6030, PIV_TAG_ID("\x5F\xC1\x08"), 3, PIV_MANDATORY,   "Cardholder Facial Image"},
    {0x0500, PIV_TAG_ID("\x5F\xC1\x01"), 3, PIV_MANDATORY,   "X.509 Certificate for Card Authentication (key ref 9E)"},
    {0x0100, PIV_TAG_ID("\x5F\xC1\x0A"), 3, PIV_CONDITIONAL, "X.509 Certificate for Digital Signature (key ref 9C)"},
    {0x0102, PIV_TAG_ID("\x5F\xC1\x0B"), 3, PIV_CONDITIONAL, "X.509 Certificate for Key Management (key ref 9D)"},
    {0x3001, PIV_TAG_ID("\x5F\xC1\x09"), 3, PIV_OPTIONAL,    "Printed Information"},
    {0x6050, PIV_TAG_ID("\x7E"), 1, PIV_OPTIONAL,    "Discovery Object"},
    {0x6060, PIV_TAG_ID("\x5F\xC1\x0C"), 3, PIV_OPTIONAL,    "Key History Object"},
    {0x1001, PIV_TAG_ID("\x5F\xC1\x0D"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 1 (key ref 82)"},
    {0x1002, PIV_TAG_ID("\x5F\xC1\x0E"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 2 (key ref 83)"},
    {0x1003, PIV_TAG_ID("\x5F\xC1\x0F"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 3 (key ref 84)"},
    {0x1004, PIV_TAG_ID("\x5F\xC1\x10"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 4 (key ref 85)"},
    {0x1005, PIV_TAG_ID("\x5F\xC1\x11"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 5 (key ref 86)"},
    {0x1006, PIV_TAG_ID("\x5F\xC1\x12"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 6 (key ref 87)"},
    {0x1007, PIV_TAG_ID("\x5F\xC1\x13"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 7 (key ref 88)"},
    {0x1008, PIV_TAG_ID("\x5F\xC1\x14"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 8 (key ref 89)"},
    {0x1009, PIV_TAG_ID("\x5F\xC1\x15"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 9 (key ref 8A)"},
    {0x100A, PIV_TAG_ID("\x5F\xC1\x16"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 10 (key ref 8B)"},
    {0x100B, PIV_TAG_ID("\x5F\xC1\x17"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 11 (key ref 8C)"},
    {0x100C, PIV_TAG_ID("\x5F\xC1\x18"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 12 (key ref 8D)"},
    {0x100D, PIV_TAG_ID("\x5F\xC1\x19"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 13 (key ref 8E)"},
    {0x100E, PIV_TAG_ID("\x5F\xC1\x1A"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 14 (key ref 8F)"},
    {0x100F, PIV_TAG_ID("\x5F\xC1\x1B"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 15 (key ref 90)"},
    {0x1010, PIV_TAG_ID("\x5F\xC1\x1C"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 16 (key ref 91)"},
    {0x1011, PIV_TAG_ID("\x5F\xC1\x1D"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 17 (key ref 92)"},
    {0x1012, PIV_TAG_ID("\x5F\xC1\x1E"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 18 (key ref 93)"},
    {0x1013, PIV_TAG_ID("\x5F\xC1\x1F"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 19 (key ref 94)"},
    {0x1014, PIV_TAG_ID("\x5F\xC1\x20"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 20 (key ref 95)"},
    {0x1015, PIV_TAG_ID("\x5F\xC1\x21"), 3, PIV_OPTIONAL,    "Cardholder Iris Images"},
    {0x1016, PIV_TAG_ID("\x7F\x61"), 2, PIV_OPTIONAL,    "Biometric Information Templates Group Template"},
    {0x1017, PIV_TAG_ID("\x5F\xC1\x22"), 3, PIV_OPTIONAL,    "Secure Messaging Certificate Signer"},
    {0x1018, PIV_TAG_ID("\x5F\xC1\x23"), 3, PIV_OPTIONAL,    "Pairing Code Reference Data Container"},
    PIV_CONTAINER_FINISH,
};

enum piv_tag_t {
    PIV_TAG_GENERIC,
    PIV_TAG_HEXDUMP,
    PIV_TAG_STRING,
    PIV_TAG_PRINTSTR,
    PIV_TAG_NUMERIC,
    PIV_TAG_YYYYMMDD,
    PIV_TAG_ENUM,
    PIV_TAG_TLV,
    PIV_TAG_GUID,
    PIV_TAG_CERT,
    PIV_TAG_FASCN,
    PIV_TAG_INTARRAY,
};

struct piv_tag {
    tlv_tag_t tag;
    const char *name;
    enum piv_tag_t type;
    const void *data;
};

struct piv_tag_enum {
    unsigned long value;
    const char *name;
};

#define PIV_ENUM_FINISH { (~0), NULL }

// From table 6-2 in SP800-78 specification
static const struct piv_tag_enum PIV_CRYPTO_ALG[] = {
    {0x00, "3 Key 3DES - ECB"},
    {0x03, "3 Key 3DES - ECB"}, // Not a typo, 2 identifiers for the same algorithm
    {0x06, "RSA 1024 bit"},
    {0x07, "RSA 2048 bit"},
    {0x08, "AES-128 ECB"},
    {0x0A, "AES-192 ECB"},
    {0x0C, "AES-256 ECB"},
    {0x11, "ECC P-256"},
    {0x14, "ECC P-384"},
    {0x27, "Cipher Suite 2"},
    {0x2E, "Cipher Suite 7"},
    PIV_ENUM_FINISH,
};

static const struct piv_tag_enum PIV_CERT_INFO[] = {
    {0x00, "Uncompressed"},
    {0x01, "GZIP Compressed"},
    PIV_ENUM_FINISH,
};

static const char *PIV_EXTLEN_INFO[] = {
    "Max command len w/o secure messaging",
    "Max response len w/o secure messaging",
    "Max command len w/ secure messaging",
    "Max response len w/ secure messaging",
    NULL
};

static const struct piv_tag piv_tags[] = {
    { 0x00,     "Unknown ???",                                                 PIV_TAG_HEXDUMP,  NULL },
    { 0x01,     "Name",                                                        PIV_TAG_PRINTSTR, NULL },
    { 0x02,     "Employee Affiliation",                                        PIV_TAG_PRINTSTR, NULL },
    { 0x04,     "Expiry Date",                                                 PIV_TAG_PRINTSTR, NULL },
    { 0x05,     "Agency Card Serial Number",                                   PIV_TAG_PRINTSTR, NULL },
    { 0x06,     "Issuer identification",                                       PIV_TAG_PRINTSTR, NULL },
    { 0x07,     "Organization Affiliation (Line 1)",                           PIV_TAG_PRINTSTR, NULL },
    { 0x08,     "Organization Affiliation (Line 2)",                           PIV_TAG_PRINTSTR, NULL },

    { 0x30,     "FASC-N",                                                      PIV_TAG_FASCN,    NULL },
    { 0x32,     "Organizational Identifier [deprecated]",                      PIV_TAG_HEXDUMP,  NULL },
    { 0x33,     "DUNS [deprecated]",                                           PIV_TAG_HEXDUMP,  NULL },
    { 0x34,     "GUID",                                                        PIV_TAG_GUID,     NULL },
    { 0x35,     "Expiry Date",                                                 PIV_TAG_YYYYMMDD, NULL },
    { 0x36,     "Cardholder UUID",                                             PIV_TAG_GUID,     NULL },
    { 0x3d,     "Authentication Key Map",                                      PIV_TAG_HEXDUMP,  NULL },
    { 0x3e,     "Issuer Asymmetric Signature",                                 PIV_TAG_CERT,     NULL },

    { 0x4f,     "Application Identifier (AID)",                                PIV_TAG_STRING,   NULL },

    { 0x50,     "Application Label",                                           PIV_TAG_PRINTSTR, NULL },
    { 0x53,     "Discretionary data (or template)",                            PIV_TAG_TLV,      NULL },
    { 0x5f2f,   "PIN Usage Policy",                                            PIV_TAG_HEXDUMP,  NULL },
    { 0x5f50,   "Issuer URL",                                                  PIV_TAG_PRINTSTR, NULL },

    { 0x61,     "Application Property Template",                               PIV_TAG_GENERIC,  NULL },

    { 0x70,     "Certificate",                                                 PIV_TAG_CERT,     NULL },
    { 0x71,     "CertInfo",                                                    PIV_TAG_ENUM,     PIV_CERT_INFO },
    { 0x72,     "MSCUID [deprecated]",                                         PIV_TAG_HEXDUMP,  NULL },
    { 0x79,     "Coexistent tag allocation authority",                         PIV_TAG_HEXDUMP,  NULL },
    { 0x7f21,   "Intermediate CVC",                                            PIV_TAG_HEXDUMP,  NULL },
    { 0x7f60,   "Biometric Information Template",                              PIV_TAG_GENERIC,  NULL },
    { 0x7f66,   "Extended length buffer information",                          PIV_TAG_INTARRAY, PIV_EXTLEN_INFO },

    { 0x80,     "Cryptographic algorithm identifier",                          PIV_TAG_ENUM,     PIV_CRYPTO_ALG },

    { 0x99,     "Pairing Code",                                                PIV_TAG_PRINTSTR, NULL },

    { 0xac,     "Cryptographic algorithms supported",                          PIV_TAG_GENERIC,  NULL },

    { 0xb4,     "Security Object Buffer (deprecated)",                         PIV_TAG_GENERIC,  NULL },
    { 0xba,     "Mapping of DG to Container ID",                               PIV_TAG_HEXDUMP,  NULL },
    { 0xbb,     "Security Object",                                             PIV_TAG_CERT,     NULL },
    { 0xbc,     "Fingerprint I & II or Image for Visual Verification",         PIV_TAG_GENERIC,  NULL },

    { 0xc1,     "keysWithOnCardCerts",                                         PIV_TAG_NUMERIC,  NULL },
    { 0xc2,     "keysWithOffCardCerts",                                        PIV_TAG_NUMERIC,  NULL },

    { 0xe3,     "Extended Application CardURL [deprecated]",                   PIV_TAG_GENERIC,  NULL },
    { 0xee,     "Buffer Length [deprecated]",                                  PIV_TAG_NUMERIC,  NULL },

    { 0xf0,     "Card Identifier",                                             PIV_TAG_STRING,   NULL },
    { 0xf1,     "Capability Container version number",                         PIV_TAG_NUMERIC,  NULL },
    { 0xf2,     "Capability Grammar version number",                           PIV_TAG_NUMERIC,  NULL },
    { 0xf3,     "Application Card URL",                                        PIV_TAG_PRINTSTR, NULL },
    { 0xf4,     "PKCS#15",                                                     PIV_TAG_NUMERIC,  NULL },
    { 0xf5,     "Registered Data Model Number",                                PIV_TAG_NUMERIC,  NULL },
    { 0xf6,     "Access Control Rule Table",                                   PIV_TAG_HEXDUMP,  NULL },
    { 0xf7,     "Card APDUs",                                                  PIV_TAG_GENERIC,  NULL },
    { 0xfa,     "Redirection Tag",                                             PIV_TAG_GENERIC,  NULL },
    { 0xfb,     "Capability Tuples (CT)",                                      PIV_TAG_GENERIC,  NULL },
    { 0xfc,     "Status Tuples (ST)",                                          PIV_TAG_GENERIC,  NULL },
    { 0xfd,     "Next CCC",                                                    PIV_TAG_GENERIC,  NULL },
    { 0xfe,     "Error Detection Code",                                        PIV_TAG_GENERIC,  NULL },
};

struct guid {
    uint32_t part1;
    uint16_t part2;
    uint16_t part3;
    uint8_t data[8];
};

static void parse_guid(const uint8_t *data, struct guid *guid) {
    if (guid == NULL) {
        return;
    }
    size_t ofs = 0;
    guid->part1 = MemBeToUint4byte(&data[ofs]);
    ofs += sizeof(uint32_t);
    guid->part2 = MemBeToUint2byte(&data[ofs]);
    ofs += sizeof(uint16_t);
    guid->part3 = MemBeToUint2byte(&data[ofs]);
    ofs += sizeof(uint16_t);
    for (size_t i = 0; i < sizeof(guid->data); i++) {
        guid->data[i] = data[ofs + i];
    }
}

static void piv_print_cb(void *data, const struct tlv *tlv, int level, bool is_leaf);
static bool piv_tag_dump(const struct tlv *tlv, int level);

static int piv_sort_tag(tlv_tag_t tag) {
    return (int)(tag >= 0x100 ? tag : tag << 8);
}

static int piv_tlv_compare(const void *a, const void *b) {
    const struct tlv *tlv = a;
    const struct piv_tag *tag = b;

    return piv_sort_tag(tlv->tag) - (piv_sort_tag(tag->tag));
}

static const struct piv_tag *piv_get_tag(const struct tlv *tlv) {
    const struct piv_tag *tag = bsearch(tlv, piv_tags, ARRAYLEN(piv_tags),
                                        sizeof(piv_tags[0]), piv_tlv_compare);
    return tag != NULL ? tag : &piv_tags[0];
}

static void piv_tag_dump_yyyymmdd(const struct tlv *tlv, const struct piv_tag *tag, int level) {
    bool is_printable = true;
    for (size_t i = 0; i < tlv->len; i++) {
        if ((tlv->value[i] < 0x30) || (tlv->value[i] > 0x39)) {
            is_printable = false;
            break;
        }
    }
    if (is_printable) {
        PrintAndLogEx(NORMAL, " " _YELLOW_("%c%c%c%c.%c%c.%c%c"),
                      tlv->value[0], tlv->value[1], tlv->value[2], tlv->value[3],
                      tlv->value[4], tlv->value[5],
                      tlv->value[6], tlv->value[7]
                     );
    } else {
        PrintAndLogEx(NORMAL, " " _YELLOW_("%04lu.%02lu.%02lu"),
                      tlv_value_numeric(tlv, 0, 4),
                      tlv_value_numeric(tlv, 4, 6),
                      tlv_value_numeric(tlv, 6, 8)
                     );
    }
}

static void piv_tag_dump_enum(const struct tlv *tlv, const struct piv_tag *tag, int level) {
    const struct piv_tag_enum *values = tag->data;
    for (size_t i = 0; values[i].name != NULL; i++) {
        if (values[i].value == tlv->value[0]) {
            PrintAndLogEx(NORMAL, " %" PRIu8 " - '" _YELLOW_("%s")"'",
                          tlv->value[0], values[i].name);
            return;
        }
    }
    PrintAndLogEx(NORMAL, " %" PRIu8 " - " _RED_("Unknown??"), tlv->value[0]);
}

static void piv_tag_dump_tlv(const struct tlv *tlv, const struct piv_tag *tag, int level) {
    // We don't use parsing methods because we need to discard constructed tags
    const unsigned char *buf = tlv->value;
    size_t left = tlv->len;

    while (left) {
        struct tlv sub_tlv;
        //const struct piv_tag *sub_tag;

        if (!tlv_parse_tl(&buf, &left, &sub_tlv)) {
            PrintAndLogEx(INFO, "%*sInvalid Tag-Len", (level * 4), " ");
            continue;
        }
        sub_tlv.value = buf;
        piv_tag_dump(&sub_tlv, level + 1);
        buf += sub_tlv.len;
        left -= sub_tlv.len;
    }

}

static void piv_tag_dump_int_array(const struct tlv *tlv, const struct piv_tag *tag, int level) {
    int index = 0;

    const char **labels = (const char **) tag->data;
    const unsigned char *buf =  tlv->value;
    size_t left = tlv->len;
    int max_labels = 0;

    while (labels[max_labels]) {
        max_labels++;
    }

    while (left) {
        struct tlv sub_tlv;
        unsigned long v = 0;
        if (!tlv_parse_tl(&buf, &left, &sub_tlv)) {
            PrintAndLogEx(INFO, "%*sInvalid Tag-Len", (level * 4), " ");
            continue;
        }
        sub_tlv.value = buf;
        if (index < max_labels) {
            PrintAndLogEx(INFO, "%*s--%2" PRIx32 "[%02z" PRIx32 "] '%s':" NOLF, (level * 4), " ", sub_tlv.tag, sub_tlv.len, labels[index]);
        } else {
            PrintAndLogEx(INFO, "%*s--%2" PRIx32 "[%02z" PRIx32 "] 'Unknown item index %" PRId32 "':" NOLF, (level * 4), " ", sub_tlv.tag, sub_tlv.len, index);
        }
        if (sub_tlv.len <= sizeof(v)) {
            // We have enough space to convert to integer
            for (int i = 0; i < sub_tlv.len; i++) {
                v = (v << 8) + sub_tlv.value[i];
            }
            PrintAndLogEx(NORMAL, _YELLOW_("%lu") " bytes (" _YELLOW_("%lx") ")", v, v);
        } else {
            // Number is to big. Just print hex value
            PrintAndLogEx(NORMAL, _YELLOW_("0x%s"), sprint_hex_inrow(sub_tlv.value, sub_tlv.len));
        }
        buf += sub_tlv.len;
        left -= sub_tlv.len;
        index++;
    }
}

static void piv_print_cert(const uint8_t *buf, const size_t len, int level) {
    char prefix[256] = {0};
    PrintAndLogEx(NORMAL, "");
    snprintf(prefix, sizeof(prefix), "%*s", 4 * level, " ");
    // TODO: when mbedTLS has a new release with the PCKS7 parser, we can replace the generic ASN.1 print
    // The pull request has been merged end of Nov 2022.
    asn1_print((uint8_t *) buf, len, prefix);
}

static void piv_print_fascn(const uint8_t *buf, const size_t len, int level) {
    const char *encoded[32] = {
        _RED_("?"),       // 0b00000
        "0",              // 0b00001
        "8",              // 0b00010
        _RED_("?"),       // 0b00011
        "4",              // 0b00100
        _RED_("?"),       // 0b00101
        _RED_("?"),       // 0b00110
        _RED_("?"),       // 0b00111
        "2",              // 0b01000
        _RED_("?"),       // 0b01001
        _RED_("?"),       // 0b01010
        _RED_("?"),       // 0b01011
        _RED_("?"),       // 0b01100
        "6",              // 0b01101
        _RED_("?"),       // 0b01110
        _RED_("?"),       // 0b01111
        "1",              // 0b10000
        _RED_("?"),       // 0b10001
        _RED_("?"),       // 0b10010
        "9",              // 0b10011
        _RED_("?"),       // 0b10100
        "5",              // 0b10101
        _GREEN_(" FS "),  // 0b10110
        _RED_("?"),       // 0b10111
        _RED_("?"),       // 0b11000
        "3",              // 0b11001
        _YELLOW_("SS "),  // 0b11010
        _RED_("?"),       // 0b11011
        "7",              // 0b11100
        _RED_("?"),       // 0b11101
        _RED_("?"),       // 0b11110
        _YELLOW_(" ES"),  // 0b11111
    };
    const uint8_t cycle[8] = {5, 2, 7, 4, 1, 6, 3, 8};

    PrintAndLogEx(INFO, "%*s" NOLF, 4 * level, " ");
    // Buffer is 40 bytes but last byte is LRC that we process separately
    for (int i = 0; i < 39; i++) {
        uint8_t tmp = buf[(5 * i) >> 3];
        uint8_t rot = cycle[i & 7];
        // rotate left to get the bits in place
        tmp = (tmp << rot) | (tmp >> (8 - rot));
        // append bits from next byte if needed
        if (rot < 5) {
            uint8_t tmp2 = buf[(5 * (i + 1)) >> 3];
            tmp2 = (tmp2 << rot) | (tmp2 >> (8 - rot));
            tmp &= 0x1f << rot;
            tmp |= tmp2 & ((1 << rot) - 1);
        }
        PrintAndLogEx(NORMAL, "%s" NOLF, encoded[tmp & 0x1f]);
    }
    uint8_t lrc = buf[24] & 0x1f;
    PrintAndLogEx(NORMAL, " LRC=[" _YELLOW_("%02" PRIx8) "]", lrc);
}

static bool piv_tag_dump(const struct tlv *tlv, int level) {
    if (tlv == NULL) {
        PrintAndLogEx(FAILED, "tlv is NULL");
        return false;
    }

    const struct piv_tag *tag = piv_get_tag(tlv);

    PrintAndLogEx(INFO, "%*s--%2" PRIu32 "[%02z" PRIx32 "] '%s':" NOLF, (level * 4), " ", tlv->tag, tlv->len, tag->name);

    switch (tag->type) {
        case PIV_TAG_GENERIC:
            PrintAndLogEx(NORMAL, "");
            break;
        case PIV_TAG_HEXDUMP:
            PrintAndLogEx(NORMAL, "");
            print_buffer(tlv->value, tlv->len, level + 1);
            break;
        case PIV_TAG_STRING:
            PrintAndLogEx(NORMAL, " '" _YELLOW_("%s")"'", sprint_hex_inrow(tlv->value, tlv->len));
            break;
        case PIV_TAG_NUMERIC:
            PrintAndLogEx(NORMAL, " " _YELLOW_("%lu"), tlv_value_numeric(tlv, 0, tlv->len * 2));
            break;
        case PIV_TAG_YYYYMMDD:
            piv_tag_dump_yyyymmdd(tlv, tag, level);
            break;
        case PIV_TAG_ENUM:
            piv_tag_dump_enum(tlv, tag, level + 1);
            break;
        case PIV_TAG_TLV:
            PrintAndLogEx(NORMAL, "");
            piv_tag_dump_tlv(tlv, tag, level);
            break;
        case PIV_TAG_PRINTSTR:
            PrintAndLogEx(NORMAL, " '" NOLF);
            for (size_t i = 0; i < tlv->len && tlv->value[i]; i++) {
                PrintAndLogEx(NORMAL, _YELLOW_("%c") NOLF, tlv->value[i]);
            }
            PrintAndLogEx(NORMAL, "'");
            break;
        case PIV_TAG_GUID:
            if (tlv->len != 16) {
                PrintAndLogEx(NORMAL, _RED_("<Invalid>"));
            } else {
                struct guid guid = {0};
                parse_guid(tlv->value, &guid);
                PrintAndLogEx(NORMAL, " " _YELLOW_("{%08" PRIx32 "-%04" PRIx16 "-%04" PRIx16 "-") NOLF, guid.part1, guid.part2, guid.part3);
                for (size_t i = 0; i < 8; i++) {
                    PrintAndLogEx(NORMAL, _YELLOW_("%02" PRIx8) NOLF, guid.data[i]);
                }
                PrintAndLogEx(NORMAL, _YELLOW_("}"));
            }
            break;
        case PIV_TAG_CERT:
            piv_print_cert(tlv->value, tlv->len, level + 2);
            break;
        case PIV_TAG_FASCN:
            PrintAndLogEx(NORMAL, " '" _YELLOW_("%s")"'", sprint_hex_inrow(tlv->value, tlv->len));
            if (tlv->len == 25) {
                piv_print_fascn(tlv->value, tlv->len, level + 2);
            }
            break;
        case PIV_TAG_INTARRAY:
            piv_tag_dump_int_array(tlv, tag, level + 2);
            break;
    };

    return true;
}

static void piv_print_cb(void *data, const struct tlv *tlv, int level, bool is_leaf) {
    piv_tag_dump(tlv, level);
    if (is_leaf) {
        print_buffer(tlv->value, tlv->len, level);
    }
}

static void PrintTLV(const struct tlvdb *tlvdb) {
    if (tlvdb) {
        tlvdb_visit(tlvdb, piv_print_cb, NULL, 0);
    }
}

static void PrintTLVFromBuffer(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return;
    }
    struct tlvdb_root *root = calloc(1, sizeof(*root) + len);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return;
    }
    root->len = len;
    memcpy(root->buf, buf, len);
    if (tlvdb_parse_root_multi(root) == true) {
        PrintTLV(&(root->db));
    } else {
        PrintAndLogEx(WARNING, "TLV ERROR: Can't parse buffer as TLV tree.");
    }
    tlvdb_root_free(root);
}

static int PivGetData(Iso7816CommandChannel channel, const uint8_t tag[], size_t tag_len, bool verbose, struct tlvdb_root **result, uint16_t *sw) {
    uint8_t apdu_data[5] = {0x5c, 0x00};

    *result = NULL;
    *sw = 0;

    if (tag_len < 1 || tag_len > 3) {
        return PM3_EINVARG;
    }

    apdu_data[1] = tag_len;
    memcpy(&apdu_data[2], tag, tag_len);

    sAPDU_t apdu = {
        .CLA = 0x00,
        .INS = 0xCB,
        .P1 = 0x3F,
        .P2 = 0xFF,
        .Lc = tag_len + 2,
        .data = apdu_data
    };

    // Answer can be chained. Let's use a dynamically allocated buffer.
    size_t capacity = PM3_CMD_DATA_SIZE;
    struct tlvdb_root *root = calloc(1, sizeof(*root) + capacity);
    if (root == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    root->len = 0;

    size_t more_data = 0;
    do {
        size_t received = 0;
        int res = Iso7816ExchangeEx(channel, false, true, apdu, (more_data != 0), more_data, &(root->buf[root->len]), capacity - root->len, &received, sw);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Sending APDU failed with code %d", res);
            free(root);
            return res;
        }
        root->len += received;
        if (((*sw) & 0xff00) == 0x6100) {
            // More data
            more_data = (*sw) & 0xff;
            if (more_data == 0x00 || more_data > MAX_APDU_SIZE) {
                more_data = MAX_APDU_SIZE;
            }
            apdu.CLA = 0x00;
            apdu.INS = 0xC0;
            apdu.P1 = 0x00;
            apdu.P2 = 0x00;
            apdu.Lc = 0;
            apdu.data = NULL;
            if ((capacity - root->len) < PM3_CMD_DATA_SIZE) {
                PrintAndLogEx(DEBUG, "Adding more capacity to buffer...");
                capacity += PM3_CMD_DATA_SIZE;
                struct tlvdb_root *new_root = realloc(root, sizeof(*root) + capacity);
                if (new_root == NULL) {
                    PrintAndLogEx(WARNING, "Failed to allocate memory");
                    //free(root);
                    tlvdb_root_free(root);
                    return PM3_EMALLOC;
                }
                root = new_root;
            }
        }
        if ((*sw) == ISO7816_OK) {
            more_data = 0;
        }
    } while (more_data > 0);

    // Now we can try parse the TLV and return it
    *result = root;
    if (*sw == ISO7816_OK && tlvdb_parse_root(root) == true) {
        return PM3_SUCCESS;
    }
    if (verbose == true) {
        PrintAndLogEx(WARNING, "Couldn't parse TLV answer.");
    }
    return PM3_SUCCESS;
}

static int PivGetDataByCidAndPrint(Iso7816CommandChannel channel, const struct piv_container *cid, bool decodeTLV, bool verbose) {
    struct tlvdb_root *root = NULL;

    if (cid == NULL) {
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Getting %s [" _GREEN_("%s") "]", cid->name, sprint_hex_inrow(cid->tlv_tag, cid->len));

    uint16_t sw = 0;

    if (PivGetData(channel, cid->tlv_tag, cid->len, verbose, &root, &sw) == PM3_SUCCESS) {
        switch (sw) {
            case ISO7816_OK:
                if (decodeTLV == true) {
                    PrintTLV(&(root->db));
                } else {
                    print_buffer(root->buf, root->len, 0);
                }
                break;
            case ISO7816_FILE_NOT_FOUND:
                PrintAndLogEx(FAILED, "Container not found.");
                break;
            case ISO7816_SECURITY_STATUS_NOT_SATISFIED:
                PrintAndLogEx(WARNING, "Security conditions not met.");
                break;
            default:
                if (verbose == true) {
                    PrintAndLogEx(INFO, "APDU response status: %04" PRIx16 " - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
                }
                break;
        }
        tlvdb_root_free(root);
    }
    return PM3_SUCCESS;
}

static int PivGetDataByTagAndPrint(Iso7816CommandChannel channel, const uint8_t tag[], size_t tag_len, bool decodeTLV, bool verbose) {
    int idx = 0;

    for (; PIV_CONTAINERS[idx].len != 0; idx++) {
        if ((tag_len == PIV_CONTAINERS[idx].len) && (memcmp(tag, PIV_CONTAINERS[idx].tlv_tag, tag_len) == 0)) {
            break;
        }
    }
    if (PIV_CONTAINERS[idx].len == 0) {
        struct piv_container cid = {0x00, tag, tag_len, PIV_OPTIONAL, "Getting unknown contained ID"};
        return PivGetDataByCidAndPrint(channel, &cid, decodeTLV, verbose);
    }
    return PivGetDataByCidAndPrint(channel, &(PIV_CONTAINERS[idx]), decodeTLV, verbose);
}

// command chaining, 240 bytes fits a 256 byte frame
#define PIV_CHAIN_LEN     240
#define PIV_MAX_NONCE_LEN 256
#define PIV_MAX_SIG_LEN   256

#define PIV_ALG_RSA1024   0x06
#define PIV_ALG_RSA2048   0x07
#define PIV_ALG_P256      0x11
#define PIV_ALG_P384      0x14

static const char *piv_alg_name(uint8_t alg_id) {
    for (size_t i = 0; PIV_CRYPTO_ALG[i].name != NULL; i++) {
        if (PIV_CRYPTO_ALG[i].value == alg_id) {
            return PIV_CRYPTO_ALG[i].name;
        }
    }
    return "n/a";
}

static bool piv_alg_is_rsa(uint8_t alg_id) {
    return (alg_id == PIV_ALG_RSA1024) || (alg_id == PIV_ALG_RSA2048);
}

static const char *piv_key_name(uint8_t key_id) {
    switch (key_id) {
        case 0x9A:
            return "PIV Authentication";
        case 0x9C:
            return "Digital Signature";
        case 0x9D:
            return "Key Management";
        case 0x9E:
            return "Card Authentication";
        default:
            return (key_id >= 0x82 && key_id <= 0x95) ? "Retired Key Management" : "n/a";
    }
}

// container tag of the certificate for a key, false if the key has none
static bool piv_key_cert_tag(uint8_t key_id, uint8_t tag[3]) {
    tag[0] = 0x5F;
    tag[1] = 0xC1;
    switch (key_id) {
        case 0x9A:
            tag[2] = 0x05;
            return true;
        case 0x9C:
            tag[2] = 0x0A;
            return true;
        case 0x9D:
            tag[2] = 0x0B;
            return true;
        case 0x9E:
            tag[2] = 0x01;
            return true;
        default:
            tag[2] = 0x0D + (key_id - 0x82);
            return (key_id >= 0x82 && key_id <= 0x95);
    }
}

// value of the first `tag` in a flat list of TLVs
static bool piv_find_tlv(const uint8_t *buf, size_t len, tlv_tag_t tag, struct tlv *out) {
    while (len > 0) {
        if ((tlv_parse_tl(&buf, &len, out) == false) || (out->len > len)) {
            return false;
        }

        if (out->tag == tag) {
            out->value = buf;
            return true;
        }
        buf += out->len;
        len -= out->len;
    }
    return false;
}

// crt must be initialized
static int piv_read_cert(Iso7816CommandChannel channel, uint8_t key_id, mbedtls_x509_crt *crt) {
    uint8_t tag[3] = {0};
    if (piv_key_cert_tag(key_id, tag) == false) {
        return PM3_EINVARG;
    }

    struct tlvdb_root *root = NULL;
    uint16_t sw = 0;
    int res = PivGetData(channel, tag, sizeof(tag), false, &root, &sw);
    if (res != PM3_SUCCESS) {
        return res;
    }

    res = PM3_ESOFT;
    struct tlv data = {0};
    struct tlv cert = {0};
    struct tlv info = {0};
    if (sw != ISO7816_OK) {
        PrintAndLogEx(DEBUG, "certificate for key %02X, status %04X", key_id, sw);
    } else if ((piv_find_tlv(root->buf, root->len, 0x53, &data) == false) ||
               (piv_find_tlv(data.value, data.len, 0x70, &cert) == false)) {
        PrintAndLogEx(DEBUG, "certificate for key %02X, bad container", key_id);
    } else if (piv_find_tlv(data.value, data.len, 0x71, &info) && info.len == 1 && (info.value[0] & 0x01)) {
        PrintAndLogEx(DEBUG, "certificate for key %02X, GZIP compressed is not supported", key_id);
    } else {
        int err = mbedtls_x509_crt_parse_der(crt, cert.value, cert.len);
        if (err == 0) {
            res = PM3_SUCCESS;
        } else {
            PrintAndLogEx(DEBUG, "certificate for key %02X, parse error -0x%04x", key_id, -err);
        }
    }
    tlvdb_root_free(root);
    return res;
}

// PIV algorithm id of the key in the certificate, -1 if not supported
static int piv_cert_alg(const mbedtls_x509_crt *crt) {
    size_t bits = mbedtls_pk_get_bitlen(&crt->pk);

    mbedtls_pk_type_t type = mbedtls_pk_get_type(&crt->pk);

    if (type == MBEDTLS_PK_RSA) {
        return (bits == 1024) ? PIV_ALG_RSA1024 : (bits == 2048) ? PIV_ALG_RSA2048 : -1;
    }

    if (type == MBEDTLS_PK_ECKEY) {
        return (bits == 256) ? PIV_ALG_P256 : (bits == 384) ? PIV_ALG_P384 : -1;
    }
    return -1;
}

static size_t piv_put_tl(uint8_t *buf, uint8_t tag, size_t len) {
    size_t n = 0;
    buf[n++] = tag;
    if (len > 0xFF) {
        buf[n++] = 0x82;
        buf[n++] = (len >> 8) & 0xFF;
    } else if (len > 0x7F) {
        buf[n++] = 0x81;
    }
    buf[n++] = len & 0xFF;
    return n;
}

// PKCS#1 v1.5 block with the SHA-256 of the nonce
static void piv_rsa_pad(const uint8_t hash[32], uint8_t *block, size_t block_len) {
    static const uint8_t digest_info[] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    size_t pos = block_len - 32 - sizeof(digest_info);

    memset(block, 0xFF, block_len);
    block[0] = 0x00;
    block[1] = 0x01;
    block[pos - 1] = 0x00;
    memcpy(block + pos, digest_info, sizeof(digest_info));
    memcpy(block + pos + sizeof(digest_info), hash, 32);
}

// GENERAL AUTHENTICATE, chained both ways. sw is set even if the return value is an error
static int piv_general_authenticate(Iso7816CommandChannel channel, uint8_t alg_id, uint8_t key_id,
                                    uint8_t *data, size_t data_len,
                                    uint8_t *result, size_t max_result_len, size_t *result_len, uint16_t *sw) {
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    size_t pos = 0;
    *result_len = 0;
    *sw = 0;

    while (pos < data_len) {
        size_t n = MIN(data_len - pos, PIV_CHAIN_LEN);
        bool last = (pos + n == data_len);
        sAPDU_t apdu = {last ? 0x00 : 0x10, 0x87, alg_id, key_id, n, data + pos};

        int res = Iso7816ExchangeEx(channel, false, true, apdu, (last && channel == CC_CONTACTLESS), 0, buf, sizeof(buf), &len, sw);
        if (res != PM3_SUCCESS) {
            return res;
        }

        if (last == false && *sw != ISO7816_OK) {
            return PM3_EFAILED;
        }
        pos += n;
    }

    while (true) {
        if (*result_len + len > max_result_len) {
            return PM3_EOVFLOW;
        }
        memcpy(result + *result_len, buf, len);
        *result_len += len;

        if ((*sw >> 8) != 0x61) {
            break;
        }

        sAPDU_t apdu = {0x00, ISO7816_GET_RESPONSE, 0x00, 0x00, 0x00, NULL};
        int res = Iso7816ExchangeEx(channel, false, true, apdu, true, *sw & 0xFF, buf, sizeof(buf), &len, sw);
        if (res != PM3_SUCCESS) {
            return res;
        }
    }
    return (*sw == ISO7816_OK) ? PM3_SUCCESS : PM3_EFAILED;
}

static void piv_print_auth_error(uint8_t alg_id, uint8_t key_id, bool alg_from_user, bool have_cert, uint16_t sw) {
    switch (sw) {
        case 0x0000:
            PrintAndLogEx(FAILED, "No answer from card");
            break;
        case ISO7816_SECURITY_STATUS_NOT_SATISFIED:
            PrintAndLogEx(FAILED, "Key " _YELLOW_("%02X") " needs a PIN or the contact interface", key_id);
            break;
        case 0x6A80:
        case 0x6A86:
        case 0x6A88:
            if (alg_from_user == false && have_cert == false) {
                PrintAndLogEx(FAILED, "Can't read the certificate of key " _YELLOW_("%02X") ", key type is a guess", key_id);
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("--alg 0x07") "` for RSA 2048 bit");
                break;
            }

            PrintAndLogEx(FAILED, "Card has no " _YELLOW_("%s") " key in slot " _YELLOW_("%02X"), piv_alg_name(alg_id), key_id);
            if (alg_from_user) {
                PrintAndLogEx(HINT, "Hint: Try without `" _YELLOW_("--alg") "` to use the key type in the certificate");
            }
            break;
        default:
            PrintAndLogEx(FAILED, "Card refused to sign, %04X - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
            break;
    }
}

// alg_id -1 takes the key type from the certificate. nonce_len 0 makes a random nonce
static int PivAuthenticateSign(Iso7816CommandChannel channel, int alg_id, uint8_t key_id, uint8_t nonce[PIV_MAX_NONCE_LEN], size_t nonce_len, bool decodeTLV) {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);

    bool alg_from_user = (alg_id >= 0);
    bool have_cert = false;
    const char *alg_source = "user";
    if (alg_from_user == false) {
        have_cert = (piv_read_cert(channel, key_id, &crt) == PM3_SUCCESS);
        alg_id = have_cert ? piv_cert_alg(&crt) : -1;
        alg_source = "certificate";
        if (alg_id < 0) {
            alg_id = PIV_ALG_P256;
            alg_source = "default";
        }
    }

    bool is_rsa = piv_alg_is_rsa(alg_id);
    int res = PM3_SUCCESS;
    if (nonce_len == 0) {
        nonce_len = (alg_id == PIV_ALG_P384) ? 48 : 32;
        res = pcrypto_rng_fill_oneshot(nonce, nonce_len, "piv authsign");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Failed to make a random nonce");
            goto out;
        }
    }

    // RSA signs a padded hash, ECC gets the nonce as is
    uint8_t hash[32] = {0};
    uint8_t block[256] = {0};
    const uint8_t *challenge = nonce;
    size_t challenge_len = nonce_len;
    if (is_rsa) {
        challenge = block;
        challenge_len = (alg_id == PIV_ALG_RSA1024) ? 128 : 256;
        sha256hash(nonce, nonce_len, hash);
        piv_rsa_pad(hash, block, challenge_len);
    }

    // 7C { 82 00, 81 challenge }
    uint8_t tl[4] = {0};
    size_t tl_len = piv_put_tl(tl, 0x81, challenge_len);
    uint8_t data[PIV_MAX_NONCE_LEN + 16] = {0};
    size_t data_len = piv_put_tl(data, 0x7C, 2 + tl_len + challenge_len);
    data[data_len++] = 0x82;
    data[data_len++] = 0x00;
    memcpy(data + data_len, tl, tl_len);
    data_len += tl_len;
    memcpy(data + data_len, challenge, challenge_len);
    data_len += challenge_len;

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Key......... " _YELLOW_("%02X") " - %s", key_id, piv_key_name(key_id));
    PrintAndLogEx(SUCCESS, "Algorithm... " _YELLOW_("%s") " ( %s )", piv_alg_name(alg_id), alg_source);
    PrintAndLogEx(SUCCESS, "Nonce....... %s", sprint_hex_inrow(nonce, nonce_len));

    uint8_t buf[PIV_MAX_SIG_LEN + 16] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    res = piv_general_authenticate(channel, alg_id, key_id, data, data_len, buf, sizeof(buf), &len, &sw);
    if (res != PM3_SUCCESS) {
        piv_print_auth_error(alg_id, key_id, alg_from_user, have_cert, sw);
        goto out;
    }

    struct tlv tmpl = {0};
    struct tlv sig = {0};
    if ((piv_find_tlv(buf, len, 0x7C, &tmpl) == false) || (piv_find_tlv(tmpl.value, tmpl.len, 0x82, &sig) == false)) {
        PrintAndLogEx(FAILED, "No signature in the answer: %s", sprint_hex_inrow(buf, len));
        res = PM3_ESOFT;
        goto out;
    }

    // read after signing, key 9C wants the PIN check right before it
    if (alg_from_user) {
        have_cert = (piv_read_cert(channel, key_id, &crt) == PM3_SUCCESS);
    }

    if (have_cert) {
        int err = mbedtls_pk_verify(&crt.pk
                                    , is_rsa ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_NONE
                                    , is_rsa ? hash : nonce
                                    , is_rsa ? sizeof(hash) : nonce_len
                                    , sig.value, sig.len);
        if (err == 0) {
            PrintAndLogEx(SUCCESS, "Signature... %zu bytes ( " _GREEN_("ok") " )", sig.len);
        } else {
            PrintAndLogEx(FAILED, "Signature... %zu bytes ( " _RED_("fail") " )", sig.len);
            PrintAndLogEx(DEBUG, "signature does not match the certificate, -0x%04x", -err);
            res = PM3_EFAILED;
        }
    } else {
        PrintAndLogEx(SUCCESS, "Signature... %zu bytes ( " _YELLOW_("not verified") " )", sig.len);
    }

    if (decodeTLV) {
        PrintTLVFromBuffer(buf, len);
    } else {
        print_buffer(sig.value, sig.len, 1);
    }

out:
    PrintAndLogEx(NORMAL, "");
    mbedtls_x509_crt_free(&crt);
    return res;
}

static int PivSelect(Iso7816CommandChannel channel, bool activateField, bool leaveFieldOn, bool decodeTLV, bool silent, uint8_t applet[], size_t appletLen) {
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;

    int res = Iso7816Select(channel, activateField, leaveFieldOn, applet, appletLen, buf, sizeof(buf), &len, &sw);
    if ((sw != 0) && (silent == false)) {
        PrintAndLogEx(INFO, "APDU response status: %04" PRIx16 " - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Applet selection failed");

        if (activateField == false) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("-s") "` to activate the field");
        }
        return res;
    }

    if (sw != ISO7816_OK) {
        PrintAndLogEx(FAILED, "Applet selection failed. Card is not a PIV card.");
        return PM3_EFAILED;
    }

    if (silent == false) {
        if (decodeTLV == true) {
            PrintTLVFromBuffer(buf, len);
        } else {
            print_buffer(buf, len, 0);
        }
    }
    return PM3_SUCCESS;
}

static int CmdPIVSelect(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv select",
                  "Executes select applet command",
                  "piv select -s   -> select card, select applet\n"
                  "piv select -st --aid a00000030800001000   -> select card, select applet a00000030800001000, show result in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("sS",  "select",  "Activate field and select applet"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("tT",  "tlv",     "TLV decode results"),
        arg_lit0("wW",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool APDULogging = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5)) {
        channel = CC_CONTACT;
    }

    Iso7816PrintChannel(channel);

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 6, applet_id, &aid_len);
    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    CLIParserFree(ctx);

    SetAPDULogging(APDULogging);

    return PivSelect(channel, activateField, leaveSignalON, decodeTLV, false, applet_id, aid_len);
}

static int CmdPIVGetData(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv getdata",
                  "Get a data container of a given tag",
                  "piv getdata -s 5fc102   -> select card, select applet, get card holder unique identifer\n"
                  "piv getdata -st 5fc102   -> select card, select applet, get card holder unique identifer, show result in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("sS",  "select",  "Activate field and select applet"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("tT",  "tlv",     "TLV decode results"),
        arg_lit0("wW",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_str1(NULL, NULL, "<hex>", "Tag ID to read, between 1 and 3 bytes."),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool APDULogging = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5))
        channel = CC_CONTACT;
    Iso7816PrintChannel(channel);

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 6, applet_id, &aid_len);
    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    uint8_t tag[4] = {0};
    int tag_len = 0;
    CLIGetHexWithReturn(ctx, 7, tag, &tag_len);

    CLIParserFree(ctx);

    if ((tag_len < 1) || (tag_len > 3)) {
        PrintAndLogEx(WARNING, "Tag should be between 1 and 3 bytes. Got %" PRIi32, tag_len);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);

    int res = 0;
    if (activateField == true) {
        res = PivSelect(channel, activateField, true, decodeTLV, true, applet_id, aid_len);
        if (res != PM3_SUCCESS) {
            if (leaveSignalON == false) {
                DropFieldEx(channel);
            }
            return res;
        }
    }
    res = PivGetDataByTagAndPrint(channel, tag, tag_len, decodeTLV, false);
    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    return res;
}

static int CmdPIVAuthenticateSign(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv authsign",
                  "Send a nonce, ask the PIV card to sign it and verify the signature with the certificate on the card.\n"
                  "RSA keys sign the SHA-256 of the nonce, ECC keys sign the nonce as is",
                  "piv authsign -s                     -> card authentication key, random nonce\n"
                  "piv authsign -sk --nonce 01020304   -> select card, select applet, sign the nonce 01020304\n"
                  "piv authsign -s --slot 0x9A         -> use the PIV authentication key\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("sS",  "select",  "Activate field and select applet"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("tT",  "tlv",     "TLV decode results"),
        arg_lit0("wW",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_str0(NULL,  "nonce", "<hex>", "Nonce to sign, max 256 bytes (def: random)"),
        arg_int0(NULL,  "slot", "<dec|0xhex>", "Key slot, 0x9A, 0x9C, 0x9D, 0x9E (def: 0x9E, card auth)"),
        arg_int0(NULL,  "alg", "<dec|0xhex>", "Algorithm, 0x06=RSA-1024, 0x07=RSA-2048, 0x11=ECC-P256, 0x14=ECC-P384 (def: from certificate)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool APDULogging = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5))
        channel = CC_CONTACT;
    Iso7816PrintChannel(channel);

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 6, applet_id, &aid_len);
    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    uint8_t nonce[PIV_MAX_NONCE_LEN] = {0};
    int nonce_len = 0;
    CLIGetHexWithReturn(ctx, 7, nonce, &nonce_len);

    int key_slot = arg_get_int_def(ctx, 8, 0x9e);
    int alg_id = arg_get_int_def(ctx, 9, -1);

    CLIParserFree(ctx);

    if (key_slot < 0 || key_slot > 0xff) {
        PrintAndLogEx(FAILED, "Key slot must fit on 1 byte.");
        return PM3_EINVARG;
    }

    if (alg_id > 0xff) {
        PrintAndLogEx(FAILED, "Algorithm ID must fit on 1 byte");
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);

    if (activateField == false && channel == CC_CONTACTLESS && GetISODEPState() == ISODEP_INACTIVE) {
        PrintAndLogEx(FAILED, "Field is off");
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("piv authsign -s") "`");
        return PM3_EIO;
    }

    int res = 0;
    if (activateField == true) {
        res = PivSelect(channel, activateField, true, decodeTLV, true, applet_id, aid_len);
        if (res != PM3_SUCCESS) {
            if (leaveSignalON == false) {
                DropFieldEx(channel);
            }
            return res;
        }
    }
    res = PivAuthenticateSign(channel, alg_id, (uint8_t)key_slot, nonce, nonce_len, decodeTLV);
    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    return res;
}

static int CmdPIVScan(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv scan",
                  "Scan a PIV card for known containers",
                  "piv scan -s   -> select card, select applet and run scan\n"
                  "piv scan -st --aid a00000030800001000   -> select card, select applet a00000030800001000, show result of the scan in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("sS",  "select",  "Activate field and select applet"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("tT",  "tlv",     "TLV decode results"),
        arg_lit0("wW",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool APDULogging = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5))
        channel = CC_CONTACT;
    Iso7816PrintChannel(channel);

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 6, applet_id, &aid_len);
    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    CLIParserFree(ctx);

    SetAPDULogging(APDULogging);
    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }
    if (activateField == true) {
        int res = PivSelect(channel, activateField, true, decodeTLV, true, applet_id, aid_len);
        if (res != PM3_SUCCESS) {
            if (leaveSignalON == false) {
                DropFieldEx(channel);
            }
            return res;
        }
    }

    for (int i = 0; PIV_CONTAINERS[i].len != 0; i++) {
        PivGetDataByCidAndPrint(channel, &(PIV_CONTAINERS[i]), decodeTLV, false);
        PrintAndLogEx(NORMAL, "");
    }
    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    return PM3_SUCCESS;
}

static int CmdPIVList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "piv", "7816");
}

static command_t CommandTable[] =  {
    {"help",        CmdHelp,                        AlwaysAvailable, "This help"},
    {"select",      CmdPIVSelect,                   IfPm3Iso14443,   "Select the PIV applet"},
    {"getdata",     CmdPIVGetData,                  IfPm3Iso14443,   "Gets a container on a PIV card"},
    {"authsign",    CmdPIVAuthenticateSign,         IfPm3Iso14443,   "Authenticate with the card"},
    {"scan",        CmdPIVScan,                     IfPm3Iso14443,   "Scan PIV card for known containers"},
    {"list",        CmdPIVList,                     AlwaysAvailable, "List ISO7816 history"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdPIV(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

