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
#include "emv/emv_roca.h"
#include "emv/tlv.h"
#include "proxmark3.h"
#include "cmdhf14a.h"
#include "fileutils.h"
#include "proxgui.h"      // ShowPictureWindow
#include "crypto/asn1utils.h"
#include "crypto/libpcrypto.h"
#include <mbedtls/asn1.h>
#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/x509_crt.h>
#include <ctype.h>
#include <jansson.h>
#include <math.h>
#include <time.h>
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
    bool pin;  // reading needs the PIN, SP800-73-5 part 1, table 2
};

#define PIV_PIN_LEN         8
#define PIV_SW_PIN_BLOCKED  0x6983

// container ids
#define PIV_CID_CHUID       0x3000
#define PIV_CID_SECURITY    0x9000
#define PIV_CID_KEY_HISTORY 0x6060
#define PIV_CID_PHOTO       0x6030
#define PIV_CID_FINGERPRINT 0x6010
#define PIV_CID_PRINTED     0x3001

#define PIV_TAG_ID(x) ((const uint8_t *)(x))
#define PIV_CONTAINER_FINISH { (~0), NULL, 0, PIV_INVALID, NULL, false }

// Source: SP800-73-4, Annex A
// https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-73-4.pdf
static const struct piv_container PIV_CONTAINERS[] = {
    {0xDB00, PIV_TAG_ID("\x5F\xC1\x07"), 3, PIV_MANDATORY,   "Card Capability Container", false},
    {0x3000, PIV_TAG_ID("\x5F\xC1\x02"), 3, PIV_MANDATORY,   "Card Holder Unique Identifier", false},
    {0x0101, PIV_TAG_ID("\x5F\xC1\x05"), 3, PIV_MANDATORY,   "X.509 Certificate for PIV Authentication (key ref 9A)", false},
    {0x6010, PIV_TAG_ID("\x5F\xC1\x03"), 3, PIV_MANDATORY,   "Cardholder Fingerprints", true},
    {0x9000, PIV_TAG_ID("\x5F\xC1\x06"), 3, PIV_MANDATORY,   "Security Object", false},
    {0x6030, PIV_TAG_ID("\x5F\xC1\x08"), 3, PIV_MANDATORY,   "Cardholder Facial Image", true},
    {0x0500, PIV_TAG_ID("\x5F\xC1\x01"), 3, PIV_MANDATORY,   "X.509 Certificate for Card Authentication (key ref 9E)", false},
    {0x0100, PIV_TAG_ID("\x5F\xC1\x0A"), 3, PIV_CONDITIONAL, "X.509 Certificate for Digital Signature (key ref 9C)", false},
    {0x0102, PIV_TAG_ID("\x5F\xC1\x0B"), 3, PIV_CONDITIONAL, "X.509 Certificate for Key Management (key ref 9D)", false},
    {0x3001, PIV_TAG_ID("\x5F\xC1\x09"), 3, PIV_OPTIONAL,    "Printed Information", true},
    {0x6050, PIV_TAG_ID("\x7E"), 1, PIV_OPTIONAL,    "Discovery Object", false},
    {0x6060, PIV_TAG_ID("\x5F\xC1\x0C"), 3, PIV_OPTIONAL,    "Key History Object", false},
    {0x1001, PIV_TAG_ID("\x5F\xC1\x0D"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 1 (key ref 82)", false},
    {0x1002, PIV_TAG_ID("\x5F\xC1\x0E"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 2 (key ref 83)", false},
    {0x1003, PIV_TAG_ID("\x5F\xC1\x0F"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 3 (key ref 84)", false},
    {0x1004, PIV_TAG_ID("\x5F\xC1\x10"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 4 (key ref 85)", false},
    {0x1005, PIV_TAG_ID("\x5F\xC1\x11"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 5 (key ref 86)", false},
    {0x1006, PIV_TAG_ID("\x5F\xC1\x12"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 6 (key ref 87)", false},
    {0x1007, PIV_TAG_ID("\x5F\xC1\x13"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 7 (key ref 88)", false},
    {0x1008, PIV_TAG_ID("\x5F\xC1\x14"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 8 (key ref 89)", false},
    {0x1009, PIV_TAG_ID("\x5F\xC1\x15"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 9 (key ref 8A)", false},
    {0x100A, PIV_TAG_ID("\x5F\xC1\x16"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 10 (key ref 8B)", false},
    {0x100B, PIV_TAG_ID("\x5F\xC1\x17"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 11 (key ref 8C)", false},
    {0x100C, PIV_TAG_ID("\x5F\xC1\x18"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 12 (key ref 8D)", false},
    {0x100D, PIV_TAG_ID("\x5F\xC1\x19"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 13 (key ref 8E)", false},
    {0x100E, PIV_TAG_ID("\x5F\xC1\x1A"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 14 (key ref 8F)", false},
    {0x100F, PIV_TAG_ID("\x5F\xC1\x1B"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 15 (key ref 90)", false},
    {0x1010, PIV_TAG_ID("\x5F\xC1\x1C"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 16 (key ref 91)", false},
    {0x1011, PIV_TAG_ID("\x5F\xC1\x1D"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 17 (key ref 92)", false},
    {0x1012, PIV_TAG_ID("\x5F\xC1\x1E"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 18 (key ref 93)", false},
    {0x1013, PIV_TAG_ID("\x5F\xC1\x1F"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 19 (key ref 94)", false},
    {0x1014, PIV_TAG_ID("\x5F\xC1\x20"), 3, PIV_OPTIONAL,    "Retired X.509 Certificate for Key Management 20 (key ref 95)", false},
    {0x1015, PIV_TAG_ID("\x5F\xC1\x21"), 3, PIV_OPTIONAL,    "Cardholder Iris Images", true},
    {0x1016, PIV_TAG_ID("\x7F\x61"), 2, PIV_OPTIONAL,    "Biometric Information Templates Group Template", false},
    {0x1017, PIV_TAG_ID("\x5F\xC1\x22"), 3, PIV_OPTIONAL,    "Secure Messaging Certificate Signer", false},
    {0x1018, PIV_TAG_ID("\x5F\xC1\x23"), 3, PIV_OPTIONAL,    "Pairing Code Reference Data Container", true},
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
    { 0x5f2f,  "PIN Usage Policy",                                          PIV_TAG_STRING,   NULL },
    { 0x5f50,   "Issuer URL",                                                  PIV_TAG_PRINTSTR, NULL },

    { 0x61,    "Application Property Template",                             PIV_TAG_TLV,      NULL },

    { 0x70,     "Certificate",                                                 PIV_TAG_CERT,     NULL },
    { 0x71,     "CertInfo",                                                    PIV_TAG_ENUM,     PIV_CERT_INFO },
    { 0x72,     "MSCUID [deprecated]",                                         PIV_TAG_HEXDUMP,  NULL },
    { 0x79,    "Coexistent tag allocation authority",                       PIV_TAG_TLV,      NULL },
    { 0x7c,    "Dynamic Authentication Template",                           PIV_TAG_TLV,      NULL },
    { 0x7e,    "Discovery Object",                                          PIV_TAG_TLV,      NULL },
    { 0x7f21,   "Intermediate CVC",                                            PIV_TAG_HEXDUMP,  NULL },
    { 0x7f60,  "Biometric Information Template",                            PIV_TAG_TLV,      NULL },
    { 0x7f61,  "Biometric Information Templates Group Template",            PIV_TAG_TLV,      NULL },
    { 0x7f66,   "Extended length buffer information",                          PIV_TAG_INTARRAY, PIV_EXTLEN_INFO },

    { 0x80,    "Cryptographic algorithm identifier",                        PIV_TAG_ENUM,     PIV_CRYPTO_ALG },
    { 0x82,    "Response",                                                  PIV_TAG_HEXDUMP,  NULL },

    { 0x99,     "Pairing Code",                                                PIV_TAG_PRINTSTR, NULL },

    { 0xac,    "Cryptographic algorithms supported",                        PIV_TAG_TLV,      NULL },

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

// 02 has another meaning inside 7F61
static const struct piv_tag piv_tag_bit_count = {
    0x02,       "Number of templates",                                         PIV_TAG_NUMERIC,  NULL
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

static void piv_print_tlvs(const uint8_t *buf, size_t len, tlv_tag_t parent, int level);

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
    if (tlv->len != 8) {
        PrintAndLogEx(NORMAL, " " _RED_("<Invalid>"));
        return;
    }

    bool is_printable = true;
    for (size_t i = 0; i < tlv->len; i++) {
        if ((tlv->value[i] < 0x30) || (tlv->value[i] > 0x39)) {
            is_printable = false;
            break;
        }
    }
    if (is_printable) {
        PrintAndLogEx(NORMAL, " " _YELLOW_("%c%c%c%c-%c%c-%c%c"),
                      tlv->value[0], tlv->value[1], tlv->value[2], tlv->value[3],
                      tlv->value[4], tlv->value[5],
                      tlv->value[6], tlv->value[7]
                     );
    } else {
        PrintAndLogEx(NORMAL, " " _YELLOW_("%04lu-%02lu-%02lu"),
                      tlv_value_numeric(tlv, 0, 4),
                      tlv_value_numeric(tlv, 4, 6),
                      tlv_value_numeric(tlv, 6, 8)
                     );
    }
}

static void piv_tag_dump_enum(const struct tlv *tlv, const struct piv_tag *tag, int level) {
    const struct piv_tag_enum *values = tag->data;
    if (tlv->len == 0) {
        PrintAndLogEx(NORMAL, " " _RED_("<Invalid>"));
        return;
    }

    for (size_t i = 0; values[i].name != NULL; i++) {
        if (values[i].value == tlv->value[0]) {
            PrintAndLogEx(NORMAL, " %" PRIu8 " - '" _YELLOW_("%s")"'",
                          tlv->value[0], values[i].name);
            return;
        }
    }
    PrintAndLogEx(NORMAL, " %" PRIu8 " - " _RED_("Unknown??"), tlv->value[0]);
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

    PrintAndLogEx(NORMAL, "");
    while (left) {
        struct tlv sub_tlv;
        unsigned long v = 0;
        if (tlv_parse_tl(&buf, &left, &sub_tlv) == false || sub_tlv.len > left) {
            PrintAndLogEx(INFO, "%*s" _RED_("Invalid Tag-Len"), (level * 4), " ");
            return;
        }
        sub_tlv.value = buf;
        if (index < max_labels) {
            PrintAndLogEx(INFO, "%*s-- %02X [%02zX] '%s': " NOLF, (level * 4), " ", sub_tlv.tag, sub_tlv.len, labels[index]);
        } else {
            PrintAndLogEx(INFO, "%*s-- %02X [%02zX] 'Unknown item index %" PRId32 "': " NOLF, (level * 4), " ", sub_tlv.tag, sub_tlv.len, index);
        }
        if (sub_tlv.len <= sizeof(v)) {
            // We have enough space to convert to integer
            for (int i = 0; i < sub_tlv.len; i++) {
                v = (v << 8) + sub_tlv.value[i];
            }
            PrintAndLogEx(NORMAL, _YELLOW_("%lu") " bytes", v);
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

static void piv_tag_dump(const struct tlv *tlv, tlv_tag_t parent, int level) {
    const struct piv_tag *tag = piv_get_tag(tlv);
    if (parent == 0x7F61 && tlv->tag == 0x02) {
        tag = &piv_tag_bit_count;
    }

    PrintAndLogEx(INFO, "%*s-- " _GREEN_("%02X") " [%02zX] '%s':" NOLF, (level * 4), " ", tlv->tag, tlv->len, tag->name);

    switch (tag->type) {
        case PIV_TAG_GENERIC:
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
            piv_print_tlvs(tlv->value, tlv->len, tlv->tag, level + 1);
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
                PrintAndLogEx(NORMAL, " " _RED_("<Invalid>"));
            } else {
                struct guid guid = {0};
                parse_guid(tlv->value, &guid);
                PrintAndLogEx(NORMAL, " " _YELLOW_("%08" PRIx32 "-%04" PRIx16 "-%04" PRIx16 "-%02x%02x-%02x%02x%02x%02x%02x%02x")
                              , guid.part1, guid.part2, guid.part3
                              , guid.data[0], guid.data[1], guid.data[2], guid.data[3]
                              , guid.data[4], guid.data[5], guid.data[6], guid.data[7]
                             );
            }
            break;
        case PIV_TAG_CERT:
            piv_print_cert(tlv->value, tlv->len, level + 1);
            break;
        case PIV_TAG_FASCN:
            PrintAndLogEx(NORMAL, " '" _YELLOW_("%s")"'", sprint_hex_inrow(tlv->value, tlv->len));
            if (tlv->len == 25) {
                piv_print_fascn(tlv->value, tlv->len, level + 2);
            }
            break;
        case PIV_TAG_INTARRAY:
            piv_tag_dump_int_array(tlv, tag, level + 1);
            break;
    }
}

static void piv_print_tlvs(const uint8_t *buf, size_t len, tlv_tag_t parent, int level) {
    while (len > 0) {
        struct tlv tlv = {0};
        if (tlv_parse_tl(&buf, &len, &tlv) == false || tlv.len > len) {
            PrintAndLogEx(INFO, "%*s" _RED_("Invalid Tag-Len"), (level * 4), " ");
            return;
        }
        tlv.value = buf;
        piv_tag_dump(&tlv, parent, level);
        buf += tlv.len;
        len -= tlv.len;
    }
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

static void piv_print_container_certs(const struct tlvdb_root *root);
static bool piv_pin_valid(const char *pin);
static int piv_enter_pin(Iso7816CommandChannel channel, const char *pin);

// the selected card offers VCI, the encrypted contactless mode of SP800-73.  Not supported here
static bool s_card_has_vci = false;

static const char *piv_contact_name(void) {
    return s_card_has_vci ? "the contact interface or VCI" : "the contact interface";
}

static void piv_print_missing_access(Iso7816CommandChannel channel, const struct piv_container *cid) {
    if (channel == CC_CONTACT) {
        PrintAndLogEx(WARNING, "Access denied, needs " _YELLOW_("a PIN"));
    } else {
        PrintAndLogEx(WARNING, "Access denied, needs " _YELLOW_("%s%s"), piv_contact_name(), cid->pin ? ", and a PIN" : "");
    }
}

static int PivGetDataByCidAndPrint(Iso7816CommandChannel channel, const struct piv_container *cid, bool decodeTLV, bool verbose) {
    struct tlvdb_root *root = NULL;

    if (cid == NULL) {
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Getting %s [ " _GREEN_("%s") " ]", cid->name, sprint_hex_inrow(cid->tlv_tag, cid->len));

    uint16_t sw = 0;

    if (PivGetData(channel, cid->tlv_tag, cid->len, verbose, &root, &sw) == PM3_SUCCESS) {
        switch (sw) {
            case ISO7816_OK:
                if (decodeTLV == true) {
                    piv_print_tlvs(root->buf, root->len, 0, 0);
                } else {
                    print_buffer(root->buf, root->len, 0);
                }
                piv_print_container_certs(root);
                break;
            case ISO7816_FILE_NOT_FOUND:
                PrintAndLogEx(FAILED, "Container not found.");
                break;
            case ISO7816_SECURITY_STATUS_NOT_SATISFIED:
                piv_print_missing_access(channel, cid);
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
        struct piv_container cid = {0x00, tag, tag_len, PIV_OPTIONAL, "unknown container", false};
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

// value of the first `tag` in a flat list of TLVs, out is empty if there is none
static bool piv_find_tlv(const uint8_t *buf, size_t len, tlv_tag_t tag, struct tlv *out) {
    while (len > 0) {
        if ((tlv_parse_tl(&buf, &len, out) == false) || (out->len > len)) {
            break;
        }

        if (out->tag == tag) {
            out->value = buf;
            return true;
        }
        buf += out->len;
        len -= out->len;
    }
    memset(out, 0, sizeof(*out));
    return false;
}

// PM3_ECARDEXCHANGE if the card is lost. crt must be initialized
static int piv_read_cert(Iso7816CommandChannel channel, uint8_t key_id, mbedtls_x509_crt *crt) {
    uint8_t tag[3] = {0};
    if (piv_key_cert_tag(key_id, tag) == false) {
        return PM3_EINVARG;
    }

    struct tlvdb_root *root = NULL;
    uint16_t sw = 0;
    int res = PivGetData(channel, tag, sizeof(tag), false, &root, &sw);
    if (res != PM3_SUCCESS) {
        return (sw == 0) ? PM3_ECARDEXCHANGE : PM3_ESOFT;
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

static void piv_print_auth_error(Iso7816CommandChannel channel, uint8_t alg_id, uint8_t key_id, bool alg_from_user, bool have_cert, bool have_pin, uint16_t sw) {
    switch (sw) {
        case 0x0000:
            PrintAndLogEx(FAILED, "No answer from card");
            break;
        case ISO7816_SECURITY_STATUS_NOT_SATISFIED:
            if (channel == CC_CONTACTLESS) {
                PrintAndLogEx(FAILED, "Key " _YELLOW_("%02X") " needs a PIN or the contact interface", key_id);
                break;
            }

            PrintAndLogEx(FAILED, "Key " _YELLOW_("%02X") " needs a PIN", key_id);
            if (have_pin == false) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("piv authsign -sw --slot 0x%02X --pin <pin>") "`", key_id);
            }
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

// Signs the nonce. RSA signs a padded SHA-256 of it, ECC gets it as is.
// sig points into buf. sw is set even if the return value is an error
static int piv_sign(Iso7816CommandChannel channel, uint8_t alg_id, uint8_t key_id,
                    uint8_t *nonce, size_t nonce_len,
                    uint8_t *buf, size_t max_len, size_t *len, struct tlv *sig, uint16_t *sw) {
    uint8_t block[256] = {0};
    const uint8_t *challenge = nonce;
    size_t challenge_len = nonce_len;
    if (piv_alg_is_rsa(alg_id)) {
        uint8_t hash[32] = {0};
        sha256hash(nonce, nonce_len, hash);
        challenge = block;
        challenge_len = (alg_id == PIV_ALG_RSA1024) ? 128 : 256;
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

    int res = piv_general_authenticate(channel, alg_id, key_id, data, data_len, buf, max_len, len, sw);
    if (res != PM3_SUCCESS) {
        return res;
    }

    struct tlv tmpl = {0};
    if ((piv_find_tlv(buf, *len, 0x7C, &tmpl) == false) || (piv_find_tlv(tmpl.value, tmpl.len, 0x82, sig) == false)) {
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int piv_verify(mbedtls_x509_crt *crt, uint8_t alg_id, uint8_t *nonce, size_t nonce_len, const struct tlv *sig) {
    int err = 0;
    if (piv_alg_is_rsa(alg_id)) {
        uint8_t hash[32] = {0};
        sha256hash(nonce, nonce_len, hash);
        err = mbedtls_pk_verify(&crt->pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig->value, sig->len);
    } else {
        err = mbedtls_pk_verify(&crt->pk, MBEDTLS_MD_NONE, nonce, nonce_len, sig->value, sig->len);
    }

    if (err) {
        PrintAndLogEx(DEBUG, "signature does not match the certificate, -0x%04x", -err);
        return PM3_EFAILED;
    }
    return PM3_SUCCESS;
}

// PM3_SUCCESS ok, PM3_EFAILED fail, anything else could not be checked
static const char *piv_verdict(int res) {
    if (res == PM3_SUCCESS) {
        return _GREEN_("ok");
    }
    return (res == PM3_EFAILED) ? _RED_("fail") : _YELLOW_("not verified");
}

// alg_id -1 takes the key type from the certificate. nonce_len 0 makes a random nonce. pin can be NULL
static int PivAuthenticateSign(Iso7816CommandChannel channel, int alg_id, uint8_t key_id, uint8_t nonce[PIV_MAX_NONCE_LEN], size_t nonce_len, const char *pin, bool decodeTLV) {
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

    int res = PM3_SUCCESS;
    if (nonce_len == 0) {
        nonce_len = (alg_id == PIV_ALG_P384) ? 48 : 32;
        res = pcrypto_rng_fill_oneshot(nonce, nonce_len, "piv authsign");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "Failed to make a random nonce");
            goto out;
        }
    }

    // key 9C wants the PIN check right before signing, no other command in between
    if (pin != NULL) {
        res = piv_enter_pin(channel, pin);
        if (res != PM3_SUCCESS) {
            goto out;
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Key......... " _YELLOW_("%02X") " - %s", key_id, piv_key_name(key_id));
    PrintAndLogEx(SUCCESS, "Algorithm... " _YELLOW_("%s") " ( %s )", piv_alg_name(alg_id), alg_source);
    PrintAndLogEx(SUCCESS, "Nonce....... %s", sprint_hex_inrow(nonce, nonce_len));

    uint8_t buf[PIV_MAX_SIG_LEN + 16] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    struct tlv sig = {0};
    res = piv_sign(channel, alg_id, key_id, nonce, nonce_len, buf, sizeof(buf), &len, &sig, &sw);
    if (res == PM3_ESOFT && sw == ISO7816_OK) {
        PrintAndLogEx(FAILED, "No signature in the answer: %s", sprint_hex_inrow(buf, len));
        goto out;
    }

    if (res != PM3_SUCCESS) {
        piv_print_auth_error(channel, alg_id, key_id, alg_from_user, have_cert, (pin != NULL), sw);
        goto out;
    }

    // read after signing, key 9C wants the PIN check right before it
    if (alg_from_user) {
        have_cert = (piv_read_cert(channel, key_id, &crt) == PM3_SUCCESS);
    }

    int verdict = have_cert ? piv_verify(&crt, alg_id, nonce, nonce_len, &sig) : PM3_ENODATA;
    PrintAndLogEx((verdict == PM3_EFAILED) ? FAILED : SUCCESS, "Signature... %zu bytes ( %s )", sig.len, piv_verdict(verdict));
    if (verdict == PM3_EFAILED) {
        res = PM3_EFAILED;
    }

    if (decodeTLV) {
        piv_print_tlvs(buf, len, 0, 0);
    } else {
        print_buffer(sig.value, sig.len, 1);
    }

out:
    PrintAndLogEx(NORMAL, "");
    mbedtls_x509_crt_free(&crt);
    return res;
}

// first byte of the PIN usage policy, SP800-73-5 part 1, 3.3.2. PM3_ECARDEXCHANGE if the card is lost
static int piv_read_pin_policy(Iso7816CommandChannel channel, uint8_t *policy) {
    struct tlvdb_root *root = NULL;
    struct tlv disc = {0};
    struct tlv t = {0};
    uint16_t sw = 0;

    int res = PivGetData(channel, PIV_TAG_ID("\x7E"), 1, false, &root, &sw);
    bool ok = (res == PM3_SUCCESS && sw == ISO7816_OK &&
               piv_find_tlv(root->buf, root->len, 0x7E, &disc) &&
               piv_find_tlv(disc.value, disc.len, 0x5F2F, &t) && t.len == 2);
    if (ok) {
        *policy = t.value[0];
    } else {
        PrintAndLogEx(DEBUG, "no discovery object, status %04X", sw);
    }
    tlvdb_root_free(root);

    if (res != PM3_SUCCESS && sw == 0) {
        return PM3_ECARDEXCHANGE;
    }
    return ok ? PM3_SUCCESS : PM3_ESOFT;
}

// secure messaging cipher suite in the select answer, SP800-73-5 part 2, table 5
static bool piv_has_secure_messaging(const uint8_t *buf, size_t len) {
    struct tlv apt = {0};
    struct tlv algs = {0};
    if (piv_find_tlv(buf, len, 0x61, &apt) == false || piv_find_tlv(apt.value, apt.len, 0xAC, &algs) == false) {
        return false;
    }

    const uint8_t *p = algs.value;
    const uint8_t *end = algs.value + algs.len;
    struct tlv t = {0};
    while (piv_find_tlv(p, end - p, 0x80, &t)) {
        if (t.len == 1 && (t.value[0] == 0x27 || t.value[0] == 0x2E)) {
            return true;
        }
        p = t.value + t.len;
    }
    return false;
}

static int piv_select_applet(Iso7816CommandChannel channel, bool activateField, bool leaveFieldOn, bool silent, uint8_t applet[], size_t appletLen, uint8_t *buf, size_t max_len, size_t *len) {
    uint16_t sw = 0;
    s_card_has_vci = false;

    int res = Iso7816Select(channel, activateField, leaveFieldOn, applet, appletLen, buf, max_len, len, &sw);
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

    uint8_t policy = 0;
    if (leaveFieldOn && piv_has_secure_messaging(buf, *len) && piv_read_pin_policy(channel, &policy) == PM3_SUCCESS) {
        s_card_has_vci = ((policy & 0x08) == 0x08);
    }
    return PM3_SUCCESS;
}

static int PivSelect(Iso7816CommandChannel channel, bool activateField, bool leaveFieldOn, bool decodeTLV, bool silent, uint8_t applet[], size_t appletLen) {
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;

    int res = piv_select_applet(channel, activateField, leaveFieldOn, silent, applet, appletLen, buf, sizeof(buf), &len);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (silent == false) {
        if (decodeTLV == true) {
            piv_print_tlvs(buf, len, 0, 0);
        } else {
            print_buffer(buf, len, 0);
        }
    }
    return PM3_SUCCESS;
}

// FASC-N, 40 symbols of 4 bits LSB first and odd parity. SP800-73 / TIG SCEPACS
// SS agency(4) FS system(4) FS credential(6) FS CS FS ICI FS person(10) OC OI(4) POA ES LRC
static bool piv_decode_fascn(const uint8_t *data, size_t len, char digits[41]) {
    static const char symbols[] = "0123456789?S?F?E";
    static const char layout[] = "SnnnnFnnnnFnnnnnnFnFnFnnnnnnnnnnnnnnnnE";

    if (len != 25) {
        return false;
    }

    uint8_t lrc = 0;
    for (int i = 0; i < 40; i++) {
        uint8_t value = 0;
        uint8_t ones = 0;
        for (int j = 0; j < 5; j++) {
            int pos = (i * 5) + j;
            uint8_t bit = (data[pos >> 3] >> (7 - (pos & 7))) & 1;
            ones += bit;
            if (j < 4) {
                value |= bit << j;
            }
        }

        if ((ones & 1) == 0) {
            return false;
        }

        // includes the LRC itself, ends at 0
        lrc ^= value;
        if (i == 39) {
            break;
        }

        char c = symbols[value];
        digits[i] = c;
        if ((layout[i] == 'n') ? (value > 9) : (c != layout[i])) {
            return false;
        }
    }
    digits[39] = '\0';
    return (lrc == 0);
}

static bool piv_asn1_skip(uint8_t **p, const uint8_t *end, int tag) {
    size_t len = 0;
    if (mbedtls_asn1_get_tag(p, end, &len, tag) != 0) {
        return false;
    }
    *p += len;
    return true;
}

static void piv_cert_cn(const mbedtls_x509_crt *crt, char *out, size_t out_len) {
    for (const mbedtls_x509_name *name = &crt->subject; name != NULL; name = name->next) {
        if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &name->oid) == 0) {
            size_t n = MIN(name->val.len, out_len - 1);
            for (size_t i = 0; i < n; i++) {
                out[i] = isprint(name->val.p[i]) ? name->val.p[i] : '.';
            }
            out[n] = '\0';
            return;
        }
    }
}

// Content inside a CMS SignedData, false if it is detached
static bool piv_cms_content(const uint8_t *cms, size_t cms_len, struct tlv *content) {
    const int SEQ = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
    const int SET = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET;
    const int CTX = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC;

    uint8_t *p = (uint8_t *)cms;
    const uint8_t *end = cms + cms_len;
    size_t len = 0;
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ) ||
            (piv_asn1_skip(&p, end, MBEDTLS_ASN1_OID) == false) ||
            mbedtls_asn1_get_tag(&p, end, &len, CTX) ||
            mbedtls_asn1_get_tag(&p, end, &len, SEQ) ||
            (piv_asn1_skip(&p, end, MBEDTLS_ASN1_INTEGER) == false) ||
            (piv_asn1_skip(&p, end, SET) == false) ||
            mbedtls_asn1_get_tag(&p, end, &len, SEQ)) {
        return false;
    }

    end = p + len;
    if ((piv_asn1_skip(&p, end, MBEDTLS_ASN1_OID) == false) ||
            mbedtls_asn1_get_tag(&p, end, &len, CTX) ||
            mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OCTET_STRING)) {
        return false;
    }
    content->value = p;
    content->len = len;
    return true;
}

// CMS SignedData (RFC 5652), first signer, certificate taken from the CMS or already in crt.
// The certificate chain is not checked. crt must be initialized and gets the certificates,
// signer points into it, to the first one if none matches
// PM3_SUCCESS ok, PM3_EFAILED bad signature, PM3_ESOFT could not be checked
static int piv_cms_verify(const uint8_t *cms, size_t cms_len, const uint8_t *content, size_t content_len, mbedtls_x509_crt *crt, const mbedtls_x509_crt **signer) {
    const int SEQ = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
    const int SET = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET;
    const int CTX = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC;

    uint8_t *p = (uint8_t *)cms;
    const uint8_t *end = cms + cms_len;
    size_t len = 0;

    // ContentInfo, SignedData, up to the certificates
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ) ||
            (piv_asn1_skip(&p, end, MBEDTLS_ASN1_OID) == false) ||
            mbedtls_asn1_get_tag(&p, end, &len, CTX) ||
            mbedtls_asn1_get_tag(&p, end, &len, SEQ) ||
            (piv_asn1_skip(&p, end, MBEDTLS_ASN1_INTEGER) == false) ||
            (piv_asn1_skip(&p, end, SET) == false) ||
            (piv_asn1_skip(&p, end, SEQ) == false)) {
        return PM3_ESOFT;
    }

    // left out when it is the CHUID signer
    len = 0;
    if (p < end && *p == CTX && mbedtls_asn1_get_tag(&p, end, &len, CTX)) {
        return PM3_ESOFT;
    }

    const uint8_t *certs_end = p + len;
    while (p < certs_end) {
        uint8_t *start = p;
        if (piv_asn1_skip(&p, certs_end, SEQ) == false) {
            return PM3_ESOFT;
        }

        if (mbedtls_x509_crt_parse_der(crt, start, p - start) != 0) {
            PrintAndLogEx(DEBUG, "can't parse a certificate in the CMS");
        }
    }

    if (crt->version == 0) {
        return PM3_ESOFT;
    }
    *signer = crt;

    // CRLs
    if (p < end && *p == (CTX | 1)) {
        if (piv_asn1_skip(&p, end, CTX | 1) == false) {
            return PM3_ESOFT;
        }
    }

    // SignerInfo, the signer id is a SEQUENCE or [0]
    if (mbedtls_asn1_get_tag(&p, end, &len, SET) ||
            mbedtls_asn1_get_tag(&p, end, &len, SEQ) ||
            (piv_asn1_skip(&p, end, MBEDTLS_ASN1_INTEGER) == false) ||
            (p >= end) || (piv_asn1_skip(&p, end, *p) == false)) {
        return PM3_ESOFT;
    }

    mbedtls_asn1_buf oid = {0};
    mbedtls_asn1_buf params = {0};
    mbedtls_md_type_t md = MBEDTLS_MD_NONE;
    if (mbedtls_asn1_get_alg(&p, end, &oid, &params) || mbedtls_oid_get_md_alg(&oid, &md)) {
        return PM3_ESOFT;
    }

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(md);
    if (md_info == NULL) {
        return PM3_ESOFT;
    }

    uint8_t hash[MBEDTLS_MD_MAX_SIZE] = {0};
    mbedtls_md(md_info, content, content_len, hash);

    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    if (p < end && *p == CTX) {
        attrs = p;
        if (mbedtls_asn1_get_tag(&p, end, &len, CTX)) {
            return PM3_ESOFT;
        }

        const uint8_t *attrs_end = p + len;
        attrs_len = attrs_end - attrs;

        bool have_digest = false;
        while (p < attrs_end) {
            if (mbedtls_asn1_get_tag(&p, attrs_end, &len, SEQ)) {
                return PM3_ESOFT;
            }

            uint8_t *next = p + len;
            if (mbedtls_asn1_get_tag(&p, next, &len, MBEDTLS_ASN1_OID)) {
                return PM3_ESOFT;
            }

            // messageDigest, 1.2.840.113549.1.9.4
            bool is_digest = (len == 9) && (memcmp(p, "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x04", 9) == 0);
            p += len;
            if (is_digest) {
                if (mbedtls_asn1_get_tag(&p, next, &len, SET) || mbedtls_asn1_get_tag(&p, next, &len, MBEDTLS_ASN1_OCTET_STRING)) {
                    return PM3_ESOFT;
                }

                if (len != mbedtls_md_get_size(md_info) || memcmp(p, hash, len) != 0) {
                    PrintAndLogEx(DEBUG, "CMS message digest does not match the content");
                    return PM3_EFAILED;
                }
                have_digest = true;
            }
            p = next;
        }

        if (have_digest == false) {
            return PM3_ESOFT;
        }
    }

    mbedtls_md_type_t sig_md = md;
    mbedtls_pk_type_t sig_pk = MBEDTLS_PK_NONE;
    if (mbedtls_asn1_get_alg(&p, end, &oid, &params)) {
        return PM3_ESOFT;
    }

    if (mbedtls_oid_get_sig_alg(&oid, &sig_md, &sig_pk) && mbedtls_oid_get_pk_alg(&oid, &sig_pk)) {
        PrintAndLogEx(DEBUG, "unknown CMS signature algorithm");
        return PM3_ESOFT;
    }

    if (sig_pk != MBEDTLS_PK_RSA && sig_pk != MBEDTLS_PK_ECDSA) {
        PrintAndLogEx(DEBUG, "CMS signature algorithm is not supported");
        return PM3_ESOFT;
    }

    // the attributes are signed as a SET, not as [0]
    md_info = mbedtls_md_info_from_type(sig_md);
    if (md_info == NULL) {
        return PM3_ESOFT;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int err = mbedtls_md_setup(&ctx, md_info, 0);
    if (err == 0) {
        const uint8_t set_tag = SET;
        mbedtls_md_starts(&ctx);
        if (attrs != NULL) {
            mbedtls_md_update(&ctx, &set_tag, 1);
            mbedtls_md_update(&ctx, attrs + 1, attrs_len - 1);
        } else {
            mbedtls_md_update(&ctx, content, content_len);
        }
        mbedtls_md_finish(&ctx, hash);
    }
    mbedtls_md_free(&ctx);

    if (err || mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OCTET_STRING)) {
        return PM3_ESOFT;
    }

    for (mbedtls_x509_crt *c = crt; c != NULL; c = c->next) {
        if (mbedtls_pk_can_do(&c->pk, sig_pk) && mbedtls_pk_verify(&c->pk, sig_md, hash, 0, p, len) == 0) {
            *signer = c;
            return PM3_SUCCESS;
        }
    }
    return PM3_EFAILED;
}

// The CHUID signature covers all its TLVs but the signature itself, tag 3E
static int piv_chuid_verify(const struct tlv *chuid, const struct tlv *cms, mbedtls_x509_crt *crt, const mbedtls_x509_crt **signer) {
    uint8_t *content = calloc(chuid->len, sizeof(uint8_t));
    if (content == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    size_t content_len = 0;
    const uint8_t *p = chuid->value;
    size_t left = chuid->len;
    while (left > 0) {
        const uint8_t *start = p;
        struct tlv t = {0};
        if (tlv_parse_tl(&p, &left, &t) == false || t.len > left) {
            free(content);
            return PM3_ESOFT;
        }
        p += t.len;
        left -= t.len;

        if (t.tag != 0x3E) {
            memcpy(content + content_len, start, p - start);
            content_len += p - start;
        }
    }

    int res = piv_cms_verify(cms->value, cms->len, content, content_len, crt, signer);
    free(content);
    return res;
}

static int piv_today(void) {
    time_t now = time(NULL);
    const struct tm *tm = localtime(&now);
    return (tm != NULL) ? ((tm->tm_year + 1900) * 10000) + ((tm->tm_mon + 1) * 100) + tm->tm_mday : 0;
}

#define PIV_OID_FASCN       "\x60\x86\x48\x01\x65\x03\x06\x06"
#define PIV_OID_UPN         "\x2B\x06\x01\x04\x01\x82\x37\x14\x02\x03"
#define PIV_OID_AD_OCSP     "\x2B\x06\x01\x05\x05\x07\x30\x01"
#define PIV_OID_AIA         "\x2B\x06\x01\x05\x05\x07\x01\x01"
#define PIV_OID_IS(oid, x)  ((oid)->len == sizeof(x) - 1 && memcmp((oid)->p, (x), sizeof(x) - 1) == 0)

// next ASN.1 element, p moves past it
static bool piv_asn1_next(const uint8_t **p, const uint8_t *end, mbedtls_asn1_buf *out) {
    if (*p >= end) {
        return false;
    }

    uint8_t *q = (uint8_t *)*p;
    out->tag = *q;
    if (mbedtls_asn1_get_tag(&q, end, &out->len, out->tag) != 0) {
        return false;
    }
    out->p = q;
    *p = q + out->len;
    return true;
}

// content of the SEQUENCE in an extension
static bool piv_cert_ext(const mbedtls_x509_crt *crt, const char *oid, size_t oid_len, mbedtls_asn1_buf *out) {
    const uint8_t *p = crt->v3_ext.p;
    if (p == NULL) {
        return false;
    }

    mbedtls_asn1_buf seq = {0};
    if (piv_asn1_next(&p, p + crt->v3_ext.len, &seq) == false) {
        return false;
    }

    const uint8_t *end = seq.p + seq.len;
    mbedtls_asn1_buf ext = {0};
    p = seq.p;
    while (piv_asn1_next(&p, end, &ext)) {
        const uint8_t *q = ext.p;
        const uint8_t *ext_end = ext.p + ext.len;
        mbedtls_asn1_buf t = {0};
        if (piv_asn1_next(&q, ext_end, &t) == false || t.len != oid_len || memcmp(t.p, oid, oid_len) != 0) {
            continue;
        }

        // skips the critical flag
        while (piv_asn1_next(&q, ext_end, &t)) {
            if (t.tag == MBEDTLS_ASN1_OCTET_STRING) {
                q = t.p;
                return piv_asn1_next(&q, t.p + t.len, out);
            }
        }
        return false;
    }
    return false;
}

// first URI, however deep
static bool piv_asn1_find_uri(const uint8_t *p, const uint8_t *end, int depth, mbedtls_asn1_buf *out) {
    mbedtls_asn1_buf t = {0};
    while (piv_asn1_next(&p, end, &t)) {
        if (t.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6)) {
            *out = t;
            return true;
        }

        if ((t.tag & MBEDTLS_ASN1_CONSTRUCTED) && depth > 0 && piv_asn1_find_uri(t.p, t.p + t.len, depth - 1, out)) {
            return true;
        }
    }
    return false;
}

struct piv_cert_ids {
    mbedtls_asn1_buf fascn;
    mbedtls_asn1_buf uuid;      // text, 36 chars
    mbedtls_asn1_buf email;
    mbedtls_asn1_buf upn;
};

// subject alternative names, fields that are missing get len 0
static void piv_cert_get_ids(const mbedtls_x509_crt *crt, struct piv_cert_ids *ids) {
    memset(ids, 0, sizeof(*ids));
    mbedtls_asn1_buf san = {0};
    if (piv_cert_ext(crt, MBEDTLS_OID_SUBJECT_ALT_NAME, MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), &san) == false) {
        return;
    }

    static const char urn[] = "urn:uuid:";
    const size_t urn_len = sizeof(urn) - 1;
    const uint8_t *p = san.p;
    mbedtls_asn1_buf t = {0};
    while (piv_asn1_next(&p, san.p + san.len, &t)) {
        if (t.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1)) {
            ids->email = t;
        } else if (t.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 6)) {
            if (t.len == urn_len + 36 && memcmp(t.p, urn, urn_len) == 0) {
                ids->uuid = t;
                ids->uuid.p += urn_len;
                ids->uuid.len -= urn_len;
            }
        } else if (t.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED)) {
            // otherName, OID and [0] value
            const uint8_t *q = t.p;
            const uint8_t *end = t.p + t.len;
            mbedtls_asn1_buf oid = {0};
            mbedtls_asn1_buf wrap = {0};
            mbedtls_asn1_buf val = {0};
            if (piv_asn1_next(&q, end, &oid) == false || piv_asn1_next(&q, end, &wrap) == false) {
                continue;
            }

            q = wrap.p;
            if (piv_asn1_next(&q, wrap.p + wrap.len, &val) == false) {
                continue;
            }

            if (PIV_OID_IS(&oid, PIV_OID_FASCN)) {
                ids->fascn = val;
            } else if (PIV_OID_IS(&oid, PIV_OID_UPN)) {
                ids->upn = val;
            }
        }
    }
}

static const struct {
    const char *oid;
    const char *name;
} piv_oid_names[] = {
    // SP800-73-5 part 1, X.509 Common Policy
    {"2.16.840.1.101.3.6.7",      "PIV content signing"},
    {"2.16.840.1.101.3.6.8",      "PIV card authentication"},
    {"2.16.840.1.101.3.2.1.3.7",  "common hardware"},
    {"2.16.840.1.101.3.2.1.3.13", "common authentication"},
    {"2.16.840.1.101.3.2.1.3.16", "common high"},
    {"2.16.840.1.101.3.2.1.3.17", "common card authentication"},
    {"2.16.840.1.101.3.2.1.3.39", "common PIV content signing"},
    {"1.3.6.1.5.5.7.3.2",         "client authentication"},
    {"1.3.6.1.5.5.7.3.4",         "email protection"},
    {"1.3.6.1.4.1.311.20.2.2",    "smartcard logon"},
    {"1.3.6.1.4.1.311.10.3.12",   "document signing"},
    {"1.2.840.113583.1.1.5",      "PDF signing"},
    {"2.5.29.37.0",               "any"},
};

static void piv_print_oids(const char *label, const mbedtls_x509_sequence *list) {
    char line[256] = {0};
    size_t n = 0;
    for (const mbedtls_x509_sequence *seq = list; seq != NULL && seq->buf.p != NULL; seq = seq->next) {
        char oid[64] = {0};
        if (mbedtls_oid_get_numeric_string(oid, sizeof(oid), &seq->buf) <= 0) {
            continue;
        }

        const char *name = oid;
        for (size_t i = 0; i < ARRAYLEN(piv_oid_names); i++) {
            if (strcmp(oid, piv_oid_names[i].oid) == 0) {
                name = piv_oid_names[i].name;
                break;
            }
        }

        size_t len = strlen(name);
        if (n + 2 + len >= sizeof(line)) {
            break;
        }

        if (n > 0) {
            memcpy(line + n, ", ", 2);
            n += 2;
        }
        memcpy(line + n, name, len);
        n += len;
    }

    if (n > 0) {
        PrintAndLogEx(INFO, "  %s: " _YELLOW_("%s"), label, line);
    }
}

static void piv_print_asn1_str(const char *label, const mbedtls_asn1_buf *str) {
    if (str->len > 0) {
        PrintAndLogEx(INFO, "  %s: " _YELLOW_("%s"), label, sprint_ascii(str->p, str->len));
    }
}

// only what the certificate has
static void piv_print_cert_details(const mbedtls_x509_crt *crt) {
    struct piv_cert_ids ids;
    piv_cert_get_ids(crt, &ids);

    char fascn[41] = {0};
    if (piv_decode_fascn(ids.fascn.p, ids.fascn.len, fascn)) {
        PrintAndLogEx(INFO, "  FASC-N............: " _YELLOW_("%.4s-%.4s-%.6s"), fascn + 1, fascn + 6, fascn + 11);
    }
    piv_print_asn1_str("UUID..............", &ids.uuid);
    piv_print_asn1_str("email.............", &ids.email);
    piv_print_asn1_str("user name.........", &ids.upn);
    piv_print_oids("usage.............", &crt->ext_key_usage);
    piv_print_oids("policy............", &crt->certificate_policies);

    mbedtls_asn1_buf ext = {0};
    mbedtls_asn1_buf uri = {0};
    if (piv_cert_ext(crt, MBEDTLS_OID_CRL_DISTRIBUTION_POINTS, MBEDTLS_OID_SIZE(MBEDTLS_OID_CRL_DISTRIBUTION_POINTS), &ext) &&
            piv_asn1_find_uri(ext.p, ext.p + ext.len, 4, &uri)) {
        piv_print_asn1_str("CRL...............", &uri);
    }

    if (piv_cert_ext(crt, PIV_OID_AIA, sizeof(PIV_OID_AIA) - 1, &ext)) {
        const uint8_t *p = ext.p;
        mbedtls_asn1_buf ad = {0};
        while (piv_asn1_next(&p, ext.p + ext.len, &ad)) {
            const uint8_t *q = ad.p;
            mbedtls_asn1_buf oid = {0};
            if (piv_asn1_next(&q, ad.p + ad.len, &oid) && PIV_OID_IS(&oid, PIV_OID_AD_OCSP) &&
                    piv_asn1_find_uri(q, ad.p + ad.len, 0, &uri)) {
                piv_print_asn1_str("OCSP..............", &uri);
                break;
            }
        }
    }
}

// same layout as the hf mfdes certificates
static void piv_print_cert_info(const char *title, const mbedtls_x509_crt *crt) {
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, _CYAN_("%s"), title);

    char buf[512] = {0};
    bool ok = (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->issuer) > 0);
    PrintAndLogEx(INFO, "  issuer............: " _YELLOW_("%s"), ok ? buf : "n/a");

    ok = (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->subject) > 0);
    PrintAndLogEx(INFO, "  subject...........: " _YELLOW_("%s"), ok ? buf : "n/a");
    PrintAndLogEx(INFO, "  serial number.....: " _YELLOW_("%s"), sprint_hex_inrow(crt->serial.p, crt->serial.len));

    int today = piv_today();
    const mbedtls_x509_time *t = &crt->valid_from;
    bool valid = (today >= (t->year * 10000) + (t->mon * 100) + t->day);
    PrintAndLogEx(INFO, "  valid from........: " _YELLOW_("%04d-%02d-%02d %02d:%02d:%02d") " ( %s )"
                  , t->year, t->mon, t->day, t->hour, t->min, t->sec
                  , valid ? _GREEN_("ok") : _RED_("not yet valid"));

    t = &crt->valid_to;
    valid = (today <= (t->year * 10000) + (t->mon * 100) + t->day);
    PrintAndLogEx(INFO, "  valid to..........: " _YELLOW_("%04d-%02d-%02d %02d:%02d:%02d") " ( %s )"
                  , t->year, t->mon, t->day, t->hour, t->min, t->sec
                  , valid ? _GREEN_("ok") : _RED_("expired"));

    PrintAndLogEx(INFO, "  public key........: " _YELLOW_("%s %zu bit"), mbedtls_pk_get_name(&crt->pk), mbedtls_pk_get_bitlen(&crt->pk));

    ok = (mbedtls_x509_sig_alg_gets(buf, sizeof(buf), &crt->sig_oid, crt->sig_pk, crt->sig_md, crt->sig_opts) > 0);
    PrintAndLogEx(INFO, "  signed with.......: " _YELLOW_("%s"), ok ? buf : "n/a");

    uint8_t hash[32] = {0};
    sha256hash(crt->raw.p, crt->raw.len, hash);
    PrintAndLogEx(INFO, "  SHA-256...........: " _YELLOW_("%s"), sprint_hex_inrow(hash, sizeof(hash)));
    piv_print_cert_details(crt);
}

// certificates of a data object, tag 70 is a certificate and 3E the CHUID signature
static void piv_print_container_certs(const struct tlvdb_root *root) {
    struct tlv data = {0};
    struct tlv t = {0};
    if (piv_find_tlv(root->buf, root->len, 0x53, &data) == false) {
        return;
    }

    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    if (piv_find_tlv(data.value, data.len, 0x70, &t)) {
        if (mbedtls_x509_crt_parse_der(&crt, t.value, t.len) == 0) {
            piv_print_cert_info("Certificate", &crt);
            PrintAndLogEx(NORMAL, "");
        } else {
            PrintAndLogEx(DEBUG, "can't parse the certificate");
        }
    } else if (piv_find_tlv(data.value, data.len, 0x3E, &t) && t.len > 0) {
        const mbedtls_x509_crt *signer = NULL;
        piv_chuid_verify(&data, &t, &crt, &signer);
        if (signer != NULL) {
            piv_print_cert_info("CHUID signer certificate", signer);
            PrintAndLogEx(NORMAL, "");
        }
    }
    mbedtls_x509_crt_free(&crt);
}

static void piv_print_expiry(const struct tlv *date) {
    int ymd = 0;
    bool valid = (date->len == 8);
    for (size_t i = 0; valid && i < date->len; i++) {
        valid = isdigit(date->value[i]);
        ymd = (ymd * 10) + (date->value[i] - '0');
    }

    if (valid == false) {
        PrintAndLogEx(SUCCESS, "Expires........... n/a");
        return;
    }

    PrintAndLogEx(SUCCESS, "Expires........... " _YELLOW_("%04d-%02d-%02d") " ( %s )"
                  , ymd / 10000, (ymd / 100) % 100, ymd % 100
                  , (ymd < piv_today()) ? _RED_("expired") : _GREEN_("ok")
                 );
}

// objects of the card, each is read once
struct piv_objects {
    Iso7816CommandChannel channel;
    struct tlvdb_root *root[ARRAYLEN(PIV_CONTAINERS)];
    bool tried[ARRAYLEN(PIV_CONTAINERS)];
    bool lost;  // the card stopped answering
};

// content of the object with container id cid. False and an empty content if it can't be read
static bool piv_get_object(struct piv_objects *objs, uint32_t cid, struct tlv *content) {
    memset(content, 0, sizeof(*content));
    for (size_t i = 0; PIV_CONTAINERS[i].len != 0; i++) {
        const struct piv_container *c = &PIV_CONTAINERS[i];
        if (c->id != cid) {
            continue;
        }

        if (objs->tried[i] == false && objs->lost == false) {
            objs->tried[i] = true;
            uint16_t sw = 0;
            int res = PivGetData(objs->channel, c->tlv_tag, c->len, false, &objs->root[i], &sw);
            if (res != PM3_SUCCESS || sw != ISO7816_OK) {
                PrintAndLogEx(DEBUG, "no %s, status %04X", c->name, sw);
                objs->lost = (res != PM3_SUCCESS && sw == 0);
                tlvdb_root_free(objs->root[i]);
                objs->root[i] = NULL;
            }
        }

        const struct tlvdb_root *root = objs->root[i];
        return (root != NULL) && piv_find_tlv(root->buf, root->len, 0x53, content) && (content->len > 0);
    }
    return false;
}

static void piv_free_objects(struct piv_objects *objs) {
    for (size_t i = 0; i < ARRAYLEN(objs->root); i++) {
        tlvdb_root_free(objs->root[i]);
    }
}

static const char *piv_object_name(uint32_t cid) {
    for (size_t i = 0; PIV_CONTAINERS[i].len != 0; i++) {
        if (PIV_CONTAINERS[i].id == cid) {
            return PIV_CONTAINERS[i].name;
        }
    }
    return "n/a";
}

// The Security Object has signed hashes of other objects, SP800-73-5 part 1, 3.1.7.
// crt has the CHUID signer, it signs this one too
static void piv_info_security_object(struct piv_objects *objs, mbedtls_x509_crt *crt) {
    struct tlv so = {0};
    struct tlv map = {0};
    struct tlv cms = {0};
    struct tlv content = {0};
    if (piv_get_object(objs, PIV_CID_SECURITY, &so) == false) {
        if (objs->lost) {
            return;
        }
        PrintAndLogEx(SUCCESS, "Security object... n/a");
        return;
    }

    if (piv_find_tlv(so.value, so.len, 0xBA, &map) == false ||
            piv_find_tlv(so.value, so.len, 0xBB, &cms) == false ||
            piv_cms_content(cms.value, cms.len, &content) == false) {
        PrintAndLogEx(SUCCESS, "Security object... n/a");
        PrintAndLogEx(DEBUG, "can't parse the Security Object");
        return;
    }

    const mbedtls_x509_crt *signer = NULL;
    int verdict = piv_cms_verify(cms.value, cms.len, content.value, content.len, crt, &signer);

    // LDSSecurityObject, version, hash algorithm, { number, hash }
    const int SEQ = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
    uint8_t *p = (uint8_t *)content.value;
    const uint8_t *end = p + content.len;
    size_t len = 0;
    mbedtls_asn1_buf oid = {0};
    mbedtls_asn1_buf params = {0};
    mbedtls_md_type_t md = MBEDTLS_MD_NONE;
    const mbedtls_md_info_t *md_info = NULL;
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ) == 0 &&
            piv_asn1_skip(&p, end, MBEDTLS_ASN1_INTEGER) &&
            mbedtls_asn1_get_alg(&p, end, &oid, &params) == 0 &&
            mbedtls_oid_get_md_alg(&oid, &md) == 0 &&
            mbedtls_asn1_get_tag(&p, end, &len, SEQ) == 0) {
        md_info = mbedtls_md_info_from_type(md);
    }

    int total = 0;
    int checked = 0;
    const uint8_t *q = p;
    mbedtls_asn1_buf entry = {0};
    uint32_t changed[16] = {0};
    size_t changed_n = 0;
    while (md_info != NULL && piv_asn1_next(&q, end, &entry)) {
        const uint8_t *e = entry.p;
        mbedtls_asn1_buf num = {0};
        mbedtls_asn1_buf hash = {0};
        if (piv_asn1_next(&e, entry.p + entry.len, &num) == false || num.len != 1 ||
                piv_asn1_next(&e, entry.p + entry.len, &hash) == false) {
            break;
        }
        total++;

        for (size_t i = 0; i + 3 <= map.len; i += 3) {
            struct tlv obj = {0};
            uint32_t cid = MemBeToUint2byte(map.value + i + 1);
            if (map.value[i] != num.p[0] || piv_get_object(objs, cid, &obj) == false) {
                continue;
            }

            uint8_t calc[MBEDTLS_MD_MAX_SIZE] = {0};
            mbedtls_md(md_info, obj.value, obj.len, calc);
            checked++;
            if ((hash.len != mbedtls_md_get_size(md_info) || memcmp(calc, hash.p, hash.len) != 0) && changed_n < ARRAYLEN(changed)) {
                changed[changed_n++] = cid;
            }
            break;
        }
    }

    if (objs->lost) {
        return;
    }

    if (changed_n > 0) {
        verdict = PM3_EFAILED;
    }
    PrintAndLogEx(SUCCESS, "Security object... " _YELLOW_("%d of %d") " objects checked ( %s )", checked, total, piv_verdict(verdict));
    for (size_t i = 0; i < changed_n; i++) {
        PrintAndLogEx(FAILED, "Changed object.... " _YELLOW_("%s"), piv_object_name(changed[i]));
    }
}

static void piv_add_key(char *list, size_t size, uint8_t key_id) {
    size_t n = strlen(list);
    if (n + 4 < size) {
        snprintf(list + n, size - n, "%s%02X", (n > 0) ? " " : "", key_id);
    }
}

// Checks over the certificates of the card keys.  auth is the one of key 9E, NULL if it has none
static void piv_info_keys(struct piv_objects *objs, mbedtls_x509_crt *auth) {
    static const uint8_t keys[] = {0x9A, 0x9C, 0x9D, 0x9E};
    if (objs->lost) {
        return;
    }

    struct tlv chuid = {0};
    struct tlv fascn = {0};
    struct tlv guid = {0};
    piv_get_object(objs, PIV_CID_CHUID, &chuid);
    piv_find_tlv(chuid.value, chuid.len, 0x30, &fascn);

    static const uint8_t zero[16] = {0};
    char uuid[37] = {0};
    if (piv_find_tlv(chuid.value, chuid.len, 0x34, &guid) && guid.len == 16 && memcmp(guid.value, zero, 16) != 0) {
        const uint8_t *g = guid.value;
        snprintf(uuid, sizeof(uuid), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x"
                 , g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]
                 , g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
                );
    }

    int fascn_n = 0;
    int uuid_n = 0;
    int rsa_n = 0;
    char fascn_bad[16] = {0};
    char uuid_bad[16] = {0};
    char weak[16] = {0};
    for (size_t i = 0; i < ARRAYLEN(keys); i++) {
        mbedtls_x509_crt tmp;
        mbedtls_x509_crt_init(&tmp);
        const mbedtls_x509_crt *crt = (keys[i] == 0x9E) ? auth : &tmp;
        if (crt == &tmp) {
            int res = piv_read_cert(objs->channel, keys[i], &tmp);
            if (res != PM3_SUCCESS) {
                crt = NULL;
            }

            if (res == PM3_ECARDEXCHANGE) {
                objs->lost = true;
                mbedtls_x509_crt_free(&tmp);
                return;
            }
        }

        if (crt == NULL) {
            mbedtls_x509_crt_free(&tmp);
            continue;
        }

        struct piv_cert_ids ids;
        piv_cert_get_ids(crt, &ids);
        if (ids.fascn.len > 0 && fascn.len > 0) {
            fascn_n++;
            if (ids.fascn.len != fascn.len || memcmp(ids.fascn.p, fascn.value, fascn.len) != 0) {
                piv_add_key(fascn_bad, sizeof(fascn_bad), keys[i]);
            }
        }

        if (ids.uuid.len == 36 && uuid[0] != '\0') {
            uuid_n++;
            if (strncasecmp((const char *)ids.uuid.p, uuid, 36) != 0) {
                piv_add_key(uuid_bad, sizeof(uuid_bad), keys[i]);
            }
        }

        if (mbedtls_pk_get_type(&crt->pk) == MBEDTLS_PK_RSA) {
            uint8_t n[512] = {0};
            const mbedtls_rsa_context *rsa = mbedtls_pk_rsa(crt->pk);
            size_t n_len = mbedtls_mpi_size(&rsa->N);
            if (n_len <= sizeof(n) && mbedtls_mpi_write_binary(&rsa->N, n, n_len) == 0) {
                rsa_n++;
                if (emv_rocacheck_ex(n, n_len, false) == EMV_ROCA_FOUND) {
                    piv_add_key(weak, sizeof(weak), keys[i]);
                }
            }
        }
        mbedtls_x509_crt_free(&tmp);
    }

    if (fascn_n == 0) {
        PrintAndLogEx(SUCCESS, "Cert FASC-N....... n/a");
    } else if (fascn_bad[0] != '\0') {
        PrintAndLogEx(SUCCESS, "Cert FASC-N....... " _YELLOW_("%s") " ( " _RED_("not this card") " )", fascn_bad);
    } else {
        PrintAndLogEx(SUCCESS, "Cert FASC-N....... " _YELLOW_("same as card") " ( " _GREEN_("ok") " )");
    }

    if (uuid_n == 0) {
        PrintAndLogEx(SUCCESS, "Cert UUID......... n/a");
    } else if (uuid_bad[0] != '\0') {
        PrintAndLogEx(SUCCESS, "Cert UUID......... " _YELLOW_("%s") " ( " _YELLOW_("not the card GUID") " )", uuid_bad);
    } else {
        PrintAndLogEx(SUCCESS, "Cert UUID......... " _YELLOW_("same as card") " ( " _GREEN_("ok") " )");
    }

    if (rsa_n == 0) {
        PrintAndLogEx(SUCCESS, "ROCA weak keys.... n/a");
    } else if (weak[0] != '\0') {
        PrintAndLogEx(SUCCESS, "ROCA weak keys.... " _GREEN_("%s"), weak);
    } else {
        PrintAndLogEx(SUCCESS, "ROCA weak keys.... " _RED_("no"));
    }
}

// CBEFF header, SP800-76-2 table 14
#define PIV_CBEFF_LEN       88

// biometric object, all fields point into it
struct piv_biometric {
    const uint8_t *header;
    struct tlv record;      // INCITS 378 or 385
    struct tlv cms;         // signs header and record
};

static bool piv_parse_biometric(const struct tlv *obj, struct piv_biometric *bio) {
    struct tlv t = {0};
    if (piv_find_tlv(obj->value, obj->len, 0xBC, &t) == false || t.len < PIV_CBEFF_LEN) {
        return false;
    }

    size_t record_len = MemBeToUint4byte(t.value + 2);
    size_t cms_len = MemBeToUint2byte(t.value + 6);
    size_t left = t.len - PIV_CBEFF_LEN;
    if (record_len > left || cms_len > left - record_len) {
        return false;
    }

    bio->header = t.value;
    bio->record.value = t.value + PIV_CBEFF_LEN;
    bio->record.len = record_len;
    bio->cms.value = bio->record.value + record_len;
    bio->cms.len = cms_len;
    return true;
}

// JPEG or JPEG 2000 of the first face in an INCITS 385 record. Returns the file type, NULL if there is none
static const char *piv_photo_image(const struct tlv *record, struct tlv *image) {
    const uint8_t *p = record->value;
    if (record->len < 46 || memcmp(p, "FAC", 4) != 0) {
        return NULL;
    }

    // record header 14, face information 20, feature points 8 each, image information 12
    size_t block_len = MemBeToUint4byte(p + 14);
    size_t pos = 14 + 20 + (MemBeToUint2byte(p + 18) * 8) + 12;
    if (block_len > record->len - 14 || pos + 12 > 14 + block_len) {
        return NULL;
    }
    image->value = p + pos;
    image->len = 14 + block_len - pos;

    if (memcmp(image->value, "\xFF\xD8\xFF", 3) == 0) {
        return ".jpg";
    }

    if (memcmp(image->value, "\xFF\x4F\xFF\x51", 4) == 0) {
        return ".j2k";
    }

    if (memcmp(image->value, "\x00\x00\x00\x0C\x6A\x50", 6) == 0) {
        return ".jp2";
    }
    return NULL;
}

static const char *piv_finger_name(uint8_t finger) {
    static const char *names[] = {
        "n/a", "right thumb", "right index", "right middle", "right ring", "right little",
        "left thumb", "left index", "left middle", "left ring", "left little"
    };
    return (finger < ARRAYLEN(names)) ? names[finger] : names[0];
}

// Next finger of an INCITS 378 record, NULL after the last. Start with pos 0
// finger, view and impression, quality, minutiae count, then 6 bytes for each
static const uint8_t *piv_next_finger(const struct tlv *record, size_t *pos) {
    const uint8_t *p = record->value;
    if (*pos == 0) {
        if (record->len < 26 || memcmp(p, "FMR", 4) != 0) {
            return NULL;
        }
        *pos = 26;
    }

    size_t left = record->len - *pos;
    if (left < 4 || left < 4 + (p[*pos + 3] * 6) + 2) {
        return NULL;
    }

    const uint8_t *finger = p + *pos;
    size_t len = 4 + (finger[3] * 6);
    len += 2 + MemBeToUint2byte(finger + len);
    *pos += MIN(len, left);
    return finger;
}

#define PIV_BMP_COLORS      4
#define PIV_BMP_HEADER_LEN  (14 + 40 + (PIV_BMP_COLORS * 4))

static void piv_draw_dot(uint8_t *pixels, int width, int height, int x, int y, uint8_t color) {
    for (int dy = 0; dy < 2; dy++) {
        for (int dx = 0; dx < 2; dx++) {
            if (x + dx >= 0 && x + dx < width && y + dy >= 0 && y + dy < height) {
                pixels[((y + dy) * width) + x + dx] = color;
            }
        }
    }
}

// The card has no fingerprint image, only the minutiae. Draws them as a BMP,
// ridge endings red, bifurcations blue, others grey, the line is the ridge direction
static uint8_t *piv_draw_finger(const struct tlv *record, const uint8_t *finger, size_t *bmp_len) {
    static const uint8_t palette[PIV_BMP_COLORS * 4] = {
        // blue, green, red, 0
        0xFF, 0xFF, 0xFF, 0x00,
        0x20, 0x20, 0xD0, 0x00,
        0xD0, 0x60, 0x10, 0x00,
        0x80, 0x80, 0x80, 0x00
    };
    const int radius = 5;
    const int line = 18;
    const double deg = M_PI / 180;

    int width = MemBeToUint2byte(record->value + 16);
    int height = MemBeToUint2byte(record->value + 18);
    if (width == 0 || height == 0 || width > 4096 || height > 4096) {
        PrintAndLogEx(DEBUG, "fingerprint size %d x %d is not supported", width, height);
        return NULL;
    }

    size_t stride = (width + 3) & ~3;
    *bmp_len = PIV_BMP_HEADER_LEN + (stride * height);
    uint8_t *bmp = calloc(*bmp_len, sizeof(uint8_t));
    uint8_t *pixels = calloc((size_t)width * height, sizeof(uint8_t));
    if (bmp == NULL || pixels == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(bmp);
        free(pixels);
        return NULL;
    }

    for (int i = 0; i < finger[3]; i++) {
        // type 2 bits, x 14 bits, reserved 2 bits, y 14 bits, angle in 2 degrees, quality
        const uint8_t *m = finger + 4 + (i * 6);
        int x = MemBeToUint2byte(m) & 0x3FFF;
        int y = MemBeToUint2byte(m + 2) & 0x3FFF;
        uint8_t type = m[0] >> 6;
        uint8_t color = (type == 1 || type == 2) ? type : 3;

        for (int a = 0; a < 360; a += 5) {
            piv_draw_dot(pixels, width, height, x + (int)lround(radius * cos(a * deg)), y - (int)lround(radius * sin(a * deg)), color);
        }

        // counterclockwise from the right
        double angle = m[4] * 2 * deg;
        for (int r = radius; r <= line; r++) {
            piv_draw_dot(pixels, width, height, x + (int)lround(r * cos(angle)), y - (int)lround(r * sin(angle)), color);
        }
    }

    bmp[0] = 'B';
    bmp[1] = 'M';
    Uint4byteToMemLe(bmp + 2, *bmp_len);
    Uint4byteToMemLe(bmp + 10, PIV_BMP_HEADER_LEN);
    Uint4byteToMemLe(bmp + 14, 40);
    Uint4byteToMemLe(bmp + 18, width);
    Uint4byteToMemLe(bmp + 22, height);
    bmp[26] = 1;    // planes
    bmp[28] = 8;    // bits per pixel
    Uint4byteToMemLe(bmp + 34, stride * height);
    Uint4byteToMemLe(bmp + 46, PIV_BMP_COLORS);
    memcpy(bmp + 54, palette, sizeof(palette));

    // bottom row first
    for (int y = 0; y < height; y++) {
        memcpy(bmp + PIV_BMP_HEADER_LEN + ((height - 1 - y) * stride), pixels + ((size_t)y * width), width);
    }
    free(pixels);
    return bmp;
}

// Key History Object, on card and off card count. Optional, most cards have none
static void piv_info_key_history(struct piv_objects *objs) {
    struct tlv hist = {0};
    struct tlv on = {0};
    struct tlv off = {0};
    if (piv_get_object(objs, PIV_CID_KEY_HISTORY, &hist) &&
            piv_find_tlv(hist.value, hist.len, 0xC1, &on) && on.len == 1 &&
            piv_find_tlv(hist.value, hist.len, 0xC2, &off) && off.len == 1) {
        PrintAndLogEx(SUCCESS, "Retired keys...... " _YELLOW_("%u") " with certificate on card, " _YELLOW_("%u") " off card", on.value[0], off.value[0]);
    }
}

// crt must be initialized, see piv_cms_verify()
static void piv_info_chuid(struct piv_objects *objs, mbedtls_x509_crt *crt, const mbedtls_x509_crt **signer) {
    struct tlv chuid = {0};
    struct tlv t = {0};
    piv_get_object(objs, PIV_CID_CHUID, &chuid);
    if (objs->lost) {
        return;
    }

    char fascn[41] = {0};
    if (piv_find_tlv(chuid.value, chuid.len, 0x30, &t) == false) {
        PrintAndLogEx(SUCCESS, "FASC-N............ n/a");
    } else if (piv_decode_fascn(t.value, t.len, fascn)) {
        PrintAndLogEx(SUCCESS, "FASC-N............ " _YELLOW_("%.4s-%.4s-%.6s"), fascn + 1, fascn + 6, fascn + 11);
        PrintAndLogEx(SUCCESS, "Person ID......... " _YELLOW_("%.10s"), fascn + 22);
    } else {
        PrintAndLogEx(SUCCESS, "FASC-N............ %s ( " _RED_("invalid") " )", sprint_hex_inrow(t.value, t.len));
    }

    if (piv_find_tlv(chuid.value, chuid.len, 0x34, &t) && t.len == 16) {
        const uint8_t *g = t.value;
        PrintAndLogEx(SUCCESS, "GUID.............. " _YELLOW_("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x")
                      , g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]
                      , g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
                     );
    } else {
        PrintAndLogEx(SUCCESS, "GUID.............. n/a");
    }

    if (piv_find_tlv(chuid.value, chuid.len, 0x35, &t) == false) {
        t.len = 0;
    }
    piv_print_expiry(&t);

    if (piv_find_tlv(chuid.value, chuid.len, 0x3E, &t) && t.len > 0) {
        char name[65] = "n/a";
        int verdict = piv_chuid_verify(&chuid, &t, crt, signer);
        if (*signer != NULL) {
            piv_cert_cn(*signer, name, sizeof(name));
        }
        PrintAndLogEx(SUCCESS, "CHUID signer...... " _YELLOW_("%s") " ( %s )", name, piv_verdict(verdict));
    } else {
        PrintAndLogEx(SUCCESS, "CHUID signer...... n/a");
    }
}

// crt must be initialized
static bool piv_info_card_auth(struct piv_objects *objs, mbedtls_x509_crt *crt) {
    if (objs->lost) {
        return false;
    }

    const uint8_t key_id = 0x9E;

    int res = piv_read_cert(objs->channel, key_id, crt);
    if (res == PM3_ECARDEXCHANGE) {
        objs->lost = true;
        return false;
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Card auth key..... n/a");
        return false;
    }

    int alg_id = piv_cert_alg(crt);
    if (alg_id < 0) {
        PrintAndLogEx(SUCCESS, "Card auth key..... " _YELLOW_("%s %zu bit") " ( %s )"
                      , mbedtls_pk_get_name(&crt->pk), mbedtls_pk_get_bitlen(&crt->pk), piv_verdict(PM3_ENOTIMPL));
        return true;
    }

    uint8_t nonce[48] = {0};
    size_t nonce_len = (alg_id == PIV_ALG_P384) ? 48 : 32;
    int verdict = pcrypto_rng_fill_oneshot(nonce, nonce_len, "piv info");
    if (verdict == PM3_SUCCESS) {
        uint8_t buf[PIV_MAX_SIG_LEN + 16] = {0};
        size_t len = 0;
        uint16_t sw = 0;
        struct tlv sig = {0};
        if (piv_sign(objs->channel, alg_id, key_id, nonce, nonce_len, buf, sizeof(buf), &len, &sig, &sw) == PM3_SUCCESS) {
            verdict = piv_verify(crt, alg_id, nonce, nonce_len, &sig);
        } else {
            PrintAndLogEx(DEBUG, "card did not sign, status %04X", sw);
            verdict = PM3_ESOFT;
            objs->lost = (sw == 0);
        }
    }
    PrintAndLogEx(SUCCESS, "Card auth key..... " _YELLOW_("%s") " ( %s )", piv_alg_name(alg_id), piv_verdict(verdict));
    return true;
}

// PIN usage policy of the discovery object, SP800-73-4 part 1, 3.3.2
static void piv_info_pin_policy(struct piv_objects *objs) {
    if (objs->lost) {
        return;
    }

    uint8_t policy = 0;
    int res = piv_read_pin_policy(objs->channel, &policy);
    if (res == PM3_ECARDEXCHANGE) {
        objs->lost = true;
        return;
    }

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "PIN policy........ n/a");
        PrintAndLogEx(SUCCESS, "Contactless PIN... n/a");
        return;
    }

    PrintAndLogEx(SUCCESS, "PIN policy........ " _YELLOW_("%s%s%s")
                  , (policy & 0x40) ? "PIV PIN" : "n/a"
                  , (policy & 0x20) ? ", global PIN" : ""
                  , (policy & 0x10) ? ", fingerprint" : ""
                 );

    if (s_card_has_vci) {
        PrintAndLogEx(SUCCESS, "Contactless PIN... " _YELLOW_("yes") " ( VCI%s )", (policy & 0x04) ? "" : ", needs pairing code");
    } else {
        PrintAndLogEx(SUCCESS, "Contactless PIN... " _YELLOW_("no"));
    }
}

static void piv_info_printed(struct piv_objects *objs) {
    static const struct {
        tlv_tag_t tag;
        const char *label;
    } rows[] = {
        {0x01, "Name.............."},
        {0x02, "Affiliation......."},
        {0x04, "Printed expiry...."},
        {0x05, "Card serial......."},
        {0x06, "Issuer............"},
        {0x07, "Organization......"},
        {0x08, "Organization 2...."},
    };

    struct tlv printed = {0};
    if (piv_get_object(objs, PIV_CID_PRINTED, &printed) == false) {
        if (objs->lost) {
            return;
        }
        PrintAndLogEx(SUCCESS, "Printed info...... n/a");
        return;
    }

    for (size_t i = 0; i < ARRAYLEN(rows); i++) {
        struct tlv t = {0};
        if (piv_find_tlv(printed.value, printed.len, rows[i].tag, &t) == false) {
            continue;
        }

        // padded with spaces
        while (t.len > 0 && t.value[t.len - 1] == ' ') {
            t.len--;
        }

        if (t.len > 0) {
            PrintAndLogEx(SUCCESS, "%s " _YELLOW_("%s"), rows[i].label, sprint_ascii(t.value, t.len));
        }
    }
}

// crt has the CHUID signer, the biometric objects leave out the certificate when it is the same
static int piv_biometric_verify(const struct piv_biometric *bio, mbedtls_x509_crt *crt) {
    if (bio->cms.len == 0) {
        return PM3_ENODATA;
    }
    const mbedtls_x509_crt *signer = NULL;
    return piv_cms_verify(bio->cms.value, bio->cms.len, bio->header, PIV_CBEFF_LEN + bio->record.len, crt, &signer);
}

static void piv_info_photo(struct piv_objects *objs, mbedtls_x509_crt *crt, bool show_images) {
    struct tlv obj = {0};
    struct tlv image = {0};
    struct piv_biometric bio = {0};
    const char *ext = NULL;
    if (piv_get_object(objs, PIV_CID_PHOTO, &obj) && piv_parse_biometric(&obj, &bio)) {
        ext = piv_photo_image(&bio.record, &image);
    }

    if (objs->lost) {
        return;
    }

    if (ext == NULL) {
        PrintAndLogEx(SUCCESS, "Photo............. n/a");
        return;
    }

    PrintAndLogEx(SUCCESS, "Photo............. " _YELLOW_("%s, %zu bytes") " ( %s )"
                  , (strcmp(ext, ".jpg") == 0) ? "JPEG" : "JPEG 2000", image.len, piv_verdict(piv_biometric_verify(&bio, crt)));
    if (show_images) {
        ShowPictureWindow("PIV - Cardholder Facial Image", (uint8_t *)image.value, (int)image.len);
    }
}

static void piv_info_fingerprints(struct piv_objects *objs, mbedtls_x509_crt *crt, bool show_images) {
    struct tlv obj = {0};
    struct piv_biometric bio = {0};
    size_t pos = 0;
    const uint8_t *finger = NULL;
    if (piv_get_object(objs, PIV_CID_FINGERPRINT, &obj) && piv_parse_biometric(&obj, &bio)) {
        finger = piv_next_finger(&bio.record, &pos);
    }

    if (objs->lost) {
        return;
    }

    if (finger == NULL) {
        PrintAndLogEx(SUCCESS, "Fingerprint....... n/a");
        return;
    }

    int verdict = piv_biometric_verify(&bio, crt);
    for (; finger != NULL; finger = piv_next_finger(&bio.record, &pos)) {
        const char *name = piv_finger_name(finger[0]);
        PrintAndLogEx(SUCCESS, "Fingerprint....... " _YELLOW_("%s, %u minutiae, quality %u") " ( %s )"
                      , name, finger[3], finger[2], piv_verdict(verdict));
        if (show_images == false) {
            continue;
        }

        size_t bmp_len = 0;
        uint8_t *bmp = piv_draw_finger(&bio.record, finger, &bmp_len);
        if (bmp != NULL) {
            char title[40] = {0};
            snprintf(title, sizeof(title), "PIV - Minutiae %s", name);
            ShowPictureWindow(title, bmp, (int)bmp_len);
            free(bmp);
        }
    }
}

static int CmdPIVInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv info",
                  "Show who issued a PIV card, and check that it is genuine.\n"
                  "With the PIN it also shows the printed data, photo and fingerprints. No PIN is sent unless you give one.\n"
                  "The signatures are checked with the certificates on the card, the issuer of those is not checked",
                  "piv info\n"
                  "piv info -w   -> use the contact interface\n"
                  "piv info -w --pin 123456 -i   -> also show the objects that need a PIN, and the pictures\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_str0(NULL,  "pin",     "<dec>", "PIN, 6 to 8 digits"),
        arg_lit0("i",   "images",  "Show the photo and fingerprint minutiae, needs the PIN"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool APDULogging = arg_get_lit(ctx, 2);
    Iso7816CommandChannel channel = arg_get_lit(ctx, 3) ? CC_CONTACT : CC_CONTACTLESS;

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 4, applet_id, &aid_len);

    char pin[32] = {0};
    int pin_len = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 5), (uint8_t *)pin, sizeof(pin) - 1, &pin_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool show_images = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (pin_len > 0 && piv_pin_valid(pin) == false) {
        return PM3_EINVARG;
    }

    if (show_images && pin_len == 0) {
        PrintAndLogEx(ERR, "The pictures need a PIN, use " _YELLOW_("--pin"));
        return PM3_EINVARG;
    }

    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    SetAPDULogging(APDULogging);

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    int res = piv_select_applet(channel, true, true, true, applet_id, aid_len, buf, sizeof(buf), &len);
    if (res == PM3_SUCCESS && pin_len > 0) {
        res = piv_enter_pin(channel, pin);
    }

    if (res == PM3_SUCCESS) {
        struct tlv apt = {0};
        struct tlv label = {0};
        PrintAndLogEx(NORMAL, "");
        if (piv_find_tlv(buf, len, 0x61, &apt) && piv_find_tlv(apt.value, apt.len, 0x50, &label)) {
            PrintAndLogEx(SUCCESS, "Label............. " _YELLOW_("%s"), sprint_ascii(label.value, label.len));
        } else {
            PrintAndLogEx(SUCCESS, "Label............. n/a");
        }

        mbedtls_x509_crt chuid_crt;
        mbedtls_x509_crt auth_crt;
        mbedtls_x509_crt_init(&chuid_crt);
        mbedtls_x509_crt_init(&auth_crt);
        const mbedtls_x509_crt *signer = NULL;

        struct piv_objects objs = {.channel = channel};
        piv_info_chuid(&objs, &chuid_crt, &signer);
        piv_info_security_object(&objs, &chuid_crt);
        bool have_auth = piv_info_card_auth(&objs, &auth_crt);
        piv_info_keys(&objs, have_auth ? &auth_crt : NULL);
        piv_info_key_history(&objs);
        piv_info_pin_policy(&objs);
        if (pin_len > 0) {
            piv_info_printed(&objs);
            piv_info_photo(&objs, &chuid_crt, show_images);
            piv_info_fingerprints(&objs, &chuid_crt, show_images);
        }

        if (have_auth) {
            piv_print_cert_info("Card authentication certificate", &auth_crt);
        }

        if (signer != NULL) {
            piv_print_cert_info("CHUID signer certificate", signer);
        }
        PrintAndLogEx(NORMAL, "");
        if (objs.lost) {
            PrintAndLogEx(FAILED, "Lost the card, info is not complete");
            res = PM3_ECARDEXCHANGE;
        } else if (pin_len == 0 && channel == CC_CONTACT) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("piv info -w --pin <pin>") "` for printed data, photo and fingerprints");
        }
        piv_free_objects(&objs);
        mbedtls_x509_crt_free(&chuid_crt);
        mbedtls_x509_crt_free(&auth_crt);
    }

    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    return res;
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
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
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
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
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
                  "piv authsign -s --slot 0x9A         -> use the PIV authentication key\n"
                  "piv authsign -sw --slot 0x9C --pin 123456   -> use the digital signature key, needs the PIN\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("sS",  "select",  "Activate field and select applet"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("tT",  "tlv",     "TLV decode results"),
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_str0(NULL,  "nonce", "<hex>", "Nonce to sign, max 256 bytes ( def: random )"),
        arg_int0(NULL,  "slot", "<dec|0xhex>", "Key slot, 0x9A, 0x9C, 0x9D, 0x9E ( def: 0x9E, card auth )"),
        arg_int0(NULL,  "alg", "<dec|0xhex>", "Algorithm, 0x06=RSA-1024, 0x07=RSA-2048, 0x11=ECC-P256, 0x14=ECC-P384 ( def: from certificate )"),
        arg_str0(NULL,  "pin", "<dec>", "PIN, 6 to 8 digits"),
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

    char pin[32] = {0};
    int pin_len = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 10), (uint8_t *)pin, sizeof(pin) - 1, &pin_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (pin_len > 0 && piv_pin_valid(pin) == false) {
        return PM3_EINVARG;
    }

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
    res = PivAuthenticateSign(channel, alg_id, (uint8_t)key_slot, nonce, nonce_len, (pin_len > 0) ? pin : NULL, decodeTLV);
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
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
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

// SP800-73-5 part 2, 3.2.1.  Without a PIN it asks for the tries left, which costs none
static int piv_verify_apdu(Iso7816CommandChannel channel, const char *pin, uint16_t *sw) {
    uint8_t data[PIV_PIN_LEN] = {0};
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    sAPDU_t apdu = {0x00, 0x20, 0x00, 0x80, 0x00, NULL};

    if (pin != NULL) {
        memset(data, 0xFF, sizeof(data));
        memcpy(data, pin, MIN(strlen(pin), sizeof(data)));
        apdu.Lc = sizeof(data);
        apdu.data = data;
    }

    *sw = 0;
    // T=0 has no 4 byte command, P3 is sent as 00
    bool p3 = (pin == NULL && channel == CC_CONTACT && GetSmartcardProtocolT1() == false);
    int res = Iso7816ExchangeEx(channel, false, true, apdu, p3, 0, buf, sizeof(buf), &len, sw);
    if (p3 && *sw == 0x6700) {
        // a T=1 card
        res = Iso7816ExchangeEx(channel, false, true, apdu, false, 0, buf, sizeof(buf), &len, sw);
    }
    // with APDU logging on, an error status is returned as an error
    return (*sw != 0) ? PM3_SUCCESS : res;
}

// tries is -1 when the PIN is already verified
static int piv_pin_tries(Iso7816CommandChannel channel, int *tries) {
    uint16_t sw = 0;
    int res = piv_verify_apdu(channel, NULL, &sw);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No answer when asking for the PIN tries left");
        return res;
    }

    if (sw == ISO7816_OK) {
        *tries = -1;
        return PM3_SUCCESS;
    }

    if ((sw & 0xFFF0) == 0x63C0) {
        *tries = sw & 0x0F;
        return PM3_SUCCESS;
    }

    if (sw == PIV_SW_PIN_BLOCKED) {
        *tries = 0;
        return PM3_SUCCESS;
    }

    if (channel == CC_CONTACTLESS) {
        PrintAndLogEx(FAILED, "Card takes no PIN here, needs " _YELLOW_("%s"), piv_contact_name());
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("-w") "` for the contact interface");
    } else {
        PrintAndLogEx(FAILED, "Card takes no PIN");
    }
    PrintAndLogEx(DEBUG, "VERIFY status %04X - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
    return PM3_EFAILED;
}

static void piv_print_tries(int tries) {
    if (tries < 0) {
        PrintAndLogEx(SUCCESS, "PIN tries left.... n/a ( " _GREEN_("already verified") " )");
    } else if (tries == 0) {
        PrintAndLogEx(SUCCESS, "PIN tries left.... 0 ( " _RED_("blocked") " )");
    } else {
        PrintAndLogEx(SUCCESS, "PIN tries left.... " _YELLOW_("%d"), tries);
    }
}

static bool piv_pin_valid(const char *pin) {
    size_t n = strlen(pin);
    bool ok = (n >= 6 && n <= PIV_PIN_LEN);
    for (size_t i = 0; i < n; i++) {
        ok &= (isdigit((unsigned char)pin[i]) != 0);
    }

    if (ok == false) {
        PrintAndLogEx(ERR, "PIN must be 6 to 8 digits");
    }
    return ok;
}

// Sends the PIN once.  Never uses the last try
static int piv_enter_pin(Iso7816CommandChannel channel, const char *pin) {
    int tries = 0;
    int res = piv_pin_tries(channel, &tries);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (tries == 0 || tries == 1) {
        piv_print_tries(tries);
        PrintAndLogEx(FAILED, "PIN not sent%s", (tries == 1) ? ", a wrong one would block the card" : "");
        return PM3_EFAILED;
    }

    uint16_t sw = 0;
    res = piv_verify_apdu(channel, pin, &sw);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "No answer to the PIN");
        return res;
    }

    if (sw == ISO7816_OK) {
        PrintAndLogEx(SUCCESS, "PIN............... ( " _GREEN_("ok") " )");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(FAILED, "PIN............... ( " _RED_("fail") " )");
    if ((sw & 0xFFF0) == 0x63C0) {
        piv_print_tries(sw & 0x0F);
    } else if (sw == PIV_SW_PIN_BLOCKED) {
        piv_print_tries(0);
    }
    PrintAndLogEx(DEBUG, "VERIFY status %04X - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xFF));
    return PM3_EFAILED;
}

static int CmdPIVVerify(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv verify",
                  "Show how many PIN tries are left, or check a PIN.\n"
                  "Each wrong PIN costs one try. The last try is never used",
                  "piv verify -w                -> show tries left, costs no try\n"
                  "piv verify -w --pin 123456   -> check the PIN\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL,  "pin",     "<dec>", "PIN, 6 to 8 digits"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    char pin[32] = {0};
    int pin_len = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)pin, sizeof(pin) - 1, &pin_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool APDULogging = arg_get_lit(ctx, 3);
    Iso7816CommandChannel channel = arg_get_lit(ctx, 4) ? CC_CONTACT : CC_CONTACTLESS;

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 5, applet_id, &aid_len);
    CLIParserFree(ctx);

    if (pin_len > 0 && piv_pin_valid(pin) == false) {
        return PM3_EINVARG;
    }

    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    SetAPDULogging(APDULogging);

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    int res = piv_select_applet(channel, true, true, true, applet_id, aid_len, buf, sizeof(buf), &len);
    if (res == PM3_SUCCESS) {
        if (pin_len > 0) {
            res = piv_enter_pin(channel, pin);
        } else {
            int tries = 0;
            res = piv_pin_tries(channel, &tries);
            if (res == PM3_SUCCESS) {
                piv_print_tries(tries);
            }
        }
    }

    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    return res;
}

static char *piv_hex_dup(const uint8_t *data, size_t len) {
    char *hex = calloc((len * 2) + 1, sizeof(char));
    if (hex != NULL) {
        hex_to_buffer((uint8_t *)hex, data, len, len * 2, 0, 0, true);
    }
    return hex;
}

static bool piv_json_hex(json_t *obj, const char *key, const uint8_t *data, size_t len) {
    char *hex = piv_hex_dup(data, len);
    if (hex == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return false;
    }
    int res = json_object_set_new(obj, key, json_string(hex));
    free(hex);
    return (res == 0);
}

// "9E" for the certificate of key 9E, the tag in hex for other containers
static void piv_cert_file_id(const struct piv_container *cid, char *out, size_t out_len) {
    for (int key_id = 0x82; key_id <= 0x9E; key_id++) {
        uint8_t tag[3] = {0};
        if (cid->len == 3 && piv_key_cert_tag(key_id, tag) && memcmp(tag, cid->tlv_tag, 3) == 0) {
            snprintf(out, out_len, "%02X", key_id);
            return;
        }
    }
    snprintf(out, out_len, "%s", sprint_hex_inrow(cid->tlv_tag, cid->len));
}

static void piv_save_photo(const char *basename, const uint8_t *buf, size_t len) {
    struct tlv data = {0};
    struct piv_biometric bio = {0};
    if (piv_find_tlv(buf, len, 0x53, &data) == false || piv_parse_biometric(&data, &bio) == false) {
        return;
    }

    struct tlv image = {0};
    const char *ext = piv_photo_image(&bio.record, &image);
    if (ext == NULL) {
        PrintAndLogEx(DEBUG, "no JPEG image in the photo object");
        return;
    }

    char fn[FILE_PATH_SIZE] = {0};
    snprintf(fn, sizeof(fn), "%s-photo", basename);
    saveFileEx(fn, ext, image.value, image.len, spDump);
}

static void piv_save_fingerprints(const char *basename, const uint8_t *buf, size_t len) {
    struct tlv data = {0};
    struct piv_biometric bio = {0};
    if (piv_find_tlv(buf, len, 0x53, &data) == false || piv_parse_biometric(&data, &bio) == false) {
        return;
    }

    size_t pos = 0;
    int n = 1;
    const uint8_t *finger = NULL;
    while ((finger = piv_next_finger(&bio.record, &pos)) != NULL) {
        size_t bmp_len = 0;
        uint8_t *bmp = piv_draw_finger(&bio.record, finger, &bmp_len);
        if (bmp != NULL) {
            char fn[FILE_PATH_SIZE] = {0};
            snprintf(fn, sizeof(fn), "%s-finger-%d", basename, n);
            saveFileEx(fn, ".bmp", bmp, bmp_len, spDump);
            free(bmp);
        }
        n++;
    }
}

static void piv_save_certs(const char *basename, const struct piv_container *cid, const uint8_t *buf, size_t len) {
    char fn[FILE_PATH_SIZE] = {0};
    struct tlv data = {0};
    struct tlv t = {0};
    if (piv_find_tlv(buf, len, 0x53, &data) == false) {
        return;
    }

    if (piv_find_tlv(data.value, data.len, 0x70, &t) && t.len > 0) {
        char id[16] = {0};
        piv_cert_file_id(cid, id, sizeof(id));
        snprintf(fn, sizeof(fn), "%s-cert-%s", basename, id);

        struct tlv info = {0};
        bool gzip = piv_find_tlv(data.value, data.len, 0x71, &info) && info.len == 1 && (info.value[0] & 0x01);
        saveFileEx(fn, gzip ? ".der.gz" : ".der", t.value, t.len, spDump);

    } else if (piv_find_tlv(data.value, data.len, 0x3E, &t) && t.len > 0) {
        mbedtls_x509_crt crt;
        mbedtls_x509_crt_init(&crt);
        const mbedtls_x509_crt *signer = NULL;
        piv_chuid_verify(&data, &t, &crt, &signer);
        if (signer != NULL) {
            snprintf(fn, sizeof(fn), "%s-cert-chuid-signer", basename);
            saveFileEx(fn, ".der", signer->raw.p, signer->raw.len, spDump);
        }
        mbedtls_x509_crt_free(&crt);
    }
}

// GUID of the CHUID, or the FASC-N on older cards without one
static void piv_dump_basename(const uint8_t *buf, size_t len, char *out, size_t out_len) {
    static const uint8_t zero[16] = {0};
    struct tlv chuid = {0};
    struct tlv t = {0};
    if (piv_find_tlv(buf, len, 0x53, &chuid) == false) {
        return;
    }

    char fascn[41] = {0};
    if (piv_find_tlv(chuid.value, chuid.len, 0x34, &t) && t.len == 16 && memcmp(t.value, zero, 16) != 0) {
        snprintf(out, out_len, "piv-%s", sprint_hex_inrow(t.value, t.len));
    } else if (piv_find_tlv(chuid.value, chuid.len, 0x30, &t) && piv_decode_fascn(t.value, t.len, fascn)) {
        snprintf(out, out_len, "piv-%.4s-%.4s-%.6s", fascn + 1, fascn + 6, fascn + 11);
    }
}

// chip factory data from the card manager, deselects the PIV applet
static void piv_dump_cplc(Iso7816CommandChannel channel, json_t *root) {
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    sAPDU_t select = {0x00, ISO7816_SELECT_FILE, 0x04, 0x00, 0x00, NULL};
    int res = Iso7816ExchangeEx(channel, false, true, select, true, 0, buf, sizeof(buf), &len, &sw);
    if (res != PM3_SUCCESS || (sw != ISO7816_OK && (sw >> 8) != 0x61)) {
        PrintAndLogEx(DEBUG, "no card manager, status %04X", sw);
        return;
    }

    sAPDU_t get_cplc = {0x80, 0xCA, 0x9F, 0x7F, 0x00, NULL};
    res = Iso7816ExchangeEx(channel, false, true, get_cplc, true, 0, buf, sizeof(buf), &len, &sw);
    if (res != PM3_SUCCESS || sw != ISO7816_OK) {
        PrintAndLogEx(DEBUG, "no CPLC, status %04X", sw);
        return;
    }
    piv_json_hex(root, "CPLC", buf, len);
    PrintAndLogEx(SUCCESS, " CPLC   | %5zu | Chip factory data", len);
}

static int CmdPIVDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "piv dump",
                  "Save all readable data objects of a PIV card to a JSON file, its certificates to DER files\n"
                  "and the photo and fingerprint minutiae to image files.\n"
                  "No PIN is sent unless you give one",
                  "piv dump\n"
                  "piv dump -w           -> use the contact interface, reads more\n"
                  "piv dump -w --pin 123456   -> also reads the objects that need a PIN\n"
                  "piv dump -f mycard    -> mycard.json, mycard-cert-9E.der ...\n");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f",   "file",    "<fn>",  "Specify a filename for dump file ( def: from the card GUID )"),
        arg_lit0(NULL,  "ns",      "no save to file"),
        arg_lit0("kK",  "keep",    "Keep field for next command"),
        arg_lit0("aA",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("wW",  "wired",   "Send data via contact ( iso7816 ) interface. ( def: Contactless interface )"),
        arg_str0(NULL,  "aid", "<hex>", "Applet ID to select. By default A0000003080000100 will be used"),
        arg_str0(NULL,  "pin",     "<dec>", "PIN, 6 to 8 digits"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    // room for the certificate suffix
    char basename[FILE_PATH_SIZE - 32] = {0};
    int fnlen = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)basename, sizeof(basename) - 1, &fnlen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool nosave = arg_get_lit(ctx, 2);
    bool leaveSignalON = arg_get_lit(ctx, 3);
    bool APDULogging = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = arg_get_lit(ctx, 5) ? CC_CONTACT : CC_CONTACTLESS;

    uint8_t applet_id[APDU_AID_LEN] = {0};
    int aid_len = 0;
    CLIGetHexWithReturn(ctx, 6, applet_id, &aid_len);

    char pin[32] = {0};
    int pin_len = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 7), (uint8_t *)pin, sizeof(pin) - 1, &pin_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (pin_len > 0 && piv_pin_valid(pin) == false) {
        return PM3_EINVARG;
    }

    if (aid_len == 0) {
        memcpy(applet_id, PIV_APPLET, sizeof(PIV_APPLET));
        aid_len = sizeof(PIV_APPLET);
    }

    SetAPDULogging(APDULogging);

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    int res = piv_select_applet(channel, true, true, true, applet_id, aid_len, buf, sizeof(buf), &len);
    if (res == PM3_SUCCESS && pin_len > 0) {
        res = piv_enter_pin(channel, pin);
    }

    if (res != PM3_SUCCESS) {
        if (leaveSignalON == false) {
            DropFieldEx(channel);
        }
        return res;
    }

    json_t *root = json_object();
    json_t *objects = json_object();
    json_object_set_new(root, "Created", json_string("proxmark3"));
    json_object_set_new(root, "FileType", json_string("piv"));
    json_object_set_new(root, "Interface", json_string((channel == CC_CONTACT) ? "contact" : "contactless"));
    piv_json_hex(root, "Select", buf, len);
    json_object_set_new(root, "Objects", objects);

    struct tlvdb_root *found[ARRAYLEN(PIV_CONTAINERS)] = {NULL};
    int denied = 0;
    int denied_pin = 0;

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, " Object | Bytes | Name");
    PrintAndLogEx(INFO, "--------+-------+----------------------------------------------");
    for (int i = 0; PIV_CONTAINERS[i].len != 0; i++) {
        const struct piv_container *cid = &PIV_CONTAINERS[i];
        uint16_t sw = 0;
        res = PivGetData(channel, cid->tlv_tag, cid->len, false, &found[i], &sw);
        if (res != PM3_SUCCESS) {
            break;
        }

        if (sw == ISO7816_SECURITY_STATUS_NOT_SATISFIED) {
            denied++;
            denied_pin += cid->pin ? 1 : 0;
        }

        // some cards answer with an empty container
        if (sw != ISO7816_OK || found[i]->len <= 2) {
            tlvdb_root_free(found[i]);
            found[i] = NULL;
            continue;
        }

        char tag[8] = {0};
        snprintf(tag, sizeof(tag), "%s", sprint_hex_inrow(cid->tlv_tag, cid->len));
        PrintAndLogEx(SUCCESS, " " _GREEN_("%-6s") " | %5zu | %s", tag, found[i]->len, cid->name);

        json_t *obj = json_object();
        json_object_set_new(obj, "Name", json_string(cid->name));
        piv_json_hex(obj, "Data", found[i]->buf, found[i]->len);
        json_object_set_new(objects, tag, obj);

        if (basename[0] == '\0' && strcmp(tag, "5FC102") == 0) {
            piv_dump_basename(found[i]->buf, found[i]->len, basename, sizeof(basename));
        }
    }

    if (res == PM3_SUCCESS) {
        piv_dump_cplc(channel, root);
    }

    if (leaveSignalON == false) {
        DropFieldEx(channel);
    }
    PrintAndLogEx(NORMAL, "");

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Lost the card, dump is not complete");
    }

    if (denied > 0) {
        if (channel == CC_CONTACT) {
            PrintAndLogEx(INFO, "Access denied to " _YELLOW_("%d") " objects, they need a PIN", denied);
            if (pin_len == 0) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("piv dump -w --pin <pin>") "`");
            }
        } else {
            PrintAndLogEx(INFO, "Access denied to " _YELLOW_("%d") " objects, they need the contact interface, " _YELLOW_("%d") " also a PIN", denied, denied_pin);
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("piv dump -w") "`");
        }
    }

    if (nosave) {
        PrintAndLogEx(INFO, "Called with no save option");
    } else if (json_object_size(objects) > 0) {
        char fn[FILE_PATH_SIZE] = {0};
        bool auto_name = (fnlen == 0);
        if (basename[0] == '\0') {
            snprintf(basename, sizeof(basename), "piv");
        }
        snprintf(fn, sizeof(fn), "%s%s", basename, auto_name ? "-dump" : "");
        int save_res = saveFileJSONroot(fn, root, JSON_INDENT(2), true);
        if (res == PM3_SUCCESS) {
            res = save_res;
        }

        for (int i = 0; PIV_CONTAINERS[i].len != 0; i++) {
            if (found[i] == NULL) {
                continue;
            }

            if (PIV_CONTAINERS[i].id == PIV_CID_PHOTO) {
                piv_save_photo(basename, found[i]->buf, found[i]->len);
            } else if (PIV_CONTAINERS[i].id == PIV_CID_FINGERPRINT) {
                piv_save_fingerprints(basename, found[i]->buf, found[i]->len);
            } else {
                piv_save_certs(basename, &PIV_CONTAINERS[i], found[i]->buf, found[i]->len);
            }
        }
    }

    for (size_t i = 0; i < ARRAYLEN(found); i++) {
        tlvdb_root_free(found[i]);
    }
    json_decref(root);
    PrintAndLogEx(NORMAL, "");
    return res;
}

static int CmdPIVList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "piv", "7816");
}

static command_t CommandTable[] =  {
    {"help",        CmdHelp,                        AlwaysAvailable, "This help"},
    {"dump",        CmdPIVDump,                     IfPm3Iso14443,   "Save the data objects and certificates to file"},
    {"info",        CmdPIVInfo,                     IfPm3Iso14443,   "Tag information"},
    {"select",      CmdPIVSelect,                   IfPm3Iso14443,   "Select the PIV applet"},
    {"getdata",     CmdPIVGetData,                  IfPm3Iso14443,   "Gets a container on a PIV card"},
    {"authsign",    CmdPIVAuthenticateSign,         IfPm3Iso14443,   "Authenticate with the card"},
    {"scan",        CmdPIVScan,                     IfPm3Iso14443,   "Scan PIV card for known containers"},
    {"verify",      CmdPIVVerify,                   IfPm3Iso14443,   "Show PIN tries left, or check a PIN"},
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

