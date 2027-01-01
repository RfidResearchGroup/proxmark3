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
// NFC Data Exchange Format (NDEF) functions
//-----------------------------------------------------------------------------

#ifndef _WIN32
#define _POSIX_C_SOURCE 200112L
#endif
#include "ndef.h"

#include <string.h>
#include <stdlib.h>

#include "ui.h"
#include "util.h"                // sprint_hex
#include "crypto/asn1utils.h"
#include "crypto/libpcrypto.h"
#include "ecp.h"
#include "commonutil.h"         // ARRAYLEN
#include "pm3_cmd.h"
#include "proxgui.h"            // Base64 Picture Window
#include "protocols.h"          // ISO7816_OK
#include "iso7816/apduinfo.h"   // GetAPDUCodeDescription

#define STRBOOL(p) ((p) ? "1" : "0")

#define NDEF_WIFIAPPL_WSC    "application/vnd.wfa.wsc"
#define NDEF_WIFIAPPL_P2P    "application/vnd.wfa.p2p"
#define NDEF_JSONAPPL        "application/json"
#define NDEF_VCARDTEXT       "text/vcard"
#define NDEF_XVCARDTEXT      "text/x-vcard"

#define NDEF_BLUEAPPL_EP        "application/vnd.bluetooth.ep.oob"
#define NDEF_BLUEAPPL_LE        "application/vnd.bluetooth.le.oob"
#define NDEF_BLUEAPPL_SECURE_LE "application/vnd.bluetooth.secure.le.oob"

#define NDEF_OPENPRINT_TAG   "application/vnd.openprinttag"

#define NDEF_ANDROID_PROVISION   "application/com.android.managedprovisioning"
#define NDEF_IMAGE               "image/"

#define NDEF_NXP_KLL                "nxp.com:kll"
#define NDEF_NXP_KLL_MIN_LEN        22
#define NDEF_NXP_MYPROFILE          "nxp.com:myprofile"
#define NDEF_NXP_MYPROFILE_MIN_LEN  476


static const char *TypeNameFormat_s[] = {
    "Empty Record",
    "Well Known Record",
    "MIME Media Record",
    "Absolute URI Record",
    "External Record",
    "Unknown Record",
    "Unchanged Record",
    "n/a"
};

static const char *ndefSigType_s[] = {
    "Not present",                   // No signature present
    "RSASSA_PSS_SHA_1 (1024)",              // PKCS_1
    "RSASSA_PKCS1_v1_5_WITH_SHA_1 (1024)",  // PKCS_1
    "DSA-1024",
    "ECDSA-P192",
    "RSASSA-PSS-2048",
    "RSASSA-PKCS1-v1_5-2048",
    "DSA-2048",
    "ECDSA-P224",
    "ECDSA-K233",
    "ECDSA-B233",
    "ECDSA-P256",
    "n/a"
};

static const char *ndefCertificateFormat_s[] = {
    "X_509",
    "X9_68 (M2M)",
    "n/a"
};

static const char *URI_s[] = {
    "",                           // 0x00
    "http://www.",                // 0x01
    "https://www.",               // 0x02
    "http://",                    // 0x03
    "https://",                   // 0x04
    "tel:",                       // 0x05
    "mailto:",                    // 0x06
    "ftp://anonymous:anonymous@", // 0x07
    "ftp://ftp.",                 // 0x08
    "ftps://",                    // 0x09
    "sftp://",                    // 0x0A
    "smb://",                     // 0x0B
    "nfs://",                     // 0x0C
    "ftp://",                     // 0x0D
    "dav://",                     // 0x0E
    "news:",                      // 0x0F
    "telnet://",                  // 0x10
    "imap:",                      // 0x11
    "rtsp://",                    // 0x12
    "urn:",                       // 0x13
    "pop:",                       // 0x14
    "sip:",                       // 0x15
    "sips:",                      // 0x16
    "tftp:",                      // 0x17
    "btspp://",                   // 0x18
    "btl2cap://",                 // 0x19
    "btgoep://",                  // 0x1A
    "tcpobex://",                 // 0x1B
    "irdaobex://",                // 0x1C
    "file://",                    // 0x1D
    "urn:epc:id:",                // 0x1E
    "urn:epc:tag:",               // 0x1F
    "urn:epc:pat:",               // 0x20
    "urn:epc:raw:",               // 0x21
    "urn:epc:",                   // 0x22
    "urn:nfc:"                    // 0x23
};

static int ndefRecordDecodeAndPrint(uint8_t *ndefRecord, size_t ndefRecordLen, uint8_t *signedData, size_t signedLen, bool verbose);
static int ndefDecodePayload(NDEFHeader_t *ndef, bool verbose);

// the length of the TLV whose L field starts at ndef[*indx], *indx moved past the L field.
// PM3_ESOFT when the L field or the value runs past the ndeflen bytes
static int ndefTLVGetLength(const uint8_t *ndef, size_t ndeflen, size_t *indx, uint16_t *len) {
    if (*indx >= ndeflen) {
        return PM3_ESOFT;
    }

    if (ndef[*indx] == 0xFF) {
        if (ndeflen - *indx < 3) {
            return PM3_ESOFT;
        }
        *len = MemBeToUint2byte(ndef + *indx + 1);
        *indx += 3;
    } else {
        *len = ndef[*indx];
        *indx += 1;
    }

    if (*len > ndeflen - *indx) {
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

static int ndefDecodeHeader(uint8_t *data, size_t datalen, NDEFHeader_t *header) {
    header->Type = NULL;
    header->Payload = NULL;
    header->ID = NULL;
    header->SignedData = NULL;
    header->SignedLen = 0;

    header->MessageBegin    = data[0] & NDEF_HDR_MB;
    header->MessageEnd      = data[0] & NDEF_HDR_ME;
    header->ChunkFlag       = data[0] & NDEF_HDR_CF;
    header->ShortRecordBit  = data[0] & NDEF_HDR_SR;
    header->IDLenPresent    = data[0] & NDEF_HDR_IL;
    header->TypeNameFormat  = data[0] & NDEF_HDR_TNF_MASK;
    header->len             = 1 + 1 + (header->ShortRecordBit ? 1 : 4) + (header->IDLenPresent ? 1 : 0); // header + typelen + payloadlen + idlen
    if (header->len > datalen)
        return PM3_ESOFT;

    header->TypeLen = data[1];
    header->Type = data + header->len;

    header->PayloadLen = (header->ShortRecordBit ? (data[2]) : MemBeToUint4byte(data + 2));
    // checked alone first, the sum below could wrap
    if (header->PayloadLen > datalen) {
        return PM3_ESOFT;
    }

    if (header->IDLenPresent) {
        header->IDLen = (header->ShortRecordBit ? (data[3]) : (data[6]));
        header->ID = data + header->len + header->TypeLen;
    } else {
        header->IDLen = 0;
    }

    header->Payload = header->Type + header->TypeLen + header->IDLen;

    header->RecLen = header->len + header->TypeLen + header->PayloadLen + header->IDLen;

    if (header->RecLen > datalen)
        return PM3_ESOFT;

    return PM3_SUCCESS;
}

static int ndefPrintHeader(NDEFHeader_t *header, bool verbose) {

    if (verbose) {
        PrintAndLogEx(INFO, _CYAN_("Header info"));
        PrintAndLogEx(SUCCESS, "  %s ....... Message begin", STRBOOL(header->MessageBegin));
        PrintAndLogEx(SUCCESS, "   %s ...... Message end", STRBOOL(header->MessageEnd));
        PrintAndLogEx(SUCCESS, "    %s ..... Chunk flag", STRBOOL(header->ChunkFlag));
        PrintAndLogEx(SUCCESS, "     %s .... Short record bit", STRBOOL(header->ShortRecordBit));
        PrintAndLogEx(SUCCESS, "      %s ... ID Len present", STRBOOL(header->IDLenPresent));
        PrintAndLogEx(SUCCESS, "");

        PrintAndLogEx(SUCCESS, " Header length...... %zu", header->len);
        PrintAndLogEx(SUCCESS, " Type length........ %zu", header->TypeLen);
        PrintAndLogEx(SUCCESS, " Payload length..... %zu", header->PayloadLen);
        PrintAndLogEx(SUCCESS, " ID length.......... %zu", header->IDLen);

        PrintAndLogEx(SUCCESS, " Type name format... [ 0x%02x ] " _YELLOW_("%s"), header->TypeNameFormat, TypeNameFormat_s[header->TypeNameFormat]);
        PrintAndLogEx(SUCCESS, " Record length...... %zu", header->RecLen);
    }
    return PM3_SUCCESS;
}

static const char *get_curve_name(mbedtls_ecp_group_id grp_id) {
    switch (grp_id) {
        case MBEDTLS_ECP_DP_NONE:
            return "";
        case MBEDTLS_ECP_DP_SECP192R1:
            return "SECP192R1";     // Domain parameters for the 192-bit curve defined by FIPS 186-4 and SEC1
        case MBEDTLS_ECP_DP_SECP224R1:
            return "SECP224R1";     // Domain parameters for the 224-bit curve defined by FIPS 186-4 and SEC1
        case MBEDTLS_ECP_DP_SECP256R1:
            return "SECP256R1";     // Domain parameters for the 256-bit curve defined by FIPS 186-4 and SEC1
        case MBEDTLS_ECP_DP_SECP384R1:
            return "SECP384R1";     // Domain parameters for the 384-bit curve defined by FIPS 186-4 and SEC1
        case MBEDTLS_ECP_DP_SECP521R1:
            return "SECP521R1";     // Domain parameters for the 521-bit curve defined by FIPS 186-4 and SEC1
        case MBEDTLS_ECP_DP_BP256R1:
            return "BP256R1";         // Domain parameters for 256-bit Brainpool curve
        case MBEDTLS_ECP_DP_BP384R1:
            return "BP384R1";         // Domain parameters for 384-bit Brainpool curve
        case MBEDTLS_ECP_DP_BP512R1:
            return "BP512R1";         // Domain parameters for 512-bit Brainpool curve
        case MBEDTLS_ECP_DP_CURVE25519:
            return "CURVE25519";   // Domain parameters for Curve25519
        case MBEDTLS_ECP_DP_SECP192K1:
            return "SECP192K1";     // Domain parameters for 192-bit "Koblitz" curve
        case MBEDTLS_ECP_DP_SECP224K1:
            return "SECP224K1";     // Domain parameters for 224-bit "Koblitz" curve
        case MBEDTLS_ECP_DP_SECP256K1:
            return "SECP256K1";     // Domain parameters for 256-bit "Koblitz" curve
        case MBEDTLS_ECP_DP_CURVE448:
            return "CURVE448";       // Domain parameters for Curve448
        case MBEDTLS_ECP_DP_SECP128R1:
            return "SECP128R1";     // Domain parameters for the 128-bit curve used for NXP originality check
        default :
            return "";
    }
    return "";
}

typedef struct {
    mbedtls_ecp_group_id grp_id;
    uint8_t keylen;
    const char *desc;
    const char *value;
} ndef_publickey_t;

static int ndef_print_signature(uint8_t *data, size_t data_len, uint8_t *signature, uint8_t sign_len) {

    const ndef_publickey_t ndef_public_keys[] = {
        { MBEDTLS_ECP_DP_SECP256R1, 65, "Minecraft Earth", "04760200b60315f31ff7951d0892b87930c34967dfbf57763afc775fc56a22b601f7b8fd9e47519524505322435b07d0782463f39400a39a9dbc06bab2225c082a"},
    };

    uint8_t i;
    int reason = 0;
    bool is_valid = false;
    for (i = 0; i < ARRAYLEN(ndef_public_keys); i++) {

        int dl = 0;
        uint8_t key[ndef_public_keys[i].keylen];
        param_gethex_to_eol(ndef_public_keys[i].value, 0, key, ndef_public_keys[i].keylen, &dl);

        int res = ecdsa_signature_r_s_verify(ndef_public_keys[i].grp_id, key, data, data_len, signature, sign_len, false);
        is_valid = (res == 0);
        if (is_valid) {
            reason = 1;
            break;
        }

        // try with sha256
        res = ecdsa_signature_r_s_verify(ndef_public_keys[i].grp_id, key, data, data_len, signature, sign_len, true);
        is_valid = (res == 0);
        if (is_valid) {
            reason = 2;
            break;
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("NDEF Signature"));
    if (is_valid == false || i == ARRAYLEN(ndef_public_keys)) {
        PrintAndLogEx(INFO, "               NDEF Signature: %s", sprint_hex_inrow(signature, 32));
        // no known key matches, a changed record looks the same as an unknown signer
        PrintAndLogEx(INFO, "       Signature verification: n/a");
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, " IC signature public key name: " _GREEN_("%s"), ndef_public_keys[i].desc);
    PrintAndLogEx(INFO, "IC signature public key value: %s", ndef_public_keys[i].value);
    PrintAndLogEx(INFO, "    Elliptic curve parameters: %s", get_curve_name(ndef_public_keys[i].grp_id));
    PrintAndLogEx(INFO, "               NDEF Signature: %s", sprint_hex_inrow(signature, 32));
    PrintAndLogEx(SUCCESS, "       Signature verification: " _GREEN_("successful"));
    switch (reason) {
        case 1:
            PrintAndLogEx(INFO, "                  Params used: signature, plain");
            break;
        case 2:
            PrintAndLogEx(INFO, "                  Params used: signature, SHA256");
            break;
    }
    return PM3_SUCCESS;
}

// Reads a 2 byte length, false when the record ends before the data it announces
static bool ndef_sig_get_len(const uint8_t *sig, size_t siglen, size_t *indx, uint16_t *len) {

    if (*indx + 2 > siglen) {
        PrintAndLogEx(FAILED, "\tSignature record is cut short");
        return false;
    }

    *len = MemBeToUint2byte(sig + *indx);
    *indx += 2;

    if (*len > siglen - *indx) {
        PrintAndLogEx(FAILED, "\tSignature record is cut short");
        return false;
    }
    return true;
}

static int ndefDecodeSig1(uint8_t *sig, size_t siglen) {

    size_t indx = 1;
    uint8_t sigType = sig[indx] & 0x7f;
    bool sigURI = sig[indx] & 0x80;
    indx++;

    PrintAndLogEx(SUCCESS, "\tType...... " _YELLOW_("%s"), ((sigType < stNA) ? ndefSigType_s[sigType] : ndefSigType_s[stNA]));
    PrintAndLogEx(SUCCESS, "\tURI....... " _YELLOW_("%s"), (sigURI ? "present" : "not present"));

    if (sigType == 0 && sigURI == false) {
        PrintAndLogEx(INFO, "\tRecord should be considered a start marker");
        if (indx == siglen) {
            return PM3_SUCCESS;
        }
    }
    if (sigType == 0 && sigURI) {
        PrintAndLogEx(INFO, _RED_("\tSignature record is invalid"));
    }

    uint16_t intsiglen = 0;
    if (ndef_sig_get_len(sig, siglen, &indx, &intsiglen) == false) {
        return PM3_ESOFT;
    }

    // ecdsa 0x04
    if (sigType == stECDSA_P192 || sigType == stECDSA_P256) {

        int slen = 24;
        if (sigType == stECDSA_P256) {
            slen = 32;
        }

        PrintAndLogEx(SUCCESS, "\tSignature [%u]...", intsiglen);
        print_hex_noascii_break(&sig[indx], intsiglen, 32);

        uint8_t rval[300] = {0};
        uint8_t sval[300] = {0};
        int res = ecdsa_asn1_get_signature(&sig[indx], intsiglen, rval, sval);
        if (res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\t\tr: %s", sprint_hex(rval + 32 - slen, slen));
            PrintAndLogEx(SUCCESS, "\t\ts: %s", sprint_hex(sval + 32 - slen, slen));
        }
    } else {
        PrintAndLogEx(SUCCESS, "\tData [%u]...", intsiglen);
        print_hex_noascii_break(&sig[indx], intsiglen, 32);
    }

    indx += intsiglen;

    if (sigURI) {

        uint16_t intsigurilen = 0;
        if (ndef_sig_get_len(sig, siglen, &indx, &intsigurilen) == false) {
            return PM3_ESOFT;
        }

        PrintAndLogEx(SUCCESS, "\tSignature URI... " _YELLOW_("%.*s"), (int)intsigurilen, &sig[indx]);
        indx += intsigurilen;
    }

    if (indx == siglen) {
        PrintAndLogEx(FAILED, "\tSignature record is cut short");
        return PM3_ESOFT;
    }

    // CERTIFICATE SECTION
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, _CYAN_("Certificate"));

    uint8_t certFormat = (sig[indx] >> 4) & 0x07;
    uint8_t certCount = sig[indx] & 0x0f;
    bool certURI = sig[indx] & 0x80;
    indx++;

    PrintAndLogEx(SUCCESS, "\tFormat............ " _YELLOW_("%s"), ((certFormat < sfNA) ? ndefCertificateFormat_s[certFormat] : ndefCertificateFormat_s[sfNA]));
    if (certCount) {
        PrintAndLogEx(SUCCESS, "\tNum of certs#..... " _YELLOW_("%d"), certCount);
    }

    // print certificates
    for (uint8_t i = 0; i < certCount; i++) {
        uint16_t intcertlen = 0;
        if (ndef_sig_get_len(sig, siglen, &indx, &intcertlen) == false) {
            return PM3_ESOFT;
        }

        PrintAndLogEx(INFO, "");
        PrintAndLogEx(SUCCESS, "\tCertificate %u [%u]...", i + 1, intcertlen);
        print_hex_noascii_break(&sig[indx], intcertlen, 32);

        indx += intcertlen;
    }

    // print certificate uri
    if (certURI) {
        uint16_t inturilen = 0;
        if (ndef_sig_get_len(sig, siglen, &indx, &inturilen) == false) {
            return PM3_ESOFT;
        }
        PrintAndLogEx(SUCCESS, "\tCertificate URI... " _YELLOW_("%.*s"), (int)inturilen, &sig[indx]);
    }

    return PM3_SUCCESS;
}

// https://github.com/nfcpy/ndeflib/blob/master/src/ndef/signature.py#L292
static int ndefDecodeSig2(uint8_t *sig, size_t siglen, uint8_t *data, size_t datalen) {
    size_t indx = 1;

    uint8_t sigType = sig[indx] & 0x7f;
    bool sigURI = sig[indx] & 0x80;
    indx++;

    uint8_t hashType = sig[indx];
    indx++;

    PrintAndLogEx(SUCCESS, "\tsignature type :\t" _GREEN_("%s"), ((sigType < stNA) ? ndefSigType_s[sigType] : ndefSigType_s[stNA]));
    PrintAndLogEx(SUCCESS, "\tsignature uri :\t\t%s", (sigURI ? "present" : "not present"));
    PrintAndLogEx(SUCCESS, "\thash type :\t\t%s", ((hashType == 0x02) ? _GREEN_("SHA-256") : _RED_("unknown")));

    uint16_t intsiglen = 0;
    if (ndef_sig_get_len(sig, siglen, &indx, &intsiglen) == false) {
        return PM3_ESOFT;
    }

    if (sigURI) {
        PrintAndLogEx(SUCCESS, "\tsignature uri [%u]: %.*s", intsiglen, (int)intsiglen, &sig[indx]);
        indx += intsiglen;
    } else {
        PrintAndLogEx(SUCCESS, "\tsignature [%u]: %s", intsiglen, sprint_hex_inrow(&sig[indx], intsiglen));
        if (sigType == stECDSA_P192 || sigType == stECDSA_P256) {
            int slen = intsiglen / 2;
            if (slen == 24 || slen == 32) {
                PrintAndLogEx(SUCCESS, "\tsignature : " _GREEN_("ECDSA-%d"), slen * 8);
                PrintAndLogEx(SUCCESS, "\t\tr: %s", sprint_hex(&sig[indx], slen));
                PrintAndLogEx(SUCCESS, "\t\ts: %s", sprint_hex(&sig[indx + slen], slen));

                ndef_print_signature(data, datalen, &sig[indx], intsiglen);
            }
        } else {
            PrintAndLogEx(INFO, "\tsignature: unknown type");
        }
        indx += intsiglen;
    }

    if (indx == siglen) {
        PrintAndLogEx(FAILED, "\tSignature record is cut short");
        return PM3_ESOFT;
    }

    uint8_t certFormat = (sig[indx] >> 4) & 0x07;
    uint8_t certCount = sig[indx] & 0x0f;
    bool certURI = sig[indx] & 0x80;

    PrintAndLogEx(SUCCESS, "\tcertificate format : " _GREEN_("%s"), ((certFormat < sfNA) ? ndefCertificateFormat_s[certFormat] : ndefCertificateFormat_s[sfNA]));
    PrintAndLogEx(SUCCESS, "\tcertificates count : %d", certCount);

    // print certificates
    indx++;
    for (int i = 0; i < certCount; i++) {
        uint16_t intcertlen = 0;
        if (ndef_sig_get_len(sig, siglen, &indx, &intcertlen) == false) {
            return PM3_ESOFT;
        }

        PrintAndLogEx(SUCCESS, "\tcertificate %d [%u]: %s", i + 1, intcertlen, sprint_hex_inrow(&sig[indx], intcertlen));
        indx += intcertlen;
    }

    // have certificate uri
    if (certURI) {
        uint16_t inturilen = 0;
        if (ndef_sig_get_len(sig, siglen, &indx, &inturilen) == false) {
            return PM3_ESOFT;
        }
        PrintAndLogEx(SUCCESS, "\tcertificate uri [%u]: %.*s", inturilen, (int)inturilen, &sig[indx]);
    }

    return PM3_SUCCESS;
}

static int ndefDecodeSig(uint8_t *sig, size_t siglen, uint8_t *data, size_t datalen) {
    // version and type, version 2 also has the hash type
    if (siglen < 2 || (sig[0] == 0x20 && siglen < 3)) {
        PrintAndLogEx(FAILED, "\tSignature record is cut short");
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "\tVersion... " _GREEN_("0x%02x"), sig[0]);
    if (sig[0] != 0x01 && sig[0] != 0x20) {
        PrintAndLogEx(ERR, _RED_("Version unknown"));
        return PM3_ESOFT;
    }

    if (sig[0] == 0x01)
        return ndefDecodeSig1(sig, siglen);

    if (sig[0] == 0x20)
        return ndefDecodeSig2(sig, siglen, data, datalen);

    return PM3_ESOFT;
}

static int ndefDecodePayloadDeviceInfo(uint8_t *payload, size_t len) {
    if (payload == NULL)
        return PM3_EINVARG;
    if (len < 1)
        return PM3_EINVARG;

    PrintAndLogEx(INFO, _CYAN_("Device information"));
    uint8_t *p = payload;
    p++;
    uint8_t n = *(p++);
    PrintAndLogEx(INFO, "Vendor........ " _YELLOW_("%.*s"), n, p);
    p += n + 1;
    n = *(p++);
    PrintAndLogEx(INFO, "Model......... " _YELLOW_("%.*s"), n, p);
    p += n + 1;
    n = *(p++);
    PrintAndLogEx(INFO, "Unique name... " _YELLOW_("%.*s"), n, p);
    p += n + 1;
    p++;
    //uuid string
    // record.uuid_string = '123e4567-e89b-12d3-a456-426655440000'
    //  8-4-4-4-12
    char uuid[37] = {0};
    snprintf(uuid, sizeof(uuid), "%s-", sprint_hex_inrow(p, 4));
    p += 4;
    snprintf(uuid + strlen(uuid), sizeof(uuid) - strlen(uuid), "%s-", sprint_hex_inrow(p, 2));
    p += 2;
    snprintf(uuid + strlen(uuid), sizeof(uuid) - strlen(uuid), "%s-", sprint_hex_inrow(p, 2));
    p += 2;
    snprintf(uuid + strlen(uuid), sizeof(uuid) - strlen(uuid), "%s-", sprint_hex_inrow(p, 2));
    p += 2;
    snprintf(uuid + strlen(uuid), sizeof(uuid) - strlen(uuid), "%s", sprint_hex_inrow(p, 6));
    p += 6;
    PrintAndLogEx(INFO, "UUID.......... " _YELLOW_("%s"), uuid);
    p++;
    n = *(p++);
    PrintAndLogEx(INFO, "Version....... " _YELLOW_("%.*s"), n, p);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static bool ndef_type_is(const NDEFHeader_t *ndef, const char *type) {
    size_t n = strlen(type);
    return (ndef->TypeLen == n) && (memcmp(ndef->Type, type, n) == 0);
}

// fallback for types without a decoder
static void ndefPrintPayloadRaw(const NDEFHeader_t *ndef) {
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    PrintAndLogEx(INFO, "Payload [%zu]...", ndef->PayloadLen);
    print_buffer(ndef->Payload, ndef->PayloadLen, 1);
}

// records nested in a Handover Request / Select payload
static void ndefDecodeNested(uint8_t *data, size_t len, bool verbose) {
    size_t i = 0;
    while (i < len) {
        NDEFHeader_t h = {0};
        if (ndefDecodeHeader(data + i, len - i, &h) != PM3_SUCCESS) {
            PrintAndLogEx(FAILED, "decode nested record failed");
            return;
        }

        if (h.TypeLen && h.PayloadLen) {
            ndefDecodePayload(&h, verbose);
        }

        i += h.RecLen;
        if (h.MessageEnd) {
            break;
        }
    }
}

static const char *ac_cps_s[] = {
    "inactive",
    "active",
    "activating",
    "unknown"
};

static int ndefDecodePayloadAlternativeCarrier(const uint8_t *payload, size_t len) {
    PrintAndLogEx(INFO, _CYAN_("Alternative carrier"));
    if (len < 3 || 2 + payload[1] >= len) {
        PrintAndLogEx(FAILED, "payload too short");
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "Power state... " _YELLOW_("%s"), ac_cps_s[payload[0] & 0x03]);

    size_t i = 1;
    uint8_t n = payload[i++];
    PrintAndLogEx(INFO, "Data ref...... " _YELLOW_("%.*s"), n, payload + i);
    i += n;

    uint8_t aux = payload[i++];
    for (uint8_t a = 0; a < aux && i < len; a++) {
        n = payload[i++];
        if (i + n > len) {
            break;
        }
        PrintAndLogEx(INFO, "Aux ref....... " _YELLOW_("%.*s"), n, payload + i);
        i += n;
    }
    return PM3_SUCCESS;
}

static int ndefDecodePayloadHandoverCarrier(const uint8_t *payload, size_t len) {
    PrintAndLogEx(INFO, _CYAN_("Handover carrier"));
    if (len < 2 || 2 + payload[1] > len) {
        PrintAndLogEx(FAILED, "payload too short");
        return PM3_ESOFT;
    }

    uint8_t tlen = payload[1];
    PrintAndLogEx(INFO, "Carrier TNF.... " _YELLOW_("%s"), TypeNameFormat_s[payload[0] & 0x07]);
    PrintAndLogEx(INFO, "Carrier type... " _YELLOW_("%.*s"), tlen, payload + 2);
    if (len > 2 + tlen) {
        PrintAndLogEx(INFO, "Carrier data... %s", sprint_hex_inrow(payload + 2 + tlen, len - 2 - tlen));
    }
    return PM3_SUCCESS;
}

static int ndefDecodePayloadCollisionResolution(const uint8_t *payload, size_t len) {
    if (len < 2) {
        PrintAndLogEx(FAILED, "payload too short");
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "Collision Resolution... " _YELLOW_("%u"), MemBeToUint2byte(payload));
    return PM3_SUCCESS;
}

static int ndefDecodePayloadHandoverError(const uint8_t *payload, size_t len) {
    PrintAndLogEx(INFO, _CYAN_("Handover error"));
    if (len < 1) {
        PrintAndLogEx(FAILED, "payload too short");
        return PM3_ESOFT;
    }

    switch (payload[0]) {
        case 0x01:
            PrintAndLogEx(INFO, "Reason.......... " _YELLOW_("temporary memory constraints"));
            if (len >= 2) {
                PrintAndLogEx(INFO, "Retry after..... %u ms", payload[1]);
            }
            break;
        case 0x02:
            PrintAndLogEx(INFO, "Reason.......... " _YELLOW_("permanent memory constraints"));
            if (len >= 5) {
                PrintAndLogEx(INFO, "Max NDEF size... %u", MemBeToUint4byte(payload + 1));
            }
            break;
        case 0x03:
            PrintAndLogEx(INFO, "Reason.......... " _YELLOW_("carrier specific constraints"));
            if (len >= 2) {
                PrintAndLogEx(INFO, "Retry after..... %u ms", payload[1]);
            }
            break;
        default:
            PrintAndLogEx(INFO, "Reason.......... [ %02x ]", payload[0]);
            break;
    }
    return PM3_SUCCESS;
}

static int ndefDecodePayloadHandoverRequest(uint8_t *payload, size_t len, bool verbose) {
    if (payload == NULL)
        return PM3_EINVARG;
    if (len < 1)
        return PM3_EINVARG;

    PrintAndLogEx(INFO, _CYAN_("Handover Request"));
    uint8_t *p = payload;
    uint8_t major = (*(p) >> 4) & 0x0F;
    uint8_t minor = *(p) & 0x0F;
    p++;

    PrintAndLogEx(INFO, "Version....... " _YELLOW_("%u.%u"), major, minor);
    if (major != 1 && minor != 2) {
        PrintAndLogEx(FAILED, "Wrong version numbers");
    }
    PrintAndLogEx(NORMAL, "");

    // cr, ac records
    ndefDecodeNested(p, len - 1, verbose);
    return PM3_SUCCESS;
}

static int ndefDecodePayloadHandoverSelect(uint8_t *payload, size_t len, bool verbose) {
    if (payload == NULL)
        return PM3_EINVARG;
    if (len < 1)
        return PM3_EINVARG;

    PrintAndLogEx(INFO, _CYAN_("Handover select"));

    uint8_t *p = payload;
    uint8_t major = (*(p) >> 4) & 0x0F;
    uint8_t minor = *(p) & 0x0F;
    p++;
    PrintAndLogEx(INFO, "Version....... " _YELLOW_("%u.%u"), major, minor);
    if (major != 1 && minor != 2) {
        PrintAndLogEx(FAILED, "Wrong version numbers");
    }
    PrintAndLogEx(NORMAL, "");

    // ac, err records
    ndefDecodeNested(p, len - 1, verbose);
    return PM3_SUCCESS;
}

static int ndefDecodePayloadSmartPoster(uint8_t *ndef, size_t ndeflen, bool print, bool verbose) {
    if (print) {
        PrintAndLogEx(INFO, _YELLOW_("Well Known Record - Smartposter {"));
    }

    NDEFHeader_t NDEFHeader = {0};
    int res = ndefDecodeHeader(ndef, ndeflen, &NDEFHeader);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "decode header failed..");
        return res;
    }

    ndefPrintHeader(&NDEFHeader, verbose);

    if (NDEFHeader.TypeLen && NDEFHeader.PayloadLen) {
        ndefDecodePayload(&NDEFHeader, verbose);
    }

    if (verbose) {
        if (NDEFHeader.TypeLen) {
            PrintAndLogEx(INFO, "Type data");
            print_buffer(NDEFHeader.Type, NDEFHeader.TypeLen, 1);
        }
        if (NDEFHeader.IDLen) {
            PrintAndLogEx(INFO, "ID data");
            print_buffer(NDEFHeader.ID, NDEFHeader.IDLen, 1);
        }
        if (NDEFHeader.PayloadLen) {
            PrintAndLogEx(INFO, "Payload data");
            print_buffer(NDEFHeader.Payload, NDEFHeader.PayloadLen, 1);
        }
    }

    // recursive
    if (NDEFHeader.MessageEnd == false) {
        ndefDecodePayloadSmartPoster(ndef + NDEFHeader.RecLen, ndeflen - NDEFHeader.RecLen, false, false);
    }

    if (print) {
        PrintAndLogEx(INFO, _YELLOW_("}"));
    }
    return PM3_SUCCESS;
}

typedef struct ndef_wifi_type_s {
    const char *description;
    uint8_t bytes[2];
} ndef_wifi_type_t;

static const ndef_wifi_type_t wifi_crypt_types[] = {
    {"NONE",  {0x00, 0x01}},
    {"WEP", {0x00, 0x02}},
    {"TKIP", {0x00, 0x04}},
    {"AES", {0x00, 0x08}},
    {"AES/TKIP", {0x00, 0x0C}}
};

static const char *ndef_wifi_crypt_lookup(const uint8_t *d) {
    for (int i = 0; i < ARRAYLEN(wifi_crypt_types); ++i) {
        if (memcmp(d, wifi_crypt_types[i].bytes, 2) == 0) {
            return wifi_crypt_types[i].description;
        }
    }
    return "";
}

static const ndef_wifi_type_t wifi_auth_types[] = {
    {"OPEN", {0x00, 0x01}},
    {"WPA PERSONAL", {0x00, 0x02}},
    {"SHARED", {0x00, 0x04}},
    {"WPA ENTERPRISE", {0x00, 0x08}},
    {"WPA2 ENTERPRISE", {0x00, 0x10}},
    {"WPA2 PERSONAL", {0x00, 0x20}},
    {"WPA/WPA2 PERSONAL", {0x00, 0x22}}
};

static const char *ndef_wifi_auth_lookup(const uint8_t *d) {
    for (int i = 0; i < ARRAYLEN(wifi_auth_types); ++i) {
        if (memcmp(d, wifi_auth_types[i].bytes, 2) == 0) {
            return wifi_auth_types[i].description;
        }
    }
    return "";
}

static bool ndef_wifi_print_attribute_length(const char *name, size_t len, size_t min_len, size_t max_len, size_t multiple) {
    bool valid = len >= min_len && len <= max_len;
    if (multiple > 1) {
        valid = valid && (len % multiple == 0);
    }

    if (valid) {
        return true;
    }

    if (min_len == max_len) {
        PrintAndLogEx(WARNING, "%s has invalid length %zu ( expected %zu bytes )", name, len, min_len);
    } else if (multiple > 1) {
        PrintAndLogEx(WARNING, "%s has invalid length %zu ( expected %zu-%zu bytes in multiples of %zu )",
                      name, len, min_len, max_len, multiple);
    } else {
        PrintAndLogEx(WARNING, "%s has invalid length %zu ( expected %zu-%zu bytes )", name, len, min_len, max_len);
    }
    return false;
}

static void ndef_wifi_print_string(const char *label, const uint8_t *value, size_t len) {
    while (len > 0 && value[len - 1] == 0) {
        len--;
    }
    PrintAndLogEx(INFO, "%s %s", label, sprint_hex_ascii(value, len));
}

static void ndef_wifi_print_device_type(const uint8_t *value) {
    PrintAndLogEx(INFO, "  Category...... %u", (unsigned)MemBeToUint2byte(value));
    PrintAndLogEx(INFO, "  OUI........... %s", sprint_hex(value + 2, 4));
    PrintAndLogEx(INFO, "  Sub-category.. %u", (unsigned)MemBeToUint2byte(value + 6));
}

static void ndef_wifi_decode_oob_password(const uint8_t *value, size_t len) {
    if (len < 22) {
        ndef_wifi_print_attribute_length("OOB Device Password", len, 22, 54, 1);
        PrintAndLogEx(INFO, "OOB Password.... %s", sprint_hex(value, len));
        return;
    }

    uint16_t password_id = MemBeToUint2byte(value + 20);
    size_t password_len = len - 22;

    if (password_id == 0x0007) {
        if (password_len != 0) {
            PrintAndLogEx(WARNING, "OOB Device Password ID 0x0007 requires a zero-length password");
        }
    } else if (password_len < 16 || password_len > 32) {
        PrintAndLogEx(WARNING, "OOB Device Password has invalid password length %zu ( expected 16-32 bytes )", password_len);
    }

    PrintAndLogEx(INFO, "OOB Password");
    PrintAndLogEx(INFO, "  Public key hash %s", sprint_hex(value, 20));
    PrintAndLogEx(INFO, "  Password ID... 0x%04X", (unsigned)password_id);
    PrintAndLogEx(INFO, "  Password....... %s", sprint_hex(value + 22, password_len));
}

static int ndef_wifi_decode_wfa_vendor_extension(const uint8_t *value, size_t len) {
    if (!ndef_wifi_print_attribute_length("Vendor Extension", len, 3, 1024, 1) && len < 3) {
        PrintAndLogEx(INFO, "Vendor Ext...... %s", sprint_hex(value, len));
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "Vendor ID....... %s", sprint_hex(value, 3));
    if (memcmp(value, "\x00\x37\x2A", 3) != 0) {
        PrintAndLogEx(INFO, "Vendor data..... %s", sprint_hex(value + 3, len - 3));
        return PM3_SUCCESS;
    }
    if (len == 3) {
        PrintAndLogEx(WARNING, "WFA Vendor Extension contains no subelements");
    }

    size_t pos = 3;
    while (pos < len) {
        if (len - pos < 2) {
            PrintAndLogEx(WARNING, "Malformed WFA vendor subelement header at offset %zu", pos);
            return PM3_ESOFT;
        }

        uint8_t type = value[pos++];
        uint8_t sub_len = value[pos++];
        if (sub_len > len - pos) {
            PrintAndLogEx(WARNING, "WFA vendor subelement 0x%02X exceeds the Vendor Extension", (unsigned)type);
            return PM3_ESOFT;
        }

        const uint8_t *sub_value = value + pos;
        switch (type) {
            case 0x00:
                if (ndef_wifi_print_attribute_length("WFA Version2", sub_len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "WFA Version2.... %u.%u",
                                  (unsigned)(sub_value[0] >> 4), (unsigned)(sub_value[0] & 0x0F));
                } else {
                    PrintAndLogEx(INFO, "WFA Version2.... %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x01:
                if (ndef_wifi_print_attribute_length("AuthorizedMACs", sub_len, 0, 30, 6)) {
                    for (size_t i = 0; i < sub_len; i += 6) {
                        PrintAndLogEx(INFO, "Authorized MAC. %s", sprint_hex(sub_value + i, 6));
                    }
                } else {
                    PrintAndLogEx(INFO, "AuthorizedMACs.. %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x02:
                if (ndef_wifi_print_attribute_length("Network Key Shareable", sub_len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Key Shareable... %s", sub_value[0] ? "true" : "false");
                } else {
                    PrintAndLogEx(INFO, "Key Shareable... %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x03:
                if (ndef_wifi_print_attribute_length("Request to Enroll", sub_len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Request Enroll.. %s", sub_value[0] ? "true" : "false");
                } else {
                    PrintAndLogEx(INFO, "Request Enroll.. %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x04:
                if (ndef_wifi_print_attribute_length("Settings Delay Time", sub_len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Settings Delay.. %u", (unsigned)sub_value[0]);
                } else {
                    PrintAndLogEx(INFO, "Settings Delay.. %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x05:
                if (ndef_wifi_print_attribute_length("Registrar Configuration Methods", sub_len, 2, 2, 1)) {
                    PrintAndLogEx(INFO, "Config Methods.. 0x%04X", (unsigned)MemBeToUint2byte(sub_value));
                } else {
                    PrintAndLogEx(INFO, "Config Methods.. %s", sprint_hex(sub_value, sub_len));
                }
                break;
            case 0x06:
            case 0x07:
                ndef_wifi_print_attribute_length("EasyMesh reserved subelement", sub_len, 1, 1, 1);
                PrintAndLogEx(INFO, "EasyMesh 0x%02X.. %s", (unsigned)type, sprint_hex(sub_value, sub_len));
                break;
            case 0x08:
                ndef_wifi_print_attribute_length("EasyMesh reserved subelement", sub_len, 2, 2, 1);
                PrintAndLogEx(INFO, "EasyMesh 0x08.. %s", sprint_hex(sub_value, sub_len));
                break;
            default:
                PrintAndLogEx(INFO, "WFA subelem 0x%02X %s", (unsigned)type, sprint_hex(sub_value, sub_len));
                break;
        }

        pos += sub_len;
    }

    return PM3_SUCCESS;
}

static int ndefDecodeMime_wifi_wsc_attributes(const uint8_t *payload, size_t payload_len, uint8_t depth) {
    size_t pos = 0;

    while (pos < payload_len) {
        if (payload_len - pos < 4) {
            PrintAndLogEx(WARNING, "Malformed WSC attribute header at offset %zu", pos);
            return PM3_ESOFT;
        }

        uint16_t type = MemBeToUint2byte(payload + pos);
        uint16_t len = MemBeToUint2byte(payload + pos + 2);
        pos += 4;

        if (len > payload_len - pos) {
            PrintAndLogEx(WARNING, "WSC attribute 0x%04X exceeds the payload", (unsigned)type);
            return PM3_ESOFT;
        }

        const uint8_t *value = payload + pos;
        // See Table 28, Wi-Fi Protected Setup Specification, Version 2.0.10
        switch (type) {
            case 0x1001:
                if (ndef_wifi_print_attribute_length("AP Channel", len, 2, 2, 1)) {
                    PrintAndLogEx(INFO, "AP Channel...... %u", (unsigned)MemBeToUint2byte(value));
                } else {
                    PrintAndLogEx(INFO, "AP Channel...... %s", sprint_hex(value, len));
                }
                break;
            case 0x1003:
                if (ndef_wifi_print_attribute_length("Authentication Type", len, 2, 2, 1)) {
                    PrintAndLogEx(INFO, "Auth type....... %s ( " _YELLOW_("%s") " )",
                                  sprint_hex(value, len), ndef_wifi_auth_lookup(value));
                } else {
                    PrintAndLogEx(INFO, "Auth type....... %s", sprint_hex(value, len));
                }
                break;
            case 0x100E:
                PrintAndLogEx(INFO, "Credential...... %u bytes", (unsigned)len);
                if (depth != 0) {
                    PrintAndLogEx(WARNING, "A Credential must not contain another Credential");
                    return PM3_ESOFT;
                }
                if (ndefDecodeMime_wifi_wsc_attributes(value, len, depth + 1) != PM3_SUCCESS) {
                    return PM3_ESOFT;
                }
                break;
            case 0x100F:
                if (ndef_wifi_print_attribute_length("Encryption Type", len, 2, 2, 1)) {
                    PrintAndLogEx(INFO, "Crypt type...... %s ( " _YELLOW_("%s") " )",
                                  sprint_hex(value, len), ndef_wifi_crypt_lookup(value));
                } else {
                    PrintAndLogEx(INFO, "Crypt type...... %s", sprint_hex(value, len));
                }
                break;
            case 0x1011:
                ndef_wifi_print_attribute_length("Device Name", len, 0, 32, 1);
                ndef_wifi_print_string("Device Name.....", value, len);
                break;
            case 0x1020:
                ndef_wifi_print_attribute_length("MAC Address", len, 6, 6, 1);
                PrintAndLogEx(INFO, "MAC Address..... %s", sprint_hex(value, len));
                break;
            case 0x1021:
                ndef_wifi_print_attribute_length("Manufacturer", len, 0, 64, 1);
                ndef_wifi_print_string("Manufacturer....", value, len);
                break;
            case 0x1023:
                ndef_wifi_print_attribute_length("Model Name", len, 0, 32, 1);
                ndef_wifi_print_string("Model Name......", value, len);
                break;
            case 0x1024:
                ndef_wifi_print_attribute_length("Model Number", len, 0, 32, 1);
                ndef_wifi_print_string("Model Number....", value, len);
                break;
            case 0x1026:
                if (ndef_wifi_print_attribute_length("Network Index", len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Network Index... %u", (unsigned)value[0]);
                } else {
                    PrintAndLogEx(INFO, "Network Index... %s", sprint_hex(value, len));
                }
                break;
            case 0x1027:
                ndef_wifi_print_attribute_length("Network Key", len, 0, 64, 1);
                ndef_wifi_print_string("Network key.....", value, len);
                break;
            case 0x102C:
                ndef_wifi_decode_oob_password(value, len);
                break;
            case 0x103C:
                if (ndef_wifi_print_attribute_length("RF Bands", len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "RF Bands........ 0x%02X", (unsigned)value[0]);
                    if (value[0] & 0x01) {
                        PrintAndLogEx(INFO, "                 " _YELLOW_("2.4 GHz"));
                    }
                    if (value[0] & 0x02) {
                        PrintAndLogEx(INFO, "                 " _YELLOW_("5 GHz"));
                    }
                    if (value[0] & 0x04) {
                        PrintAndLogEx(INFO, "                 " _YELLOW_("60 GHz"));
                    }
                    if (value[0] & 0xF8) {
                        PrintAndLogEx(WARNING, "RF Bands contains unknown bits 0x%02X", (unsigned)(value[0] & 0xF8));
                    }
                } else {
                    PrintAndLogEx(INFO, "RF Bands........ %s", sprint_hex(value, len));
                }
                break;
            case 0x1042:
                ndef_wifi_print_attribute_length("Serial Number", len, 0, 32, 1);
                ndef_wifi_print_string("Serial Number...", value, len);
                break;
            case 0x1045:
                ndef_wifi_print_attribute_length("SSID", len, 0, 32, 1);
                ndef_wifi_print_string("SSID............", value, len);
                break;
            case 0x1047:
                ndef_wifi_print_attribute_length("UUID-E", len, 16, 16, 1);
                PrintAndLogEx(INFO, "UUID-E.......... %s", sprint_hex(value, len));
                break;
            case 0x1048:
                ndef_wifi_print_attribute_length("UUID-R", len, 16, 16, 1);
                PrintAndLogEx(INFO, "UUID-R.......... %s", sprint_hex(value, len));
                break;
            case 0x1049:
                if (ndef_wifi_decode_wfa_vendor_extension(value, len) != PM3_SUCCESS) {
                    return PM3_ESOFT;
                }
                break;
            case 0x104A:
                if (ndef_wifi_print_attribute_length("Version", len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Version......... %u.%u",
                                  (unsigned)(value[0] >> 4), (unsigned)(value[0] & 0x0F));
                } else {
                    PrintAndLogEx(INFO, "Version......... %s", sprint_hex(value, len));
                }
                break;
            case 0x1054:
                if (ndef_wifi_print_attribute_length("Primary Device Type", len, 8, 8, 1)) {
                    PrintAndLogEx(INFO, "Primary Dev Type %s", sprint_hex(value, len));
                    ndef_wifi_print_device_type(value);
                } else {
                    PrintAndLogEx(INFO, "Primary Dev Type %s", sprint_hex(value, len));
                }
                break;
            case 0x1055:
                if (ndef_wifi_print_attribute_length("Secondary Device Type List", len, 8, 128, 8)) {
                    PrintAndLogEx(INFO, "Secondary Types. %u", (unsigned)(len / 8));
                    for (size_t i = 0; i < len; i += 8) {
                        ndef_wifi_print_device_type(value + i);
                    }
                } else {
                    PrintAndLogEx(INFO, "Secondary Types. %s", sprint_hex(value, len));
                }
                break;
            case 0x1061:
                if (ndef_wifi_print_attribute_length("Key Provided Automatically", len, 1, 1, 1)) {
                    PrintAndLogEx(INFO, "Key Automatic... %s", value[0] ? "true" : "false");
                } else {
                    PrintAndLogEx(INFO, "Key Automatic... %s", sprint_hex(value, len));
                }
                break;
            default:
                PrintAndLogEx(INFO, "WSC attr 0x%04X. %s", (unsigned)type, sprint_hex(value, len));
                break;
        }

        pos += len;
    }

    return PM3_SUCCESS;
}

static int ndefDecodeMime_wifi_wsc(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _CYAN_("NDEF Wifi Simple Config Record"));
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    return ndefDecodeMime_wifi_wsc_attributes(ndef->Payload, ndef->PayloadLen, 0);
}
static const char *p2p_role_s[] = {
    "not in a group",
    "client in a group",
    "group owner"
};

static void ndef_p2p_print_mac(const char *label, const uint8_t *d) {
    PrintAndLogEx(INFO, "%s " _YELLOW_("%02X:%02X:%02X:%02X:%02X:%02X"), label, d[0], d[1], d[2], d[3], d[4], d[5]);
}

// country string (3), operating class, channel
static void ndef_p2p_print_channel(const char *label, const uint8_t *v) {
    PrintAndLogEx(INFO, "%s %c%c, op class %u, channel " _YELLOW_("%u")
                  , label
                  , (v[0] >= 0x20 && v[0] < 0x7F) ? v[0] : '.'
                  , (v[1] >= 0x20 && v[1] < 0x7F) ? v[1] : '.'
                  , v[3]
                  , v[4]
                 );
}

// Wi-Fi P2P attributes: [id][2 byte length, little endian][value]
static int ndef_p2p_attributes(const uint8_t *p, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        if (len - pos < 3) {
            PrintAndLogEx(WARNING, "Malformed P2P attribute header at offset %zu", pos);
            return PM3_ESOFT;
        }

        uint8_t id = p[pos];
        uint16_t alen = MemLeToUint2byte(p + pos + 1);
        pos += 3;

        if (alen > len - pos) {
            PrintAndLogEx(WARNING, "P2P attribute %u exceeds the payload", id);
            return PM3_ESOFT;
        }

        const uint8_t *v = p + pos;
        bool raw = false;
        switch (id) {
            case 2:
                if (alen != 2) {
                    raw = true;
                    break;
                }
                PrintAndLogEx(INFO, "Device capab.... 0x%02X", v[0]);
                PrintAndLogEx(INFO, "Group capab..... 0x%02X%s", v[1], (v[1] & 0x01) ? " ( " _YELLOW_("group owner") " )" : "");
                break;
            case 3:
                if (alen != 6) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_mac("Device ID.......", v);
                break;
            case 6:
                if (alen != 5) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_channel("Listen channel..", v);
                break;
            case 13: {
                // address, config methods, primary type, secondary types, WSC device name
                if (alen < 17 || 17 + (v[16] * 8) + 4 > alen) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_mac("Device address..", v);
                PrintAndLogEx(INFO, "Config methods.. 0x%04X", MemBeToUint2byte(v + 6));
                PrintAndLogEx(INFO, "Primary Dev Type %s", sprint_hex(v + 8, 8));
                ndef_wifi_print_device_type(v + 8);
                if (v[16]) {
                    PrintAndLogEx(INFO, "Secondary Types. %u", v[16]);
                }

                size_t off = 17 + (v[16] * 8);
                uint16_t ntype = MemBeToUint2byte(v + off);
                uint16_t nlen = MemBeToUint2byte(v + off + 2);
                if (ntype == 0x1011 && off + 4 + nlen <= alen) {
                    ndef_wifi_print_string("Device Name.....", v + off + 4, nlen);
                }
                break;
            }
            case 15:
                if (alen < 6) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_mac("Group owner.....", v);
                ndef_wifi_print_string("Group SSID......", v + 6, alen - 6);
                break;
            case 17:
                if (alen != 5) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_channel("Oper channel....", v);
                break;
            case 19:
                if (alen != 6) {
                    raw = true;
                    break;
                }
                ndef_p2p_print_channel("OOB GO channel..", v);
                PrintAndLogEx(INFO, "Role............ " _YELLOW_("%s"), (v[5] < ARRAYLEN(p2p_role_s)) ? p2p_role_s[v[5]] : "unknown");
                break;
            default:
                raw = true;
                break;
        }

        if (raw) {
            PrintAndLogEx(INFO, "P2P attr %3u.... %s", id, sprint_hex(v, alen));
        }
        pos += alen;
    }
    return PM3_SUCCESS;
}

static int ndefDecodeMime_wifi_p2p(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _CYAN_("NDEF Wifi Peer To Peer Record"));
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);

    // [2 byte WSC len][WSC attributes][2 byte P2P len][P2P attributes], both big endian
    const uint8_t *p = ndef->Payload;
    size_t len = ndef->PayloadLen;
    if (len < 2) {
        PrintAndLogEx(WARNING, "payload too short");
        return PM3_ESOFT;
    }

    size_t wsc_len = MemBeToUint2byte(p);
    if (2 + wsc_len + 2 > len) {
        PrintAndLogEx(WARNING, "WSC data exceeds the payload");
        return PM3_ESOFT;
    }

    if (wsc_len && ndefDecodeMime_wifi_wsc_attributes(p + 2, wsc_len, 0) != PM3_SUCCESS) {
        return PM3_ESOFT;
    }

    size_t p2p_len = MemBeToUint2byte(p + 2 + wsc_len);
    if (2 + wsc_len + 2 + p2p_len > len) {
        PrintAndLogEx(WARNING, "P2P data exceeds the payload");
        return PM3_ESOFT;
    }
    return ndef_p2p_attributes(p + 2 + wsc_len + 2, p2p_len);
}

static int ndefDecodeMime_openprint_tag(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _CYAN_("NDEF Open Print Tag Record"));
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    PrintAndLogEx(INFO, "to be implemented, feel free to contribute!");
    return PM3_SUCCESS;
}


static int ndefDecodeMime_vcard(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }
    PrintAndLogEx(INFO, _CYAN_("VCARD details"));
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "%.*s", (int)ndef->PayloadLen, ndef->Payload);

    char *s = strstr((char *)ndef->Payload, "PHOTO");
    if (s) {
        char *saveptr = NULL;
        s = strtok_r(s, ";", &saveptr);
        while (s) {
            char *tmp = s;
            if (strncmp(tmp, "ENCODING", 8) == 0) {
            } else if (strncmp(tmp, "TYPE", 4) == 0) {

                char *part_saveptr = NULL;
                char *part = strtok_r(tmp + 4, ":", &part_saveptr);
                while (part) {

                    if (strncmp(part, "=image/", 7) == 0) {
                    } else if (strncmp(part, "VCARD", 5) == 0) {
                    } else  {
                        // should be in the BASE64 data part now.
                        ShowBase64PictureWindow("VCARD photo", part);
                    }
                    part = strtok_r(NULL, ":", &part_saveptr);
                }
            }
            s = strtok_r(NULL, ";", &saveptr);
        }
    }
    return PM3_SUCCESS;
}

static int ndefDecodeMime_json(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _CYAN_("JSON details"));
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, _GREEN_("%.*s"), (int)ndef->PayloadLen, ndef->Payload);
    return PM3_SUCCESS;
}

static void ndef_print_bt_uuids(const uint8_t *d, int len, int size) {
    for (int i = 0; i + size <= len; i += size) {
        uint8_t u[16] = {0};
        reverse_array_copy(d + i, size, u);

        char s[40] = {0};
        int o = 0;
        for (int j = 0; j < size; j++) {
            int r = snprintf(s + o, sizeof(s) - o, "%02X%s", u[j], (size == 16 && (j == 3 || j == 5 || j == 7 || j == 9)) ? "-" : "");
            if (r < 0 || (size_t)r >= sizeof(s) - o) {
                break;
            }
            o += r;
        }
        PrintAndLogEx(INFO, "UUID............ " _YELLOW_("%s"), s);
    }
}

static void ndef_print_bt_raw(uint8_t type, const uint8_t *d, int len) {
    PrintAndLogEx(INFO, "Optional Data... [ %02x ] %s", type, sprint_hex_inrow(d, len));
}

static const char *bt_le_role_s[] = {
    "peripheral only",
    "central only",
    "peripheral and central, peripheral preferred",
    "peripheral and central, central preferred"
};

// Bluetooth EIR / AD structures: [len][type][data], len covers type + data
static void ndefDecodeBtEir(const uint8_t *d, size_t len) {
    size_t i = 0;
    while (i + 1 < len) {
        uint8_t eir_len = d[i];
        if (eir_len == 0 || i + 1 + eir_len > len) {
            break;
        }

        uint8_t eir_type = d[i + 1];
        const uint8_t *eir = d + i + 2;
        int eir_dlen = eir_len - 1;

        // Tells us a bit about the UUID's. If 0x07 then it tells us a service UUID is 128bit
        switch (eir_type) {
            case 0x01:
                PrintAndLogEx(INFO, "Flags........... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x02:
                PrintAndLogEx(INFO, "Optional Data... incomplete list 16-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 2);
                break;
            case 0x03:
                PrintAndLogEx(INFO, "Optional Data... complete list 16-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 2);
                break;
            case 0x04:
                PrintAndLogEx(INFO, "Optional Data... incomplete list 32-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 4);
                break;
            case 0x05:
                PrintAndLogEx(INFO, "Optional Data... complete list 32-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 4);
                break;
            case 0x06:
                PrintAndLogEx(INFO, "Optional Data... incomplete list 128-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 16);
                break;
            case 0x07:
                PrintAndLogEx(INFO, "Optional Data... complete list 128-bit UUID's");
                ndef_print_bt_uuids(eir, eir_dlen, 16);
                break;
            // 0x08 SHORT_NAME, 0x09 COMPLETE_NAME
            case 0x08:
                if (is_printable_ascii(eir, eir_dlen)) {
                    PrintAndLogEx(INFO, "Short name...... " _YELLOW_("%.*s"), eir_dlen, eir);
                } else {
                    PrintAndLogEx(INFO, "Short name...... %s", sprint_hex_inrow(eir, eir_dlen));
                }
                break;
            case 0x09:
                if (is_printable_ascii(eir, eir_dlen)) {
                    PrintAndLogEx(INFO, "Complete name... " _YELLOW_("%.*s"), eir_dlen, eir);
                } else {
                    PrintAndLogEx(INFO, "Complete name... %s", sprint_hex_inrow(eir, eir_dlen));
                }
                break;
            case 0x0D:
                if (eir_dlen != 3) {
                    ndef_print_bt_raw(eir_type, eir, eir_dlen);
                    break;
                }
                PrintAndLogEx(INFO, "Class of dev.... " _YELLOW_("%06X"), MemLeToUint3byte(eir));
                break;
            case 0x0E:
                PrintAndLogEx(INFO, "Hash C-192...... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x0F:
                PrintAndLogEx(INFO, "Rand R-192...... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x10:
                PrintAndLogEx(INFO, "TK value........ %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x11:
                PrintAndLogEx(INFO, "SM OOB flags.... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x19:
                if (eir_dlen != 2) {
                    ndef_print_bt_raw(eir_type, eir, eir_dlen);
                    break;
                }
                PrintAndLogEx(INFO, "Appearance...... " _YELLOW_("0x%04X"), MemLeToUint2byte(eir));
                break;
            case 0x1B:
                // 6 byte address LSB first, then address type
                if (eir_dlen != 7) {
                    ndef_print_bt_raw(eir_type, eir, eir_dlen);
                    break;
                }
                PrintAndLogEx(INFO, "LE address...... " _YELLOW_("%02X:%02X:%02X:%02X:%02X:%02X") " ( %s )"
                              , eir[5], eir[4], eir[3], eir[2], eir[1], eir[0]
                              , (eir[6] & 0x01) ? "random" : "public"
                             );
                break;
            case 0x1C:
                if (eir_dlen != 1 || eir[0] >= ARRAYLEN(bt_le_role_s)) {
                    ndef_print_bt_raw(eir_type, eir, eir_dlen);
                    break;
                }
                PrintAndLogEx(INFO, "LE role......... " _YELLOW_("%s"), bt_le_role_s[eir[0]]);
                break;
            case 0x1D:
                PrintAndLogEx(INFO, "Hash C-256...... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x1E:
                PrintAndLogEx(INFO, "Rand R-256...... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x22:
                PrintAndLogEx(INFO, "SC confirm...... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            case 0x23:
                PrintAndLogEx(INFO, "SC random....... %s", sprint_hex_inrow(eir, eir_dlen));
                break;
            default:
                ndef_print_bt_raw(eir_type, eir, eir_dlen);
                break;
        }
        i += 1 + eir_len;
    }
}

static int ndefDecodeMime_bt_secure_le_oob(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);

    // seen on Apple GymKit: 2 byte OOB length, then AD structures
    if (ndef->PayloadLen < 2) {
        PrintAndLogEx(INFO, "payload too short");
        return PM3_SUCCESS;
    }

    uint16_t ooblen = MemLeToUint2byte(ndef->Payload);
    PrintAndLogEx(INFO, "OOB data len.... %u", ooblen);

    size_t limit = ndef->PayloadLen;
    if (ooblen >= 2 && ooblen < limit) {
        limit = ooblen;
    }
    ndefDecodeBtEir(ndef->Payload + 2, limit - 2);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int ndefDecodeMime_bt_le_oob(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    ndefDecodeBtEir(ndef->Payload, ndef->PayloadLen);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int ndefDecodeMime_bt(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);

    // 2 byte OOB length + 6 byte MAC
    if (ndef->PayloadLen < 8) {
        PrintAndLogEx(INFO, "payload too short");
        return PM3_SUCCESS;
    }

    uint16_t ooblen = MemLeToUint2byte(ndef->Payload);
    PrintAndLogEx(INFO, "OOB data len.... %u", ooblen);

    uint8_t rev[6] = {0};
    reverse_array_copy(ndef->Payload + 2, 6, rev);
    PrintAndLogEx(INFO, "BT MAC.......... " _YELLOW_("%02X:%02X:%02X:%02X:%02X:%02X")
                  , rev[0], rev[1], rev[2], rev[3], rev[4], rev[5]
                 );

    // EIR data follows the MAC
    size_t limit = ndef->PayloadLen;
    if (ooblen >= 8 && ooblen < limit) {
        limit = ooblen;
    }
    ndefDecodeBtEir(ndef->Payload + 8, limit - 8);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int ndefDecodeMime_android_provision(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }
    PrintAndLogEx(INFO, _CYAN_("Android Managed Provision"));
    PrintAndLogEx(INFO, "");
    PrintAndLogEx(INFO, "%.*s", (int)ndef->PayloadLen, ndef->Payload);
    return PM3_SUCCESS;
}

static int ndefDecodeMime_image(NDEFHeader_t *ndef) {
    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, _CYAN_("IMAGE details"));
    PrintAndLogEx(INFO, "Type............ " _YELLOW_("%.*s"), (int)ndef->TypeLen, ndef->Type);
    PrintAndLogEx(INFO, "Size............ " _YELLOW_("%zu"), ndef->PayloadLen);
    PrintAndLogEx(INFO, "");
    ShowPictureWindow("NDEF image", ndef->Payload, (int)ndef->PayloadLen);
    return PM3_SUCCESS;
}

static void ndef_print_position(double lat, double lon) {
    // written so that NaN is rejected too
    if ((lat >= -90.0 && lat <= 90.0) && (lon >= -180.0 && lon <= 180.0)) {
        PrintAndLogEx(INFO, "    Position........ " _GREEN_("%.6f, %.6f"), lat, lon);
    } else {
        PrintAndLogEx(INFO, "    Position........ " _RED_("invalid"));
    }
}

static double ndef_le_double(const uint8_t *d) {
    uint64_t raw = MemLeToUint8byte(d);
    double val = 0;
    memcpy(&val, &raw, sizeof(val));
    return val;
}

// NXP KEyLink Lite car key. Layout not from a public spec, seen in a vendor app
static void ndefDecodeNxpKll(const NDEFHeader_t *ndef) {
    if (ndef->PayloadLen < NDEF_NXP_KLL_MIN_LEN) {
        PrintAndLogEx(WARNING, "payload too short for a car key record");
        return;
    }

    const uint8_t *p = ndef->Payload;
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, _CYAN_("NXP KEyLink Lite car key"));
    PrintAndLogEx(INFO, "    Mileage......... " _GREEN_("%u") " km", MemLeToUint4byte(p));
    ndef_print_position(ndef_le_double(p + 4), ndef_le_double(p + 12));

    switch (p[20]) {
        case 0:
            PrintAndLogEx(INFO, "    Lock status..... " _GREEN_("unlocked"));
            break;
        case 1:
            PrintAndLogEx(INFO, "    Lock status..... " _GREEN_("locked"));
            break;
        default:
            PrintAndLogEx(INFO, "    Lock status..... unknown ( 0x%02X )", p[20]);
            break;
    }

    if (p[21] <= 100) {
        PrintAndLogEx(INFO, "    Tank level...... " _GREEN_("%u") "%%", p[21]);
    } else {
        PrintAndLogEx(INFO, "    Tank level...... unknown ( 0x%02X )", p[21]);
    }
}

// NXP car key profile. Layout not from a public spec, seen in a vendor app
static void ndefDecodeNxpMyProfile(const NDEFHeader_t *ndef) {
    if (ndef->PayloadLen < NDEF_NXP_MYPROFILE_MIN_LEN) {
        PrintAndLogEx(WARNING, "payload too short for a car key record");
        return;
    }

    static const char *doors_s[] = {"locked", "unlocked", "trunk", "special function"};

    const uint8_t *p = ndef->Payload;
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, _CYAN_("NXP car key profile"));
    PrintAndLogEx(INFO, "    Mileage......... " _GREEN_("%u") " km", MemBeToUint3byte(p + 40));
    PrintAndLogEx(INFO, "    Tank level...... " _GREEN_("%u") " l", p[43]);
    // 15 mV units
    PrintAndLogEx(INFO, "    Battery......... " _GREEN_("%.2f") " V", MemBeToUint2byte(p + 44) * 0.015);

    uint8_t month = p[51] & 0x0F;
    if (p[48] < 60 && p[49] < 24 && p[50] >= 1 && p[50] <= 31 && month >= 1 && month <= 12) {
        PrintAndLogEx(INFO, "    Date............ " _GREEN_("%04u-%02u-%02u %02u:%02u"), MemBeToUint2byte(p + 52), month, p[50], p[49], p[48]);
    } else {
        PrintAndLogEx(INFO, "    Date............ " _RED_("invalid"));
    }

    if (p[451] < ARRAYLEN(doors_s)) {
        PrintAndLogEx(INFO, "    Doors........... " _GREEN_("%s"), doors_s[p[451]]);
    } else {
        PrintAndLogEx(INFO, "    Doors........... unknown ( 0x%02X )", p[451]);
    }

    // signed, 2^31 is 180 degrees
    double lon = (int32_t)MemLeToUint4byte(p + 468) * 180.0 / 2147483648.0;
    double lat = (int32_t)MemLeToUint4byte(p + 472) * 180.0 / 2147483648.0;
    ndef_print_position(lat, lon);
}

// https://raw.githubusercontent.com/haldean/ndef/master/docs/NFCForum-TS-RTD_1.0.pdf
static int ndefDecodeExternal_record(NDEFHeader_t *ndef) {

    if (ndef->TypeLen == 0) {
        PrintAndLogEx(INFO, "no type");
        return PM3_SUCCESS;
    }

    if (ndef->PayloadLen == 0) {
        PrintAndLogEx(INFO, "no payload");
        return PM3_SUCCESS;
    }

    // Android Application Record
    if ((ndef->TypeLen == strlen(NDEF_ANDROID_AAR)) &&
            (strncmp((char *)ndef->Type, NDEF_ANDROID_AAR, ndef->TypeLen) == 0)) {
        PrintAndLogEx(INFO
                      , "    Android app... " _GREEN_("%.*s")
                      , (int)ndef->PayloadLen
                      , ndef->Payload
                     );
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO
                  , "    URN... " _GREEN_("urn:nfc:ext:%.*s")
                  , (int)ndef->TypeLen
                  , ndef->Type
                 );

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "Payload [%zu]...", ndef->PayloadLen);
    print_hex_noascii_break(ndef->Payload, ndef->PayloadLen, 32);

    // do a character check?
    if (!strncmp((char *)ndef->Type, "pilet.ee:ekaart:", ndef->TypeLen - 1)) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, _GREEN_("Ekaart detected") " - Trying ASN1 decode...");
        asn1_print(ndef->Payload, ndef->PayloadLen, " ");
    }

    if (ndef_type_is(ndef, NDEF_NXP_KLL)) {
        ndefDecodeNxpKll(ndef);
    } else if (ndef_type_is(ndef, NDEF_NXP_MYPROFILE)) {
        ndefDecodeNxpMyProfile(ndef);
    }
    return PM3_SUCCESS;
}

static const char *sp_action_s[] = {
    "do the action",
    "save for later",
    "open for editing"
};

// Smart Poster action, size and type records
static void ndefDecodePayloadSmartPosterParts(const NDEFHeader_t *ndef) {
    if (ndef_type_is(ndef, "act")) {
        PrintAndLogEx(INFO, _CYAN_("Action"));
        if (ndef->PayloadLen != 1) {
            PrintAndLogEx(FAILED, "wrong payload length");
            return;
        }
        PrintAndLogEx(INFO, "    action... " _GREEN_("%s") " ( 0x%02X )", (ndef->Payload[0] < ARRAYLEN(sp_action_s)) ? sp_action_s[ndef->Payload[0]] : "RFU", ndef->Payload[0]);
    } else if (ndef_type_is(ndef, "s")) {
        PrintAndLogEx(INFO, _CYAN_("Size"));
        if (ndef->PayloadLen != 4) {
            PrintAndLogEx(FAILED, "wrong payload length");
            return;
        }
        PrintAndLogEx(INFO, "    size... " _GREEN_("%u") " bytes", MemBeToUint4byte(ndef->Payload));
    } else {
        PrintAndLogEx(INFO, _CYAN_("Type"));
        PrintAndLogEx(INFO, "    type... " _GREEN_("%.*s"), (int)ndef->PayloadLen, ndef->Payload);
    }
}

static int ndefDecodePayload(NDEFHeader_t *ndef, bool verbose) {

    PrintAndLogEx(INFO, "");
    switch (ndef->TypeNameFormat) {
        case tnfEmptyRecord: {
            PrintAndLogEx(INFO, "Empty Record");
            if (ndef->TypeLen != 0 || ndef->IDLen != 0 || ndef->PayloadLen != 0) {
                PrintAndLogEx(FAILED, "unexpected data in empty record");
                break;
            }
            break;
        }
        case tnfWellKnownRecord: {

            if (ndef_type_is(ndef, "T")) {
                PrintAndLogEx(INFO, _CYAN_("Text"));
                uint8_t utf8 = (ndef->Payload[0] >> 7);
                uint8_t lc_len = ndef->Payload[0] & 0x3F;
                PrintAndLogEx(INFO,
                              "    UTF %d... " _GREEN_("%.*s") ", " _GREEN_("%.*s"),
                              (utf8 == 0) ? 8 : 16,
                              lc_len,
                              ndef->Payload + 1,
                              (int)ndef->PayloadLen - 1 - lc_len,
                              ndef->Payload + 1 + lc_len
                             );
            } else if (ndef_type_is(ndef, "U")) {
                PrintAndLogEx(INFO, _CYAN_("URL"));
                PrintAndLogEx(INFO
                              , "    uri... " _GREEN_("%s%.*s")
                              , (ndef->Payload[0] <= 0x23 ? URI_s[ndef->Payload[0]] : "[err]")
                              , (int)(ndef->PayloadLen - 1)
                              , &ndef->Payload[1]
                             );
            } else if (ndef_type_is(ndef, "Sig")) {
                PrintAndLogEx(INFO, _CYAN_("Signature"));
                ndefDecodeSig(ndef->Payload, ndef->PayloadLen, ndef->SignedData, ndef->SignedLen);
            } else if (ndef_type_is(ndef, "Sp")) {
                ndefDecodePayloadSmartPoster(ndef->Payload, ndef->PayloadLen, true, verbose);
            } else if (ndef_type_is(ndef, "act") || ndef_type_is(ndef, "s") || ndef_type_is(ndef, "t")) {
                ndefDecodePayloadSmartPosterParts(ndef);
            } else if (ndef_type_is(ndef, "Di")) {
                ndefDecodePayloadDeviceInfo(ndef->Payload, ndef->PayloadLen);
            } else if (ndef_type_is(ndef, "Hc")) {
                ndefDecodePayloadHandoverCarrier(ndef->Payload, ndef->PayloadLen);
            } else if (ndef_type_is(ndef, "Hr")) {
                ndefDecodePayloadHandoverRequest(ndef->Payload, ndef->PayloadLen, verbose);
            } else if (ndef_type_is(ndef, "Hs")) {
                ndefDecodePayloadHandoverSelect(ndef->Payload, ndef->PayloadLen, verbose);
            } else if (ndef_type_is(ndef, "ac")) {
                ndefDecodePayloadAlternativeCarrier(ndef->Payload, ndef->PayloadLen);
            } else if (ndef_type_is(ndef, "cr")) {
                ndefDecodePayloadCollisionResolution(ndef->Payload, ndef->PayloadLen);
            } else if (ndef_type_is(ndef, "err")) {
                ndefDecodePayloadHandoverError(ndef->Payload, ndef->PayloadLen);
            } else {
                PrintAndLogEx(INFO, _CYAN_("Unknown well known type"));
                ndefPrintPayloadRaw(ndef);
            }
            break;
        }
        case tnfMIMEMediaRecord: {
            PrintAndLogEx(INFO, "MIME Media Record");
            if (ndef->TypeLen == 0)  {
                PrintAndLogEx(INFO, "type length is zero");
                break;
            }

            char *begin = calloc(ndef->TypeLen + 1, sizeof(char));
            if (begin == NULL) {
                PrintAndLogEx(WARNING, "Failed to allocate memory");
                return PM3_EMALLOC;
            }
            memcpy(begin, ndef->Type, ndef->TypeLen);
            str_lower(begin);

            if (str_startswith(begin, NDEF_WIFIAPPL_WSC)) {
                ndefDecodeMime_wifi_wsc(ndef);
            } else if (str_startswith(begin, NDEF_WIFIAPPL_P2P)) {
                ndefDecodeMime_wifi_p2p(ndef);
            } else if (str_startswith(begin, NDEF_VCARDTEXT) || str_startswith(begin, NDEF_XVCARDTEXT)) {
                ndefDecodeMime_vcard(ndef);
            } else if (str_startswith(begin, NDEF_BLUEAPPL_EP)) {
                ndefDecodeMime_bt(ndef);
            } else if (str_startswith(begin, NDEF_BLUEAPPL_SECURE_LE)) {
                ndefDecodeMime_bt_secure_le_oob(ndef);
            } else if (str_startswith(begin, NDEF_BLUEAPPL_LE)) {
                ndefDecodeMime_bt_le_oob(ndef);
            } else if (str_startswith(begin, NDEF_JSONAPPL)) {
                ndefDecodeMime_json(ndef);
            } else if (str_startswith(begin, NDEF_ANDROID_PROVISION)) {
                ndefDecodeMime_android_provision(ndef);
            } else if (str_startswith(begin, NDEF_IMAGE)) {
                ndefDecodeMime_image(ndef);
            } else if (str_startswith(begin, NDEF_OPENPRINT_TAG)) {
                ndefDecodeMime_openprint_tag(ndef);
            } else {
                ndefPrintPayloadRaw(ndef);
            }
            free(begin);
            begin = NULL;
            break;
        }
        case tnfAbsoluteURIRecord: {
            PrintAndLogEx(INFO, "Absolute URI Record");
            PrintAndLogEx(INFO, "    payload : " _YELLOW_("%.*s"), (int)ndef->PayloadLen, ndef->Payload);
            break;
        }
        case tnfExternalRecord: {
            PrintAndLogEx(INFO, "External Record");
            ndefDecodeExternal_record(ndef);
            break;
        }
        case tnfUnknownRecord: {
            PrintAndLogEx(INFO, "Unknown Record");
            if (ndef->TypeLen != 0) {
                PrintAndLogEx(FAILED, "unexpected type field");
                break;
            }
            break;
        }
        case tnfUnchangedRecord: {
            PrintAndLogEx(INFO, "Unchanged Record");
            PrintAndLogEx(INFO, "- decoder to be impl -");
            break;
        }
        case tnfReservedRecord: {
            PrintAndLogEx(INFO, "Reserved Record");
            if (ndef->TypeLen != 0) {
                PrintAndLogEx(FAILED, "unexpected type field");
                break;
            }
            break;
        }
        default: {
            PrintAndLogEx(FAILED, "unexpected tnf value... 0x%02x", ndef->TypeNameFormat);
            break;
        }
    }
    PrintAndLogEx(INFO, "");
    return PM3_SUCCESS;
}

static int ndefRecordDecodeAndPrint(uint8_t *ndefRecord, size_t ndefRecordLen, uint8_t *signedData, size_t signedLen, bool verbose) {
    NDEFHeader_t NDEFHeader = {0};
    int res = ndefDecodeHeader(ndefRecord, ndefRecordLen, &NDEFHeader);
    if (res != PM3_SUCCESS)
        return res;

    NDEFHeader.SignedData = signedData;
    NDEFHeader.SignedLen = signedLen;

    ndefPrintHeader(&NDEFHeader, verbose);

    if (verbose) {
        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, _CYAN_("Payload info"));

        if (NDEFHeader.TypeLen) {
            PrintAndLogEx(INFO, "Type data");
            print_buffer(NDEFHeader.Type, NDEFHeader.TypeLen, 1);
        }
        if (NDEFHeader.IDLen) {
            PrintAndLogEx(INFO, "ID data");
            print_buffer(NDEFHeader.ID, NDEFHeader.IDLen, 1);
        }
        if (NDEFHeader.PayloadLen) {
            PrintAndLogEx(INFO, "Payload data");
            print_buffer(NDEFHeader.Payload, NDEFHeader.PayloadLen, 1);
        }
    }

    if (NDEFHeader.TypeLen && NDEFHeader.PayloadLen) {
        ndefDecodePayload(&NDEFHeader, verbose);
    }

    return PM3_SUCCESS;
}

int NDEFRecordsDecodeAndPrint(uint8_t *ndefRecord, size_t ndefRecordLen, bool verbose) {
    bool firstRec = true;
    size_t len = 0;
    size_t signedStart = 0;
    size_t counter = 0;

    while (len < ndefRecordLen) {
        counter++;

        NDEFHeader_t NDEFHeader = {0};
        int res = ndefDecodeHeader(&ndefRecord[len], ndefRecordLen - len, &NDEFHeader);
        if (res != PM3_SUCCESS)
            return res;

        if (firstRec) {
            if (!NDEFHeader.MessageBegin) {
                PrintAndLogEx(ERR, "NDEF first record have MessageBegin = false!");
                return PM3_ESOFT;
            }
            firstRec = false;
        }

        if (NDEFHeader.MessageEnd && len + NDEFHeader.RecLen != ndefRecordLen) {
            PrintAndLogEx(ERR, "NDEF records have wrong length. Must be %zu, calculated %zu", ndefRecordLen, len + NDEFHeader.RecLen);
            return PM3_ESOFT;
        }

        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, _CYAN_("Record") " " _YELLOW_("%zu"), counter);
        PrintAndLogEx(INFO, "-----------------------------------------------------");
        ndefRecordDecodeAndPrint(&ndefRecord[len], NDEFHeader.RecLen, &ndefRecord[signedStart], len - signedStart, verbose);

        len += NDEFHeader.RecLen;

        // a signature covers the records since the previous signature record
        if (NDEFHeader.TypeNameFormat == tnfWellKnownRecord && ndef_type_is(&NDEFHeader, "Sig")) {
            signedStart = len;
        }

        if (NDEFHeader.MessageEnd)
            break;
    }

    return PM3_SUCCESS;
}

// http://apps4android.org/nfc-specifications/NFCForum-TS-Type-2-Tag_1.1.pdf
int NDEFDecodeAndPrint(uint8_t *ndef, size_t ndefLen, bool verbose) {

    size_t indx = 0;

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("NDEF parsing") " ----------------");
    while (indx < ndefLen) {

        uint8_t type = ndef[indx];
        uint16_t len = 0;
        if ((type == 0x01) || (type == 0x02) || (type == 0x03) || (type == 0xFD)) {
            indx++;
            if (ndefTLVGetLength(ndef, ndefLen, &indx, &len) != PM3_SUCCESS) {
                if (verbose) {
                    PrintAndLogEx(ERR, "TLV 0x%02x runs past the end of the data", type);
                }
                return PM3_ESOFT;
            }
        }

        switch (type) {
            case 0x00: {
                // a NULL TLV is the T byte alone, without length
                size_t run = 0;
                while ((indx < ndefLen) && (ndef[indx] == 0x00)) {
                    indx++;
                    run++;
                }
                if (run == 1) {
                    PrintAndLogEx(SUCCESS, "--- " _CYAN_("NDEF NULL block") " ---");
                } else {
                    PrintAndLogEx(SUCCESS, "--- " _CYAN_("NDEF NULL block") " --- x %zu", run);
                }
                break;
            }
            case 0x01: {
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(SUCCESS, "--- " _CYAN_("NDEF Lock Control") " ---");
                if (len != 3) {
                    PrintAndLogEx(WARNING, "NDEF Lock Control block size must be 3 instead of %d", len);
                } else {
                    uint8_t pages_addr = (ndef[indx] >> 4) & 0x0f;
                    uint8_t byte_offset = ndef[indx] & 0x0f;
                    // Type 2 Tag spec: Size 0 is 256 lock bits, both nibbles are powers of two
                    uint16_t Size = (ndef[indx + 1]) ? ndef[indx + 1] : 256;
                    uint16_t BytesLockedPerLockBit = 1 << ((ndef[indx + 2] >> 4) & 0x0f);
                    uint16_t bytes_per_page = 1 << (ndef[indx + 2] & 0x0f);
                    PrintAndLogEx(SUCCESS, " Pages addr ( number of pages ).. %d", pages_addr);
                    PrintAndLogEx(SUCCESS, " Byte offset (number of bytes)... %d", byte_offset);
                    PrintAndLogEx(SUCCESS, " Lock Area size in bits.......... %u ( %u bytes )", Size, (Size + 7) / 8);
                    PrintAndLogEx(SUCCESS, "        Number of bytes / page... %u", bytes_per_page);
                    PrintAndLogEx(SUCCESS, " Bytes Locked Per LockBit");
                    PrintAndLogEx(SUCCESS, "  number of bytes that each dynamic lock bit locks... %u", BytesLockedPerLockBit);
                }
                indx += len;
                break;
            }
            case 0x02: {
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(SUCCESS, "--- " _CYAN_("NDEF Memory Control") " ---");
                if (len != 3) {
                    PrintAndLogEx(WARNING, "NDEF Memory Control block size must be 3 instead of %u", len);
                } else {
                    uint8_t pages_addr = (ndef[indx] >> 4) & 0x0f;
                    uint8_t byte_offset = ndef[indx] & 0x0f;
                    // Type 2 Tag spec: Size is in bytes, 0 is 256, the page size is a power of two
                    uint16_t Size = (ndef[indx + 1]) ? ndef[indx + 1] : 256;
                    uint16_t bytes_per_page = 1 << (ndef[indx + 2] & 0x0f);
                    PrintAndLogEx(SUCCESS, "Pages addr ( number of pages ).. %u", pages_addr);
                    PrintAndLogEx(SUCCESS, "Byte offset (number of bytes)... %u", byte_offset);
                    PrintAndLogEx(SUCCESS, "Reserved area size in bytes..... %u", Size);
                    PrintAndLogEx(SUCCESS, "       Number of bytes / page... %u", bytes_per_page);
                }
                indx += len;
                break;
            }
            case 0x03: {
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(SUCCESS, "--- " _CYAN_("NDEF Message") " ---");
                if (len == 0) {
                    PrintAndLogEx(SUCCESS, "Found NDEF message w zero length");
                } else {
                    PrintAndLogEx(SUCCESS, "Found NDEF message ( " _YELLOW_("%u") " bytes )", len);

                    int res = NDEFRecordsDecodeAndPrint(&ndef[indx], len, verbose);
                    if (res != PM3_SUCCESS) {
                        return res;
                    }
                }

                indx += len;
                break;
            }
            case 0xFD: {
                PrintAndLogEx(NORMAL, "");
                PrintAndLogEx(SUCCESS, "--- " _CYAN_("Proprietary info") " ---");
                PrintAndLogEx(SUCCESS, "  Can't decode, skipping %d bytes", len);
                indx += len;
                break;
            }
            case 0xFE: {
                if (verbose) {
                    PrintAndLogEx(SUCCESS, "NDEF Terminator detected");
                }
                return PM3_SUCCESS;
            }
            default: {
                if (verbose) {
                    PrintAndLogEx(ERR, "unknown tag 0x%02x", ndef[indx]);
                }
                return PM3_ESOFT;
            }
        }
    }
    return PM3_SUCCESS;
}

int NDEFGetTotalLength(uint8_t *ndef, size_t ndeflen, size_t *outlen) {

    size_t idx = 0;
    while (idx < ndeflen) {

        // a NULL TLV is the T byte alone, no length
        if (ndef[idx] == 0x00) {
            idx++;
            continue;
        }

        if (ndef[idx] == 0x01 ||
                ndef[idx] == 0x02 ||
                ndef[idx] == 0x03 ||
                ndef[idx] == 0xFD) {
            idx++;
            uint16_t len = 0;
            if (ndefTLVGetLength(ndef, ndeflen, &idx, &len) != PM3_SUCCESS) {
                // the TLV runs past the end of the data
                *outlen = 0;
                return PM3_ESOFT;
            }
            idx += len;
            continue;
        }

        if (ndef[idx] == 0xFE) {
            idx++;
            break;
        }

        // invalid NDEF
        *outlen = 0;
        return PM3_ESOFT;
    }

    *outlen = idx;
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// NDEF encoding
//-----------------------------------------------------------------------------

// Find the longest matching abbreviation from URI_s[].
// Returns the prefix code and sets prefixLen to how many bytes of uri it covers.
// Code 0x00 means "no abbreviation", the whole string gets stored verbatim.
static uint8_t ndefEncodeURIPrefix(const char *uri, size_t *prefixLen) {

    uint8_t code = 0;
    size_t best = 0;

    for (uint8_t i = 1; i < ARRAYLEN(URI_s); i++) {
        size_t n = strlen(URI_s[i]);
        if ((n > best) && (strncmp(uri, URI_s[i], n) == 0)) {
            best = n;
            code = i;
        }
    }

    *prefixLen = best;
    return code;
}

int NDEFEncodePayloadURI(const char *uri, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((uri == NULL) || (buf == NULL) || (outLen == NULL)) {
        return PM3_EINVARG;
    }

    size_t uri_len = strlen(uri);
    if (uri_len == 0) {
        return PM3_EINVARG;
    }

    size_t prefix_len = 0;
    uint8_t code = ndefEncodeURIPrefix(uri, &prefix_len);

    size_t n = 1 + (uri_len - prefix_len);
    if (n > bufLen) {
        return PM3_EOVFLOW;
    }

    buf[0] = code;
    memcpy(buf + 1, uri + prefix_len, uri_len - prefix_len);

    *outLen = n;
    return PM3_SUCCESS;
}

int NDEFEncodePayloadText(const char *text, const char *lang, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((text == NULL) || (buf == NULL) || (outLen == NULL)) {
        return PM3_EINVARG;
    }

    if ((lang == NULL) || (strlen(lang) == 0)) {
        lang = "en";
    }

    size_t lang_len = strlen(lang);
    size_t text_len = strlen(text);

    // the status byte carries the language code length in its lower 6 bits
    if (lang_len > 0x3F) {
        return PM3_EINVARG;
    }

    size_t n = 1 + lang_len + text_len;
    if (n > bufLen) {
        return PM3_EOVFLOW;
    }

    // bit 7 clear == UTF-8
    buf[0] = (uint8_t)(lang_len & 0x3F);
    memcpy(buf + 1, lang, lang_len);
    memcpy(buf + 1 + lang_len, text, text_len);

    *outLen = n;
    return PM3_SUCCESS;
}

int NDEFEncodePayloadAAR(const char *pkg, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((pkg == NULL) || (buf == NULL) || (outLen == NULL)) {
        return PM3_EINVARG;
    }

    size_t n = strlen(pkg);
    if (n == 0) {
        return PM3_EINVARG;
    }

    if (n > bufLen) {
        return PM3_EOVFLOW;
    }

    memcpy(buf, pkg, n);

    *outLen = n;
    return PM3_SUCCESS;
}

int NDEFEncodeRecord(const NDEFRecordDesc_t *rec, bool mb, bool me, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((rec == NULL) || (buf == NULL) || (outLen == NULL)) {
        return PM3_EINVARG;
    }

    if ((rec->typeLen > 255) || (rec->idLen > 255)) {
        return PM3_EINVARG;
    }

#if SIZE_MAX > 0xFFFFFFFF
    // the long form payload length field is only four bytes wide, a larger payload
    // cannot be expressed.  unreachable where size_t is no wider than the field.
    if (rec->payloadLen > 0xFFFFFFFF) {
        return PM3_EINVARG;
    }
#endif

    if ((rec->typeLen && (rec->type == NULL)) ||
            (rec->idLen && (rec->id == NULL)) ||
            (rec->payloadLen && (rec->payload == NULL))) {
        return PM3_EINVARG;
    }

    bool sr = (rec->payloadLen < 256);
    bool il = (rec->idLen > 0);

    size_t head = 1 + 1 + (sr ? 1 : 4) + (il ? 1 : 0) + rec->typeLen + rec->idLen;

    // keep the total from wrapping before it reaches the bufLen check below
    if (rec->payloadLen > SIZE_MAX - head) {
        return PM3_EINVARG;
    }

    size_t n = head + rec->payloadLen;
    if (n > bufLen) {
        return PM3_EOVFLOW;
    }

    size_t idx = 0;

    // MB | ME | CF | SR | IL | TNF.   chunked records are never emitted
    buf[idx] = (uint8_t)(rec->tnf & 0x07);
    if (mb) {
        buf[idx] |= 0x80;
    }
    if (me) {
        buf[idx] |= 0x40;
    }
    if (sr) {
        buf[idx] |= 0x10;
    }
    if (il) {
        buf[idx] |= 0x08;
    }
    idx++;

    buf[idx++] = (uint8_t)rec->typeLen;

    if (sr) {
        buf[idx++] = (uint8_t)rec->payloadLen;
    } else {
        buf[idx++] = (uint8_t)(rec->payloadLen >> 24);
        buf[idx++] = (uint8_t)(rec->payloadLen >> 16);
        buf[idx++] = (uint8_t)(rec->payloadLen >> 8);
        buf[idx++] = (uint8_t)(rec->payloadLen);
    }

    if (il) {
        buf[idx++] = (uint8_t)rec->idLen;
    }

    if (rec->typeLen) {
        memcpy(buf + idx, rec->type, rec->typeLen);
        idx += rec->typeLen;
    }

    if (rec->idLen) {
        memcpy(buf + idx, rec->id, rec->idLen);
        idx += rec->idLen;
    }

    if (rec->payloadLen) {
        memcpy(buf + idx, rec->payload, rec->payloadLen);
        idx += rec->payloadLen;
    }

    *outLen = idx;
    return PM3_SUCCESS;
}

int NDEFEncodeMessage(const NDEFRecordDesc_t *recs, size_t count, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((recs == NULL) || (buf == NULL) || (outLen == NULL) || (count == 0)) {
        return PM3_EINVARG;
    }

    size_t idx = 0;
    for (size_t i = 0; i < count; i++) {

        size_t n = 0;
        int res = NDEFEncodeRecord(&recs[i], (i == 0), (i == (count - 1)), buf + idx, bufLen - idx, &n);
        if (res != PM3_SUCCESS) {
            return res;
        }
        idx += n;
    }

    *outLen = idx;
    return PM3_SUCCESS;
}

int NDEFEncodeTLV(const uint8_t *msg, size_t msgLen, uint8_t *buf, size_t bufLen, size_t *outLen) {

    if ((msg == NULL) || (buf == NULL) || (outLen == NULL) || (msgLen == 0)) {
        return PM3_EINVARG;
    }

    // 0xFFFF is reserved,  and the terminator has to fit as well
    if (msgLen > 0xFFFE) {
        return PM3_EINVARG;
    }

    // one byte length form up to 254,  three byte form above that
    size_t hdr = (msgLen < 0xFF) ? 2 : 4;

    size_t n = hdr + msgLen + 1;
    if (n > bufLen) {
        return PM3_EOVFLOW;
    }

    size_t idx = 0;
    buf[idx++] = 0x03;

    if (msgLen < 0xFF) {
        buf[idx++] = (uint8_t)msgLen;
    } else {
        buf[idx++] = 0xFF;
        buf[idx++] = (uint8_t)(msgLen >> 8);
        buf[idx++] = (uint8_t)(msgLen);
    }

    memcpy(buf + idx, msg, msgLen);
    idx += msgLen;

    buf[idx++] = 0xFE;

    *outLen = idx;
    return PM3_SUCCESS;
}

// Encodes a message from an optional URI, Text and Android Application record; an empty string skips that record
int NDEFEncodeMessageFromStrings(const char *uri, const char *text, const char *lang, const char *aar, uint8_t *buf, size_t bufLen, size_t *outLen, size_t *recCount) {

    NDEFRecordDesc_t recs[3] = {{0}};
    size_t count = 0;
    int res = PM3_SUCCESS;

    uint8_t p_uri[strlen(uri) + 1];
    size_t p_uri_len = 0;
    if (uri[0]) {
        res = NDEFEncodePayloadURI(uri, p_uri, sizeof(p_uri), &p_uri_len);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to encode URI record");
            return res;
        }
        recs[count].tnf = tnfWellKnownRecord;
        recs[count].type = (const uint8_t *)NDEF_TYPE_URI;
        recs[count].typeLen = strlen(NDEF_TYPE_URI);
        recs[count].payload = p_uri;
        recs[count].payloadLen = p_uri_len;
        count++;
    }

    // an empty language is encoded as "en"
    uint8_t p_text[1 + MAX(strlen(lang), 2) + strlen(text)];
    size_t p_text_len = 0;
    if (text[0]) {
        res = NDEFEncodePayloadText(text, lang, p_text, sizeof(p_text), &p_text_len);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to encode Text record");
            return res;
        }
        recs[count].tnf = tnfWellKnownRecord;
        recs[count].type = (const uint8_t *)NDEF_TYPE_TEXT;
        recs[count].typeLen = strlen(NDEF_TYPE_TEXT);
        recs[count].payload = p_text;
        recs[count].payloadLen = p_text_len;
        count++;
    }

    uint8_t p_aar[strlen(aar) + 1];
    size_t p_aar_len = 0;
    if (aar[0]) {
        res = NDEFEncodePayloadAAR(aar, p_aar, sizeof(p_aar), &p_aar_len);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to encode Android Application Record");
            return res;
        }
        recs[count].tnf = tnfExternalRecord;
        recs[count].type = (const uint8_t *)NDEF_ANDROID_AAR;
        recs[count].typeLen = strlen(NDEF_ANDROID_AAR);
        recs[count].payload = p_aar;
        recs[count].payloadLen = p_aar_len;
        count++;
    }

    res = NDEFEncodeMessage(recs, count, buf, bufLen, outLen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to encode NDEF message");
        return res;
    }

    if (recCount) {
        *recCount = count;
    }
    return PM3_SUCCESS;
}

// ---------------  Type 4 tag NDEF reading ----------------
// These leave the field on after an error; the caller drops it.

static int ndef_type4_apdu(ndef_type4_exchange_t exchange, const uint8_t *apdu, int apdu_len, bool activate_field, bool keep_field_on, uint8_t *resp, int resp_max, int *resp_len, const char *what) {
    int res = exchange(apdu, apdu_len, activate_field, keep_field_on, resp, resp_max, resp_len);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (*resp_len < 2) {
        return PM3_ESOFT;
    }

    uint16_t sw = get_sw(resp, *resp_len);
    if (sw != ISO7816_OK) {
        PrintAndLogEx(ERR, "%s failed ( %04x - %s ).", what, sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
        return PM3_ESOFT;
    }
    return PM3_SUCCESS;
}

// Selects the NDEF Tag application, activating the field; with try_v1 it falls back to the v1.0 AID
int NDEFType4SelectApp(ndef_type4_exchange_t exchange, bool try_v1, bool *is_v1) {

    uint8_t response[PM3_CMD_DATA_SIZE];
    int resplen = 0;
    *is_v1 = false;

    // Select NDEF application D2760000850101
    const uint8_t sel_v2[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00};
    int res = exchange(sel_v2, sizeof(sel_v2), true, true, response, sizeof(response), &resplen);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (resplen < 2) {
        return PM3_ESOFT;
    }

    uint16_t sw = get_sw(response, resplen);
    if (sw == ISO7816_OK) {
        return PM3_SUCCESS;
    }

    if (try_v1 == false) {
        PrintAndLogEx(ERR, "Selecting NDEF aid failed ( %04x - %s ).", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
        return PM3_ESOFT;
    }

    // Try NDEF Type 4 Tag v1.0
    const uint8_t sel_v1[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00};
    res = ndef_type4_apdu(exchange, sel_v1, sizeof(sel_v1), true, true, response, sizeof(response), &resplen, "Selecting NDEF aid");
    if (res != PM3_SUCCESS) {
        return res;
    }

    *is_v1 = true;
    return PM3_SUCCESS;
}

// Selects and reads the 15-byte capability container (E103)
int NDEFType4ReadCC(ndef_type4_exchange_t exchange, bool is_v1, uint8_t cc[NDEF_TYPE4_CC_LEN]) {

    uint8_t response[PM3_CMD_DATA_SIZE];
    int resplen = 0;

    // v1.0 tags take P2 = 00, v2.0 tags P2 = 0C (no response data)
    const uint8_t sel_cc[] = {0x00, 0xA4, 0x00, is_v1 ? 0x00 : 0x0C, 0x02, 0xE1, 0x03};
    int res = ndef_type4_apdu(exchange, sel_cc, sizeof(sel_cc), false, true, response, sizeof(response), &resplen, "Selecting CC file");
    if (res != PM3_SUCCESS) {
        return res;
    }

    const uint8_t read_cc[] = {0x00, 0xB0, 0x00, 0x00, NDEF_TYPE4_CC_LEN};
    res = ndef_type4_apdu(exchange, read_cc, sizeof(read_cc), false, true, response, sizeof(response), &resplen, "reading CC file");
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (resplen != NDEF_TYPE4_CC_LEN + 2) {
        PrintAndLogEx(ERR, "reading CC file failed, expected %u bytes, got %i bytes.", NDEF_TYPE4_CC_LEN, resplen - 2);
        return PM3_ESOFT;
    }

    memcpy(cc, response, NDEF_TYPE4_CC_LEN);
    return PM3_SUCCESS;
}

// Selects the NDEF file, its id usually comes from CC bytes 9-10
int NDEFType4SelectFile(ndef_type4_exchange_t exchange, bool is_v1, const uint8_t file_id[2]) {

    uint8_t response[PM3_CMD_DATA_SIZE];
    int resplen = 0;

    const uint8_t sel_ndef[] = {0x00, 0xA4, 0x00, is_v1 ? 0x00 : 0x0C, 0x02, file_id[0], file_id[1]};
    return ndef_type4_apdu(exchange, sel_ndef, sizeof(sel_ndef), false, true, response, sizeof(response), &resplen, "Selecting NDEF file");
}

// Reads NLEN, then the message after it in pieces of at most max_chunk (and 255) bytes; the field is switched off
// after the last piece. *ndef is allocated (free it), it is NULL when NLEN is 0.
int NDEFType4ReadFile(ndef_type4_exchange_t exchange, size_t max_chunk, uint8_t **ndef, uint16_t *ndef_len) {

    uint8_t response[PM3_CMD_DATA_SIZE];
    int resplen = 0;
    *ndef = NULL;
    *ndef_len = 0;

    if (max_chunk == 0) {
        PrintAndLogEx(ERR, "CC file gives MLe too small");
        return PM3_ESOFT;
    }

    // Segment_size is stuffed into a single-byte field below
    max_chunk = MIN(max_chunk, 0xFF);

    // the NDEF file starts with NLEN, the length of the message after it
    const uint8_t read_nlen[] = {0x00, 0xB0, 0x00, 0x00, 0x02};
    int res = ndef_type4_apdu(exchange, read_nlen, sizeof(read_nlen), false, true, response, sizeof(response), &resplen, "reading NDEF file");
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (resplen != 2 + 2) {
        PrintAndLogEx(ERR, "reading NDEF file failed, expected 2 bytes, got %i bytes.", resplen - 2);
        return PM3_ESOFT;
    }

    uint16_t ndef_size = (response[0] << 8) | response[1];
    if (ndef_size == 0) {
        return PM3_SUCCESS;
    }

    // the read offset is a 16 bit P1-P2
    if (ndef_size + 2 > 0xFFFF) {
        PrintAndLogEx(ERR, "NDEF size abnormally large. Aborting...");
        return PM3_EOVFLOW;
    }

    uint8_t *buf = calloc(ndef_size, sizeof(uint8_t));
    if (buf == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    for (size_t i = 0; i < ndef_size;) {
        size_t segment_size = MIN(max_chunk, ndef_size - i);
        size_t offset = 2 + i;
        bool keep_field_on = (i + segment_size < ndef_size);

        const uint8_t read_segment[] = {0x00, 0xB0, (uint8_t)(offset >> 8), (uint8_t)(offset & 0xFF), (uint8_t)segment_size};
        res = ndef_type4_apdu(exchange, read_segment, sizeof(read_segment), false, keep_field_on, response, sizeof(response), &resplen, "reading NDEF file");
        if (res != PM3_SUCCESS) {
            free(buf);
            return res;
        }

        if (resplen != (int)segment_size + 2) {
            PrintAndLogEx(ERR, "reading NDEF file failed, expected %zu bytes, got %i bytes.", segment_size, resplen - 2);
            free(buf);
            return PM3_ESOFT;
        }

        memcpy(buf + i, response, segment_size);
        i += segment_size;
    }

    *ndef = buf;
    *ndef_len = ndef_size;
    return PM3_SUCCESS;
}
