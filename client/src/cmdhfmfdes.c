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
// High frequency MIFARE Desfire commands
//-----------------------------------------------------------------------------
// Code heavily modified by B.Kerler :)

#include "cmdhfmfdes.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "jansson.h"
#include "commonutil.h"             // ARRAYLEN
#include "cmdparser.h"              // command_t
#include "hidsio.h"
#include "comms.h"
#include "mifare/desfirecrypto.h"
#include "pm3_cmd.h"
#include "ui.h"
#include "cmdhf14a.h"
#include "aes.h"
#include "crypto/libpcrypto.h"
#include "crypto/duoxcrypto.h"
#include "protocols.h"
#include "parsers/parsehrt.h"
#include "parsers/parsenortic.h"
#include "parsers/parsetransit.h"  // transit card parsers
#include "cmdtrace.h"
#include "cliparser.h"
#include "iso7816/apduinfo.h"       // APDU manipulation / errorcodes
#include "iso7816/iso7816core.h"    // APDU logging
#include "util_posix.h"             // msleep
#include "mifare/desfirecore.h"
#include "mifare/desfiretest.h"
#include "mifare/desfiresecurechan.h"
#include "mifare/mifaredefault.h"   // default keys
#include "crapto1/crapto1.h"
#include "fileutils.h"
//#include "nfc/ndef.h"               // NDEF
#include "mifare/mad.h"
#include "mifare/mifaredefault.h"
#include "generator.h"
#include "mifare/aiddesfire.h"
#include "mifare/prime.h"
#include "mifare/desfireem.h"   // emulator memory card image
#include "util.h"
#include "crypto/originality.h"

// How many distinct candidates `hf mfdes detect` remembers per key number so it
// does not send the same cipher to the card twice.
#define MFDES_DETECT_TRIED_MAX  256

#define MAX_KEY_LEN        24
#define MAX_KEYS_LIST_LEN  1024
// how many errors in a row from the card before we give up on a key number
#define MFDES_CHK_MAX_ERRORS 10
// extra tries for a candidate the PICC gave no verdict on
#define MFDES_CHK_MAX_RETRY  2
// bundled dictionary used when no -f is given
#define MFDES_DEFAULT_DICT "mfdes_default_keys"
#define MFDES_BRUTEAID_RESELECT_ATTEMPTS 5
#define MFDES_BRUTEAID_RESELECT_WAIT_MS  200
#define MFDES_BRUTEAID_MAD_START         0xF0000FU
#define MFDES_BRUTEAID_MAD_STEP          0x10U
#define MFDES_BRUTEFID_RESELECT_ATTEMPTS 3
#define MFDES_BRUTEFID_RESELECT_WAIT_MS 500
#define MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS 3
#define MFDES_BRUTEDAMSLOT_RESELECT_WAIT_MS 500
#define MFDES_PC_KEY_LEN                16U
#define MFDES_PC_CHALLENGE_LEN          8U
#define MFDES_PC_MAX_ROUNDS             8U
#define MFDES_PC_MAC_LEN                8U

#define MFDES_EV3C_MFC_KILL_KEY                0x31U
#define MFDES_EV3C_ALLOWED_DATA_PERMISSIONS    0x11U
#define MFDES_EV3C_ALLOWED_TRAILER_PERMISSIONS 0x1FU

// DUOX ISO Internal Authenticate
#define DUOX_INTAUTH_CHALLENGE_LEN      16
#define DUOX_INTAUTH_SIG_LEN            64
#define DUOX_MAX_KEY_INPUT              8192
// TLV tags for ISO Internal Authenticate
#define DUOX_TAG_OPTSA                  0x80
#define DUOX_TAG_DYNAMIC_AUTH_DATA      0x7C
#define DUOX_TAG_CHALLENGE              0x81
#define DUOX_TAG_SIGNATURE              0x82
#define DUOX_INTAUTH_MSG_PREFIX         0xF0

// LEAF Verified Open Application
#define LEAF_VERIFIED_DEFAULT_AID       0xF51CD6U
#define LEAF_VERIFIED_CERT_FILE         0x02
#define DUOX_VDE_DEFAULT_AID            0x1010F6U
#define DUOX_VDE_CERT_FILE              0x00

static const uint8_t kDuoxVDEDefaultDFName[] = {
    0xA0, 0x00, 0x00, 0x08, 0x45, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};
#define MFDES_VERIFYCERT_MAX_CAS        DUOX_MAX_CERTIFICATE_ANCHORS

static uint8_t saved_mfclicense[192];
static size_t saved_mfclicense_len = 0;
static bool saved_mfclicense_set = false;
static uint8_t saved_mfclicense_mac[8];
static bool saved_mfclicense_mac_set = false;

typedef struct mfd_app_select {
    bool dfname_present;
    uint8_t dfname[16];
    uint8_t dfname_len;
    bool isoid_present;
    uint16_t isoid;
    bool aid_present;
    uint32_t aid;
} mfd_app_select;

typedef enum {
    MFDES_VALIDATE_METHOD_AUTO = 0,
    MFDES_VALIDATE_METHOD_INTAUTH,
    MFDES_VALIDATE_METHOD_VDE,
    MFDES_VALIDATE_METHOD_SKIP,
} mfdes_validate_method_t;

typedef enum {
    MFDES_READ_METHOD_AUTO = 0,
    MFDES_READ_METHOD_DESFIRE,
} mfdes_read_method_t;

#define MFDES_VERIFYCERT_CERTIFICATE_PROFILE_MAX_DATA 4
#define MFDES_VERIFYCERT_PROFILE_MAX_NAMES     4
#define MFDES_VERIFYCERT_PROFILE_MAX_METHODS   3
#define MFDES_VERIFYCERT_NO_FID                0xFF

typedef struct {
    char label[32];
    char value[DUOX_CERT_TEXT_LEN];
} mfdes_certificate_profile_value_t;

typedef struct {
    duox_certificate_format_t format;
    mbedtls_ecp_group_id curveid;
    uint8_t pubkey[DUOX_EC_PUBKEY_MAX_LEN];
    size_t pubkey_len;
    char issuer[DUOX_CERT_TEXT_LEN];
    char subject[DUOX_CERT_TEXT_LEN];
    char serial[DUOX_CERT_TEXT_LEN];
    char valid_from[DUOX_CERT_TEXT_LEN];
    char valid_to[DUOX_CERT_TEXT_LEN];
    char certificate_profile_note[DUOX_CERT_TEXT_LEN];
    mfdes_certificate_profile_value_t certificate_profile_data[MFDES_VERIFYCERT_CERTIFICATE_PROFILE_MAX_DATA];
    size_t certificate_profile_data_count;
} mfdes_verified_cert_t;

typedef enum {
    MFDES_VERIFYCERT_CERTIFICATE_PROFILE_DATA_SUBJECT_DN = 0,
    MFDES_VERIFYCERT_CERTIFICATE_PROFILE_DATA_ISSUER_DN,
} mfdes_certificate_profile_data_source_t;

typedef struct {
    const char *label;
    mfdes_certificate_profile_data_source_t source;
    const char *dn_component;
} mfdes_certificate_profile_data_t;

typedef struct {
    const char *names[MFDES_VERIFYCERT_PROFILE_MAX_NAMES];
    mfd_app_select cert_select;
    bool key_select_present;
    mfd_app_select key_select;
    uint8_t fid;
    uint8_t keyidx;
    mfdes_validate_method_t validate_methods[MFDES_VERIFYCERT_PROFILE_MAX_METHODS];
    const mfdes_certificate_profile_data_t *certificate_profile_data;
} mfdes_verifycert_profile_t;

#define status(x) ( ((uint16_t)(0x91 << 8)) + (uint16_t)x )
/*
static uint8_t desdefaultkeys[3][8] = {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, //Official
    {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47},
    {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
};

static uint8_t aesdefaultkeys[5][16] = {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, //Official, TRF7970A
    {0x79, 0x70, 0x25, 0x53, 0x79, 0x70, 0x25, 0x53, 0x79, 0x70, 0x25, 0x53, 0x79, 0x70, 0x25, 0x53}, // TRF7970A
    {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, // TRF7970A
    {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
    {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f}
};

static uint8_t k3kdefaultkeys[1][24] = {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
*/
typedef struct mfdes_authinput {
    uint8_t mode;
    uint8_t algo;
    uint8_t keyno;
    uint8_t keylen;
    uint8_t key[24];
    uint8_t kdfAlgo;
    uint8_t kdfInputLen;
    uint8_t kdfInput[31];
} PACKED mfdes_authinput_t;

typedef struct mfdes_auth_res {
    uint8_t sessionkeylen;
    uint8_t sessionkey[24];
} PACKED mfdes_auth_res_t;

typedef struct mfdes_data {
    uint8_t fileno;  //01
    uint8_t offset[3];
    uint8_t length[3];
    uint8_t *data;
} PACKED mfdes_data_t;

typedef struct mfdes_value {
    uint8_t fileno;  //01
    uint8_t value[16];
} PACKED mfdes_value_t;

typedef struct mfdes_file {
    uint8_t fileno;  //01
    uint8_t fid[2];  //03E1
    uint8_t comset;  //00
    uint8_t access_rights[2]; ///EEEE
    uint8_t filesize[3]; //0F0000
} PACKED mfdes_file_t;

typedef struct mfdes_linear {
    uint8_t fileno;  //01
    uint8_t fid[2];  //03E1
    uint8_t comset;  //00
    uint8_t access_rights[2]; ///EEEE
    uint8_t recordsize[3];
    uint8_t maxnumrecords[3];
} PACKED mfdes_linear_t;

typedef struct mfdes_value_file {
    uint8_t fileno;  //01
    uint8_t comset;  //00
    uint8_t access_rights[2]; ///EEEE
    uint8_t lowerlimit[4];
    uint8_t upperlimit[4];
    uint8_t value[4];
    uint8_t limitedcreditenabled;
} PACKED mfdes_value_file_t;

typedef enum {
    MFDES_DATA_FILE = 0,
    MFDES_RECORD_FILE,
    MFDES_VALUE_FILE
} MFDES_FILE_TYPE_T;

typedef enum {
    DESFIRE_UNKNOWN_PROD = 0,
    DESFIRE_PHYSICAL,
    DESFIRE_LIGHT_PHYSICAL,
    DESFIRE_MICROCONTROLLER,
    DESFIRE_JAVACARD,
    DESFIRE_HCE,
} nxp_producttype_t;

typedef struct dfname {
    uint8_t aid[3];
    uint8_t fid[2];
    uint8_t name[16];
} PACKED dfname_t;

typedef struct aidhdr {
    uint8_t aid[3];
    uint8_t keysetting1;
    uint8_t keysetting2;
    uint8_t fid[2];
    uint8_t name[16];
} PACKED aidhdr_t;

typedef enum {
    MFDES_BRUTEAID_PRESET_FULL = 0,
    MFDES_BRUTEAID_PRESET_ASCII = 1,
    MFDES_BRUTEAID_PRESET_NUMBERS = 2,
    MFDES_BRUTEAID_PRESET_LETTERS = 3,
    MFDES_BRUTEAID_PRESET_DICTIONARY = 4,
    MFDES_BRUTEAID_PRESET_MAD = 5,
} mfdes_bruteaid_preset_t;

static const CLIParserOption mfdesBruteAIDPresetOpts[] = {
    {MFDES_BRUTEAID_PRESET_FULL, "full"},
    {MFDES_BRUTEAID_PRESET_ASCII, "ascii"},
    {MFDES_BRUTEAID_PRESET_NUMBERS, "numbers"},
    {MFDES_BRUTEAID_PRESET_LETTERS, "letters"},
    {MFDES_BRUTEAID_PRESET_DICTIONARY, "dictionary"},
    {MFDES_BRUTEAID_PRESET_MAD, "mad"},
    {0, NULL},
};

static int CmdHelp(const char *Cmd);

static int CLIGetUint32Hex(CLIParserContext *ctx, uint8_t paramnum, uint32_t defaultValue, uint32_t *value, bool *valuePresent, uint8_t nlen, const char *lengthErrorStr) {
    *value = defaultValue;
    if (valuePresent != NULL)
        *valuePresent = false;

    int res = arg_get_u32_hexstr_def_nlen(ctx, paramnum, defaultValue, value, nlen, true);

    if (valuePresent != NULL)
        *valuePresent = (res == 1);

    if (res == 2) {
        PrintAndLogEx(ERR, "%s", lengthErrorStr);
        return PM3_EINVARG;
    }
    if (res == 0) {
        return PM3_EINVARG;
    }

    return PM3_SUCCESS;
}

nxp_cardtype_t getCardType(uint8_t type, uint8_t major, uint8_t minor) {

    // DESFire MF3ICD40
    if (type == 0x01 && major == 0x00 && minor == 0x02)
        return DESFIRE_MF3ICD40;

    // DESFire EV1
    if (type == 0x01 && major == 0x01 && minor == 0x00)
        return DESFIRE_EV1;

    // DESFire EV2
    if (type == 0x01 && major == 0x12 && minor == 0x00)
        return DESFIRE_EV2;

    if (type == 0x01 && major == 0x22 && minor == 0x00)
        return DESFIRE_EV2_XL;

    // DESFire EV3
    if (type == 0x01 && major == 0x33 && minor == 0x00)
        return DESFIRE_EV3;

    if (type == 0x81 && major == 0x43 && minor == 0x01)
        return DESFIRE_EV3;

    // Duox
    if (type == 0x01 && major == 0xA0 && minor == 0x00)
        return DUOX;

    // DESFire Light
    if (type == 0x08 && major == 0x30 && minor == 0x00)
        return DESFIRE_LIGHT;

    // combo card DESFire / EMV
    if (type == 0x81 && major == 0x42 && minor == 0x00)
        return DESFIRE_EV2;

    // Apple Wallet DESFire Applet
    // - v62.1 encountered on iPhone
    // - v62.0 encountered on Apple Watch
    if (type == 0x91 && major == 0x62 && (minor == 0x01 || minor == 0x00))
        return DESFIRE_EV2;

    // Plus EV1
    if (type == 0x02 && major == 0x11 && minor == 0x00)
        return PLUS_EV1;

    // Plus Ev2
    if (type == 0x02 && major == 0x22 && minor == 0x00)
        return PLUS_EV2;

    // NTAG 413 DNA
    if (major == 0x10 && minor == 0x00)
        return NTAG413DNA;

    // NTAG 424
    if (type == 0x04 && major == 0x30 && minor == 0x00)
        return NTAG424;

    return NXP_UNKNOWN;
}

// ref:  https://www.nxp.com/docs/en/application-note/AN12343.pdf  p7
static nxp_producttype_t getProductType(const uint8_t *versionhw) {

    uint8_t product = versionhw[1];

    if (product == 0x01)
        return DESFIRE_PHYSICAL;
    if (product == 0x08)
        return DESFIRE_LIGHT_PHYSICAL;
    if (product == 0x81 || product == 0x83)
        return DESFIRE_MICROCONTROLLER;
    if (product == 0x91)
        return DESFIRE_JAVACARD;
    if (product == 0xA1)
        return DESFIRE_HCE;
    return DESFIRE_UNKNOWN_PROD;
}

static const char *getProductTypeStr(const uint8_t *versionhw) {

    uint8_t product = versionhw[1];

    if (product == 0x01) {
        return "MIFARE DESFire native IC ( physical card )";
    }

    if (product == 0x08) {
        return "MIFARE DESFire Light native IC ( physical card )";
    }

    if (product == 0x81 || product == 0x83) {
        return "MIFARE DESFire implementation on microcontroller ( physical card )";
    }

    if (product == 0x91) {
        return "MIFARE DESFire applet on Java card / secure element";
    }

    if (product == 0xA1) {
        return "MIFARE DESFire HCE ( MIFARE 2GO )";
    }

    return "UNKNOWN PROD";
}

int mfdes_get_info(mfdes_info_res_t *info) {

    PacketResponseNG resp;
    SendCommandNG(CMD_HF_DESFIRE_INFO, NULL, 0);
    if (WaitForResponseTimeout(CMD_HF_DESFIRE_INFO, &resp, 1500) == false) {
        PrintAndLogEx(WARNING, "command execution time out");
        DropField();
        return PM3_ETIMEOUT;
    }

    memcpy(info, resp.data.asBytes, sizeof(mfdes_info_res_t));

    if (resp.status != PM3_SUCCESS) {

        switch (info->isOK) {
            case 1:
                PrintAndLogEx(WARNING, "Can't select card");
                break;
            case 2:
                PrintAndLogEx(WARNING, "Card is most likely not DESFire. Wrong size UID");
                break;
            case 3:
            default:
                PrintAndLogEx(WARNING, _RED_("Command unsuccessful"));
                break;
        }
        return PM3_ESOFT;
    }

    return PM3_SUCCESS;
}

// --- GET SIGNATURE
int desfire_print_signature(uint8_t *uid, uint8_t uidlen, uint8_t *signature, size_t signature_len) {

    if (uid == NULL) {
        PrintAndLogEx(DEBUG, "UID is NULL");
        return PM3_EINVARG;
    }

    if (signature == NULL) {
        PrintAndLogEx(DEBUG, "SIGNATURE is NULL");
        return PM3_EINVARG;
    }

    int index = originality_check_verify(uid, uidlen, signature, signature_len, PK_MFDES);
    return originality_check_print(signature, signature_len, index);
}

static void swap24(uint8_t *data) {
    if (data == NULL) {
        return;
    }
    uint8_t tmp = data[0];
    data[0] = data[2];
    data[2] = tmp;
}

// default parameters
static uint8_t defaultKeyNum = 0;
static DesfireCryptoAlgorithm defaultAlgoId = T_3DES;  // Real DESFire cards seem to use 2TDEA by default
static uint8_t defaultKey[DESFIRE_MAX_KEY_SIZE] = {0};
static int defaultKdfAlgo = MFDES_KDF_ALGO_NONE;
static int defaultKdfInputLen = 0;
static uint8_t defaultKdfInput[50] = {0};
static DesfireSecureChannel defaultSecureChannel = DACEV1;
static DesfireCommandSet defaultCommSet = DCCNativeISO;
static DesfireCommunicationMode defaultCommMode = DCMPlain;
static uint32_t transactionCounter = 0;

static int CmdDesGetSessionParameters(CLIParserContext *ctx, DesfireContext_t *dctx,
                                      uint8_t keynoid, uint8_t algoid, uint8_t keyid,
                                      uint8_t kdfid, uint8_t kdfiid,
                                      uint8_t cmodeid, uint8_t ccsetid, uint8_t schannid,
                                      uint8_t appid,
                                      uint8_t appisoid,
                                      uint8_t dfnameid,
                                      int *securechannel,
                                      DesfireCommunicationMode defcommmode,
                                      uint32_t *id,
                                      DesfireISOSelectWay *selectway) {

    uint8_t keynum = defaultKeyNum;
    int algores = defaultAlgoId;
    uint8_t key[DESFIRE_MAX_KEY_SIZE] = {0};
    memcpy(key, defaultKey, DESFIRE_MAX_KEY_SIZE);

    int kdfAlgo = defaultKdfAlgo;

    int kdfInputLen = defaultKdfInputLen;
    uint8_t kdfInput[50] = {0};
    memcpy(kdfInput, defaultKdfInput, defaultKdfInputLen);

    int commmode = defaultCommMode;
    if (defcommmode != DCMNone) {
        commmode = defcommmode;
    }

    int commset = defaultCommSet;
    int secchann = defaultSecureChannel;

    if (keynoid) {
        keynum = arg_get_int_def(ctx, keynoid, keynum);
    }

    if (algoid) {
        if (CLIGetOptionList(arg_get_str(ctx, algoid), DesfireAlgoOpts, &algores)) {
            return PM3_ESOFT;
        }
    }

    if (keyid) {
        int keylen = 0;
        uint8_t keydata[200] = {0};
        if (CLIParamHexToBuf(arg_get_str(ctx, keyid), keydata, sizeof(keydata), &keylen)) {
            return PM3_ESOFT;
        }

        if (keylen && keylen != desfire_get_key_length(algores)) {
            PrintAndLogEx(ERR, "%s key must have %d bytes length instead of %d.", CLIGetOptionListStr(DesfireAlgoOpts, algores), desfire_get_key_length(algores), keylen);
            return PM3_EINVARG;
        }

        if (keylen) {
            memcpy(key, keydata, keylen);
        }
    }

    if (kdfid) {
        if (CLIGetOptionList(arg_get_str(ctx, kdfid), DesfireKDFAlgoOpts, &kdfAlgo)) {
            return PM3_ESOFT;
        }
    }

    if (kdfiid) {
        int datalen = kdfInputLen;
        uint8_t data[200] = {0};
        if (CLIParamHexToBuf(arg_get_str(ctx, kdfiid), data, sizeof(data), &datalen)) {
            return PM3_ESOFT;
        }

        if (datalen) {
            kdfInputLen = datalen;
            memcpy(kdfInput, data, datalen);
        }
    }

    if (cmodeid) {
        if (CLIGetOptionList(arg_get_str(ctx, cmodeid), DesfireCommunicationModeOpts, &commmode))
            return PM3_ESOFT;
    }

    if (ccsetid) {
        if (CLIGetOptionList(arg_get_str(ctx, ccsetid), DesfireCommandSetOpts, &commset))
            return PM3_ESOFT;
    }

    if (schannid) {
        if (CLIGetOptionList(arg_get_str(ctx, schannid), DesfireSecureChannelOpts, &secchann))
            return PM3_ESOFT;
    }

    // Handle dfname parameter
    if (dfnameid && id) {
        uint8_t dfname_data[16] = {0};
        int dfname_len = 0;
        if (CLIParamHexToBuf(arg_get_str(ctx, dfnameid), dfname_data, sizeof(dfname_data), &dfname_len) == 0 && dfname_len > 0) {

            if (dfname_len <= 16) {

                DesfireSetDFName(dctx, dfname_data, dfname_len);
                if (selectway) {
                    *selectway = ISWDFName;
                }

            } else {
                PrintAndLogEx(ERR, "DF name length must be between 1-16 bytes, got %d", dfname_len);
                return PM3_EINVARG;
            }
        }
    }

    if (appid && id) {
        *id = 0x000000;
        if (CLIGetUint32Hex(ctx, appid, 0x000000, id, NULL, 3, "AID must have 3 bytes length")) {
            return PM3_EINVARG;
        }

        if (selectway) {
            *selectway = ISW6bAID;
        }
    }

    if (appisoid && id) {
        uint32_t xisoid = 0x0000;
        bool isoidpresent = false;
        if (CLIGetUint32Hex(ctx, appisoid, 0x0000, &xisoid, &isoidpresent, 2, "Application ISO ID (for EF) must have 2 bytes length")) {
            return PM3_EINVARG;
        }

        if (isoidpresent) {
            *id = xisoid & 0xffff;
            if (selectway) {
                *selectway = ISWIsoID;
            }
        }
    }

    DesfireSetKey(dctx, keynum, algores, key);
    DesfireSetKdf(dctx, kdfAlgo, kdfInput, kdfInputLen);
    DesfireSetCommandSet(dctx, commset);
    DesfireSetCommMode(dctx, commmode);
    if (securechannel) {
        *securechannel = secchann;
    }

    return PM3_SUCCESS;
}

static int DesfirePCRun(DesfireContext_t *dctx, const uint8_t proximity_key[MFDES_PC_KEY_LEN], uint8_t rounds, bool activate_field, bool verbose) {
    if (dctx == NULL || proximity_key == NULL || rounds < 1 || rounds > MFDES_PC_MAX_ROUNDS) {
        return PM3_EINVARG;
    }

    int res = PM3_SUCCESS;
    uint8_t random_challenge[MFDES_PC_CHALLENGE_LEN] = {0};
    res = pcrypto_rng_fill_oneshot(random_challenge, sizeof(random_challenge), "hf_mfdes_pc");
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to generate random challenge");
        return res;
    }

    uint8_t prepare_resp[APDU_RES_LEN] = {0};
    size_t prepare_resp_len = 0;
    uint8_t respcode = 0xFF;
    res = DesfireExchangeEx(activate_field, dctx, MFDES_PREPARE_PC, NULL, 0, &respcode, prepare_resp, &prepare_resp_len, true, 0);
    if (res != PM3_SUCCESS || respcode != MFDES_S_OPERATION_OK) {
        // DesfireExchangeEx reports the transport result; the card's own status
        // comes back in respcode and an error there still reads as success. It
        // also ends the authentication, so drop our side of the session.
        if (res == PM3_SUCCESS) {
            res = PM3_EAPDU_FAIL;
        }
        DesfireClearSession(dctx);
        uint16_t sw = status(respcode);
        PrintAndLogEx(ERR, "Prepare proximity check command failed. Result: %d %s", res, DesfireGetErrorString(res, &sw));
        goto out;
    }

    uint8_t options[3] = {0};
    size_t options_len = MIN((size_t)3, prepare_resp_len);
    if (options_len > 0) {
        memcpy(options, prepare_resp, options_len);
    }

    bool prepare_extension_present = (prepare_resp_len > 3);
    uint8_t prepare_extension = prepare_extension_present ? prepare_resp[3] : 0x00;

    if (verbose) {
        PrintAndLogEx(INFO, "Prepare response [%zu] : %s", prepare_resp_len, sprint_hex(prepare_resp, prepare_resp_len));
        PrintAndLogEx(INFO, "Prepare options[%zu]   : %s", options_len, sprint_hex(options, options_len));
        if (prepare_extension_present) {
            PrintAndLogEx(INFO, "Prepare extension      : %02X", prepare_extension);
        }
        PrintAndLogEx(INFO, "Random challenge       : %s", sprint_hex(random_challenge, sizeof(random_challenge)));
    }

    size_t split_size = MFDES_PC_CHALLENGE_LEN / rounds;
    if (split_size == 0) {
        split_size = 1;
    }

    uint8_t challenge_response[MFDES_PC_CHALLENGE_LEN * 2] = {0};
    size_t challenge_response_len = 0;
    size_t challenge_offset = 0;

    for (uint8_t round = 0; round < rounds; round++) {
        size_t remaining = MFDES_PC_CHALLENGE_LEN - challenge_offset;
        size_t challenge_part_len = ((round + 1) == rounds) ? remaining : MIN(split_size, remaining);
        if (challenge_part_len == 0) {
            PrintAndLogEx(ERR, "Invalid challenge split state at round %u", (unsigned int)round + 1);
            res = PM3_ESOFT;
            goto out;
        }

        uint8_t round_payload[1 + MFDES_PC_CHALLENGE_LEN] = {0};
        round_payload[0] = (uint8_t)challenge_part_len;
        memcpy(&round_payload[1], &random_challenge[challenge_offset], challenge_part_len);

        uint8_t round_resp[APDU_RES_LEN] = {0};
        size_t round_resp_len = 0;
        respcode = 0xFF;

        res = DesfireExchange(dctx, MFDES_PROXIMITY_CHECK, round_payload, challenge_part_len + 1, &respcode, round_resp, &round_resp_len);
        if (res != PM3_SUCCESS || respcode != MFDES_S_OPERATION_OK) {
            if (res == PM3_SUCCESS) {
                res = PM3_EAPDU_FAIL;
            }
            DesfireClearSession(dctx);
            uint16_t sw = status(respcode);
            PrintAndLogEx(ERR, "Proximity check round %u command failed. Result: %d %s", (unsigned int)round + 1, res, DesfireGetErrorString(res, &sw));
            goto out;
        }

        size_t response_slice_len = MIN(round_resp_len, challenge_part_len);
        memcpy(&challenge_response[challenge_response_len], round_resp, response_slice_len);
        challenge_response_len += response_slice_len;
        memcpy(&challenge_response[challenge_response_len], &random_challenge[challenge_offset], challenge_part_len);
        challenge_response_len += challenge_part_len;

        if (verbose) {
            PrintAndLogEx(INFO, "Round %u challenge[%zu]: %s", (unsigned int)round + 1, challenge_part_len, sprint_hex(&random_challenge[challenge_offset], challenge_part_len));
            PrintAndLogEx(INFO, "Round %u response [%zu]: %s", (unsigned int)round + 1, round_resp_len, sprint_hex(round_resp, round_resp_len));
        }

        challenge_offset += challenge_part_len;
    }

    bool include_prepare_extension = prepare_extension_present;

    uint8_t verify_cmd_input[1 + 3 + 1 + (MFDES_PC_CHALLENGE_LEN * 2)] = {0};
    size_t verify_cmd_input_len = 0;
    verify_cmd_input[verify_cmd_input_len++] = MFDES_VERIFY_PC;
    if (options_len > 0) {
        memcpy(&verify_cmd_input[verify_cmd_input_len], options, options_len);
        verify_cmd_input_len += options_len;
    }
    if (include_prepare_extension) {
        verify_cmd_input[verify_cmd_input_len++] = prepare_extension;
    }
    memcpy(&verify_cmd_input[verify_cmd_input_len], challenge_response, challenge_response_len);
    verify_cmd_input_len += challenge_response_len;

    uint8_t verify_cmd_mac[MFDES_PC_MAC_LEN] = {0};
    res = aes_cmac8(NULL, (uint8_t *)proximity_key, verify_cmd_input, verify_cmd_mac, (int)verify_cmd_input_len);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to calculate Verify_PC command MAC");
        res = PM3_ESOFT;
        goto out;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Verify command input[%zu]: %s", verify_cmd_input_len, sprint_hex(verify_cmd_input, verify_cmd_input_len));
        PrintAndLogEx(INFO, "Verify command MAC       : %s", sprint_hex(verify_cmd_mac, sizeof(verify_cmd_mac)));
    }

    uint8_t verify_resp[APDU_RES_LEN] = {0};
    size_t verify_resp_len = 0;
    respcode = 0xFF;
    res = DesfireExchange(dctx, MFDES_VERIFY_PC, verify_cmd_mac, sizeof(verify_cmd_mac), &respcode, verify_resp, &verify_resp_len);
    if (res != PM3_SUCCESS || respcode != MFDES_S_OPERATION_OK) {
        if (res == PM3_SUCCESS) {
            res = PM3_EAPDU_FAIL;
        }
        DesfireClearSession(dctx);
        uint16_t sw = status(respcode);
        PrintAndLogEx(ERR, "Verify proximity check command failed. Result: %d %s", res, DesfireGetErrorString(res, &sw));
        goto out;
    }

    if (verify_resp_len < MFDES_PC_MAC_LEN) {
        PrintAndLogEx(WARNING, "Verify response MAC is not present");
    } else {
        uint8_t verify_resp_input[1 + 3 + 1 + (MFDES_PC_CHALLENGE_LEN * 2)] = {0};
        size_t verify_resp_input_len = 0;
        verify_resp_input[verify_resp_input_len++] = MFDES_S_SIGNATURE;
        if (options_len > 0) {
            memcpy(&verify_resp_input[verify_resp_input_len], options, options_len);
            verify_resp_input_len += options_len;
        }
        if (prepare_extension_present) {
            verify_resp_input[verify_resp_input_len++] = prepare_extension;
        }
        memcpy(&verify_resp_input[verify_resp_input_len], challenge_response, challenge_response_len);
        verify_resp_input_len += challenge_response_len;

        uint8_t expected_resp_mac[MFDES_PC_MAC_LEN] = {0};
        res = aes_cmac8(NULL, (uint8_t *)proximity_key, verify_resp_input, expected_resp_mac, (int)verify_resp_input_len);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to calculate expected verify response MAC");
            res = PM3_ESOFT;
            goto out;
        }

        if (memcmp(verify_resp, expected_resp_mac, MFDES_PC_MAC_LEN) != 0) {
            PrintAndLogEx(WARNING, "Verify response MAC mismatch");
            if (verbose) {
                PrintAndLogEx(INFO, "Expected: %s", sprint_hex(expected_resp_mac, MFDES_PC_MAC_LEN));
                PrintAndLogEx(INFO, "Received: %s", sprint_hex(verify_resp, MFDES_PC_MAC_LEN));
            }
        } else if (verbose) {
            PrintAndLogEx(INFO, "Verify response MAC      : %s", sprint_hex(verify_resp, MFDES_PC_MAC_LEN));
        }
    }

    PrintAndLogEx(SUCCESS, "DESFire proximity check " _GREEN_("passed") ", rounds: %u", rounds);
    res = PM3_SUCCESS;

out:
    return res;
}

static int CmdHF14ADesDefault(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes default",
                  "Set default parameters for access to MIFARE DESfire card.",
                  "hf mfdes default -n 0 -t des -k 0000000000000000 --kdf none -> save to the default parameters");

    void *argtable[] = {
        arg_param_begin,
        arg_int0("n",  "keyno",  "<dec>", "Key number"),
        arg_str0("t",  "algo",   "<DES|2TDEA|3TDEA|AES>", "Crypt algo"),
        arg_str0("k",  "key",    "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",    "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",   "<hex>", "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",  "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",  "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann", "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, &securechann, DCMNone, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    CLIParserFree(ctx);

    // clear out select DF Name length and array when resetting to default the desfire context
    dctx.selectedDFNameLen = 0;
    memset(dctx.selectedDFName, 0, sizeof(dctx.selectedDFName));

    defaultKeyNum = dctx.keyNum;
    defaultAlgoId = dctx.keyType;
    memcpy(defaultKey, dctx.key, DESFIRE_MAX_KEY_SIZE);
    defaultKdfAlgo = dctx.kdfAlgo;
    defaultKdfInputLen = dctx.kdfInputLen;
    memcpy(defaultKdfInput, dctx.kdfInput, sizeof(dctx.kdfInput));
    defaultSecureChannel = securechann;
    defaultCommSet = dctx.cmdSet;
    defaultCommMode = dctx.commMode;

    PrintAndLogEx(INFO, "-----------" _CYAN_("Default parameters") "---------------------------------");

    PrintAndLogEx(INFO, "Key num........ %d", defaultKeyNum);
    PrintAndLogEx(INFO, "Algo........... %s", CLIGetOptionListStr(DesfireAlgoOpts, defaultAlgoId));
    PrintAndLogEx(INFO, "Key............ %s", sprint_hex_inrow(defaultKey, desfire_get_key_length(defaultAlgoId)));
    PrintAndLogEx(INFO, "KDF algo....... %s", CLIGetOptionListStr(DesfireKDFAlgoOpts, defaultKdfAlgo));
    PrintAndLogEx(INFO, "KDF input...... [%d] %s", defaultKdfInputLen, sprint_hex_inrow(defaultKdfInput, defaultKdfInputLen));
    PrintAndLogEx(INFO, "Sec chann...... %s", CLIGetOptionListStr(DesfireSecureChannelOpts, defaultSecureChannel));
    PrintAndLogEx(INFO, "Command set.... %s", CLIGetOptionListStr(DesfireCommandSetOpts, defaultCommSet));
    PrintAndLogEx(INFO, "Command mode... %s", CLIGetOptionListStr(DesfireCommunicationModeOpts, defaultCommMode));

    return PM3_SUCCESS;
}

// DESFire EV3 software 3.0, not from a public spec
static const char *getFactoryStr(const mfdes_info_res_t *info, nxp_cardtype_t cardtype) {
    if (cardtype != DESFIRE_EV3 || info->versionHW[1] != 0x01 || info->versionSW[3] != 0x03 || info->versionSW[4] != 0x00) {
        return "";
    }

    uint8_t fabkey = ((info->details[11] & 0x0F) << 1) | (info->details[12] >> 7);
    switch (fabkey) {
        case 0x00:
            return ", GlobalFoundries Fab 7, Singapore";
        case 0x01:
            return ", GlobalFoundries Fab 1, Dresden";
        default:
            return "";
    }
}

static bool DesfirePrintVersionInfo(const mfdes_info_res_t *info, nxp_cardtype_t *cardtype) {
    if (info == NULL) {
        return false;
    }

    nxp_cardtype_t local_cardtype = getCardType(info->versionHW[1], info->versionHW[3], info->versionHW[4]);
    if (cardtype != NULL) {
        *cardtype = local_cardtype;
    }

    if (local_cardtype == PLUS_EV1) {
        PrintAndLogEx(INFO, "Card seems to be MIFARE Plus EV1.  Try " _YELLOW_("`hf mfp info`"));
        return false;
    }

    if (local_cardtype == PLUS_EV2) {
        PrintAndLogEx(INFO, "Card seems to be MIFARE Plus EV2.  Try " _YELLOW_("`hf mfp info`"));
        return false;
    }

    if (local_cardtype == NTAG424) {
        PrintAndLogEx(INFO, "Card seems to be NTAG 424.  Try " _YELLOW_("`hf ntag424 info`"));
        return false;
    }

    nxp_producttype_t prodtype = getProductType(info->versionHW);
    if (local_cardtype == NXP_UNKNOWN && prodtype == DESFIRE_UNKNOWN_PROD) {
        PrintAndLogEx(INFO, "HW Version.. %s", sprint_hex_inrow(info->versionHW, sizeof(info->versionHW)));
        PrintAndLogEx(INFO, "SW Version.. %s", sprint_hex_inrow(info->versionSW, sizeof(info->versionSW)));
        return false;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "---------------------------------- " _CYAN_("Tag Information") " ----------------------------------");
    PrintAndLogEx(SUCCESS, "              UID: " _GREEN_("%s"), sprint_hex(info->uid, info->uidlen));
    PrintAndLogEx(SUCCESS, "     Batch number: " _GREEN_("%s"), mifare_prime_get_batch_str(info->details + 7));
    PrintAndLogEx(SUCCESS, "  Production date: week " _GREEN_("%02x") " / " _GREEN_("20%02x") "%s", info->details[12] & 0x7F, info->details[13], getFactoryStr(info, local_cardtype)); // bit 7 is FabKey

    if (prodtype != DESFIRE_UNKNOWN_PROD) {
        PrintAndLogEx(SUCCESS, "     Product type: %s", getProductTypeStr(info->versionHW));
    }
    if (local_cardtype == NXP_UNKNOWN) {
        PrintAndLogEx(WARNING, "Version tuple not fully identified. Report to Iceman!");
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Hardware Information"));
    PrintAndLogEx(INFO, "   raw: %s", sprint_hex_inrow(info->versionHW, sizeof(info->versionHW)));

    PrintAndLogEx(INFO, "     Vendor Id: " _YELLOW_("%s"), getTagInfo(info->versionHW[0]));
    PrintAndLogEx(INFO, "          Type: " _YELLOW_("%s"), mifare_prime_get_type_str(info->versionHW[1]));
    PrintAndLogEx(INFO, "       Subtype: " _YELLOW_("0x%02X"), info->versionHW[2]);
    PrintAndLogEx(INFO, "       Version: %s", mifare_prime_get_version_str(info->versionHW[1], info->versionHW[3], info->versionHW[4]));
    PrintAndLogEx(INFO, "  Storage size: %s", mifare_prime_get_card_size_str(info->versionHW[5]));
    PrintAndLogEx(INFO, "      Protocol: %s", mifare_prime_get_protocol_str(info->versionHW[6], true));
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Software Information"));
    PrintAndLogEx(INFO, "   raw: %s", sprint_hex_inrow(info->versionSW, sizeof(info->versionSW)));
    PrintAndLogEx(INFO, "     Vendor Id: " _YELLOW_("%s"), getTagInfo(info->versionSW[0]));
    PrintAndLogEx(INFO, "          Type: " _YELLOW_("%s"), mifare_prime_get_type_str(info->versionSW[1]));
    PrintAndLogEx(INFO, "       Subtype: " _YELLOW_("0x%02X"), info->versionSW[2]);
    PrintAndLogEx(INFO, "       Version: " _YELLOW_("%d.%d"),  info->versionSW[3], info->versionSW[4]);
    PrintAndLogEx(INFO, "  Storage size: %s", mifare_prime_get_card_size_str(info->versionSW[5]));
    PrintAndLogEx(INFO, "      Protocol: %s", mifare_prime_get_protocol_str(info->versionSW[6], false));
    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--------------------------------- " _CYAN_("Card capabilities") " ---------------------------------");
    uint8_t major = info->versionSW[3];
    uint8_t minor = info->versionSW[4];

    switch (major << 8 | minor) {
        case 0x0002:
            PrintAndLogEx(INFO, "\t0.2 - DESFire Light, Originality check, ");
            break;
        case 0x0004:
            PrintAndLogEx(INFO, "\t0.4 - DESFire MF3ICD40, No support for APDU ( only native commands )");
            break;
        case 0x0005:
            PrintAndLogEx(INFO, "\t0.5 - DESFire MF3ICD40, Support for wrapping commands inside ISO 7816 style APDUs");
            break;
        case 0x0006:
            PrintAndLogEx(INFO, "\t0.6 - DESFire MF3ICD40, Add ISO/IEC 7816 command set compatibility");
            break;
        case 0x0100:
            PrintAndLogEx(INFO, "\t1.0 - DESFire Ev1 MF3ICDQ1/MF3ICDHQ1, EAL4+");
            break;
        case 0x0103:
            PrintAndLogEx(INFO, "\t1.3 - DESFire Ev1 MF3ICD21/41/81, Support extended APDU commands, EAL4+");
            break;
        case 0x0104:
            PrintAndLogEx(INFO, "\t1.4 - DESFire Ev1 MF3ICD21/41/81, EAL4+");
            break;
        case 0x0200:
            PrintAndLogEx(INFO, "\t2.0 - DESFire Ev2, Originality check, proximity check, EAL5");
            break;
        case 0x0201:
            PrintAndLogEx(INFO, "\t2.1 - DESFire Ev2, Originality check, proximity check, EAL5");
            break;
        case 0x0202:
            PrintAndLogEx(INFO, "\t2.2 - DESFire Ev2 XL, Originality check, proximity check, EAL5");
            break;
        case 0x0300:
            PrintAndLogEx(INFO, "\t3.0 - DESFire Ev3, Originality check, proximity check, badass EAL6");
            break;
        case 0x03FE:
            PrintAndLogEx(INFO, "\t3.254 - DESFire Ev3 sample, Originality check");
            break;
        case 0xA000:
            PrintAndLogEx(INFO, "\tx.x - DUOX, Originality check, proximity check, EAL6++");
            break;
        default:
            PrintAndLogEx(WARNING, "\t%u.%u - software version not in our list. Report to Iceman!", major, minor);
            break;
    }

    return true;
}

static void DesfireDumpFillFileSettings(const FileSettings_t *fs, desfire_dump_file_t *f, bool settings_ok);
static int DesfireDumpReadFile(DesfireContext_t *dctx, const FileSettings_t *fs, desfire_dump_file_t *f,
                               uint32_t maxdatafilelength, bool verbose);

// Names a transit card from the AID list, decodes the free files with card number and balance
static void DesfireInfoTransit(DesfireContext_t *dctx, const uint8_t *aidbuf, size_t aidbuflen, const iso14a_card_select_t *card) {

    transit_mfdes_info_t info = { .aids_known = true, .card = card };
    for (size_t i = 0; i + 3 <= aidbuflen && info.aidcount < DESFIRE_MAX_APP_COUNT; i += 3) {
        info.aids[info.aidcount++] = DesfireAIDByteToUint(&aidbuf[i]);
    }

    transit_idents_t ids;
    if (transit_mfdes_identify(&info, &ids) == 0) {
        return;
    }

    PrintAndLogEx(NORMAL, "");
    transit_print_idents(&ids);

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return;
    }
    if (card != NULL) {
        dump->card_info = *card;
    }
    dump->appcount = info.aidcount;
    for (uint8_t i = 0; i < info.aidcount; i++) {
        dump->app[i].aid = info.aids[i];
    }

    transit_mfdes_file_t files[8];
    size_t n = transit_mfdes_summary_files(&info, files, ARRAYLEN(files));
    bool selected = false;
    uint32_t selected_aid = 0;

    for (size_t i = 0; i < n; i++) {

        desfire_dump_app_t *app = NULL;
        for (uint8_t a = 0; a < dump->appcount; a++) {
            if (dump->app[a].aid == files[i].aid) {
                app = &dump->app[a];
            }
        }
        if (app == NULL || app->filecount >= DESFIRE_MAX_FILE_COUNT) {
            continue;
        }

        // a refused read ends the session, select again before the next file
        if (selected == false || selected_aid != files[i].aid) {
            DesfireSetCommMode(dctx, DCMPlain);
            DesfireSetCommandSet(dctx, DCCNative);
            selected = (DesfireSelectAIDHex(dctx, files[i].aid, false, 0) == PM3_SUCCESS);
            selected_aid = files[i].aid;
            if (selected == false) {
                continue;
            }
        }

        FileSettings_t fs = {0};
        if (DesfireFileSettingsStruct(dctx, files[i].fid, &fs) != PM3_SUCCESS) {
            selected = false;
            continue;
        }

        desfire_dump_file_t *f = &app->files[app->filecount++];
        f->num = files[i].fid;
        DesfireDumpFillFileSettings(&fs, f, true);
        if (DesfireDumpReadFile(dctx, &fs, f, 0, false) == PM3_ESOFT) {
            selected = false;
        }
    }

    (void)transit_mfdes_parse(dump);
    desfire_dump_free(dump);
    free(dump);

    transit_print_ident_hints(&ids, "hf mfdes info");
}

static int CmdHF14ADesInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes info",
                  "Get info from MIFARE DESfire tags",
                  "hf mfdes info");

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    SetAPDULogging(false);
    DropField();

    mfdes_info_res_t info;
    int res = mfdes_get_info(&info);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    nxp_cardtype_t cardtype = NXP_UNKNOWN;
    if (DesfirePrintVersionInfo(&info, &cardtype) == false) {
        DropField();
        return PM3_SUCCESS;
    }


    DesfireContext_t dctx = {0};
    dctx.commMode = DCMPlain;
    dctx.cmdSet = DCCNative;

    res = DesfireAnticollision(false);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (cardtype == DESFIRE_EV2 ||  cardtype == DESFIRE_EV2_XL ||
            cardtype == DESFIRE_LIGHT ||
            cardtype == DESFIRE_EV3 ||
            cardtype == NTAG413DNA ||
            cardtype == DUOX) {
        // Signature originality check
        uint8_t signature[250] = {0}; // must be 56
        size_t signature_len = 0;

        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("Tag Signature"));
        res = DesfireReadSignature(&dctx, 0x00, signature, &signature_len);
        if (res == PM3_SUCCESS) {
            if (signature_len == 56)
                desfire_print_signature(info.uid, info.uidlen, signature, signature_len);
            else
                PrintAndLogEx(WARNING, "--- GetSignature returned wrong signature length: %zu", signature_len);
        } else {
            PrintAndLogEx(WARNING, "--- Card doesn't support GetSignature cmd");
        }
    }

    PICCInfo_t PICCInfo = {0};

    uint8_t aidbuf[250] = {0};
    size_t aidbuflen = 0;
    DesfireReadAIDList(&dctx, &PICCInfo, aidbuf, &aidbuflen);

    if (aidbuflen > 2) {

        uint8_t j = (aidbuflen / 3);
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "--- " _CYAN_("AID list")  " ( " _YELLOW_("%u") " found )", j);

        j = 0;
        for (int i = 0; i < aidbuflen; i += 3, j++) {
            uint32_t aid = DesfireAIDByteToUint(&aidbuf[i]);
            PrintAndLogEx(SUCCESS, _YELLOW_("%06X") ", %s", aid, AIDDFGetCommentStr(aid));
        }
        PrintAndLogEx(NORMAL, "");
    }

    DesfireFillPICCInfo(&dctx, &PICCInfo, true);
    DesfirePrintPICCInfo(&dctx, &PICCInfo);

    if (cardtype != DESFIRE_LIGHT) {
        // Free memory on card
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("Free memory"));
        if (PICCInfo.freemem != 0xffffffff) {
            PrintAndLogEx(SUCCESS, "   Available free memory on card... " _GREEN_("%d") " bytes", PICCInfo.freemem);
        } else {
            PrintAndLogEx(SUCCESS, "   Card doesn't support 'free mem' cmd");
        }
    }

    if (cardtype == DESFIRE_LIGHT) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "--- " _CYAN_("Desfire Light info"));

        if (DesfireSelect(&dctx, ISWIsoID, 0xdf01, NULL) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "   Card have " _GREEN_("default") " ( " _GREEN_("0xdf01") " )" " iso id for application");

            if (DesfireCheckAuthCmd(ISWIsoID, 0xdf01, 0, MFDES_AUTHENTICATE_EV2F, false)) {
                PrintAndLogEx(SUCCESS, "   Card in the " _GREEN_("AES") " mode");
            } else if (DesfireCheckAuthCmd(ISWIsoID, 0xdf01, 0, MFDES_AUTHENTICATE_EV2F, true)) {
                PrintAndLogEx(SUCCESS, "   Card in the " _GREEN_("LRP") " mode");
            }
        } else {
            PrintAndLogEx(SUCCESS, "   Card have " _RED_("not a default") " iso id for application");
        }

        if (DesfireCheckAuthCmd(ISWIsoID, 0x3f00, 1, MFDES_AUTHENTICATE_EV2F, true)) {
            PrintAndLogEx(SUCCESS, "   Card have " _GREEN_("LRP") " key in the MF/key1");
        }
    }

    PrintAndLogEx(NORMAL, "");

    iso14a_card_select_t card;
    res = SelectCard14443A_4(true, false, &card);
    bool card_ok = (res == PM3_SUCCESS);
    if (res == PM3_SUCCESS) {

        if (card.sak == 0x20) {

            static const uint8_t STANDALONE_DESFIRE[] = { 0x75, 0x77, 0x81, 0x02 };
            static const uint8_t JCOP_DESFIRE[] = { 0x75, 0xf7, 0xb1, 0x02 };
            static const uint8_t JCOP3_DESFIRE[] = { 0x78, 0x77, 0x71, 0x02 };

            if (card.ats_len >= 5) {
                if (0 == memcmp(card.ats + 1, STANDALONE_DESFIRE, 4)) {
                    PrintAndLogEx(INFO, "Standalone DESFire");
                }
                if (0 == memcmp(card.ats + 1, JCOP_DESFIRE, 4)) {
                    PrintAndLogEx(INFO, "JCOP DESFire");
                }
            }
            if (card.ats_len == 4) {
                if (0 == memcmp(card.ats + 1, JCOP3_DESFIRE, 4)) {
                    PrintAndLogEx(INFO, "JCOP3 DESFire");
                }
            }
        }
    }

    /*
        Card Master key (CMK)        0x00 AID = 00 00 00 (card level)
        Application Master Key (AMK) 0x00 AID != 00 00 00
        Application keys (APK)       0x01-0x0D
        Application free             0x0E
        Application never            0x0F

        ACCESS RIGHTS:
        keys 0,1,2,3     C
        keys 4,5,6,7     RW
        keys 8,9,10,11   W
        keys 12,13,14,15 R

    */

    if (is_valid_hrt_card(&dctx, aidbuf, aidbuflen)) {
        (void)hrt_parser_parse(&dctx);
    }

    DesfireInfoTransit(&dctx, aidbuf, aidbuflen, card_ok ? &card : NULL);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetVersion(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getversion",
                  "Request and print DESFire GetVersion data. Optionally select an ISO DF name first.",
                  "hf mfdes getversion -> request and print card version/type information\n"
                  "hf mfdes getversion --dfname D2760000850100 -> select DF by name, then request and print version/type information");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 1-16 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    uint8_t dfname[64] = {0};
    int dfnamelen = 0;
    if (CLIParamHexToBuf(arg_get_str(ctx, 3), dfname, sizeof(dfname), &dfnamelen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (dfnamelen > 16) {
        PrintAndLogEx(ERR, "DF name must be 1-16 bytes, got %d", dfnamelen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    DesfireContext_t dctx = {0};
    dctx.commMode = DCMPlain;
    dctx.cmdSet = DCCNativeISO;

    DropField();

    int res = PM3_SUCCESS;
    if (dfnamelen > 0) {
        uint8_t select_resp[250] = {0};
        size_t select_resplen = 0;
        res = DesfireISOSelect(&dctx, ISSDFName, dfname, (uint8_t)dfnamelen, select_resp, &select_resplen);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(ERR, "Select DF name %s " _RED_("failed") ". Result: %d", sprint_hex_inrow(dfname, dfnamelen), res);
            return res;
        }

        if (verbose) {
            PrintAndLogEx(SUCCESS, "DF name %s selected " _GREEN_("ok"), sprint_hex_inrow(dfname, dfnamelen));
        }
    } else {
        res = DesfireAnticollision(verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            return res;
        }
    }

    mfdes_info_res_t info = {0};
    uint8_t version[sizeof(info.versionHW) + sizeof(info.versionSW) + sizeof(info.details)] = {0};
    size_t version_len = 0;
    res = DesfireGetVersion(&dctx, version, &version_len);
    if (res != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(ERR, "Desfire GetVersion command " _RED_("error") ". Result: %d", res);
        return res;
    }

    if (version_len != sizeof(version)) {
        DropField();
        PrintAndLogEx(ERR, "Desfire GetVersion returned wrong length: %zu bytes, expected %zu", version_len, sizeof(version));
        return PM3_ESOFT;
    }

    info.isOK = 1;
    memcpy(info.versionHW, version, sizeof(info.versionHW));
    memcpy(info.versionSW, version + sizeof(info.versionHW), sizeof(info.versionSW));
    memcpy(info.details, version + sizeof(info.versionHW) + sizeof(info.versionSW), sizeof(info.details));
    memcpy(info.uid, info.details, sizeof(info.uid));
    info.uidlen = sizeof(info.uid);

    DesfirePrintVersionInfo(&info, NULL);

    DropField();
    return PM3_SUCCESS;
}

static void DesFill2bPattern(
    uint8_t deskeyList[MAX_KEYS_LIST_LEN][8], uint32_t *deskeyListLen,
    uint8_t aeskeyList[MAX_KEYS_LIST_LEN][16], uint32_t *aeskeyListLen,
    uint8_t k3kkeyList[MAX_KEYS_LIST_LEN][24], uint32_t *k3kkeyListLen, uint32_t *startPattern) {

    for (uint32_t pt = *startPattern; pt < 0x10000; pt++) {
        if (*deskeyListLen != MAX_KEYS_LIST_LEN) {
            deskeyList[*deskeyListLen][0] = (pt >> 8) & 0xff;
            deskeyList[*deskeyListLen][1] = pt & 0xff;
            memcpy(&deskeyList[*deskeyListLen][2], &deskeyList[*deskeyListLen][0], 2);
            memcpy(&deskeyList[*deskeyListLen][4], &deskeyList[*deskeyListLen][0], 4);
            (*deskeyListLen)++;
        }
        if (*aeskeyListLen != MAX_KEYS_LIST_LEN) {
            aeskeyList[*aeskeyListLen][0] = (pt >> 8) & 0xff;
            aeskeyList[*aeskeyListLen][1] = pt & 0xff;
            memcpy(&aeskeyList[*aeskeyListLen][2], &aeskeyList[*aeskeyListLen][0], 2);
            memcpy(&aeskeyList[*aeskeyListLen][4], &aeskeyList[*aeskeyListLen][0], 4);
            memcpy(&aeskeyList[*aeskeyListLen][8], &aeskeyList[*aeskeyListLen][0], 8);
            (*aeskeyListLen)++;
        }
        if (*k3kkeyListLen != MAX_KEYS_LIST_LEN) {
            k3kkeyList[*k3kkeyListLen][0] = (pt >> 8) & 0xff;
            k3kkeyList[*k3kkeyListLen][1] = pt & 0xff;
            memcpy(&k3kkeyList[*k3kkeyListLen][2], &k3kkeyList[*k3kkeyListLen][0], 2);
            memcpy(&k3kkeyList[*k3kkeyListLen][4], &k3kkeyList[*k3kkeyListLen][0], 4);
            memcpy(&k3kkeyList[*k3kkeyListLen][8], &k3kkeyList[*k3kkeyListLen][0], 8);
            memcpy(&k3kkeyList[*k3kkeyListLen][16], &k3kkeyList[*k3kkeyListLen][0], 8);
            (*k3kkeyListLen)++;
        }

        *startPattern = pt;
        if ((*deskeyListLen == MAX_KEYS_LIST_LEN) &&
                (*aeskeyListLen == MAX_KEYS_LIST_LEN) &&
                (*k3kkeyListLen == MAX_KEYS_LIST_LEN)) {
            break;
        }
    }
    (*startPattern)++;
}

static void DesChkPrependKey(uint8_t *keyList, size_t stride, uint32_t *keyListLen, const uint8_t *key) {

    uint32_t len = *keyListLen;
    if (len >= MAX_KEYS_LIST_LEN) {
        len = MAX_KEYS_LIST_LEN - 1;
    }

    memmove(keyList + stride, keyList, len * stride);
    memcpy(keyList, key, stride);
    *keyListLen = len + 1;
}

// What a dictionary check could not cover.  Either one makes the search
// non-exhaustive, so "No keys found" alone would be a misleading result.
typedef struct {
    uint32_t untested;      // candidate authentications the PICC gave no verdict on
    uint32_t skippedaid;    // applications that could not be selected at all
} desfire_chk_gaps_t;

// Select `aid`, retrying while the exchange fails on the link.  PM3_EAPDU_FAIL
// is the PICC itself answering, so that one is final:  the application really
// isn't there.  Anything else is a lost exchange and worth another try.
static int DesChkSelectAID(DesfireContext_t *dctx, uint32_t aid) {

    int res = PM3_ESOFT;

    for (uint8_t attempt = 0; attempt <= MFDES_CHK_MAX_RETRY; attempt++) {

        res = DesfireSelectAIDHex(dctx, aid, false, 0);
        if (res == PM3_SUCCESS || res == PM3_EAPDU_FAIL) {
            break;
        }

        DropField();
    }

    return res;
}

// Did the PICC rule on this candidate key?  Only AUTHENTICATION_ERROR is it
// refusing the key.  No status byte at all, no answer content or an aborted
// exchange means the key was never evaluated, and leaves the PICC waiting for
// the second auth frame with a 14443-4 block number that no longer matches
// ours.  Only a reselect clears both.
static bool DesChkNoVerdict(int res, uint8_t respcode) {

    if (res == DESFIRE_AUTH_NO_ANSWER ||
            res == DESFIRE_AUTH_NO_DATA1 ||
            res == DESFIRE_AUTH_NO_DATA2) {
        return true;
    }

    if (res == DESFIRE_AUTH_TX1_FAIL) {
        return (respcode == MFDES_E_COMMAND_ABORTED);
    }

    return (res == DESFIRE_AUTH_TX2_FAIL && respcode != MFDES_E_AUTHENTICATION_ERROR);
}

// Try every key in `keyList` against every key number the `usedkeys` map marks as
// in use on the currently selected application.  Found keys are stored in `found`,
// and `gaps` collects what could not be covered.
// Returns PM3_SUCCESS, or an error when the application can no longer be selected.
static int AuthCheckDesfireKeyType(DesfireContext_t *dctx,
                                   DesfireSecureChannel secureChannel,
                                   uint32_t curaid,
                                   DesfireCryptoAlgorithm keytype,
                                   const char *keytypestr,
                                   const uint8_t *keyList, size_t keyListStride, uint32_t keyListLen,
                                   const int *usedkeys,
                                   desfire_app_keys_t *found,
                                   bool *result,
                                   desfire_chk_gaps_t *gaps) {

    size_t keylen = desfire_get_key_length(keytype);

    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

        if (usedkeys[keyno] != 1 || found->keys[keytype][keyno][0] != 0) {
            continue;
        }

        size_t errcount = 0;

        for (uint32_t curkey = 0; curkey < keyListLen; curkey++) {

            const uint8_t *key = &keyList[curkey * keyListStride];

            int res = 0;
            bool noverdict = false;

            for (uint8_t attempt = 0; ; attempt++) {

                DesfireSetKeyNoClear(dctx, keyno, keytype, (uint8_t *)key);

                res = DesfireAuthenticate(dctx, secureChannel, false);
                if (res == PM3_SUCCESS) {
                    break;
                }

                noverdict = DesChkNoVerdict(res, dctx->lastRespCode);

                // the card gave up before the crypto stage, so the channel is
                // gone and the application has to be selected again
                if (DESFIRE_AUTH_PRE_CRYPTO(res) || noverdict) {
                    DropField();
                    int selres = DesChkSelectAID(dctx, curaid);
                    if (selres != PM3_SUCCESS) {
                        // whatever is left of this application goes unchecked
                        gaps->skippedaid++;
                        return selres;
                    }
                }

                if (noverdict == false || attempt >= MFDES_CHK_MAX_RETRY) {
                    break;
                }
            }

            if (res == PM3_SUCCESS) {
                // the AID is already on the "Checking aid" line above
                PrintAndLogEx(SUCCESS, "Found " _GREEN_("%s") " Key %02u... " _GREEN_("%s"),
                              keytypestr, keyno, sprint_hex_inrow(key, keylen));

                found->keys[keytype][keyno][0] = 0x01;
                memcpy(&found->keys[keytype][keyno][1], key, keylen);
                *result = true;

                // EV2 and LRP turn an authenticated context into a "non first"
                // auth for the next key number.  Start each one clean instead.
                DesfireClearSession(dctx);
                break;
            }

            // the retries are spent and the card still gave no verdict, so this
            // candidate stays unchecked and the search is not exhaustive
            if (noverdict) {
                gaps->untested++;
                if (g_debugMode) {
                    PrintAndLogEx(DEBUG, "AID 0x%06X, %s key %02u... no verdict on %s, [%d] %s",
                                  curaid, keytypestr, keyno, sprint_hex_inrow(key, keylen),
                                  res, DesfireAuthErrorToStr(res));
                }
            }

            // the application doesn't use this key type, skip the rest of it
            if (res == DESFIRE_AUTH_RNDB_LEN ||
                    res == DESFIRE_AUTH_NO_AES ||
                    res == DESFIRE_AUTH_NO_LRP) {
                return PM3_SUCCESS;
            }

            // invalid key number.  Every key fails the same way, but the
            // remaining key numbers are still worth checking
            if (res == DESFIRE_AUTH_NO_FRAME) {
                break;
            }

            // a transmit or local crypto error.  Carry on with the next key and
            // only give up on this key number after a run of them
            if (DESFIRE_AUTH_PRE_CRYPTO(res) || noverdict) {
                errcount++;
                if (errcount > MFDES_CHK_MAX_ERRORS) {
                    if (g_debugMode) {
                        PrintAndLogEx(DEBUG, "AID 0x%06X, %s key %02u... too many errors from card, skipping", curaid, keytypestr, keyno);
                    }
                    // the rest of the list is never tried against this key number
                    gaps->untested += keyListLen - curkey - 1;
                    break;
                }
            } else {
                errcount = 0;
            }
        }
    }

    return PM3_SUCCESS;
}

static int AuthCheckDesfire(DesfireContext_t *dctx,
                            DesfireSecureChannel secureChannel,
                            const uint8_t *aid,
                            uint8_t deskeyList[MAX_KEYS_LIST_LEN][8], uint32_t deskeyListLen,
                            uint8_t aeskeyList[MAX_KEYS_LIST_LEN][16], uint32_t aeskeyListLen,
                            uint8_t k3kkeyList[MAX_KEYS_LIST_LEN][24], uint32_t k3kkeyListLen,
                            bool autoschann,
                            desfire_app_keys_t *found,
                            bool *result,
                            desfire_chk_gaps_t *gaps,
                            bool verbose) {

    uint32_t curaid = (aid[0] & 0xFF) + ((aid[1] & 0xFF) << 8) + ((aid[2] & 0xFF) << 16);

    int res = DesChkSelectAID(dctx, curaid);
    if (res != PM3_SUCCESS) {

        // only the PICC answering is proof that the application isn't there
        if (res == PM3_EAPDU_FAIL) {
            PrintAndLogEx(ERR, "AID 0x%06X does not exist.", curaid);
        } else {
            PrintAndLogEx(ERR, "AID 0x%06X, can't select it, keys " _YELLOW_("not checked"), curaid);
            gaps->skippedaid++;
        }

        DropField();
        return PM3_ESOFT;
    }

    int usedkeys[DESFIRE_MAX_KEY_COUNT + 1] = {0};
    bool des = false;
    bool tdes = false;
    bool aes = false;
    bool k3kdes = false;

    bool uselrp = false;
    uint8_t numkeys = 0;

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireGetKeySettings(dctx, data, &datalen);
    bool settings_ok = (res == PM3_SUCCESS && datalen >= 2);
    if (settings_ok) {
        numkeys = data[1] & 0x0F;
    }

    // The key type bits of the second key settings byte name an application's
    // cipher.  At PICC level they can't be trusted:  a PICC whose master key is
    // AES (HOLO cards, for one) still answers 0x01, which reads as DES, and
    // checking DES keys there only collects refusals.
    // Probe the PICC or an application without readable settings.  Use the
    // answers only when they name one cipher.
    AuthCommandsChk_t authCmdCheck = {0};
    bool probed = false;

    if (settings_ok == false || curaid == 0x000000) {

        DesfireCheckAuthCommands(ISW6bAID, curaid, NULL, 0, &authCmdCheck);
        probed = true;

        if (authCmdCheck.checked == false && settings_ok == false) {
            PrintAndLogEx(ERR, "AID 0x%06X, could not tell the key type, keys " _YELLOW_("not checked"), curaid);
            gaps->skippedaid++;
            DropField();
            return PM3_ESOFT;
        }
    }

    DesfireAuthCipher_t cipher = DesfireAuthCipherFromCommands(&authCmdCheck);

    if (cipher != DESFIRE_AUTHCIPHER_UNKNOWN) {

        switch (cipher) {
            case DESFIRE_AUTHCIPHER_DES_2TDEA:
                des = true;
                tdes = true;
                break;
            case DESFIRE_AUTHCIPHER_3TDEA:
                k3kdes = true;
                break;
            case DESFIRE_AUTHCIPHER_AES:
                aes = true;
                break;
            case DESFIRE_AUTHCIPHER_LRP:
                aes = true;
                uselrp = true;
                break;
            case DESFIRE_AUTHCIPHER_UNKNOWN:
                break;
        }

    } else if (settings_ok) {

        switch (data[1] >> 6) {
            case 0:
                des = true;
                tdes = true;
                break;
            case 1:
                k3kdes = true;
                break;
            case 2:
                aes = true;
                break;
            default:
                break;
        }

    } else {

        // the settings byte is unreadable and the answers name no single cipher,
        // so fall back to every cipher the card did answer for.  That is the old
        // behaviour, and it keeps the keys checked rather than skipped.  0x1A
        // covers DES, 2TDEA and 3TDEA alike, so it cannot tell them apart, but it
        // is the only command a 3TDEA application answers at all
        if (authCmdCheck.auth) {
            des = true;
            tdes = true;
        }

        if (authCmdCheck.authISO) {
            k3kdes = true;
        }

        if (authCmdCheck.authAES || authCmdCheck.authEV2) {
            aes = true;
        }

        if (authCmdCheck.authLRP) {
            aes = true;
            uselrp = true;
        }
    }

    if (probed && des == false && tdes == false && aes == false && k3kdes == false) {
        PrintAndLogEx(ERR, "AID 0x%06X, card answers no known auth command", curaid);
        DropField();
        return PM3_ESOFT;
    }

    if (probed) {

        // the probe dropped the field behind us
        res = DesChkSelectAID(dctx, curaid);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "AID 0x%06X, can't re-select after the auth command probe, keys " _YELLOW_("not checked"), curaid);
            gaps->skippedaid++;
            DropField();
            return PM3_ESOFT;
        }
    }

    // always check master key
    usedkeys[0] = 1;

    if (numkeys > 0) {

        uint8_t keynolast = (numkeys <= DESFIRE_MAX_KEY_COUNT) ? numkeys : DESFIRE_MAX_KEY_COUNT;
        for (uint8_t k = 0; k < keynolast; k++) {
            usedkeys[k] = 1;
        }

    } else if (curaid != 0) {

        // Key settings were not readable, which means the application master key
        // settings deny it without authentication. The same bit gates GetFileIDs
        // and GetFileSettings, so the file access rights cannot name the key
        // numbers either.  GetKeyVersion is not gated by it at all, so ask the
        // application which key numbers it actually has
        uint8_t keyvercount = 0;
        for (uint8_t k = 0; k < DESFIRE_MAX_KEY_COUNT; k++) {

            uint8_t keyno = k;
            uint8_t kvbuf[250] = {0};
            size_t kvbuflen = 0;

            if (DesfireGetKeyVersion(dctx, &keyno, 1, kvbuf, &kvbuflen) == PM3_SUCCESS) {
                usedkeys[k] = 1;
                keyvercount++;
            }
        }

        // the card named none of them, so there is nothing to narrow it down with
        if (keyvercount == 0) {
            for (int i = 0; i < DESFIRE_MAX_KEY_COUNT; i++) {
                usedkeys[i] = 1;
            }
        }
    }

    // An AES application runs either the EV1/EV2 channel or LRP and the key
    // settings don't say which, so it takes one probe to tell them apart.
    if (autoschann && aes && uselrp == false) {

        uselrp = DesfireCheckAuthCmd(ISW6bAID, curaid, 0, MFDES_AUTHENTICATE_EV2F, true);

        // the probe dropped the field behind us
        res = DesChkSelectAID(dctx, curaid);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "AID 0x%06X, can't re-select after the LRP probe, keys " _YELLOW_("not checked"), curaid);
            gaps->skippedaid++;
            DropField();
            return PM3_ESOFT;
        }
    }

    if (autoschann && uselrp) {
        secureChannel = DACLRP;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Check: %s %s %s %s " NOLF, (des) ? "DES" : "", (tdes) ? "2TDEA" : "", (k3kdes) ? "3TDEA" : "", (aes) ? "AES" : "");
        PrintAndLogEx(NORMAL, "channel: %s " NOLF, CLIGetOptionListStr(DesfireSecureChannelOpts, secureChannel));
        PrintAndLogEx(NORMAL, "keys: " NOLF);
        for (int i = 0; i < DESFIRE_MAX_KEY_COUNT; i++) {
            if (usedkeys[i] == 1) {
                PrintAndLogEx(NORMAL, "%02x " NOLF, i);
            }
        }
        PrintAndLogEx(NORMAL, "");
    }

    const struct {
        bool check;
        DesfireCryptoAlgorithm keytype;
        const char *name;
        const uint8_t *list;
        size_t stride;
        uint32_t len;
    } checks[] = {
        { des,    T_DES,    "DES", (const uint8_t *)deskeyList, sizeof(deskeyList[0]), deskeyListLen },
        { tdes,   T_3DES,   "2TDEA", (const uint8_t *)aeskeyList, sizeof(aeskeyList[0]), aeskeyListLen },
        { aes,    T_AES,    "AES", (const uint8_t *)aeskeyList, sizeof(aeskeyList[0]), aeskeyListLen },
        { k3kdes, T_3K3DES, "3TDEA", (const uint8_t *)k3kkeyList, sizeof(k3kkeyList[0]), k3kkeyListLen },
    };

    for (size_t i = 0; i < ARRAYLEN(checks); i++) {

        if (checks[i].check == false) {
            continue;
        }

        // LRP only ever carries AES keys
        if (secureChannel == DACLRP && checks[i].keytype != T_AES) {
            continue;
        }

        res = AuthCheckDesfireKeyType(dctx, secureChannel, curaid, checks[i].keytype, checks[i].name,
                                      checks[i].list, checks[i].stride, checks[i].len,
                                      usedkeys, found, result, gaps);
        if (res != PM3_SUCCESS) {
            DropField();
            return res;
        }
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14aDesChk(const char *Cmd) {
    int res;
    uint8_t deskeyList[MAX_KEYS_LIST_LEN][8] = {{0}};
    uint8_t aeskeyList[MAX_KEYS_LIST_LEN][16] = {{0}};
    uint8_t k3kkeyList[MAX_KEYS_LIST_LEN][MAX_KEY_LEN] = {{0}};
    uint32_t deskeyListLen = 0;
    uint32_t aeskeyListLen = 0;
    uint32_t k3kkeyListLen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes chk",
                  "Checks keys with MIFARE DESFire card.",
                  "hf mfdes chk -f mfdes_default_keys                             -> check keys against all existing AID on card\n"
                  "hf mfdes chk --aid 123456 -f mfdes_default_keys                -> check keys against AID 0x123456\n"
                  "hf mfdes chk --aid 123456 --pattern1b -j keys                  -> check all 1-byte keys pattern on AID 0x123456 and save found keys to `keys.json`\n"
                  "hf mfdes chk --aid 123456 --pattern2b --startp2b FA00          -> check all 2-byte keys pattern on AID 0x123456. Start from key FA00FA00...FA00\n"
                  "hf mfdes chk --aid 123456 -k 000102030405060708090a0b0c0d0e0f  -> check key on AID 0x123456\n"
                  "hf mfdes chk -f mfdes_default_keys --schann lrp                -> check keys, forcing the LRP secure channel\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "aid",        "<hex>", "Use specific AID ( 3 hex bytes, big endian )"),
        arg_str0("k",  "key",        "<hex>", "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0("f", "file",        "<fn>",  "Filename of dictionary ( default: `" MFDES_DEFAULT_DICT "` )"),
        arg_lit0(NULL, "pattern1b",  "Check all 1-byte combinations of key ( 0000...0000, 0101...0101, 0202...0202, ... )"),
        arg_lit0(NULL, "pattern2b",  "Check all 2-byte combinations of key ( 0000...0000, 0001...0001, 0002...0002, ... )"),
        arg_str0(NULL, "startp2b",   "<pattern>", "Start key ( 2-byte HEX ) for 2-byte search ( use with `--pattern2b` )"),
        arg_str0("j",  "json",       "<fn>",  "Json file name to save keys"),
        arg_lit0("v",  "verbose",    "Verbose output"),
        arg_int0(NULL, "kdf",        "<0|1|2>", "Key Derivation Function ( KDF ) ( 0=None, 1=AN10922, 2=Gallagher )"),
        arg_str0("i",  "kdfi",       "<hex>", "KDF input ( 1-31 hex bytes )"),
        arg_str0(NULL, "schann",     "<d40|ev1|ev2|lrp>", "Secure channel ( default: detected per application )"),
        arg_lit0("a",  "apdu",       "Show APDU requests and responses"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int aidlength = 0;
    uint8_t aid[3] = {0};
    CLIGetHexWithReturn(ctx, 1, aid, &aidlength);

    swap24(aid);

    uint8_t vkey[MAX_KEY_LEN] = {0};
    int vkeylen = 0;
    CLIGetHexWithReturn(ctx, 2, vkey, &vkeylen);

    if (vkeylen > 0) {
        if (vkeylen == 8) {
            memcpy(&deskeyList[deskeyListLen], vkey, 8);
            deskeyListLen++;
        } else if (vkeylen == 16) {
            memcpy(&aeskeyList[aeskeyListLen], vkey, 16);
            aeskeyListLen++;
        } else if (vkeylen == 24) {
            memcpy(&k3kkeyList[k3kkeyListLen], vkey, 24);
            k3kkeyListLen++;
        } else {
            PrintAndLogEx(ERR, "Specified key must have 8, 16 or 24 bytes length.");
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
    }

    uint8_t dict_filename[FILE_PATH_SIZE + 2] = {0};
    int dict_filenamelen = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 3), dict_filename, FILE_PATH_SIZE, &dict_filenamelen)) {
        PrintAndLogEx(FAILED, "File name too long or invalid.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool pattern1b = arg_get_lit(ctx, 4);
    bool pattern2b = arg_get_lit(ctx, 5);

    // No dictionary and no pattern asked for means the bundled DESFire
    // dictionary, which is what `hf mfdes detect` already falls back to.
    if (dict_filenamelen == 0 && pattern1b == false && pattern2b == false) {
        dict_filenamelen = snprintf((char *)dict_filename, sizeof(dict_filename), "%s", MFDES_DEFAULT_DICT);
    }

    if (pattern1b && pattern2b) {
        PrintAndLogEx(ERR, "Pattern search mode must be 2-byte or 1-byte only.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    if (dict_filenamelen && (pattern1b || pattern2b)) {
        PrintAndLogEx(ERR, "Pattern search mode and dictionary mode can't be used in one command.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t startPattern = 0x0000;
    uint8_t vpattern[2];
    int vpatternlen = 0;
    CLIGetHexWithReturn(ctx, 6, vpattern, &vpatternlen);
    if (vpatternlen > 0) {
        if (vpatternlen <= 2) {
            startPattern = (vpattern[0] << 8) + vpattern[1];
        } else {
            PrintAndLogEx(ERR, "Pattern must be 2-byte length.");
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
        if (!pattern2b)
            PrintAndLogEx(WARNING, "Pattern entered, but search mode not is 2-byte search.");
    }

    uint8_t jsonname[250] = {0};
    int jsonnamelen = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 7), jsonname, sizeof(jsonname), &jsonnamelen)) {
        PrintAndLogEx(ERR, "Invalid json name.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    jsonname[jsonnamelen] = 0;

    bool verbose = arg_get_lit(ctx, 8);

    // Get KDF input
    uint8_t cmdKDFAlgo  = arg_get_int_def(ctx, 9, 0);

    uint8_t kdfInput[31] = {0};
    int kdfInputLen = 0;
    CLIGetHexWithReturn(ctx, 10, kdfInput, &kdfInputLen);

    // the secure channel is detected per application unless the user pins one
    DesfireSecureChannel secureChannel = DACEV1;
    bool autoschann = (arg_get_str(ctx, 11)->count == 0);
    if (autoschann == false) {
        int schann = DACEV1;
        if (CLIGetOptionList(arg_get_str(ctx, 11), DesfireSecureChannelOpts, &schann)) {
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
        secureChannel = schann;
    }

    bool APDULogging = arg_get_lit(ctx, 12);

    CLIParserFree(ctx);
    SetAPDULogging(APDULogging);

    // 1-byte pattern search mode
    if (pattern1b) {

        for (uint32_t i = 0; i < 0x100; i++) {
            memset(aeskeyList[i], i, 16);
        }

        for (uint32_t i = 0; i < 0x100; i++) {
            memset(deskeyList[i], i, 8);
        }

        for (uint32_t i = 0; i < 0x100; i++) {
            memset(k3kkeyList[i], i, 24);
        }

        aeskeyListLen = 0x100;
        deskeyListLen = 0x100;
        k3kkeyListLen = 0x100;
    }

    bool result = false;
    desfire_chk_gaps_t gaps = {0};
    uint8_t app_ids[DESFIRE_MAX_APP_COUNT * 3] = {0};
    size_t app_ids_len = 0;

    clearCommandBuffer();

    DesfireContext_t dctx = {0};
    DesfireSetKdf(&dctx, cmdKDFAlgo, kdfInput, kdfInputLen);
    DesfireSetCommandSet(&dctx, DCCNativeISO);
    DesfireSetCommMode(&dctx, DCMPlain);

    // save card UID to dctx
    DesfireGetCardUID(&dctx);

    res = DesfireSelectAIDHex(&dctx, 0x000000, false, 0);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Can't select PICC level.");
        DropField();
        return PM3_ESOFT;
    }


    // AID 000000 is the PICC level.
    // GetApplicationIDs never lists it, so it has to be seeded manually
    memset(app_ids, 0x00, 3);
    app_ids_len = 3;

    uint8_t aidbuf[250] = {0};
    size_t aidbuflen = 0;
    res = DesfireGetAIDList(&dctx, aidbuf, &aidbuflen);
    if (res == PM3_SUCCESS) {

        if (aidbuflen > sizeof(app_ids) - 3) {
            PrintAndLogEx(WARNING, "Card returned " _YELLOW_("%zu") " applications, only checking the first " _YELLOW_("%d"), aidbuflen / 3, DESFIRE_MAX_APP_COUNT - 1);
            aidbuflen = sizeof(app_ids) - 3;
        }

        memcpy(&app_ids[3], aidbuf, aidbuflen);
        app_ids_len += aidbuflen;

    } else {
        // the application list is gated by PICC key settings bit 1, so a locked
        // card refuses it without auth. That is no reason to give up on the PICC master key
        PrintAndLogEx(WARNING, "Can't get list of applications on tag, checking PICC level only");
    }

    if (aidlength != 0) {
        memcpy(&app_ids[0], aid, 3);
        app_ids_len = 3;
    }

    {
        // seed with any key given on the command line (--key)
        // pattern1b already filled the lists above
        uint32_t deskeyCountTotal = deskeyListLen;
        uint32_t aeskeyCountTotal = aeskeyListLen;
        uint32_t k3kkeyCountTotal = k3kkeyListLen;

        if (pattern2b) {
            deskeyCountTotal = 0x10000 - startPattern;
            aeskeyCountTotal = 0x10000 - startPattern;
            k3kkeyCountTotal = 0x10000 - startPattern;
        } else if (dict_filenamelen) {
            size_t readStart = 0;
            size_t readEnd = 1;
            uint32_t n = 0;

            while (readEnd != 0) {
                loadFileDICTIONARYEx((char *)dict_filename, deskeyList, sizeof(deskeyList), NULL, 8, &n, readStart, &readEnd, false);
                readStart = readEnd;
                deskeyCountTotal += n;
            }

            readStart = 0;
            readEnd = 1;
            while (readEnd != 0) {
                loadFileDICTIONARYEx((char *)dict_filename, aeskeyList, sizeof(aeskeyList), NULL, 16, &n, readStart, &readEnd, false);
                readStart = readEnd;
                aeskeyCountTotal += n;
            }

            readStart = 0;
            readEnd = 1;
            while (readEnd != 0) {
                loadFileDICTIONARYEx((char *)dict_filename, k3kkeyList, sizeof(k3kkeyList), NULL, 24, &n, readStart, &readEnd, false);
                readStart = readEnd;
                k3kkeyCountTotal += n;
            }
        }

        if (deskeyCountTotal > 0) {
            PrintAndLogEx(INFO, "Loaded "  _YELLOW_("%"PRIu32) " des keys", deskeyCountTotal);
        }
        if (aeskeyCountTotal > 0) {
            PrintAndLogEx(INFO, "Loaded " _YELLOW_("%"PRIu32) " aes keys", aeskeyCountTotal);
        }
        if (k3kkeyCountTotal > 0) {
            PrintAndLogEx(INFO, "Loaded " _YELLOW_("%"PRIu32) " k3kdes keys", k3kkeyCountTotal);
        }

        if (deskeyCountTotal + aeskeyCountTotal + k3kkeyCountTotal == 0) {
            PrintAndLogEx(ERR, "No keys provided. Nothing to check.");
            DropField();
            return PM3_EINVARG;
        }
    }

    desfire_keys_dump_t *dump = calloc(1, sizeof(desfire_keys_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        DropField();
        return PM3_EMALLOC;
    }
    dump->appcount = app_ids_len / 3;

    for (uint32_t x = 0; x < app_ids_len / 3; x++) {

        uint32_t curaid = (app_ids[x * 3] & 0xFF) + ((app_ids[(x * 3) + 1] & 0xFF) << 8) + ((app_ids[(x * 3) + 2] & 0xFF) << 16);
        PrintAndLogEx(INFO, "Checking aid " _YELLOW_("%06X"), curaid);

        // found keys are tracked per application.  A key number recovered on one
        // AID must not stop us from checking the same key number on the next one
        desfire_app_keys_t *found = &dump->app[x];
        found->aid = curaid;

        bool loadedAllKeys = false;
        size_t desReadStart = 0;
        size_t desReadEnd = 1;
        size_t aesReadStart = 0;
        size_t aesReadEnd = 1;
        size_t k3kReadStart = 0;
        size_t k3kReadEnd = 1;
        uint32_t pattern2bOffset = startPattern;

        while (!loadedAllKeys) {
            bool foundKeyThisRound = false;

            if (pattern1b) {

                loadedAllKeys = true;

            } else if (pattern2b) {

                if (pattern2bOffset < 0x10000) {
                    aeskeyListLen = 0;
                    deskeyListLen = 0;
                    k3kkeyListLen = 0;
                    DesFill2bPattern(deskeyList, &deskeyListLen, aeskeyList, &aeskeyListLen, k3kkeyList, &k3kkeyListLen, &pattern2bOffset);
                } else {
                    loadedAllKeys = true;
                }

            } else if (dict_filenamelen) {

                deskeyListLen = 0;
                if (desReadEnd != 0) {
                    res = loadFileDICTIONARYEx((char *)dict_filename, deskeyList, sizeof(deskeyList), NULL, 8, &deskeyListLen, desReadStart, &desReadEnd, false);
                    if (res != PM3_SUCCESS) {
                        desReadStart = desReadEnd;
                    }
                } else {
                    // Every 16 byte or 24 byte key also gets read as a valid des key
                    loadedAllKeys = true;
                }

                aeskeyListLen = 0;
                if (aesReadEnd != 0) {
                    res = loadFileDICTIONARYEx((char *)dict_filename, aeskeyList, sizeof(aeskeyList), NULL, 16, &aeskeyListLen, aesReadStart, &aesReadEnd, false);
                    if (res != PM3_SUCCESS) {
                        aesReadStart = aesReadEnd;
                    }
                }

                k3kkeyListLen = 0;
                if (k3kReadEnd != 0) {
                    res = loadFileDICTIONARYEx((char *)dict_filename, k3kkeyList, sizeof(k3kkeyList), NULL, 24, &k3kkeyListLen, k3kReadStart, &k3kReadEnd, false);
                    if (res != PM3_SUCCESS) {
                        k3kReadStart = k3kReadEnd;
                    }
                }
            } else {
                // only the key given with --key, inserted below
                deskeyListLen = 0;
                aeskeyListLen = 0;
                k3kkeyListLen = 0;
                loadedAllKeys = true;
            }

            // the fills above reset the lengths and refill from index 0, so the
            // key given with `--key` goes back to the head of its list every
            // round.  First tried, and never the one that gets dropped
            if (vkeylen == 8) {
                DesChkPrependKey((uint8_t *)deskeyList, sizeof(deskeyList[0]), &deskeyListLen, vkey);
            } else if (vkeylen == 16) {
                DesChkPrependKey((uint8_t *)aeskeyList, sizeof(aeskeyList[0]), &aeskeyListLen, vkey);
            } else if (vkeylen == 24) {
                DesChkPrependKey((uint8_t *)k3kkeyList, sizeof(k3kkeyList[0]), &k3kkeyListLen, vkey);
            }

            if (deskeyListLen || aeskeyListLen || k3kkeyListLen) {

                res = AuthCheckDesfire(&dctx,
                                       secureChannel,
                                       &app_ids[x * 3],
                                       deskeyList, deskeyListLen,
                                       aeskeyList, aeskeyListLen,
                                       k3kkeyList, k3kkeyListLen,
                                       autoschann,
                                       found,
                                       &foundKeyThisRound,
                                       &gaps,
                                       verbose
                                      );

                if (res == PM3_EOPABORTED) {
                    break;
                }

                result = (result || foundKeyThisRound);
            }
        }

        if (loadedAllKeys == false) {
            break;
        }

    }
    if (result == false) {
        PrintAndLogEx(WARNING, "No keys found");
    }

    // neither a candidate the PICC never ruled on nor an application that could
    // not be selected is a tested candidate
    if (gaps.untested || gaps.skippedaid) {

        PrintAndLogEx(WARNING, "Search was " _YELLOW_("not exhaustive"));

        if (gaps.untested) {
            PrintAndLogEx(WARNING, "    %u candidate%s got no verdict from the card",
                          gaps.untested, (gaps.untested == 1) ? "" : "s");
        }

        if (gaps.skippedaid) {
            PrintAndLogEx(WARNING, "    %u application%s could not be selected",
                          gaps.skippedaid, (gaps.skippedaid == 1) ? "" : "s");
        }

        PrintAndLogEx(HINT, "Hint: Reposition tag and run again");
    }

    // save keys to json
    if ((jsonnamelen > 0) && result) {
        DropField();
        // MIFARE DESFire info
        SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);
        PacketResponseNG resp;
        uint8_t sel_1813 = 0;
        if (WaitForIso14aReply(&resp, 2500, NULL, &sel_1813) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            free(dump);
            return PM3_ETIMEOUT;
        }

        uint64_t select_status = sel_1813; // 0: couldn't read, 1: OK, with ATS, 2: OK, no ATS, 3: proprietary Anticollision
        if (select_status == 1 || select_status == 2) {
            memcpy(&dump->card_info, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));
        }

        if (saveFileJSON((char *)jsonname, jsfMfDesfireKeys_v2, (uint8_t *)dump, sizeof(desfire_keys_dump_t), NULL) == PM3_SUCCESS) {
            // the saved name may carry a -NNN suffix, it is printed above
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfdes dump --keys <fn>") "` with the saved file");
        }
    }

    free(dump);
    DropField();

    // an incomplete search must not look like a completed one to a script
    return (gaps.untested || gaps.skippedaid) ? PM3_EPARTIAL : PM3_SUCCESS;
}

static int CmdHF14ADesList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf mfdes", "des -c");
}

static int DesfireAuthCheck(DesfireContext_t *dctx, DesfireISOSelectWay way, uint32_t appID, DesfireSecureChannel secureChannel, uint8_t *key) {
    DesfireSetKeyNoClear(dctx, dctx->keyNum, dctx->keyType, key);

    int res = DesfireAuthenticate(dctx, secureChannel, false);
    if (res == PM3_SUCCESS) {
        memcpy(dctx->key, key, desfire_get_key_length(dctx->keyType));
        return PM3_SUCCESS;
    }

    // the challenge was the wrong length for this algo, or the PICC didn't
    // answer AES / LRP at all:  the application holds no key of this type, so
    // every key in the list fails the same way and there is nothing to learn
    // from trying the rest
    bool wrongalgo = (res == DESFIRE_AUTH_RNDB_LEN ||
                      res == DESFIRE_AUTH_NO_AES ||
                      res == DESFIRE_AUTH_NO_LRP);

    if (DESFIRE_AUTH_PRE_CRYPTO(res) || DesChkNoVerdict(res, dctx->lastRespCode)) {
        DropField();
        if (DesfireSelect(dctx, way, appID, NULL) != PM3_SUCCESS) {
            return -10;
        }
        return (wrongalgo) ? -12 : -11;
    }

    return (wrongalgo) ? -12 : -1;
}


static int CmdHF14aDesDetect(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes detect",
                  "Detect PICC master key, key type, communication mode, command set and channel mode.\n"
                  "Uses `mfdes_default_keys.dic` per default\n"
                  "   `--save` it saves details to be used with `hf mfdes default`\n",
                  "hf mfdes detect\n"
                  "hf mfdes detect --schann d40               -> detect from PICC level via secure channel D40\n"
                  "hf mfdes detect -f my_keys                 -> detect from PICC level with your own dictionary\n"
                  "hf mfdes detect --aid 123456 -n 2 --save   -> detect key 2 from app 123456 and save params to defaults\n"
                  "hf mfdes detect --isoid df01 --save        -> detect and save to defaults with card in the LRP mode");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number ( def: all )"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>", "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>", "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_str0("f", "file",     "<fn>",  "Filename of dictionary ( default: `" MFDES_DEFAULT_DICT "` )"),
        arg_lit0(NULL, "save",    "Save found key and parameters to defaults"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t dict_filename[FILE_PATH_SIZE + 2] = {0};
    int dict_filenamelen = 0;
    if (CLIParamStrToBuf(arg_get_str(ctx, 14), dict_filename, FILE_PATH_SIZE, &dict_filenamelen)) {
        PrintAndLogEx(FAILED, "File name too long or invalid.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool save = arg_get_lit(ctx, 15);

    // whether the user pinned a secure channel, or we get to detect one
    bool schannset = (arg_get_str(ctx, 10)->count > 0);

    // whether the user asked for one key number, or we sweep the application
    bool keynoset = (arg_get_int_count(ctx, 3) > 0);

    // no dictionary given - use the bundled DESFire one.  The built-in
    // g_mifare_plus_default_keys list is 16 byte AES only, so it can produce
    // neither the DES nor the 3K3DES defaults this card family ships with
    if (dict_filenamelen == 0) {
        dict_filenamelen = snprintf((char *)dict_filename, sizeof(dict_filename), "%s", MFDES_DEFAULT_DICT);
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    // no auth and fill KDF if needs
    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, true, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    bool keytypes[4] = {0};
    bool uselrp = false;
    uint8_t numkeys = 0;

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireGetKeySettings(&dctx, data, &datalen);
    if (res == PM3_SUCCESS && datalen >= 2) {

        uint8_t num_keys = data[1];
        numkeys = num_keys & 0x0F;

        switch (num_keys >> 6) {
            case 0: {
                keytypes[T_DES] = true;
                keytypes[T_3DES] = true;
                break;
            }
            case 1: {
                keytypes[T_3K3DES] = true;
                break;
            }
            case 2: {
                keytypes[T_AES] = true;
                break;
            }
            default: {
                break;
            }
        }

    } else {
        // if fail - check auth commands
        AuthCommandsChk_t authCmdCheck = {0};
        DesfireCheckAuthCommands(selectway, id, NULL, 0, &authCmdCheck);

        if (authCmdCheck.checked) {

            if (authCmdCheck.auth) {
                keytypes[T_DES] = true;
                keytypes[T_3DES] = true;
            }

            // 0x1A covers DES, 2TDEA and 3TDEA alike, so it cannot tell them
            // apart - but it is the only command a 3TDEA application answers at
            // all.  Read it on its own or such an application names no key type
            if (authCmdCheck.authISO) {
                keytypes[T_3K3DES] = true;
            }

            if (authCmdCheck.authAES || authCmdCheck.authEV2) {
                keytypes[T_AES] = true;
            }

            if (authCmdCheck.authLRP) {
                keytypes[T_AES] = true;
                uselrp = true;
                securechann = DACLRP;
            }

        } else {
            // if nothing helps - we check DES only
            keytypes[T_DES] = true;
        }

        res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, true, verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            return res;
        }
    }

    // An AES application runs either the EV1/EV2 channel or LRP, and the key
    // settings byte reads the same for both, so it takes one probe to tell them
    // apart.  Without this an LRP card is only caught when the key settings
    // happen to be unreadable and the fallback above runs.
    if (schannset == false && uselrp == false && keytypes[T_AES]) {

        uselrp = DesfireCheckAuthCmd(selectway, id, dctx.keyNum, MFDES_AUTHENTICATE_EV2F, true);
        if (uselrp) {
            securechann = DACLRP;
        }

        // the probe dropped the field behind us
        res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, true, verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            return res;
        }
    }

    // Without -n we sweep every key number the application declares.
    // All keys in one DESFire application share an algo
    uint8_t keynofirst = dctx.keyNum;
    uint8_t keynolast = dctx.keyNum;
    if (keynoset == false) {
        keynofirst = 0;
        keynolast = (numkeys > 0 && numkeys <= DESFIRE_MAX_KEY_COUNT) ? (numkeys - 1) : (DESFIRE_MAX_KEY_COUNT - 1);
    }

    char algostr[64] = {0};
    size_t algolen = 0;
    for (uint8_t t = T_DES; t <= T_AES; t++) {
        if (keytypes[t] == false) {
            continue;
        }

        int n = snprintf(algostr + algolen, sizeof(algostr) - algolen, "%s%s", (algolen) ? "/" : "", CLIGetOptionListStr(DesfireAlgoOpts, t));
        if (n < 0) {
            break;
        }
        algolen += (size_t)n;
        if (algolen >= sizeof(algostr)) {
            algolen = sizeof(algostr) - 1;
            break;
        }
    }
    if (algolen == 0) {
        snprintf(algostr, sizeof(algostr), "unknown");
    }

    char keynostr[32] = {0};
    if (keynofirst == keynolast) {
        snprintf(keynostr, sizeof(keynostr), _YELLOW_("0x%02x"), keynofirst);
    } else {
        snprintf(keynostr, sizeof(keynostr), _YELLOW_("0x%02x") ".." _YELLOW_("0x%02x"), keynofirst, keynolast);
    }

    PrintAndLogEx(INFO, "%s... key num %s, algo " _YELLOW_("%s") ", channel " _YELLOW_("%s"),
                  (DesfireMFSelected(selectway, id)) ? "PICC level" : DesfireWayIDStr(selectway, id),
                  keynostr,
                  algostr,
                  CLIGetOptionListStr(DesfireSecureChannelOpts, securechann)
                 );

    if (verbose) {
        PrintAndLogEx(INFO, "keys: DES: %s 2TDEA: %s 3TDEA: %s AES: %s LRP: %s",
                      keytypes[T_DES] ? _GREEN_("YES") : _RED_("NO"),
                      keytypes[T_3DES] ? _GREEN_("YES") : _RED_("NO"),
                      keytypes[T_3K3DES] ? _GREEN_("YES") : _RED_("NO"),
                      keytypes[T_AES] ? _GREEN_("YES") : _RED_("NO"),
                      uselrp ? _GREEN_("YES") : _RED_("NO")
                     );
    }

    uint8_t foundcount = 0;
    uint8_t totalkeys = keynolast - keynofirst + 1;
    bool nocard = false;

    // the first key we find is what --save stores
    DesfireContext_t savedctx = {0};
    bool savedctxvalid = false;

    for (uint8_t keyno = keynofirst; keyno <= keynolast && nocard == false; keyno++) {

        dctx.keyNum = keyno;
        bool found = false;
        uint8_t tried[MFDES_DETECT_TRIED_MAX][1 + DESFIRE_MAX_KEY_SIZE] = {0};
        uint16_t triedcount = 0;
        uint32_t skipped = 0;

        // for key types
        for (uint8_t ktype = T_DES; ktype <= T_AES && found == false; ktype++) {

            if (keytypes[ktype] == false) {
                continue;
            }

            dctx.keyType = ktype;

            if (verbose) {
                PrintAndLogEx(INFO, "Scan key num %d ( 0x%02x ) type: %s", keyno, keyno, CLIGetOptionListStr(DesfireAlgoOpts, dctx.keyType));
            }

            // candidate keys come from the dictionary
            uint8_t keyList[MAX_KEYS_LIST_LEN * MAX_KEY_LEN] = {0};
            uint32_t keyListLen = 0;
            size_t keylen = desfire_get_key_length(dctx.keyType);
            size_t endFilePosition = 0;

            // errors are counted per key type.  A bad run on one must not cut
            // the next one short before it has tried a single key
            size_t errcount = 0;
            bool wrongalgo = false;

            while (found == false) {

                res = loadFileDICTIONARYEx((char *)dict_filename, keyList, sizeof(keyList), NULL, keylen, &keyListLen, endFilePosition, &endFilePosition, verbose);
                if (res != 1 && res != PM3_SUCCESS) {
                    break;
                }

                for (uint32_t i = 0; i < keyListLen; i++) {

                    uint8_t *candidate = &keyList[i * keylen];

                    // fingerprint: the cipher this key really drives
                    uint8_t fp[1 + DESFIRE_MAX_KEY_SIZE] = {0};
                    uint8_t fplen;

                    if (dctx.keyType == T_DES ||
                            (
                                (dctx.keyType == T_3DES) &&
                                (keylen == 16) &&
                                (memcmp(candidate, candidate + 8, 8) == 0)
                            )) {

                        fp[0] = T_DES;              // single DES, however it was written
                        memcpy(fp + 1, candidate, 8);
                        fplen = 1 + 8;

                    } else {
                        fp[0] = dctx.keyType;
                        memcpy(fp + 1, candidate, keylen);
                        fplen = 1 + keylen;
                    }

                    bool already = false;
                    for (uint16_t d = 0; d < triedcount; d++) {
                        if (memcmp(tried[d], fp, fplen) == 0) {
                            already = true;
                            break;
                        }
                    }

                    if (already) {
                        skipped++;
                        continue;
                    }

                    if (triedcount < MFDES_DETECT_TRIED_MAX) {
                        memcpy(tried[triedcount], fp, sizeof(fp));
                        triedcount++;
                    }

                    res = DesfireAuthCheck(&dctx, selectway, id, securechann, candidate);
                    if (res == PM3_SUCCESS) {
                        found = true;
                        break; // all the params already in the dctx
                    }

                    if (res == -10) {
                        if (verbose) {
                            PrintAndLogEx(ERR, "Can't select AID. There is no connection with card.");
                        }

                        nocard = true;
                        break; // we can't select app after invalid 1st auth stages
                    }

                    if (res == -12) {
                        if (verbose) {
                            PrintAndLogEx(INFO, "Key type %s is not used by this application, skipping it",
                                          CLIGetOptionListStr(DesfireAlgoOpts, dctx.keyType));
                        }

                        wrongalgo = true;
                        break;
                    }

                    if (res == -11) {

                        if (errcount > 10) {
                            if (verbose) {
                                PrintAndLogEx(ERR, "Too much errors ( %zu ) from card", errcount);
                            }
                            break;
                        }
                        errcount++;

                    } else {
                        errcount = 0;
                    }
                }

                if (nocard || wrongalgo) {
                    break;
                }

                if (endFilePosition == 0) {
                    break;
                }
            }
        }

        if (verbose && skipped) {
            PrintAndLogEx(INFO, "Skipped " _YELLOW_("%u") " duplicate keys", skipped);
        }

        if (found) {

            foundcount++;

            if (DesfireMFSelected(selectway, id)) {
                PrintAndLogEx(INFO, _GREEN_("Found") " key num: %d ( 0x%02x )", dctx.keyNum, dctx.keyNum);
            } else {
                PrintAndLogEx(INFO, "Found key for: %s key num: %d ( 0x%02x )", DesfireWayIDStr(selectway, id), dctx.keyNum, dctx.keyNum);
            }

            PrintAndLogEx(INFO, "Channel " _GREEN_("%s") " key " _GREEN_("%s") " [%d]: " _GREEN_("%s"),
                          CLIGetOptionListStr(DesfireSecureChannelOpts, securechann),
                          CLIGetOptionListStr(DesfireAlgoOpts, dctx.keyType),
                          desfire_get_key_length(dctx.keyType),
                          sprint_hex_inrow(dctx.key, desfire_get_key_length(dctx.keyType))
                         );

            // every key in an application uses the same algo,  so the rest of
            // the key numbers only have to try the one that just worked
            for (uint8_t t = T_DES; t <= T_AES; t++) {
                keytypes[t] = (t == dctx.keyType);
            }

            if (savedctxvalid == false) {
                savedctx = dctx;
                savedctxvalid = true;
            }

        } else if (verbose && nocard == false) {
            PrintAndLogEx(INFO, "Key num: %d ( 0x%02x ) " _RED_("not found"), keyno, keyno);
        }
    }

    if (foundcount == 0) {
        PrintAndLogEx(INFO, "Key " _RED_("not found"));
    } else if (totalkeys > 1) {
        PrintAndLogEx(INFO, "Found " _GREEN_("%u") " of %u keys", foundcount, totalkeys);
    }

    DropField();

    if (savedctxvalid && save) {

        defaultKeyNum = savedctx.keyNum;
        defaultAlgoId = savedctx.keyType;
        memcpy(defaultKey, savedctx.key, DESFIRE_MAX_KEY_SIZE);
        defaultKdfAlgo = savedctx.kdfAlgo;
        defaultKdfInputLen = savedctx.kdfInputLen;
        memcpy(defaultKdfInput, savedctx.kdfInput, sizeof(savedctx.kdfInput));
        defaultSecureChannel = securechann;
        defaultCommSet = savedctx.cmdSet;

        PrintAndLogEx(INFO, "-----------" _CYAN_("Default parameters") "---------------------------------");
        PrintAndLogEx(INFO, "Key Num....... %d", defaultKeyNum);
        PrintAndLogEx(INFO, "Algo.......... %s", CLIGetOptionListStr(DesfireAlgoOpts, defaultAlgoId));
        PrintAndLogEx(INFO, "Key........... %s", sprint_hex(defaultKey, desfire_get_key_length(defaultAlgoId)));
        PrintAndLogEx(INFO, "KDF algo...... %s", CLIGetOptionListStr(DesfireKDFAlgoOpts, defaultKdfAlgo));
        PrintAndLogEx(INFO, "KDF input..... [%d] %s", defaultKdfInputLen, sprint_hex(defaultKdfInput, defaultKdfInputLen));
        PrintAndLogEx(INFO, "Secure chan... %s", CLIGetOptionListStr(DesfireSecureChannelOpts, defaultSecureChannel));
        PrintAndLogEx(INFO, "Command set... %s", CLIGetOptionListStr(DesfireCommandSetOpts, defaultCommSet));
        PrintAndLogEx(INFO, "Parameters saved to in-memory ( %s )", _GREEN_("ok"));
    }
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

// https://www.nxp.com/docs/en/application-note/AN10787.pdf
// MIFARE Application Directory (MAD)
// test cardholder data 0a53616d706c656d616e00475068696c697000826d00d054656c2b312f313233342f3536373800
static int CmdHF14aDesMAD(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes mad",
                  "Reads and prints MIFARE Application directory ( MAD ).",
                  "MAD consists of one file with issuer info ( AID ffffff ) and several files with AID in the special format `faaaav` ( a - MAD ID, v - multiple AID over one MAD ID )\n"
                  "The MIFARE DESFire Card Master Key settings have to allow the MIFARE DESFire command GetApplicationIDs without authentication ( from datasheet )\n"
                  "\n"
                  "hf mfdes mad      -> shows MAD data\n"
                  "hf mfdes mad -v   -> shows MAD parsed and raw data\n"
                  "hf mfdes mad -a e103 -k d3f7d3f7d3f7d3f7d3f7d3f7d3f7d3f7 -> shows MAD data with custom AID and key");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of issuer info file, ( 3 hex bytes, big endian ),  ( non-standard feature! )"),
        arg_lit0(NULL, "auth",    "Authenticate to get info from GetApplicationIDs command ( non-standard feature! )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);


    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMPlain, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    bool authen = arg_get_lit(ctx, 12);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, appid, !authen, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    PICCInfo_t PICCInfo = {0};
    AppListS AppList = {{0}};
    DesfireFillAppList(&dctx, &PICCInfo, AppList, false, false, false); // no deep scan, no scan files

    if (PICCInfo.appListRead) {
        PrintAndLogEx(SUCCESS, "# Applications.... " _GREEN_("%zu"), PICCInfo.appCount);
    } else {
        PrintAndLogEx(SUCCESS, "# Applications.... " _YELLOW_("n/a"));
    }

    if (PICCInfo.freemem == 0xffffffff) {
        PrintAndLogEx(SUCCESS, "Free memory...... " _YELLOW_("n/a"));
    } else {
        PrintAndLogEx(SUCCESS, "Free memory...... " _GREEN_("%d") " bytes", PICCInfo.freemem);
    }

    bool need_cmk = (PICCInfo.keySettingsRead && (PICCInfo.keySettings & (1 << 1)) == 0);
    if (need_cmk) {
        PrintAndLogEx(WARNING, "Directory list access with CMK... ( " _RED_("Enabled") " )");
    }

    if (need_cmk || PICCInfo.appListStatus == MFDES_E_AUTHENTICATION_ERROR) {
        PrintAndLogEx(HINT, "Hint: Try to read MAD with Card Master Key ( CMK )");
    }

    if (PICCInfo.appListRead == false) {
        PrintAndLogEx(WARNING, "Can't get list of applications on tag, MAD not read");
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "----------------------------------------- " _CYAN_("MAD") " ------------------------------------------");
    bool foundFFFFFF = false;
    for (int i = 0; i < PICCInfo.appCount; i++) {
        if (AppList[i].appNum == 0xffffff) {
            foundFFFFFF = true;
            break;
        }
    }

    PrintAndLogEx(SUCCESS, _CYAN_("Issuer"));

    if (foundFFFFFF) {
        res = DesfireSelectAIDHexNoFieldOn(&dctx, 0xffffff);
        if (res == PM3_SUCCESS) {
            uint32_t madver = 0;
            res = DesfireValueFileOperations(&dctx, 0x00, MFDES_GET_VALUE, &madver);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(SUCCESS, "MAD version... " _RED_("n/a"));
            } else {
                if (madver == 3)
                    PrintAndLogEx(SUCCESS, "MAD version... " _GREEN_("3"));
                else
                    PrintAndLogEx(WARNING, "MAD version... " _YELLOW_("%d"), madver);
            }

            uint8_t data[250] = {0};
            size_t datalen = 0;

            res = DesfireReadFile(&dctx, 01, 0x000000, 0, data, &datalen);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(SUCCESS, "Card Holder... " _RED_("n/a"));
            } else {
                if (datalen > 0) {
                    PrintAndLogEx(SUCCESS, "Card Holder... ");
                    if (verbose) {
                        print_buffer_with_offset(data, datalen, 0, true);
                        PrintAndLogEx(NORMAL, "");
                    }
                    MADCardHolderInfoDecode(data, datalen, verbose);
                    PrintAndLogEx(NORMAL, "");
                } else {
                    PrintAndLogEx(SUCCESS, "Card Holder... " _YELLOW_("none"));
                }
            }

            res = DesfireReadFile(&dctx, 02, 0x000000, 0, data, &datalen);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(SUCCESS, "Card Publisher: " _RED_("n/a"));
            } else {
                if (datalen > 0) {
                    PrintAndLogEx(SUCCESS, "Card Publisher: ");
                    print_buffer_with_offset(data, datalen, 0, true);
                    PrintAndLogEx(NORMAL, "");
                } else {
                    PrintAndLogEx(SUCCESS, "Card Publisher: " _YELLOW_("none"));
                }
            }
        } else {
            PrintAndLogEx(WARNING,  _RED_("Can't select") " issuer information app ( 0xffffff ).");
        }
    } else {
        PrintAndLogEx(WARNING, "Issuer information " _RED_("not found") " on the card.");
    }

    size_t madappcount = 0;
    PrintAndLogEx(SUCCESS, "");
    PrintAndLogEx(SUCCESS, _CYAN_("Applications"));
    for (int i = 0; i < PICCInfo.appCount; i++) {
        if ((AppList[i].appNum & 0xf00000) == 0xf00000) {
            DesfirePrintMADAID(AppList[i].appNum, verbose);

            // read file 0, 1, 2
            res = DesfireSelectAIDHexNoFieldOn(&dctx, AppList[i].appNum);
            if (res == PM3_SUCCESS) {
                uint8_t buf[APDU_RES_LEN] = {0};
                size_t buflen = 0;

                res = DesfireGetFileIDList(&dctx, buf, &buflen);
                if (res != PM3_SUCCESS) {
                    PrintAndLogEx(ERR, "Desfire GetFileIDList command " _RED_("error") ". Result: %d", res);
                    DropField();
                    return PM3_ESOFT;
                }

                if (buflen > 0) {
                    for (int j = 0; j < buflen; j++) {
                        PrintAndLogEx(INFO, "  File ID... %02x", buf[j]);
                    }
                }
            }

            madappcount++;
        }
    }

    if (madappcount == 0) {
        PrintAndLogEx(SUCCESS, "There is no MAD applications on the card");
        DropField();
        return PM3_SUCCESS;
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesSelectApp(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes selectapp",
                  "Select application on the card. It selects app if it is a valid one or returns an error.",
                  "hf mfdes selectapp --aid 123456       -> select application 123456\n"
                  "hf mfdes selectapp --mf               -> select master file ( PICC level )\n"
                  "hf mfdes selectapp --dfname aid123456 -> select application aid123456 by DF name\n"
                  "hf mfdes selectapp --isoid 1111       -> select application 1111 by ISO ID\n"
                  "hf mfdes selectapp --isoid 1111 --fileisoid 2222   -> select application 1111 file 2222 by ISO ID\n"
                  "hf mfdes selectapp --isoid 01df --fileisoid 00ef   -> select file 00 on the Desfire Light");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of application for some parameters ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<str>", "Application DF Name ( string, max 16 chars ). Selects application via ISO SELECT command"),
        arg_lit0(NULL, "mf",      "Select MF ( master file ) via ISO channel"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fileisoid", "<hex>", "Select file inside application by ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMPlain, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t dfname[32] = {0};
    int dfnamelen = 16;  // since max length is 16 chars we don't have to test for 32-1 null termination
    CLIGetStrWithReturn(ctx, 12, dfname, &dfnamelen);

    bool selectmf = arg_get_lit(ctx, 13);

    uint32_t isoid = 0x0000;
    bool isoidpresent = false;
    if (CLIGetUint32Hex(ctx, 14, 0x0000, &isoid, &isoidpresent, 2, "ISO ID for EF or DF must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t fileisoid = 0x0000;
    bool fileisoidpresent = false;
    if (CLIGetUint32Hex(ctx, 15, 0x0000, &fileisoid, &fileisoidpresent, 2, "ISO ID for EF or DF must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    uint8_t resp[250] = {0};
    size_t resplen = 0;

    if (selectmf) {
        res = DesfireISOSelect(&dctx, ISSMFDFEF, NULL, 0, resp, &resplen);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "ISO Select MF " _RED_("failed"));
            return res;
        }

        if (resplen > 0)
            PrintAndLogEx(FAILED, "Application " _CYAN_("FCI template") " [%zu]%s", resplen, sprint_hex(resp, resplen));

        PrintAndLogEx(SUCCESS, "PICC MF selected " _GREEN_("succesfully"));
    } else if (isoidpresent) {
        uint8_t data[2] = {0};
        Uint2byteToMemLe(data, isoid);
        res = DesfireISOSelect(&dctx, ISSMFDFEF, data, 2, resp, &resplen);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "ISO Select DF 0x%04x " _RED_("failed"), isoid);
            return res;
        }

        if (resplen > 0)
            PrintAndLogEx(FAILED, "Application " _CYAN_("FCI template") " [%zu]%s", resplen, sprint_hex(resp, resplen));

        PrintAndLogEx(SUCCESS, "PICC DF 0x%04x selected " _GREEN_("succesfully"), isoid);
    } else if (dctx.cmdSet == DCCISO || dfnamelen > 0) {
        if (dfnamelen > 0)
            res = DesfireISOSelectDF(&dctx, (char *)dfname, resp, &resplen);
        else
            res = DesfireISOSelect(&dctx, ISSMFDFEF, NULL, 0, resp, &resplen);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "ISO Select application `%s` " _RED_("failed"), (char *)dfname);
            return res;
        }

        if (resplen > 0)
            PrintAndLogEx(FAILED, "Application " _CYAN_("FCI template") " [%zu]%s", resplen, sprint_hex(resp, resplen));

        if (dfnamelen > 0)
            PrintAndLogEx(SUCCESS, "Application `%s` selected " _GREEN_("succesfully"), (char *)dfname);
        else
            PrintAndLogEx(SUCCESS, "PICC MF selected " _GREEN_("succesfully"));
    } else {
        res = DesfireSelectAndAuthenticateEx(&dctx, securechann, appid, true, verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "Select application 0x%06x " _RED_("failed") " ", appid);
            return res;
        }

        PrintAndLogEx(SUCCESS, "Application 0x%06x selected " _GREEN_("succesfully") " ", appid);
    }

    if (fileisoidpresent) {
        res = DesfireSelectEx(&dctx, false, ISWIsoID, fileisoid, NULL);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "Select file 0x%04x " _RED_("failed") " ", fileisoid);
            return res;
        }

        PrintAndLogEx(SUCCESS, "File 0x%04x selected " _GREEN_("succesfully") " ", fileisoid);
    }

    DropField();
    return res;
}

static int CmdHF14ADesISOSelectISOFID(DesfireContext_t *dctx, uint16_t fileid, uint8_t *resp, size_t *resplen, bool fieldon) {
    // ISO 7816 SELECT FILE command: CLA=00, INS=A4, P1=00, P2=00, Lc=2
    uint8_t data[2] = {0};
    Uint2byteToMemBe(data, fileid);

    return DesfireISOSelectEx(dctx, fieldon, ISSMFDFEF, data, sizeof(data), resp, resplen);
}

static int CmdHF14ADesSelectISOFID(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes selectisofid",
                  "Select file via ISO Select command by 2-byte ISO file identifier.\n"
                  "Optionally preselect an application by AID or DF name before selecting the file.",
                  "hf mfdes selectisofid --isofid e104 -> select file 0xE104\n"
                  "hf mfdes selectisofid --aid 123456 --isofid 00ef -> select file 0x00EF in app 0x123456\n"
                  "hf mfdes selectisofid --dfname D2760000850100 --isofid 00ef --apdu -> select file 0x00EF after DF name selection and show APDU logs");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 1-16 hex bytes, big endian )"),
        arg_str0(NULL, "isofid",  "<hex>", "File ISO ID ( ISO EF ID ) ( 2 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    DesfireISOSelectWay selectway = ISWDFName;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 4,
                                         &securechann, DCMNone, &appid, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t isoid = 0x0000;
    bool isoidpresent = false;
    if (CLIGetUint32Hex(ctx, 5, 0x0000, &isoid, &isoidpresent, 2, "File ISO ID must have 2 hex bytes")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (!isoidpresent) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "File ISO ID is required");
        return PM3_EINVARG;
    }

    bool aidpresent = (arg_get_str(ctx, 3)->count > 0);
    bool preselect = aidpresent || (dctx.selectedDFNameLen > 0);
    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    uint8_t resp[250] = {0};
    size_t resplen = 0;
    if (preselect) {
        res = DesfireSelectAndAuthenticateW(&dctx, securechann, selectway, appid, false, 0, true, verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            PrintAndLogEx(FAILED, "Application preselect " _RED_("failed"));
            return res;
        }
    }

    res = CmdHF14ADesISOSelectISOFID(&dctx, isoid, resp, &resplen, !preselect);
    if (res != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(FAILED, "ISO Select file 0x%04x " _RED_("failed"), isoid);
        return res;
    }

    if (resplen > 0 && verbose) {
        PrintAndLogEx(INFO, "File select response [%zu] %s", resplen, sprint_hex(resp, resplen));
    }

    PrintAndLogEx(SUCCESS, "File 0x%04x selected " _GREEN_("succesfully"), isoid);
    DropField();
    return PM3_SUCCESS;
}


typedef struct {
    uint32_t current;
    uint32_t step;
    uint64_t total_count;
    uint64_t generated_count;
} mfdes_bruteaid_generator_full_t;

typedef struct {
    uint8_t alphabet[100];
    size_t alphabet_len;
    size_t idx0;
    size_t idx1;
    size_t idx2;
    uint32_t id_start;
    uint32_t id_end;
    uint32_t step;
    uint64_t ordinal;
    uint64_t total_count;
    uint64_t generated_count;
    bool exhausted;
} mfdes_bruteaid_generator_ascii_t;

typedef struct {
    uint32_t *aids;
    size_t aids_count;
    size_t idx;
    uint32_t step;
    uint64_t ordinal;
    uint64_t total_count;
    uint64_t generated_count;
} mfdes_bruteaid_generator_dictionary_t;

typedef struct {
    mfdes_bruteaid_preset_t preset;
    uint64_t total_count;
    union {
        mfdes_bruteaid_generator_full_t full;
        mfdes_bruteaid_generator_ascii_t ascii;
        mfdes_bruteaid_generator_dictionary_t dictionary;
    } g;
} mfdes_bruteaid_generator_t;

static void mfdesBruteAIDGeneratorFullInit(mfdes_bruteaid_generator_full_t *gen, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->current = id_start;
    gen->step = step;
    gen->total_count = ((uint64_t)(id_end - id_start) / step) + 1;
}

static bool mfdesBruteAIDGeneratorFullNext(mfdes_bruteaid_generator_full_t *gen, uint32_t *id, float *progress) {
    if (gen->generated_count >= gen->total_count) {
        return false;
    }

    *id = gen->current;
    *progress = (gen->total_count > 1) ? (100.0f * (float)gen->generated_count / (float)(gen->total_count - 1)) : 100.0f;

    gen->generated_count++;
    if (gen->generated_count < gen->total_count) {
        gen->current += gen->step;
    }
    return true;
}

static void mfdesBruteAIDGeneratorAsciiInit(mfdes_bruteaid_generator_ascii_t *gen, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->id_start = id_start;
    gen->id_end = id_end;
    gen->step = step;

    for (uint8_t b = 0x09; b <= 0x0D; b++) {
        gen->alphabet[gen->alphabet_len++] = b;
    }
    for (uint16_t b = 0x20; b <= 0x7E; b++) {
        gen->alphabet[gen->alphabet_len++] = (uint8_t)b;
    }

    uint64_t all_candidates = 0;
    for (size_t b2 = 0; b2 < gen->alphabet_len; b2++) {
        for (size_t b1 = 0; b1 < gen->alphabet_len; b1++) {
            for (size_t b0 = 0; b0 < gen->alphabet_len; b0++) {
                uint32_t id = ((uint32_t)gen->alphabet[b0]) | ((uint32_t)gen->alphabet[b1] << 8) | ((uint32_t)gen->alphabet[b2] << 16);
                if (id >= id_start && id <= id_end) {
                    all_candidates++;
                }
            }
        }
    }

    gen->total_count = (all_candidates + step - 1) / step;
    gen->exhausted = (gen->total_count == 0);
}

static void mfdesBruteAIDGeneratorNumbersInit(mfdes_bruteaid_generator_ascii_t *gen, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->id_start = id_start;
    gen->id_end = id_end;
    gen->step = step;

    for (uint8_t b = 0x30; b <= 0x39; b++) {
        gen->alphabet[gen->alphabet_len++] = b;
    }

    uint64_t all_candidates = 0;
    for (size_t b2 = 0; b2 < gen->alphabet_len; b2++) {
        for (size_t b1 = 0; b1 < gen->alphabet_len; b1++) {
            for (size_t b0 = 0; b0 < gen->alphabet_len; b0++) {
                uint32_t id = ((uint32_t)gen->alphabet[b0]) | ((uint32_t)gen->alphabet[b1] << 8) | ((uint32_t)gen->alphabet[b2] << 16);
                if (id >= id_start && id <= id_end) {
                    all_candidates++;
                }
            }
        }
    }

    gen->total_count = (all_candidates + step - 1) / step;
    gen->exhausted = (gen->total_count == 0);
}

static void mfdesBruteAIDGeneratorLettersInit(mfdes_bruteaid_generator_ascii_t *gen, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->id_start = id_start;
    gen->id_end = id_end;
    gen->step = step;

    for (uint8_t b = 'A'; b <= 'Z'; b++) {
        gen->alphabet[gen->alphabet_len++] = b;
    }
    for (uint8_t b = 'a'; b <= 'z'; b++) {
        gen->alphabet[gen->alphabet_len++] = b;
    }

    uint64_t all_candidates = 0;
    for (size_t b2 = 0; b2 < gen->alphabet_len; b2++) {
        for (size_t b1 = 0; b1 < gen->alphabet_len; b1++) {
            for (size_t b0 = 0; b0 < gen->alphabet_len; b0++) {
                uint32_t id = ((uint32_t)gen->alphabet[b0]) | ((uint32_t)gen->alphabet[b1] << 8) | ((uint32_t)gen->alphabet[b2] << 16);
                if (id >= id_start && id <= id_end) {
                    all_candidates++;
                }
            }
        }
    }

    gen->total_count = (all_candidates + step - 1) / step;
    gen->exhausted = (gen->total_count == 0);
}

static int mfdesBruteAIDGeneratorDictionaryInit(mfdes_bruteaid_generator_dictionary_t *gen, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->step = step;

    char *path = NULL;
    int res = searchFile(&path, RESOURCES_SUBDIR, "aid_desfire", ".json", true);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Cannot locate aid_desfire dictionary file");
        return PM3_EFILE;
    }

    json_error_t error;
    json_t *root = json_load_file(path, 0, &error);
    free(path);
    if (root == NULL) {
        PrintAndLogEx(ERR, "Failed to load aid_desfire dictionary: line %d: %s", error.line, error.text);
        return PM3_ESOFT;
    }

    if (json_is_array(root) == false) {
        PrintAndLogEx(ERR, "Invalid aid_desfire dictionary format ( root must be array )");
        json_decref(root);
        return PM3_ESOFT;
    }

    size_t max_count = json_array_size(root);
    if (max_count == 0) {
        json_decref(root);
        return PM3_SUCCESS;
    }

    if (max_count > (SIZE_MAX / (2 * sizeof(uint32_t)))) {
        json_decref(root);
        return PM3_EMALLOC;
    }

    size_t alloc_count = max_count * 2;
    gen->aids = calloc(alloc_count, sizeof(uint32_t));
    if (gen->aids == NULL) {
        json_decref(root);
        return PM3_EMALLOC;
    }

    for (size_t i = 0; i < max_count; i++) {
        json_t *entry = json_array_get(root, i);
        if (json_is_object(entry) == false) {
            continue;
        }

        json_t *aid_j = json_object_get(entry, "AID");
        if (json_is_string(aid_j) == false) {
            continue;
        }

        const char *aid_str = json_string_value(aid_j);
        if (aid_str == NULL || strlen(aid_str) != 6) {
            continue;
        }

        bool is_hex = true;
        for (int c = 0; c < 6; c++) {
            if (isxdigit((uint8_t)aid_str[c]) == 0) {
                is_hex = false;
                break;
            }
        }
        if (is_hex == false) {
            continue;
        }

        uint32_t aid = 0;
        if (sscanf(aid_str, "%x", &aid) != 1) {
            continue;
        }
        aid &= 0xFFFFFF;

        // People may fill in AID values in different byte orders
        // so we will try both big endian and little endian variants of the AID
        uint32_t aid_variants[] = {
            aid,
            ((aid & 0x0000FFU) << 16) | (aid & 0x00FF00U) | ((aid & 0xFF0000U) >> 16)
        };

        for (size_t v = 0; v < ARRAYLEN(aid_variants); v++) {
            uint32_t candidate = aid_variants[v];
            if (candidate < id_start || candidate > id_end) {
                continue;
            }

            bool exists = false;
            for (size_t j = 0; j < gen->aids_count; j++) {
                if (gen->aids[j] == candidate) {
                    exists = true;
                    break;
                }
            }
            if (exists == false) {
                gen->aids[gen->aids_count++] = candidate;
            }
        }
    }
    json_decref(root);

    gen->total_count = (gen->aids_count + step - 1) / step;
    return PM3_SUCCESS;
}

static bool mfdesBruteAIDGeneratorAsciiNext(mfdes_bruteaid_generator_ascii_t *gen, uint32_t *id, float *progress) {
    while (gen->exhausted == false) {
        uint32_t candidate = ((uint32_t)gen->alphabet[gen->idx0]) |
                             ((uint32_t)gen->alphabet[gen->idx1] << 8) |
                             ((uint32_t)gen->alphabet[gen->idx2] << 16);

        gen->idx0++;
        if (gen->idx0 >= gen->alphabet_len) {
            gen->idx0 = 0;
            gen->idx1++;
            if (gen->idx1 >= gen->alphabet_len) {
                gen->idx1 = 0;
                gen->idx2++;
                if (gen->idx2 >= gen->alphabet_len) {
                    gen->exhausted = true;
                }
            }
        }

        if (candidate < gen->id_start || candidate > gen->id_end) {
            continue;
        }

        if ((gen->ordinal++ % gen->step) != 0) {
            continue;
        }

        *id = candidate;
        *progress = (gen->total_count > 1) ? (100.0f * (float)gen->generated_count / (float)(gen->total_count - 1)) : 100.0f;

        gen->generated_count++;
        if (gen->generated_count >= gen->total_count) {
            gen->exhausted = true;
        }
        return true;
    }

    return false;
}

static bool mfdesBruteAIDGeneratorDictionaryNext(mfdes_bruteaid_generator_dictionary_t *gen, uint32_t *id, float *progress) {
    while (gen->idx < gen->aids_count) {
        uint32_t candidate = gen->aids[gen->idx++];
        if ((gen->ordinal++ % gen->step) != 0) {
            continue;
        }

        *id = candidate;
        *progress = (gen->total_count > 1) ? (100.0f * (float)gen->generated_count / (float)(gen->total_count - 1)) : 100.0f;

        gen->generated_count++;
        return true;
    }

    return false;
}

static void mfdesBruteAIDGeneratorFree(mfdes_bruteaid_generator_t *gen) {
    if (gen->preset == MFDES_BRUTEAID_PRESET_DICTIONARY) {
        free(gen->g.dictionary.aids);
        gen->g.dictionary.aids = NULL;
        gen->g.dictionary.aids_count = 0;
    }
}

static int mfdesBruteAIDGeneratorInit(mfdes_bruteaid_generator_t *gen, mfdes_bruteaid_preset_t preset, uint32_t id_start, uint32_t id_end, uint32_t step) {
    memset(gen, 0, sizeof(*gen));
    gen->preset = preset;

    if (preset == MFDES_BRUTEAID_PRESET_ASCII) {
        mfdesBruteAIDGeneratorAsciiInit(&gen->g.ascii, id_start, id_end, step);
        gen->total_count = gen->g.ascii.total_count;
    } else if (preset == MFDES_BRUTEAID_PRESET_NUMBERS) {
        mfdesBruteAIDGeneratorNumbersInit(&gen->g.ascii, id_start, id_end, step);
        gen->total_count = gen->g.ascii.total_count;
    } else if (preset == MFDES_BRUTEAID_PRESET_LETTERS) {
        mfdesBruteAIDGeneratorLettersInit(&gen->g.ascii, id_start, id_end, step);
        gen->total_count = gen->g.ascii.total_count;
    } else if (preset == MFDES_BRUTEAID_PRESET_DICTIONARY) {
        int res = mfdesBruteAIDGeneratorDictionaryInit(&gen->g.dictionary, id_start, id_end, step);
        if (res != PM3_SUCCESS) {
            return res;
        }
        gen->total_count = gen->g.dictionary.total_count;
    } else if (preset == MFDES_BRUTEAID_PRESET_MAD) {
        mfdesBruteAIDGeneratorFullInit(&gen->g.full, id_start, id_end, MFDES_BRUTEAID_MAD_STEP);
        gen->total_count = gen->g.full.total_count;
    } else {
        mfdesBruteAIDGeneratorFullInit(&gen->g.full, id_start, id_end, step);
        gen->total_count = gen->g.full.total_count;
    }
    return PM3_SUCCESS;
}

static bool mfdesBruteAIDGeneratorNext(mfdes_bruteaid_generator_t *gen, uint32_t *id, float *progress) {
    if (gen->preset == MFDES_BRUTEAID_PRESET_ASCII ||
            gen->preset == MFDES_BRUTEAID_PRESET_NUMBERS ||
            gen->preset == MFDES_BRUTEAID_PRESET_LETTERS) {
        return mfdesBruteAIDGeneratorAsciiNext(&gen->g.ascii, id, progress);
    } else if (gen->preset == MFDES_BRUTEAID_PRESET_DICTIONARY) {
        return mfdesBruteAIDGeneratorDictionaryNext(&gen->g.dictionary, id, progress);
    }
    return mfdesBruteAIDGeneratorFullNext(&gen->g.full, id, progress);
}

static int DesfireGetDelegatedInfoNoFieldOn(DesfireContext_t *dctx, uint16_t damslot, uint8_t *resp, size_t *resplen) {
    uint8_t data[2] = {0};
    Uint2byteToMemLe(data, damslot);

    uint8_t xresp[16] = {0};
    size_t xresplen = 0;
    uint8_t respcode = 0xFF;

    int res = DesfireExchangeEx(false, dctx, MFDES_GET_DELEGATE_INFO, data, sizeof(data), &respcode, xresp, &xresplen, true, 0);
    if (res != PM3_SUCCESS) {
        if (res == PM3_EAPDU_FAIL && respcode == 0xFF && xresplen == 0) {
            return PM3_ECARDEXCHANGE;
        }
        return res;
    }

    if (respcode == 0xFF) {
        return PM3_ECARDEXCHANGE;
    }

    if (respcode != MFDES_S_OPERATION_OK) {
        DesfireClearSession(dctx);
        return PM3_EAPDU_FAIL;
    }

    if (xresplen != 8) {
        return PM3_EAPDU_FAIL;
    }

    if (resplen) {
        *resplen = xresplen;
    }

    if (resp) {
        memcpy(resp, xresp, xresplen);
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesBruteApps(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes bruteaid",
                  "Recover AIDs by bruteforce.\n"
                  "WARNING: This command takes a loooong time",
                  "hf mfdes bruteaid                    -> Search all apps\n"
                  "hf mfdes bruteaid --preset mad            -> Search MAD range preset ( default start F0000F, step 16; can override start )\n"
                  "hf mfdes bruteaid --preset ascii          -> Search with ASCII printable + whitespace bytes only\n"
                  "hf mfdes bruteaid --preset numbers        -> Search with numeric bytes ( '0'..'9' ) only\n"
                  "hf mfdes bruteaid --preset letters        -> Search with letter bytes ( 'A'..'Z','a'..'z' ) only\n"
                  "hf mfdes bruteaid --preset dictionary     -> Search AIDs from `aid_desfire` dictionary ( direct + inverted byte order )");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "start", "<hex>", "Starting App ID as hex bytes ( 3 bytes, big endian )"),
        arg_str0(NULL, "end",   "<hex>", "Last App ID as hex bytes ( 3 bytes, big endian )"),
        arg_int0("i",  "step",  "<dec>", "Increment step when bruteforcing"),
        arg_str0(NULL, "preset", "<full|ascii|numbers|letters|dictionary|mad>", "Bruteforce candidate preset ( `full` default, `ascii` printable + whitespace, `numbers` = '0'..'9', `letters` = 'A'..'Z'+'a'..'z', `dictionary` = aid_desfire list with direct + inverted byte order, `mad` = step 16 with default start F0000F unless --start is provided )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &securechann, DCMNone, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t startAid[3] = {0};
    uint8_t endAid[3] = {0xFF, 0xFF, 0xFF};
    int startLen = 0;
    int endLen = 0;
    CLIGetHexWithReturn(ctx, 1, startAid, &startLen);
    CLIGetHexWithReturn(ctx, 2, endAid, &endLen);
    int idIncrementArg = arg_get_int_def(ctx, 3, 1);

    int preset = MFDES_BRUTEAID_PRESET_FULL;
    if (CLIGetOptionList(arg_get_str(ctx, 4), mfdesBruteAIDPresetOpts, &preset)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    CLIParserFree(ctx);

    if (idIncrementArg <= 0) {
        PrintAndLogEx(ERR, "Increment step should be greater than zero");
        return PM3_EINVARG;
    }
    uint32_t idIncrement = (uint32_t)idIncrementArg;

    // tru select PICC
    res = DesfireSelectAIDHex(&dctx, 0x000000, false, 0);
    if (res != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(FAILED, "Desfire PICC level select " _RED_("failed") ". Maybe wrong card or no card in the field.");
        return res;
    }

    reverse_array(startAid, 3);
    reverse_array(endAid, 3);

    uint32_t idStart = DesfireAIDByteToUint(startAid);
    uint32_t idEnd = DesfireAIDByteToUint(endAid);

    // TODO: We need to check the tag version, EV1 should stop after 26 apps are found
    if (preset == MFDES_BRUTEAID_PRESET_MAD) {
        if (startLen == 0) {
            idStart = MFDES_BRUTEAID_MAD_START;
        }
        idIncrement = MFDES_BRUTEAID_MAD_STEP;
    }

    if (idStart > idEnd) {
        PrintAndLogEx(ERR, "Start should be lower than end. start: %06x end: %06x", idStart, idEnd);
        return PM3_EINVARG;
    }

    const char *preset_name = CLIGetOptionListStr(mfdesBruteAIDPresetOpts, preset);
    if (preset_name == NULL) {
        preset_name = "unknown";
    }

    mfdes_bruteaid_generator_t generator = {0};
    res = mfdesBruteAIDGeneratorInit(&generator, (mfdes_bruteaid_preset_t)preset, idStart, idEnd, idIncrement);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (generator.total_count == 0) {
        PrintAndLogEx(WARNING, "No AID candidates in selected range/preset");
        mfdesBruteAIDGeneratorFree(&generator);
        DropField();
        return PM3_SUCCESS;
    }

    if (preset == MFDES_BRUTEAID_PRESET_ASCII ||
            preset == MFDES_BRUTEAID_PRESET_NUMBERS ||
            preset == MFDES_BRUTEAID_PRESET_LETTERS ||
            preset == MFDES_BRUTEAID_PRESET_DICTIONARY) {
        PrintAndLogEx(INFO, "Bruteforcing with preset " _YELLOW_("%s") " candidates " _YELLOW_("%llu"),
                      preset_name, (unsigned long long)generator.total_count);
    } else {
        PrintAndLogEx(INFO, "Bruteforcing with preset " _YELLOW_("%s") " range " _YELLOW_("%06x") "-" _YELLOW_("%06x") " step " _YELLOW_("%u") " candidates " _YELLOW_("%llu"),
                      preset_name, idStart, idEnd, idIncrement, (unsigned long long)generator.total_count);
    }
    if (preset == MFDES_BRUTEAID_PRESET_FULL) {
        PrintAndLogEx(INFO, "Enumerating through all AIDs manually, this will take a while!");
    }
    if (preset == MFDES_BRUTEAID_PRESET_DICTIONARY) {
        PrintAndLogEx(INFO, "Dictionary source: `aid_desfire` ( direct + inverted byte order )");
    }

    uint32_t id = 0;
    float progress = 0;
    while (mfdesBruteAIDGeneratorNext(&generator, &id, &progress)) {
        if (kbd_enter_pressed()) {
            break;
        }

        PrintAndLogEx(INPLACE, "Brute DESFire AID Progress " _YELLOW_("%0.1f") "%%   current AID: %06X", progress, id);

        res = DesfireSelectAIDHexNoFieldOn(&dctx, id);
        if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
            for (int attempt = 1; attempt <= MFDES_BRUTEAID_RESELECT_ATTEMPTS; attempt++) {
                PROMPT_CLEARLINE;
                PrintAndLogEx(WARNING, "No card response while checking AID " _YELLOW_("%06X") ". Reselecting card ( %d/%d )...",
                              id, attempt, MFDES_BRUTEAID_RESELECT_ATTEMPTS);

                msleep(MFDES_BRUTEAID_RESELECT_WAIT_MS);

                res = DesfireSelectAIDHex(&dctx, 0x000000, false, 0);
                if (res != PM3_SUCCESS) {
                    if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
                        continue;
                    }
                    break;
                }

                res = DesfireSelectAIDHexNoFieldOn(&dctx, id);
                if (res == PM3_SUCCESS || res == PM3_EAPDU_FAIL ||
                        (res != PM3_ECARDEXCHANGE && res != PM3_ETIMEOUT && res != PM3_ERFTRANS)) {
                    break;
                }
            }

            if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
                PrintAndLogEx(FAILED, "Card is not responding after %d reselect attempts. Aborting at AID " _YELLOW_("%06X"),
                              MFDES_BRUTEAID_RESELECT_ATTEMPTS, id);
                mfdesBruteAIDGeneratorFree(&generator);
                DropField();
                return res;
            }
        }

        if (res == PM3_SUCCESS) {
            PROMPT_CLEARLINE;
            PrintAndLogEx(SUCCESS, "Found New DESFire AID " _GREEN_("%06X"), id);
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, _GREEN_("Done!"));
    mfdesBruteAIDGeneratorFree(&generator);
    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesBruteISOFIDs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes bruteisofid",
                  "Recover ISO file IDs by bruteforce.\n"
                  "WARNING: This command takes a loooong time",
                  "hf mfdes bruteisofid --aid 123456     -> bruteforce ISO file IDs for application 123456\n"
                  "hf mfdes bruteisofid --start 0000 --end 0fff -> bruteforce specific file ISO ID range");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_str0(NULL, "start",   "<hex>", "Starting File ISO ID ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "end",     "<hex>", "Last File ISO ID ( 2 hex bytes, big endian )"),
        arg_int0(NULL, "step",    "<dec>", "Increment step when bruteforcing"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 5,
                                         &securechann, DCMNone, &appid, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t isoidStart = 0x0000;
    if (CLIGetUint32Hex(ctx, 6, 0x0000, &isoidStart, NULL, 2, "File ISO ID start must have 2 hex bytes")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t isoidEnd = 0xFFFF;
    if (CLIGetUint32Hex(ctx, 7, 0xFFFF, &isoidEnd, NULL, 2, "File ISO ID end must have 2 hex bytes")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int stepArg = arg_get_int_def(ctx, 8, 1);
    CLIParserFree(ctx);

    if (stepArg <= 0) {
        PrintAndLogEx(ERR, "Increment step should be greater than zero");
        return PM3_EINVARG;
    }
    uint32_t step = (uint32_t)stepArg;

    if (isoidStart > isoidEnd) {
        PrintAndLogEx(ERR, "Start should be lower than or equal to end. start: %04x end: %04x", isoidStart, isoidEnd);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);

    res = DesfireSelectAndAuthenticateW(&dctx, securechann, selectway, appid, false, 0, true, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint64_t totalCount = ((isoidEnd - isoidStart) / step) + 1;
    uint64_t tested = 0;
    uint64_t found = 0;

    PrintAndLogEx(INFO, "Bruteforcing file ISO IDs range " _YELLOW_("%04x") "-" _YELLOW_("%04x") " step " _YELLOW_("%u") " candidates " _YELLOW_("%llu"),
                  isoidStart, isoidEnd, step, (unsigned long long)totalCount);

    if (totalCount > 0x7fffffffULL) {
        PrintAndLogEx(INFO, "Enumerating through all File IDs manually, this will take a while!");
    }

    for (uint32_t isofid = isoidStart;; isofid += step) {
        if (kbd_enter_pressed()) {
            break;
        }

        tested++;
        float progress = (totalCount > 0) ? ((float)tested / (float)totalCount) * 100.0f : 100.0f;
        PrintAndLogEx(INPLACE, "Brute DESFire ISO File ID Progress " _YELLOW_("%0.1f") "%%   current ID: %04X", progress, isofid);

        uint8_t resp[250] = {0};
        size_t resplen = 0;
        uint8_t *resp_p = verbose ? resp : NULL;
        size_t *resplen_p = verbose ? &resplen : NULL;
        res = CmdHF14ADesISOSelectISOFID(&dctx, isofid, resp_p, resplen_p, false);

        if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
            for (int attempt = 1; attempt <= MFDES_BRUTEFID_RESELECT_ATTEMPTS; attempt++) {
                PROMPT_CLEARLINE;
                PrintAndLogEx(WARNING, "No card response while checking ISO ID " _YELLOW_("%04X") ". Reselecting card ( %d/%d )...",
                              isofid, attempt, MFDES_BRUTEFID_RESELECT_ATTEMPTS);

                msleep(MFDES_BRUTEFID_RESELECT_WAIT_MS);

                res = DesfireSelectAndAuthenticateW(&dctx, securechann, selectway, appid, false, 0, true, verbose);
                if (res != PM3_SUCCESS) {
                    continue;
                }

                res = CmdHF14ADesISOSelectISOFID(&dctx, isofid, resp_p, resplen_p, false);
                if (res == PM3_SUCCESS || res == PM3_EAPDU_FAIL ||
                        (res != PM3_ECARDEXCHANGE && res != PM3_ETIMEOUT && res != PM3_ERFTRANS)) {
                    break;
                }
            }

            if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
                PrintAndLogEx(FAILED, "Card is not responding after %d reselect attempts. Aborting at ISO ID " _YELLOW_("%04X"),
                              MFDES_BRUTEFID_RESELECT_ATTEMPTS, isofid);
                DropField();
                return res;
            }
        }

        if (res == PM3_SUCCESS) {
            found++;
            PROMPT_CLEARLINE;
            PrintAndLogEx(SUCCESS, "Found new ISO file ID " _GREEN_("0x%04X"), isofid);
            if (verbose && resplen > 0) {
                PrintAndLogEx(INFO, "Response [%zu] " _CYAN_("%s"), resplen, sprint_hex(resp, resplen));
            }
        } else {
            // Non-success status means no file with this identifier
        }

        if (isoidEnd - isofid < step) {
            break;
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Done! Found " _GREEN_("%llu") " matching file ISO ID candidate(s)",
                  (unsigned long long)found);
    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesBruteDAMSlots(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes brutedamslot",
                  "Recover DAM slot to delegated AID mappings by bruteforce.\n"
                  "WARNING: This command takes a loooong time",
                  "hf mfdes brutedamslot                                  -> bruteforce all DAM slots\n"
                  "hf mfdes brutedamslot --start 0000 --end 00ff         -> bruteforce specific DAM slot range\n"
                  "hf mfdes brutedamslot --step 16                        -> bruteforce DAM slots with step 16\n"
                  "hf mfdes brutedamslot --no-auth                        -> execute without authentication");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number ( default: 0 / PICC key )"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "start",   "<hex>", "Starting DAM slot ( 2 hex bytes, little endian on card )"),
        arg_str0(NULL, "end",     "<hex>", "Last DAM slot ( 2 hex bytes, little endian on card )"),
        arg_int0(NULL, "step",    "<dec>", "Increment step when bruteforcing DAM slots"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    int keynum = arg_get_int_def(ctx, 3, 0x00);
    if (keynum < 0 || keynum > 0xFF) {
        CLIParserFree(ctx);
        PrintAndLogEx(ERR, "Key number must be in range 0..255");
        return PM3_EINVARG;
    }

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0,
                                         &securechann, (noauth) ? DCMPlain : DCMMACed, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    dctx.keyNum = keynum & 0xFF;

    uint32_t damslotStart = 0x0000;
    if (CLIGetUint32Hex(ctx, 11, 0x0000, &damslotStart, NULL, 2, "DAM slot start must have 2 hex bytes")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t damslotEnd = 0xFFFF;
    if (CLIGetUint32Hex(ctx, 12, 0xFFFF, &damslotEnd, NULL, 2, "DAM slot end must have 2 hex bytes")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int stepArg = arg_get_int_def(ctx, 13, 1);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (stepArg <= 0) {
        PrintAndLogEx(ERR, "Increment step should be greater than zero");
        return PM3_EINVARG;
    }
    uint32_t step = (uint32_t)stepArg;

    if (damslotStart > damslotEnd) {
        PrintAndLogEx(ERR, "Start should be lower than or equal to end. start: %04x end: %04x", damslotStart, damslotEnd);
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint64_t totalCount = ((damslotEnd - damslotStart) / step) + 1;
    uint64_t tested = 0;
    uint64_t found = 0;

    PrintAndLogEx(INFO, "Bruteforcing DAM slots range " _YELLOW_("%04x") "-" _YELLOW_("%04x") " step " _YELLOW_("%u") " candidates " _YELLOW_("%llu"),
                  damslotStart, damslotEnd, step, (unsigned long long)totalCount);

    for (uint32_t damslot = damslotStart;; damslot += step) {
        if (kbd_enter_pressed()) {
            break;
        }

        tested++;
        float progress = (totalCount > 0) ? ((float)tested / (float)totalCount) * 100.0f : 100.0f;
        PrintAndLogEx(INPLACE, "Brute DESFire DAM slot Progress " _YELLOW_("%0.1f") "%%   current slot: %04X", progress, damslot);

        uint8_t resp[16] = {0};
        size_t resplen = 0;
        res = DesfireGetDelegatedInfoNoFieldOn(&dctx, damslot & 0xffff, resp, &resplen);

        if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
            for (int attempt = 1; attempt <= MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS; attempt++) {
                PROMPT_CLEARLINE;
                PrintAndLogEx(WARNING, "No card response while checking DAM slot " _YELLOW_("%04X") ". Reselecting card ( %d/%d )...",
                              damslot, attempt, MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS);

                msleep(MFDES_BRUTEDAMSLOT_RESELECT_WAIT_MS);

                res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
                if (res != PM3_SUCCESS) {
                    if (res != PM3_ECARDEXCHANGE && res != PM3_ETIMEOUT && res != PM3_ERFTRANS) {
                        res = PM3_ECARDEXCHANGE;
                    }
                    continue;
                }

                res = DesfireGetDelegatedInfoNoFieldOn(&dctx, damslot & 0xffff, resp, &resplen);
                if (res == PM3_SUCCESS || res == PM3_EAPDU_FAIL ||
                        (res != PM3_ECARDEXCHANGE && res != PM3_ETIMEOUT && res != PM3_ERFTRANS)) {
                    break;
                }
            }

            if (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS) {
                PrintAndLogEx(FAILED, "Card is not responding after %d reselect attempts. Aborting at DAM slot " _YELLOW_("%04X"),
                              MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS, damslot);
                DropField();
                return res;
            }
        }

        if (res == PM3_EAPDU_FAIL && noauth == false) {
            bool restored = false;
            int authres = DesfireAuthenticate(&dctx, securechann, verbose);

            // An APDU-level failure on GetDelegatedInfo drops the authenticated state.
            // Try to restore auth in-place first, then fall back to a full reselect.
            if (authres == PM3_SUCCESS && DesfireIsAuthenticated(&dctx)) {
                restored = true;
            }

            for (int attempt = 1; attempt <= MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS && restored == false; attempt++) {
                PROMPT_CLEARLINE;
                PrintAndLogEx(WARNING, "Lost authentication after DAM slot " _YELLOW_("%04X") ". Reselecting card ( %d/%d )...",
                              damslot, attempt, MFDES_BRUTEDAMSLOT_RESELECT_ATTEMPTS);

                msleep(MFDES_BRUTEDAMSLOT_RESELECT_WAIT_MS);

                authres = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, false, verbose);
                if (authres == PM3_SUCCESS && DesfireIsAuthenticated(&dctx)) {
                    restored = true;
                    break;
                }
            }

            if (restored == false) {
                PROMPT_CLEARLINE;
                PrintAndLogEx(FAILED, "Failed to restore authentication after DAM slot " _YELLOW_("%04X"),
                              damslot);
                DropField();
                return PM3_ECARDEXCHANGE;
            }
        }

        if (res == PM3_SUCCESS) {
            uint32_t delegatedaid = MemLeToUint3byte(&resp[5]);
            PROMPT_CLEARLINE;
            if (delegatedaid == 0x000000) {
                PrintAndLogEx(SUCCESS, "DAM slot 0x%04X ver 0x%02X AID " _YELLOW_("0x%06X") " ( " _YELLOW_("empty") " )",
                              damslot, resp[0], delegatedaid);
            } else {
                PrintAndLogEx(SUCCESS, "DAM slot 0x%04X ver 0x%02X AID " _GREEN_("0x%06X"),
                              damslot, resp[0], delegatedaid);
            }
            found++;
            if (verbose && resplen > 0) {
                PrintAndLogEx(INFO, "Response [%zu] " _CYAN_("%s"), resplen, sprint_hex(resp, resplen));
            }
        }

        if (damslotEnd - damslot < step) {
            break;
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Done! Found " _GREEN_("%llu") " matching DAM slot candidate(s)",
                  (unsigned long long)found);
    DropField();
    return PM3_SUCCESS;
}

// MIAFRE DESFire Authentication
// keys:
// NR  DESC     KEYLENGTH
// ------------------------
// 1 = DES      8
// 2 = 3DES     16
// 3 = 3K 3DES  24
// 4 = AES      16
static int CmdHF14ADesAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes auth",
                  "Select application on the card. It selects app if it is a valid one or returns an error.",
                  "hf mfdes auth  -n 0 -t des -k 0000000000000000 --kdf none       -> select PICC level and authenticate with key num=0, key type=des, key=00..00 and key derivation = none\n"
                  "hf mfdes auth  -n 0 -t aes -k 00000000000000000000000000000000  -> select PICC level and authenticate with key num=0, key type=aes, key=00..00 and key derivation = none\n"
                  "hf mfdes auth  -n 0 -t des -k 0000000000000000 --save           -> select PICC level and authenticate and in case of successful authentication - save channel parameters to defaults\n"
                  "hf mfdes auth --aid 123456    -> select application 123456 and authenticate via parameters from `default` command\n"
                  "hf mfdes auth --dfname D2760000850100 -n 0 -t aes -k 00000000000000000000000000000000 -> select DF by name and authenticate");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>", "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of application for some parameters ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_lit0(NULL, "save",    "saves channels parameters to defaults if authentication succeeds"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMPlain, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    bool save = arg_get_lit(ctx, 14);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, false, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (dctx.selectedDFNameLen > 0) {
        PrintAndLogEx(SUCCESS, "DF selected and authenticated " _GREEN_("successfully"));
    } else if (DesfireMFSelected(selectway, id)) {
        PrintAndLogEx(SUCCESS, "PICC selected and authenticated " _GREEN_("succesfully"));
    } else {
        PrintAndLogEx(SUCCESS, "Application " _CYAN_("%s") " selected and authenticated " _GREEN_("succesfully"), DesfireWayIDStr(selectway, id));
    }

    PrintAndLogEx(SUCCESS, _CYAN_("Context: "));
    DesfirePrintContext(&dctx);

    if (save) {
        defaultKeyNum = dctx.keyNum;
        defaultAlgoId = dctx.keyType;
        memcpy(defaultKey, dctx.key, DESFIRE_MAX_KEY_SIZE);
        defaultKdfAlgo = dctx.kdfAlgo;
        defaultKdfInputLen = dctx.kdfInputLen;
        memcpy(defaultKdfInput, dctx.kdfInput, sizeof(dctx.kdfInput));
        defaultSecureChannel = securechann;
        defaultCommSet = dctx.cmdSet;
        defaultCommMode = dctx.commMode;

        PrintAndLogEx(SUCCESS, "Context saved to defaults " _GREEN_("succesfully") ". You can check them by command " _YELLOW_("hf mfdes default"));
    }

    DropField();
    return res;
}

static int CmdHF14ADesSetConfiguration(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes setconfig",
                  "Set card configuration. \n"
                  "WARNING! Danger zone!\n"
                  "Needs to provide card's master key and works if not blocked by config.",
                  "More about options MF2DLHX0.pdf.\n"
                  "Options list:\n"
                  "  00h PICC configuration.\n"
                  "  02h ATS update.\n"
                  "  03h SAK update\n"
                  "  04h Secure Messaging Configuration.\n"
                  "  05h Capability data. ( here change for LRP in the Desfire Light [enable 00000000010000000000] )\n"
                  "  06h DF Name renaming ( one-time )\n"
                  "  08h File renaming ( one-time )\n"
                  "  09h Value file configuration ( one-time )\n"
                  "  0Ah Failed authentication counter setting [disable 00ffffffff]\n"
                  "  0Bh HW configuration\n"
                  "\n"
                  "hf mfdes setconfig --param 03 --data 0428               -> set SAK\n"
                  "hf mfdes setconfig --param 02 --data 0875778102637264   -> set ATS ( first byte - length )\n"
                  "hf mfdes setconfig --isoid df01 -t aes --schann ev2 --param 05 --data 00000000020000000000 -> set LRP mode enable for Desfire Light\n"
                  "hf mfdes setconfig --isoid df01 -t aes --schann ev2 --param 0a --data 00ffffffff           -> Disable failed auth counters for Desfire Light\n"
                  "hf mfdes setconfig --isoid df01 -t aes --schann lrp --param 0a --data 00ffffffff           -> Disable failed auth counters for Desfire Light via lrp");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>", "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of application for some parameters ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0("p",  "param",   "<hex>", "Parameter id ( 1 hex byte )"),
        arg_str0("d",  "data",    "<hex>", "Data for parameter ( 1..30 hex bytes )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t paramid = 0;
    if (CLIGetUint32Hex(ctx, 13, 0, &paramid, NULL, 1, "Parameter ID must have 1 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t param[250] = {0};
    int paramlen = sizeof(param);
    CLIGetHexWithReturn(ctx, 14, param, &paramlen);
    if (paramlen == 0) {
        PrintAndLogEx(ERR, "Parameter must have a data.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (paramlen > 50) {
        PrintAndLogEx(ERR, "Parameter data length must be less than 50 instead of %d.", paramlen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (verbose) {
        if (DesfireMFSelected(selectway, id)) {
            PrintAndLogEx(INFO, _CYAN_("PICC") " param ID: 0x%02x param[%d]: %s",
                          paramid,
                          paramlen,
                          sprint_hex(param, paramlen)
                         );
        } else {
            PrintAndLogEx(INFO, _CYAN_("%s %06x") " param ID: 0x%02x param[%d]: %s",
                          DesfireSelectWayToStr(selectway),
                          id,
                          paramid,
                          paramlen,
                          sprint_hex(param, paramlen)
                         );
        }
    }

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, false, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireSetConfiguration(&dctx, paramid, param, paramlen);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Set configuration 0x%02x ( %s )", paramid, _GREEN_("ok"));
    } else {
        PrintAndLogEx(FAILED, "Set configuration 0x%02x ( %s )", paramid, _RED_("failed"));
    }

    DropField();
    return res;
}

static int CmdHF14ADesChangeKey(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes changekey",
                  "Change PICC/Application key. Needs to provide keynum/key for a valid authentication ( may get from default parameters ).",
                  "Change crypto algorithm for PICC key is possible, \n"
                  "but for APP keys crypto algorithm is set by createapp command and can't be changed wo application delete\n"
                  "\n"
                  "hf mfdes changekey --aid 123456                                                                    -> execute with default factory setup. change des key 0 in the app 123456 from 00..00 to 00..00\n"
                  "hf mfdes changekey --isoid df01 -t aes --schann lrp --newkeyno 01                                  -> change key 01 via lrp channel"
                  "hf mfdes changekey -t des --newalgo aes --newkey 11223344556677889900112233445566 --newver a5      -> change card master key to AES one\n"
                  "hf mfdes changekey --aid 123456 -t aes --key 00000000000000000000000000000000 --newkey 11223344556677889900112233445566 -> change app master key\n"
                  "hf mfdes changekey --aid 123456 -t des -n 0 --newkeyno 1 --oldkey 5555555555555555 --newkey 1122334455667788  -> change key 1 with auth from key 0\n"
                  "hf mfdes changekey --aid 123456 -t 3tdea --newkey 112233445566778899001122334455667788990011223344            -> change 3tdea key 0 from default 00..00 to provided");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>", "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of application ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0(NULL, "oldalgo", "<DES|2TDEA|3TDEA|AES>", "Old key crypto algorithm"),
        arg_str0(NULL, "oldkey",  "<old key>", "Old key ( HEX 8(DES), 16(2TDEA or AES) or 24(3TDEA) bytes )"),
        arg_int0(NULL, "newkeyno", "<dec>", "Key number for change"),
        arg_str0(NULL, "newalgo", "<DES|2TDEA|3TDEA|AES>", "New key crypto algorithm"),
        arg_str0(NULL, "newkey",  "<hex>", "New key ( HEX 8(DES), 16(2TDEA or AES) or 24(3TDEA) bytes )"),
        arg_str0(NULL, "newver",  "<hex>", "Version of new key ( 1 hex byte )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    int oldkeytype = dctx.keyType;
    if (CLIGetOptionList(arg_get_str(ctx, 13), DesfireAlgoOpts, &oldkeytype)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    uint8_t oldkey[DESFIRE_MAX_KEY_SIZE] = {0};
    uint8_t keydata[200] = {0};
    int oldkeylen = sizeof(keydata);
    CLIGetHexWithReturn(ctx, 14, keydata, &oldkeylen);
    if (oldkeylen && oldkeylen != desfire_get_key_length(oldkeytype)) {
        PrintAndLogEx(ERR, "%s old key must have %d bytes length instead of %d.", CLIGetOptionListStr(DesfireAlgoOpts, oldkeytype), desfire_get_key_length(oldkeytype), oldkeylen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (oldkeylen)
        memcpy(oldkey, keydata, oldkeylen);

    uint8_t newkeynum = arg_get_int_def(ctx, 15, 0);

    int newkeytype = oldkeytype;
    if (CLIGetOptionList(arg_get_str(ctx, 16), DesfireAlgoOpts, &newkeytype)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    uint8_t newkey[DESFIRE_MAX_KEY_SIZE] = {0};
    memset(keydata, 0x00, sizeof(keydata));
    int keylen = sizeof(keydata);
    CLIGetHexWithReturn(ctx, 17, keydata, &keylen);
    if (keylen && keylen != desfire_get_key_length(newkeytype)) {
        PrintAndLogEx(ERR, "%s new key must have %d bytes length instead of %d.", CLIGetOptionListStr(DesfireAlgoOpts, newkeytype), desfire_get_key_length(newkeytype), keylen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (keylen)
        memcpy(newkey, keydata, keylen);

    uint32_t newkeyver = 0x100;
    if (CLIGetUint32Hex(ctx, 18, 0x100, &newkeyver, NULL, 1, "Key version must have 1 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    // if we change the same key
    if (oldkeylen == 0 && newkeynum == dctx.keyNum) {
        oldkeytype = dctx.keyType;
        memcpy(oldkey, dctx.key, desfire_get_key_length(dctx.keyType));
    }

    if (DesfireMFSelected(selectway, id)) {
        if (verbose)
            PrintAndLogEx(WARNING, "Changing the PICC level keys");
        PrintAndLogEx(INFO, _CYAN_("Changing PICC key"));
    } else {
        PrintAndLogEx(INFO, _CYAN_("Changing key for ") _YELLOW_("%s"), DesfireWayIDStr(selectway, id));
    }

    PrintAndLogEx(INFO, "auth key %d: %s [%d] %s", dctx.keyNum, CLIGetOptionListStr(DesfireAlgoOpts, dctx.keyType), desfire_get_key_length(dctx.keyType), sprint_hex(dctx.key, desfire_get_key_length(dctx.keyType)));
    PrintAndLogEx(INFO, "changing key number  " _YELLOW_("0x%02x") " ( %d )", newkeynum, newkeynum);
    PrintAndLogEx(INFO, "old key: %s [%d] %s", CLIGetOptionListStr(DesfireAlgoOpts, oldkeytype), desfire_get_key_length(oldkeytype), sprint_hex(oldkey, desfire_get_key_length(oldkeytype)));
    PrintAndLogEx(INFO, "new key: %s [%d] %s", CLIGetOptionListStr(DesfireAlgoOpts, newkeytype), desfire_get_key_length(newkeytype), sprint_hex(newkey, desfire_get_key_length(newkeytype)));
    if (newkeyver < 0x100 || newkeytype == T_AES)
        PrintAndLogEx(INFO, "new key version: 0x%02x", newkeyver & 0xff);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, false, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    DesfireSetCommMode(&dctx, DCMEncryptedPlain);
    res = DesfireChangeKey(&dctx, (DesfireMFSelected(selectway, id)) && (newkeynum == 0) && (dctx.keyNum == 0), newkeynum, newkeytype, newkeyver, newkey, oldkeytype, oldkey, true);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Change key ( " _GREEN_("ok") " )");
    } else {
        PrintAndLogEx(FAILED, "Change key ( " _RED_("failed") " )");
    }
    DesfireSetCommMode(&dctx, DCMEncrypted);

    DropField();
    return res;
}

static int CmdHF14ADesCreateApp(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createapp",
                  "Create application. Master key needs to be provided.",
                  "option rawdata have priority over the rest settings, and options ks1 and ks2 have priority over corresponded key settings\n"
                  "\n"\
                  "KeySetting 1 ( AMK Setting, ks1 ):\n"\
                  "  0:   Allow change master key. 1 - allow, 0 - frozen\n"\
                  "  1:   Free Directory list access without master key\n"\
                  "       0: AMK auth needed for GetFileSettings and GetKeySettings\n"\
                  "       1: No AMK auth needed for GetFileIDs, GetISOFileIDs, GetFileSettings, GetKeySettings\n"\
                  "  2:   Free create/delete without master key\n"\
                  "       0:  CreateFile/DeleteFile only with AMK auth\n"\
                  "       1:  CreateFile/DeleteFile always\n"\
                  "  3:   Configuration changeable\n"\
                  "       0: Configuration frozen\n"\
                  "       1: Configuration changeable if authenticated with AMK ( default )\n"\
                  "  4-7: ChangeKey Access Rights\n"\
                  "       0: Application master key needed ( default )\n"\
                  "       0x1..0xD: Auth with specific key needed to change any key\n"\
                  "       0xE: Auth with the key to be changed ( same KeyNo ) is necessary to change a key\n"\
                  "       0xF: All Keys within this application are frozen\n"\
                  "\n"\
                  "KeySetting 2 ( ks2 ):\n"\
                  "  0..3: Number of keys stored within the application ( max. 14 keys )\n"\
                  "  4:    ks3 is present\n"\
                  "  5:    Use of 2 byte ISO FID, 0: No, 1: Yes\n"\
                  "  6..7: Crypto Method 00: DES|2TDEA, 01: 3TDEA, 10: AES, 11: RFU\n"\
                  "  Example:\n"\
                  "       2E = with FID, DES|2TDEA, 14 keys\n"\
                  "       6E = with FID, 3TDEA, 14 keys\n"\
                  "       AE = with FID, AES, 14 keys\n"\
                  "\n"\
                  "hf mfdes createapp --rawdata 5634122F2E4523616964313233343536      -> execute create by rawdata\n"\
                  "hf mfdes createapp --aid 123456 --fid 2345 --dfname aid123456      -> app aid, iso file id, and iso df name is specified\n"
                  "hf mfdes createapp --aid 123456 --fid 2345 --dfname aid123456 --dstalgo aes -> with algorithm for key AES");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "rawdata", "<hex>", "Raw data that sends to command"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID for create. Mandatory. ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "ISO file ID. Forbidden values: 0000 3F00, 3FFF, FFFF. ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<str>", "ISO DF Name ( 1..16 chars )"),
        arg_str0(NULL, "dfhex",   "<hex>", "ISO DF Name as hex ( 1..16 bytes )"),
        arg_str0(NULL, "ks1",     "<hex>", "Key settings 1 ( 1 hex byte ). Application Master Key Settings ( def: 0x0F )"),
        arg_str0(NULL, "ks2",     "<hex>", "Key settings 2 ( 1 hex byte ). ( def: 0x0E )"),
        arg_str0(NULL, "dstalgo", "<DES|2TDEA|3TDEA|AES>",  "Application key crypt algo ( def: DES )"),
        arg_int0(NULL, "numkeys", "<dec>",  "Number of keys 0x00..0x0e ( def: 0x0E )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 12, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t rawdata[250] = {0};
    int rawdatalen = sizeof(rawdata);
    CLIGetHexWithReturn(ctx, 11, rawdata, &rawdatalen);

    uint32_t fileid = 0x0000;
    bool fileidpresent = false;
    if (CLIGetUint32Hex(ctx, 13, 0x0000, &fileid, &fileidpresent, 2, "ISO file ID must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t dfname[32] = {0};
    int dfnamelen = 16;  // since max length is 16 chars we don't have to test for 32-1 null termination
    CLIGetStrWithReturn(ctx, 14, dfname, &dfnamelen);

    if (dfnamelen == 0) { // no text DF Name supplied
        dfnamelen = 16;
        CLIGetHexWithReturn(ctx, 15, dfname, &dfnamelen);
    }

    uint32_t ks1 = 0x0f;
    if (CLIGetUint32Hex(ctx, 16, 0x0f, &ks1, NULL, 1, "Key settings 1 must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t ks2 = 0x0e;
    bool ks2present = false;
    if (CLIGetUint32Hex(ctx, 17, 0x0e, &ks2, &ks2present, 1, "Key settings 2 must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int dstalgo = T_DES;
    if (CLIGetOptionList(arg_get_str(ctx, 18), DesfireAlgoOpts, &dstalgo)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    int keycount = arg_get_int_def(ctx, 19, 0x0e);
    bool noauth = arg_get_lit(ctx, 20);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (rawdatalen == 0 && appid == 0x000000) {
        PrintAndLogEx(ERR, "Creating the root aid ( 0x000000 ) is " _RED_("forbidden"));
        return PM3_ESOFT;
    }

    if (rawdatalen == 0 && (fileidpresent || (ks2 & 0x20) != 0) &&  fileid == 0x0000) {
        PrintAndLogEx(ERR, "Creating the application with ISO file ID 0x0000 is " _RED_("forbidden"));
        return PM3_ESOFT;
    }

    if (keycount > 0x0e || keycount < 1) {
        PrintAndLogEx(ERR, "Key count must be in the range 1..14");
        return PM3_ESOFT;
    }

    if (dfnamelen > 16) {
        PrintAndLogEx(ERR, "DF name must be a maximum of 16 bytes in length");
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t data[250] = {0};
    size_t datalen = 0;
    if (rawdatalen > 0) {
        memcpy(data, rawdata, rawdatalen);
        datalen = rawdatalen;
    } else {
        DesfireAIDUintToByte(appid, &data[0]);
        data[3] = ks1 & 0xff;
        data[4] = ks2 & 0xff;

        if (!ks2present) {
            if (keycount > 0) {
                data[4] &= 0xf0;
                data[4] |= keycount & 0x0f;
            }
            uint8_t kt = DesfireKeyAlgoToType(dstalgo);
            data[4] &= 0x3f;
            data[4] |= (kt & 0x03) << 6;
        }

        datalen = 5;
        if (fileidpresent || (data[4] & 0x20) != 0) {
            Uint2byteToMemLe(&data[5], fileid);
            data[4] |= 0x20; // set bit FileID in the ks2
            memcpy(&data[7], dfname, dfnamelen);
            datalen = 7 + dfnamelen;
        }
    }

    if (verbose) {
        PrintAndLogEx(INFO, "---------------------------");
        PrintAndLogEx(INFO, _CYAN_("Creating Application using:"));
        PrintAndLogEx(INFO, "AID          0x%02X%02X%02X", data[2], data[1], data[0]);
        PrintAndLogEx(INFO, "Key Set 1    0x%02X", data[3]);
        PrintAndLogEx(INFO, "Key Set 2    0x%02X", data[4]);
        PrintAndLogEx(INFO, "ISO file ID  %s", (data[4] & 0x20) ? "enabled" : "disabled");
        if ((data[4] & 0x20)) {
            PrintAndLogEx(INFO, "ISO file ID  0x%04x", MemLeToUint2byte(&data[5]));
            PrintAndLogEx(INFO, "DF Name[%02d]  %s | %s\n", dfnamelen, sprint_ascii(dfname, dfnamelen), sprint_hex(dfname, dfnamelen));
        }
        PrintKeySettings(data[3], data[4], true, true);
        PrintAndLogEx(INFO, "---------------------------");
    }

    res = DesfireCreateApplication(&dctx, data, datalen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateApplication command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Desfire application %06x successfully " _GREEN_("created"), appid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesCreateDelegateApp(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createdelegateapp",
                  "Create delegated application ( CreateDelegatedApplication / 0xC9 ). Master key needs to be provided.",
                  "Command is built from fields and sends two frames: C9 + AF continuation.\n"
                  "Authentication is always performed with DAM key number 0x10.\n"
                  "EncK and DAMMAC are calculated from supplied key material.\n"
                  "\n"
                  "Structured mode examples:\n"
                  "hf mfdes createdelegateapp --aid 123456 --damslot 0001 --damslotver 00 --quota 0010 --ks1 0F --ks2 AE --algo 2TDEA --key 00000000000000000000000000000000 --damenckey 00112233445566778899AABBCCDDEEFF --dammackey 8899AABBCCDDEEFF0011223344556677 --dstkey 00112233445566778899AABBCCDDEEFF --dstkeyver 00\n"
                  "hf mfdes createdelegateapp --aid 123456 --damslot 0001 --quota 0010 --ks1 0F --dstalgo aes --numkeys 14 --ks3 01 --fid E110 --dfname D2760000850101 --algo 2TDEA --key 00000000000000000000000000000000 --damenckey 00112233445566778899AABBCCDDEEFF --dammackey 8899AABBCCDDEEFF0011223344556677 --dstkey 00112233445566778899AABBCCDDEEFF --dstkeyver 00");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID for create. Mandatory in structured mode. ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "damslot", "<hex>", "DAM slot number ( 2 hex bytes, little endian on card )"),
        arg_str0(NULL, "damslotver", "<hex>", "DAM slot version ( 1 hex byte, def: 00 )"),
        arg_str0(NULL, "quota",   "<hex>", "Quota in blocks ( 2 hex bytes, little endian on card, def: 0000 )"),
        arg_str0(NULL, "ks1",     "<hex>", "Key settings 1 ( 1 hex byte, def: 0x0F )"),
        arg_str0(NULL, "ks2",     "<hex>", "Key settings 2 ( 1 hex byte, def: 0x0E )"),
        arg_str0(NULL, "ks3",     "<hex>", "Key settings 3 ( 1 hex byte, optional )"),

        arg_str0(NULL, "fid",     "<hex>", "ISO file ID ( 2 hex bytes, big endian ), optional"),
        arg_str0(NULL, "dfname",  "<hex>", "ISO DF Name ( 1..16 bytes, hex ), optional"),

        arg_str0(NULL, "dstalgo", "<DES|2TDEA|3TDEA|AES>",  "Application key crypt algo ( used when ks2 omitted, def: DES )"),
        arg_int0(NULL, "numkeys", "<dec>",  "Number of keys 0x01..0x0e ( used when ks2 omitted, def: 0x01 )"),
        arg_str0(NULL, "damenckey", "<hex>", "DAM ENC key ( 16 bytes for AES/2TDEA, 24 bytes for 3TDEA )"),
        arg_str0(NULL, "dammackey", "<hex>", "DAM MAC key ( 16 bytes for AES/2TDEA, 24 bytes for 3TDEA )"),
        arg_str0(NULL, "dstkey", "<hex>", "Initial delegated-app key ( 16 bytes for 2TDEA/AES, 24 bytes for 3TDEA )"),
        arg_str0(NULL, "dstkeyver", "<hex>", "Initial delegated-app key version ( 1 hex byte, def: 00 )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    dctx.keyNum = 0x10;

    uint32_t damslot = 0x0000;
    bool damslotpresent = false;
    if (CLIGetUint32Hex(ctx, 11, 0x0000, &damslot, &damslotpresent, 2, "DAM slot number must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t damslotver = 0x00;
    if (CLIGetUint32Hex(ctx, 12, 0x00, &damslotver, NULL, 1, "DAM slot version must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t quota = 0x0000;
    if (CLIGetUint32Hex(ctx, 13, 0x0000, &quota, NULL, 2, "Quota must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t ks1 = 0x0f;
    if (CLIGetUint32Hex(ctx, 14, 0x0f, &ks1, NULL, 1, "Key settings 1 must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t ks2 = 0x0e;
    bool ks2present = false;
    if (CLIGetUint32Hex(ctx, 15, 0x0e, &ks2, &ks2present, 1, "Key settings 2 must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t ks3 = 0x00;
    bool ks3present = false;
    if (CLIGetUint32Hex(ctx, 16, 0x00, &ks3, &ks3present, 1, "Key settings 3 must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t fileid = 0x0000;
    bool fileidpresent = false;
    if (CLIGetUint32Hex(ctx, 17, 0x0000, &fileid, &fileidpresent, 2, "ISO file ID must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t dfname[32] = {0};
    int dfnamelen = 16;
    CLIGetHexWithReturn(ctx, 18, dfname, &dfnamelen);
    if (dfnamelen > 16) {
        CLIParserFree(ctx);
        PrintAndLogEx(ERR, "DF name must be a maximum of 16 bytes in length");
        return PM3_EINVARG;
    }

    int dstalgo = T_DES;
    if (CLIGetOptionList(arg_get_str(ctx, 19), DesfireAlgoOpts, &dstalgo)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    int keycount = arg_get_int_def(ctx, 20, 0x01);

    uint8_t damenc[DESFIRE_MAX_KEY_SIZE] = {0};
    int damenclen = sizeof(damenc);
    CLIGetHexWithReturn(ctx, 21, damenc, &damenclen);

    uint8_t mac_key[DESFIRE_MAX_KEY_SIZE] = {0};
    int mac_key_len = sizeof(mac_key);
    CLIGetHexWithReturn(ctx, 22, mac_key, &mac_key_len);

    uint8_t dstkey[DESFIRE_MAX_KEY_SIZE] = {0};
    int dstkeylen = sizeof(dstkey);
    CLIGetHexWithReturn(ctx, 23, dstkey, &dstkeylen);

    uint32_t dstkeyver = 0x00;
    if (CLIGetUint32Hex(ctx, 24, 0x00, &dstkeyver, NULL, 1, "Delegated-app key version must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool noauth = arg_get_lit(ctx, 25);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    uint8_t data[250] = {0};
    size_t datalen = 0;
    uint8_t contdata[250] = {0};
    size_t contdatalen = 0;

    if (appid == 0x000000) {
        PrintAndLogEx(ERR, "Creating the root aid ( 0x000000 ) is " _RED_("forbidden"));
        return PM3_ESOFT;
    }

    if (!damslotpresent) {
        PrintAndLogEx(ERR, "DAM slot number is mandatory");
        return PM3_EINVARG;
    }

    if (keycount > 0x0e || keycount < 1) {
        PrintAndLogEx(ERR, "Key count must be in the range 1..14");
        return PM3_EINVARG;
    }

    if (dfnamelen > 0 && !fileidpresent) {
        PrintAndLogEx(ERR, "ISO DF Name requires --fid");
        return PM3_EINVARG;
    }

    DesfireCryptoAlgorithm damalgo = dctx.keyType;
    if (damalgo != T_3DES && damalgo != T_3K3DES && damalgo != T_AES) {
        PrintAndLogEx(ERR, "DAM keys support only --algo 2TDEA, 3TDEA or AES");
        return PM3_EINVARG;
    }

    int expecteddamkeylen = desfire_get_key_length(damalgo);

    if (damenclen != expecteddamkeylen) {
        PrintAndLogEx(ERR, "DAM ENC key must have exactly %d bytes for --algo %s", expecteddamkeylen, CLIGetOptionListStr(DesfireAlgoOpts, damalgo));
        return PM3_EINVARG;
    }

    if (mac_key_len != expecteddamkeylen) {
        PrintAndLogEx(ERR, "DAM MAC key must have exactly %d bytes for --algo %s", expecteddamkeylen, CLIGetOptionListStr(DesfireAlgoOpts, damalgo));
        return PM3_EINVARG;
    }

    if (dstkeylen == 0) {
        PrintAndLogEx(ERR, "Initial delegated-app key is mandatory");
        return PM3_EINVARG;
    }

    DesfireAIDUintToByte(appid, &data[0]);
    Uint2byteToMemLe(&data[3], damslot & 0xffff);
    data[5] = damslotver & 0xff;
    Uint2byteToMemLe(&data[6], quota & 0xffff);
    data[8] = ks1 & 0xff;
    data[9] = ks2 & 0xff;

    if (!ks2present) {
        data[9] &= 0xf0;
        data[9] |= keycount & 0x0f;
        uint8_t kt = DesfireKeyAlgoToType(dstalgo);
        data[9] &= 0x3f;
        data[9] |= (kt & 0x03) << 6;
    }

    datalen = 10;

    if (ks3present) {
        data[9] |= 0x10;
        data[datalen++] = ks3 & 0xff;
    }

    if (fileidpresent) {
        Uint2byteToMemLe(&data[datalen], fileid & 0xffff);
        datalen += 2;
        if (dfnamelen > 0) {
            memcpy(&data[datalen], dfname, dfnamelen);
            datalen += dfnamelen;
        }
    }

    if (datalen > DESFIRE_TX_FRAME_MAX_LEN) {
        PrintAndLogEx(ERR, "First frame is too long ( %zu > %d )", datalen, DESFIRE_TX_FRAME_MAX_LEN);
        return PM3_EINVARG;
    }

    uint8_t keytype = (data[9] >> 6) & 0x03;
    int expecteddstkeylen = desfire_get_key_length(DesfireKeyTypeToAlgo(keytype));

    if (dstkeylen != expecteddstkeylen) {
        PrintAndLogEx(ERR, "Initial delegated-app key length must be %d bytes for key type 0x%02x ( got %d )", expecteddstkeylen, keytype, dstkeylen);
        return PM3_EINVARG;
    }

    uint8_t cryptogram[32] = {0};
    uint8_t cryptogram_plain[32] = {0};
    // Delegated app key blob format:
    // 7-byte random prefix + dst key + dst key version, then zero padding to 32 bytes.
    for (size_t i = 0; i < 7; i++) {
        cryptogram_plain[i] = (uint8_t)(rand() & 0xFF);
    }
    memcpy(&cryptogram_plain[7], dstkey, dstkeylen);
    cryptogram_plain[7 + dstkeylen] = dstkeyver & 0xFF;

    DesfireContext_t damctx = {0};
    DesfireSetKey(&damctx, 0, damalgo, damenc);
    uint8_t cryptogram_iv[DESFIRE_MAX_CRYPTO_BLOCK_SIZE] = {0};
    DesfireCryptoEncDecEx(&damctx, DCOMainKey, cryptogram_plain, sizeof(cryptogram_plain), cryptogram, true, true, cryptogram_iv);

    uint8_t mac_input[1 + DESFIRE_TX_FRAME_MAX_LEN + sizeof(cryptogram)] = {0};
    size_t mac_input_len = 1 + datalen + sizeof(cryptogram);
    mac_input[0] = MFDES_CREATE_DELEGATE_APP;
    memcpy(&mac_input[1], data, datalen);
    memcpy(&mac_input[1 + datalen], cryptogram, sizeof(cryptogram));

    uint8_t mac[8] = {0};
    uint8_t fullcmac[DESFIRE_MAX_CRYPTO_BLOCK_SIZE] = {0};
    DesfireSetKey(&damctx, 0, damalgo, mac_key);
    DesfireClearIV(&damctx);
    DesfireCryptoCMACEx(&damctx, DCOMainKey, mac_input, mac_input_len, 0, fullcmac);
    if (damalgo == T_AES) {
        for (size_t i = 0; i < sizeof(mac); i++) {
            mac[i] = fullcmac[i * 2 + 1];
        }
    } else {
        memcpy(mac, fullcmac, sizeof(mac));
    }

    memcpy(contdata, cryptogram, sizeof(cryptogram));
    memcpy(&contdata[sizeof(cryptogram)], mac, sizeof(mac));
    contdatalen = sizeof(cryptogram) + sizeof(mac);

    if (contdatalen > DESFIRE_TX_FRAME_MAX_LEN) {
        PrintAndLogEx(ERR, "Continuation frame is too long ( %zu > %d )", contdatalen, DESFIRE_TX_FRAME_MAX_LEN);
        return PM3_EINVARG;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "---------------------------");
        PrintAndLogEx(INFO, _CYAN_("Creating Delegated Application using:"));
        PrintAndLogEx(INFO, "AID             0x%02X%02X%02X", data[2], data[1], data[0]);
        PrintAndLogEx(INFO, "DAM algo        %s", CLIGetOptionListStr(DesfireAlgoOpts, damalgo));
        if (datalen >= 10) {
            PrintAndLogEx(INFO, "DAM slot        0x%04x", MemLeToUint2byte(&data[3]));
            PrintAndLogEx(INFO, "DAM slot ver    0x%02x", data[5]);
            PrintAndLogEx(INFO, "Quota           0x%04x ( %d units )", MemLeToUint2byte(&data[6]), MemLeToUint2byte(&data[6]));
            PrintAndLogEx(INFO, "Key Set 1       0x%02X", data[8]);
            PrintAndLogEx(INFO, "Key Set 2       0x%02X", data[9]);
            PrintKeySettings(data[8], data[9], true, true);
        }
        PrintAndLogEx(INFO, "Part1 payload   [%zu]  %s", datalen, sprint_hex(data, datalen));
        PrintAndLogEx(INFO, "Cryptogram      %s", sprint_hex(cryptogram, sizeof(cryptogram)));
        PrintAndLogEx(INFO, "MAC             %s", sprint_hex(mac, sizeof(mac)));
        PrintAndLogEx(INFO, "Part2 payload   [%zu]  %s", contdatalen, sprint_hex(contdata, contdatalen));
        PrintAndLogEx(INFO, "---------------------------");
    }

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireCreateDelegatedApplication(&dctx, data, datalen, contdata, contdatalen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateDelegatedApplication command " _RED_("error") ". Result: %d", res);
        DropField();
        return res;
    }

    PrintAndLogEx(SUCCESS, "Desfire delegated application %06x successfully " _GREEN_("created"), MemLeToUint3byte(data));

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetDelegateAppInfo(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getdelegateappinfo",
                  "Get delegated application information for DAM slot ( GetDelegatedInfo / 0x69 ).",
                  "By default authentication is performed with PICC key number 0x00.\n"
                  "Use --keyno to pick another key number, or --no-auth to skip authentication.\n"
                  "hf mfdes getdelegateappinfo --damslot 0001 --algo 2TDEA --key 00000000000000000000000000000000\n"
                  "hf mfdes getdelegateappinfo --damslot 0001 --no-auth");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number ( default: 0 / PICC key )"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "damslot", "<hex>", "DAM slot number ( 2 hex bytes, little endian on card )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 12);

    int keynum = arg_get_int_def(ctx, 3, 0x00);
    if (keynum < 0 || keynum > 0xFF) {
        CLIParserFree(ctx);
        PrintAndLogEx(ERR, "Key number must be in range 0..255");
        return PM3_EINVARG;
    }

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 0, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, &securechann, (noauth) ? DCMPlain : DCMMACed, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    dctx.keyNum = keynum & 0xFF;

    uint32_t damslot = 0x0000;
    bool damslotpresent = false;
    if (CLIGetUint32Hex(ctx, 11, 0x0000, &damslot, &damslotpresent, 2, "DAM slot number must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (!damslotpresent) {
        PrintAndLogEx(ERR, "DAM slot number is mandatory");
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t resp[16] = {0};
    size_t resplen = 0;
    res = DesfireGetDelegatedInfoNoFieldOn(&dctx, damslot & 0xffff, resp, &resplen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetDelegatedInfo command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(SUCCESS, "received data[%zu]: %s", resplen, sprint_hex(resp, resplen));

    uint16_t quota = MemLeToUint2byte(&resp[1]);
    uint16_t freeblocks = MemLeToUint2byte(&resp[3]);
    uint32_t delegatedaid = MemLeToUint3byte(&resp[5]);

    PrintAndLogEx(SUCCESS, "DAM slot....... 0x%04x", damslot & 0xffff);
    PrintAndLogEx(SUCCESS, "DAM slot ver... 0x%02x", resp[0]);
    PrintAndLogEx(SUCCESS, "Quota limit.... 0x%04x ( %u blocks )", quota, (unsigned int)quota);
    PrintAndLogEx(SUCCESS, "Free blocks.... 0x%04x ( %u blocks )", freeblocks, (unsigned int)freeblocks);
    PrintAndLogEx(SUCCESS, "Delegated AID.. 0x%06x", delegatedaid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesDeleteApp(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes deleteapp",
                  "Delete application by its 3-byte AID. Master key needs to be provided. ",
                  "hf mfdes deleteapp --aid 123456    -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID to delete ( 3 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (appid == 0x000000) {
        PrintAndLogEx(WARNING, "Deleting the root aid ( 0x000000 ) is " _RED_("forbidden"));
        return PM3_ESOFT;
    }

    res = DesfireSelectAndAuthenticate(&dctx, securechann, 0x000000, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireDeleteApplication(&dctx, appid);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire DeleteApplication command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Desfire application %06x " _GREEN_("deleted"), appid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetUID(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getuid",
                  "Get UID from card. Get the real UID if the random UID bit is on and get the same UID as in anticollision if not. Any card's key needs to be provided. ",
                  "hf mfdes getuid                              -> execute with default factory setup\n"
                  "hf mfdes getuid --isoid df01 -t aes --schan lrp   -> for desfire lights default settings\n"
                  "hf mfdes getuid --dfname D2760000850100 -> select DF by name and get UID");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, false, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetUID(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetUID command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(SUCCESS, "received data[%zu]: %s", buflen, sprint_hex(buf, buflen));

    if (buflen > 0) {
        if (buf[0] != 0) {
            PrintAndLogEx(SUCCESS, "Desfire UID[%zu]: " _GREEN_("%s"), buflen, sprint_hex(buf, buflen));
        } else {
            if (buf[1] == 0x04) {
                PrintAndLogEx(SUCCESS, "Desfire UID4: " _GREEN_("%s"), sprint_hex(&buf[2], 4));
            } else if (buf[1] == 0x0a) {
                PrintAndLogEx(SUCCESS, "Desfire UID10: " _GREEN_("%s"), sprint_hex(&buf[2], 10));
            } else {
                PrintAndLogEx(WARNING, "Card returned wrong uid length: %d ( 0x%02x )", buf[1], buf[1]);
            }
        }
    } else {
        PrintAndLogEx(WARNING, "Card returned no data");
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesSAM(const char *Cmd) {
    return hid_sam_iso14a_cmd(Cmd, "hf mfdes sam", CMD_HF_SAM_SEOS, HID_SRC_ISO14443A);
}

static int CmdHF14ADesPC(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes pc",
                  "Perform DESFire proximity check flow ( Prepare_PC -> Proximity_Check -> Verify_PC ).\n"
                  "This command uses plain communication with a dedicated 16-byte AES proximity key.",
                  "hf mfdes pc --key 00000000000000000000000000000000\n"
                  "hf mfdes pc --key 00112233445566778899aabbccddeeff --rounds 4\n"
                  "hf mfdes pc --aid 123456 --key 00112233445566778899aabbccddeeff\n"
                  "hf mfdes pc --key 00112233445566778899aabbccddeeff -c native -a");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",   "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_str1("k",  "key",    "<hex>", "Key ( AES-128, exactly 16 bytes )"),
        arg_int0("r",  "rounds", "<dec>", "Number of rounds ( 1..8 ), default 8"),
        arg_str0("c",  "ccset",  "<native|niso>", "Communication command set ( default from `hf mfdes default` )"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    uint8_t proximity_key[MFDES_PC_KEY_LEN] = {0};
    int proximity_key_len = 0;
    CLIGetHexWithReturn(ctx, 3, proximity_key, &proximity_key_len);
    if (proximity_key_len != MFDES_PC_KEY_LEN) {
        PrintAndLogEx(ERR, "Proximity key must have 16 bytes length.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int rounds = arg_get_int_def(ctx, 4, MFDES_PC_MAX_ROUNDS);
    if (rounds < 1 || rounds > MFDES_PC_MAX_ROUNDS) {
        PrintAndLogEx(ERR, "Rounds must be in range 1..8.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int cmdset = defaultCommSet;
    if (CLIGetOptionList(arg_get_str(ctx, 5), DesfireCommandSetOpts, &cmdset)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    if (cmdset == DCCISO) {
        PrintAndLogEx(ERR, "`ccset=iso` is not supported for this command. Use `native` or `niso`.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t appid = 0;
    bool appid_present = false;
    if (CLIGetUint32Hex(ctx, 6, 0, &appid, &appid_present, 3, "AID must have 3 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    DesfireContext_t dctx = {0};
    DesfireSetCommandSet(&dctx, cmdset);
    DesfireSetCommMode(&dctx, DCMPlain);
    DesfireSetSecureChannel(&dctx, DACNone);

    int res = PM3_SUCCESS;
    if (appid_present) {
        res = DesfireSelectAndAuthenticateAppW(&dctx, DACNone, ISW6bAID, appid, true, verbose);
        if (res != PM3_SUCCESS) {
            DropField();
            return res;
        }
    }

    res = DesfirePCRun(&dctx, proximity_key, rounds, !appid_present, verbose);
    DropField();
    return res;
}

static int CmdHF14ADesFormatPICC(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes formatpicc",
                  "Format card. Can be done only if enabled in the configuration. Master key needs to be provided. ",
                  "hf mfdes formatpicc    -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID of delegated application ( 3 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticate(&dctx, securechann, appid, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireFormatPICC(&dctx);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire FormatPICC command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Desfire format: " _GREEN_("done!"));

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetFreeMem(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes freemem",
                  "Get card's free memory. Can be done with or without authentication. Master key may be provided.",
                  "hf mfdes freemem    -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    bool noauth = arg_get_lit(ctx, 11);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 12, &securechann, (noauth) ? DCMPlain : DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint32_t freemem = 0;

    res = DesfireGetFreeMem(&dctx, &freemem);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetFreeMem command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Free memory [0x%06x] %d bytes", freemem, freemem);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesChKeySettings(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes chkeysettings",
                  "Change key settings for card level or application level.\n"
                  "WARNING: card level changes may block the card!",
                  "hf mfdes chkeysettings -d 0f         -> set picc key settings with default key/channel setup\n"\
                  "hf mfdes chkeysettings --aid 123456 -d 0f     -> set app 123456 key settings with default key/channel setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0("d",  "data",    "<HEX>", "Key settings ( 1 hex byte )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMEncrypted, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t ksett32 = 0;
    if (CLIGetUint32Hex(ctx, 12, 0x0f, &ksett32, NULL, 1, "Key settings must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (verbose) {
        PrintAndLogEx(SUCCESS, "\nNew key settings:");
        PrintKeySettings(ksett32, 0, (appid != 0x000000), false);
    }

    res = DesfireSelectAndAuthenticate(&dctx, securechann, appid, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t keysett = ksett32 & 0xff;
    res = DesfireChangeKeySettings(&dctx, &keysett, 1);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire ChangeKeySettings command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "Key settings " _GREEN_("changed"));

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetKeyVersions(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getkeyversions",
                  "Get key versions for card level or application level.",
                  "--keynum parameter: App level: key number. PICC level: 00 - master key, 21..23 vc keys, default 0x00.\n"\
                  "hf mfdes getkeyversions --keynum 00    -> get picc master key version with default key/channel setup\n"\
                  "hf mfdes getkeyversions --aid 123456 --keynum 0d    -> get app 123456 key 0d version with default key/channel setup\n"
                  "hf mfdes getkeyversions --aid 123456 --keynum 0d --no-auth    -> get key version without authentication\n"\
                  "hf mfdes getkeyversions --aid 123456 --keynum 00 --keyset 80 --no-auth -> get all app 123456 keyset versions\n"\
                  "hf mfdes getkeyversions --dfname D2760000850100 --keynum 00 -> select DF by name and get key versions");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number for authentication"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_str0(NULL, "keynum",  "<hex>", "Key number ( 1 hex byte ). ( def: 0x00 )"),
        arg_str0(NULL, "keyset",  "<hex>", "Keyset number ( 1 hex byte ), 80 for all keyset versions with --keynum 00"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),

        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 16);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t keynum32 = 0x00;
    if (CLIGetUint32Hex(ctx, 14, 0x00, &keynum32, NULL, 1, "Key number must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t keysetnum32 = 0x00;
    bool keysetpresent = false;
    if (CLIGetUint32Hex(ctx, 15, 0x00, &keysetnum32, &keysetpresent, 1, "Keyset number must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    if (keysetpresent && DesfireMFSelected(selectway, id)) {
        PrintAndLogEx(WARNING, "Keyset only at Application level");
        keysetpresent = false;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    uint8_t data[2] = {0};
    data[0] = keynum32 & 0xff;
    if (keysetpresent) {
        data[0] |= 0x40;
        data[1] = keysetnum32 & 0xff;
    }

    res = DesfireGetKeyVersion(&dctx, data, (keysetpresent) ? 2 : 1, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetKeyVersion command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(INFO, "GetKeyVersion[%zu]: %s", buflen, sprint_hex(buf, buflen));

    bool all_keysets = keysetpresent && keynum32 == 0x00 && keysetnum32 == 0x80;
    if (buflen == 0) {
        PrintAndLogEx(INFO, "No key versions returned.");
    } else if (all_keysets) {
        PrintAndLogEx(INFO, "---------------------- " _CYAN_("Keyset Versions") " ----------------------");
        // Show response order without assuming a mapping to keyset numbers.
        PrintAndLogEx(INFO, "Keyset versions: %s", sprint_hex(buf, buflen));
    } else {
        PrintAndLogEx(INFO, "----------------------- " _CYAN_("Key Versions") " -----------------------");
        if (buflen == 1) {
            if (keysetpresent) {
                PrintAndLogEx(INFO, "Keyset 0x%02x, key 0x%02x version 0x%02x", (uint8_t)keysetnum32, (uint8_t)keynum32, buf[0]);
            } else {
                PrintAndLogEx(INFO, "Key 0x%02x version 0x%02x", (uint8_t)keynum32, buf[0]);
            }
        } else {
            PrintAndLogEx(WARNING, "Unexpected multi-byte key version response: %s", sprint_hex(buf, buflen));
        }
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetKeySettings(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getkeysettings",
                  "Get key settings for card level or application level.",
                  "hf mfdes getkeysettings  -> get picc key settings with default key/channel setup\n"\
                  "hf mfdes getkeysettings --aid 123456 -> get app 123456 key settings with default key/channel setup\n"\
                  "hf mfdes getkeysettings --dfname D2760000850100 -> select DF by name and get key settings");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 12, &securechann, DCMMACed, &appid, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticate(&dctx, securechann, appid, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetKeySettings(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetKeySettings command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(INFO, "GetKeySettings[%zu]: %s", buflen, sprint_hex(buf, buflen));

    if (buflen < 2) {
        PrintAndLogEx(ERR, "Command GetKeySettings returned wrong length: %zu", buflen);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "----------------------- " _CYAN_("Key settings") " -----------------------");
    PrintKeySettings(buf[0], buf[1], (appid != 0x000000), true);
    if (buflen > 2)
        PrintAndLogEx(INFO, "ak ver: %d", buf[2]);
    if (buflen > 3)
        PrintAndLogEx(INFO, "num keysets: %d", buf[3]);
    if (buflen > 4)
        PrintAndLogEx(INFO, "max keysize: %d", buf[4]);
    if (buflen > 5)
        PrintAndLogEx(INFO, "app key settings: 0x%02x", buf[5]);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetAIDs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getaids",
                  "Get Application IDs list from card. Master key needs to be provided or flag --no-auth set.",
                  "hf mfdes getaids -n 0 -t des -k 0000000000000000 --kdf none -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 11);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, &securechann, DCMMACed, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetAIDList(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetAIDList command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (buflen >= 3) {

        uint8_t j = (buflen / 3);
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "--- " _CYAN_("AID list")  " ( " _YELLOW_("%u") " found )", j);
        for (int i = 0; i < buflen; i += 3) {
            uint32_t aid  = DesfireAIDByteToUint(&buf[i]);
            PrintAndLogEx(SUCCESS, _YELLOW_("%06X") " %s", aid, AIDDFGetCommentStr(aid));
        }
        PrintAndLogEx(NORMAL, "");
    } else {
        PrintAndLogEx(INFO, "There is no applications on the card");
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetAppNames(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getappnames",
                  "Get Application IDs, ISO IDs and DF names from card. Master key needs to be provided or flag --no-auth set.",
                  "hf mfdes getappnames -n 0 -t des -k 0000000000000000 --kdf none   -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 11);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, &securechann, DCMMACed, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    // result bytes: 3, 2, 1-16. total record size = 24
    res = DesfireGetDFList(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetDFList command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (buflen > 0) {
        PrintAndLogEx(INFO, "----------------------- " _CYAN_("File list") " -----------------------");
        for (int i = 0; i < buflen; i++)
            PrintAndLogEx(INFO, "AID: %06x ISO file id: %02x%02x ISO DF name[%zu]: %s",
                          DesfireAIDByteToUint(&buf[i * 24 + 1]),
                          buf[i * 24 + 1 + 3], buf[i * 24 + 1 + 4],
                          strlen((char *)&buf[i * 24 + 1 + 5]),
                          &buf[i * 24 + 1 + 5]);
    } else {
        PrintAndLogEx(INFO, "There is no applications on the card");
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetFileIDs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getfileids",
                  "Get File IDs list from card. Master key needs to be provided or flag --no-auth set.",
                  "hf mfdes getfileids --aid 123456                                   -> execute with defaults from `default` command\n"
                  "hf mfdes getfileids --dfname D2760000850100                        -> select DF by name and get file IDs\n"
                  "hf mfdes getfileids -n 0 -t des -k 0000000000000000 --aid 123456   -> execute with default factory setup\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }


    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetFileIDList(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetFileIDList command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (buflen > 0) {
        PrintAndLogEx(INFO, "---- " _CYAN_("File ID list") " ----");
        for (int i = 0; i < buflen; i++)
            PrintAndLogEx(INFO, "File ID: %02x", buf[i]);
    } else {
        PrintAndLogEx(INFO, "There are no files in the application %06x", id);
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetFileISOIDs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getfileisoids",
                  "Get File IDs list from card. Master key needs to be provided or flag --no-auth set.",
                  "hf mfdes getfileisoids --aid 123456    -> execute with defaults from `default` command\n"
                  "hf mfdes getfileisoids -n 0 -t des -k 0000000000000000 --kdf none --aid 123456    -> execute with default factory setup\n"
                  "hf mfdes getfileisoids --isoid df01     -> get iso file ids from Desfire Light with factory card settings\n"
                  "hf mfdes getfileisoids --isoid df01 --schann lrp -t aes     -> get iso file ids from Desfire Light via lrp channel with default key authentication\n"
                  "hf mfdes getfileisoids --dfname D2760000850100 -> select DF by name and get file ISO IDs");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )."),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetFileISOIDList(&dctx, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetFileISOIDList command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (buflen > 1) {
        PrintAndLogEx(INFO, "---- " _CYAN_("File ISO ID list") " ----");
        for (int i = 0; i < buflen; i += 2)
            PrintAndLogEx(INFO, "File ID: %04x", MemLeToUint2byte(&buf[i]));
    } else {
        PrintAndLogEx(INFO, "There are no files in the application %06x", id);
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesGetFileSettings(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes getfilesettings",
                  "Get File Settings from file from application. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes getfilesettings --aid 123456 --fid 01     -> execute with defaults from `default` command\n"
                  "hf mfdes getfilesettings --isoid df01 --fid 00 --no-auth     -> get file settings with select by iso id\n"
                  "hf mfdes getfilesettings -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01    -> execute with default factory setup\n"
                  "hf mfdes getfilesettings --dfname D2760000850100 --fid 01 -> select DF by name and get file settings");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte ). ( def: 1 )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 15);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fileid = 1;
    if (CLIGetUint32Hex(ctx, 14, 1, &fileid, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    res = DesfireGetFileSettings(&dctx, fileid, buf, &buflen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire GetFileSettings command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "%s file %02x settings[%zu]: %s", DesfireWayIDStr(selectway, id), fileid, buflen, sprint_hex(buf, buflen));
    }

    DesfirePrintFileSettings(buf, buflen);

    PrintAndLogEx(NORMAL, "");
    DropField();
    return PM3_SUCCESS;
}

static int DesfireCreateFileParameters(
    CLIParserContext *ctx,
    uint8_t pfileid, uint8_t pisofileid,
    uint8_t amodeid, uint8_t frightsid,
    uint8_t r_modeid, uint8_t w_modeid, uint8_t rw_modeid, uint8_t ch_modeid,
    uint8_t *data, size_t *datalen) {

    *datalen = 0;

    uint32_t fileid = 1;
    if (pfileid) {
        if (CLIGetUint32Hex(ctx, pfileid, 1, &fileid, NULL, 1, "File ID must have 1 byte length"))
            return PM3_EINVARG;
    }

    uint32_t isofileid = 0;
    if (pisofileid) {
        if (CLIGetUint32Hex(ctx, pisofileid, 0, &isofileid, NULL, 2, "ISO file ID must have 2 bytes length"))
            return PM3_EINVARG;
    }

    data[0] = fileid;
    *datalen = 1;

    if (isofileid > 0) {
        Uint2byteToMemLe(&data[1], isofileid);
        *datalen += 2;
    }

    uint8_t *settings = &data[*datalen];

    // file access mode
    int cmode = DCMNone;
    if (amodeid) {
        if (CLIGetOptionList(arg_get_str(ctx, amodeid), DesfireCommunicationModeOpts, &cmode)) {
            return PM3_ESOFT;
        }

        if (cmode == DCMPlain)
            settings[0] = 0x00;
        if (cmode == DCMMACed)
            settings[0] = 0x01;
        if (cmode == DCMEncrypted)
            settings[0] = 0x03;
        (*datalen)++;
    }

    // file rights
    uint32_t frights = 0xeeee;
    bool userawfrights = false;
    if (frightsid) {
        if (CLIGetUint32Hex(ctx, frightsid, 0xeeee, &frights, &userawfrights, 2, "File rights must have 2 bytes length")) {
            return PM3_EINVARG;
        }
    }
    settings[1] = frights & 0xff;
    settings[2] = (frights >> 8) & 0xff;

    if (userawfrights == false) {
        int r_mode = 0x0e;
        if (r_modeid) {
            if (CLIGetOptionList(arg_get_str(ctx, r_modeid), DesfireFileAccessModeOpts, &r_mode))
                return PM3_ESOFT;
        }

        int w_mode = 0x0e;
        if (w_modeid) {
            if (CLIGetOptionList(arg_get_str(ctx, w_modeid), DesfireFileAccessModeOpts, &w_mode))
                return PM3_ESOFT;
        }

        int rw_mode = 0x0e;
        if (rw_modeid) {
            if (CLIGetOptionList(arg_get_str(ctx, rw_modeid), DesfireFileAccessModeOpts, &rw_mode))
                return PM3_ESOFT;
        }

        int ch_mode = 0x0e;
        if (ch_modeid) {
            if (CLIGetOptionList(arg_get_str(ctx, ch_modeid), DesfireFileAccessModeOpts, &ch_mode))
                return PM3_ESOFT;
        }

        DesfireEncodeFileAcessMode(&settings[1], r_mode, w_mode, rw_mode, ch_mode) ;
    }
    *datalen += 2;

    return PM3_SUCCESS;
}

static int CmdHF14ADesChFileSettings(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes chfilesettings",
                  "Get File Settings from file from application. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes chfilesettings --aid 123456 --fid 01 --amode plain --rrights free --wrights free --rwrights free --chrights key0 -> change file settings app=123456, file=01 with defaults from `default` command\n"
                  "hf mfdes chfilesettings -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 --rawdata 00EEEE -> execute with default factory setup\n"
                  "hf mfdes chfilesettings --aid 123456 --fid 01 --rawdata 810000021f112f22 -> change file settings with additional rights for keys 1 and 2\n"
                  "hf mfdes chfilesettings --isoid df01 --fid 00 --amode plain --rawrights eee0 --schann lrp -t aes -> change file settings via lrp channel");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_str0(NULL, "rawdata", "<hex>", "File settings ( HEX > 5 bytes ). Have priority over the other settings"),
        arg_str0(NULL, "amode",   "<plain|mac|encrypt>", "File access mode"),
        arg_str0(NULL, "rawrights", "<hex>", "Access rights for file ( 2 hex bytes ) R/W/RW/Chg, 0x0 - 0xD Key, 0xE Free, 0xF Denied"),
        arg_str0(NULL, "rrights",  "<key0..13|free|deny>", "Read file access mode: the specified key, free, deny"),
        arg_str0(NULL, "wrights",  "<key0..13|free|deny>", "Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "rwrights", "<key0..13|free|deny>", "Read/Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "chrights", "<key0..13|free|deny>", "Change file settings access mode: the specified key, free, deny"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 21);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t data[250] = {0};
    uint8_t *settings = &data[1];
    size_t datalen = 0;

    res = DesfireCreateFileParameters(ctx, 13, 0, 15, 16, 17, 18, 19, 20, data, &datalen);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t sdata[250] = {0};
    int sdatalen = sizeof(sdata);
    CLIGetHexWithReturn(ctx, 14, sdata, &sdatalen);

    if (sdatalen > 18) {
        PrintAndLogEx(ERR, "File settings length must be less than 18 instead of %d.", sdatalen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    // rawdata have priority over all the rest methods
    if (sdatalen > 0) {
        memcpy(settings, sdata, sdatalen);
        datalen = 1 + sdatalen;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    uint8_t fileid = data[0];

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t buflen = 0;

    // check current file settings
    DesfireCommunicationMode commMode = dctx.commMode;
    DesfireSetCommMode(&dctx, DCMMACed);
    res = DesfireGetFileSettings(&dctx, fileid, buf, &buflen);
    if (res == PM3_SUCCESS && buflen > 5) {
        uint8_t chright = 0;
        DesfireDecodeFileAcessMode(&buf[2], NULL, NULL, NULL, &chright) ;
        if (verbose)
            PrintAndLogEx(INFO, "Current access right for change file settings: %s", GetDesfireAccessRightStr(chright));

        if (chright == 0x0f)
            PrintAndLogEx(WARNING, "Change file settings disabled");

        if (chright == 0x0e && (!(commMode == DCMPlain || commMode == DCMMACed || noauth)))
            PrintAndLogEx(WARNING, "File settings have free access for change. Change command must be sent via plain communications mode or without authentication ( --no-auth option )");

        if (chright < 0x0e && dctx.keyNum != chright)
            PrintAndLogEx(WARNING, "File settings must be changed with auth key=0x%02x but current auth with key 0x%02x", chright, dctx.keyNum);

        if (chright < 0x0e && commMode != DCMEncrypted)
            PrintAndLogEx(WARNING, "File settings must be changed via encryted ( full ) communication mode");
    }
    DesfireSetCommMode(&dctx, commMode);

    // print the new file settings
    if (verbose)
        PrintAndLogEx(INFO, "%s file %02x settings[%zu]: %s", DesfireWayIDStr(selectway, id), fileid, datalen - 1, sprint_hex(settings, datalen - 1));

    DesfirePrintSetFileSettings(settings, datalen - 1);

    // set file settings
    data[0] = fileid;
    res = DesfireChangeFileSettings(&dctx, data, datalen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire ChangeFileSettings command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "File settings changed " _GREEN_("successfully"));

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesCreateFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createfile",
                  "Create Standard/Backup file in the application. Application master key needs to be provided or flag --no-auth set ( depend on application settings ).",
                  "--rawtype/--rawdata have priority over the other settings. and with these parameters you can create any file. file id comes from parameters, all the rest data must be in the --rawdata parameter\n"
                  "--rawrights have priority over the separate rights settings.\n"
                  "Key/mode/etc of the authentication depends on application settings\n"
                  "hf mfdes createfile --aid 123456 --fid 01 --isofid 0001 --size 000010 -> create file with iso id. Authentication with defaults from `default` command\n"
                  "hf mfdes createfile --aid 123456 --fid 01 --rawtype 01 --rawdata 000100EEEE000100 -> create file via sending rawdata to the card. Can be used to create any type of file. Authentication with defaults from `default` command\n"
                  "hf mfdes createfile --aid 123456 --fid 01 --amode plain --rrights free --wrights free --rwrights free --chrights key0 -> create file app=123456, file=01 and mentioned rights with defaults from `default` command\n"
                  "hf mfdes createfile -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 --rawtype 00 --rawdata 00EEEE000100 -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_str0(NULL, "isofid",  "<hex>", "ISO File ID ( 2 hex bytes )"),
        arg_str0(NULL, "rawtype", "<hex>", "Raw file type ( 1 hex byte )"),
        arg_str0(NULL, "rawdata", "<hex>", "Raw file settings ( hex > 5 bytes )"),
        arg_str0(NULL, "amode",   "<plain|mac|encrypt>", "File access mode"),
        arg_str0(NULL, "rawrights", "<hex>", "Access rights for file ( 2 hex bytes ) R/W/RW/Chg, 0x0 - 0xD Key, 0xE Free, 0xF Denied"),
        arg_str0(NULL, "rrights",  "<key0..key13|free|deny>", "Read file access mode: the specified key, free, deny"),
        arg_str0(NULL, "wrights",  "<key0..key13|free|deny>", "Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "rwrights", "<key0..key13|free|deny>", "Read/Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "chrights", "<key0..key13|free|deny>", "Change file settings access mode: the specified key, free, deny"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0(NULL, "size", "<hex>", "File size ( 3 hex bytes, big endian )"),
        arg_lit0(NULL, "backup", "Create backupfile instead of standard file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 22);
    bool backup = arg_get_lit(ctx, 24);
    uint8_t filetype = (backup) ? 0x01 : 0x00; // backup / standard data file

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    if (appid == 0x000000) {
        PrintAndLogEx(ERR, "Can't create files at card level.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireCreateFileParameters(ctx, 12, 13, 16, 17, 18, 19, 20, 21, data, &datalen);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t rawftype = 0x00;
    bool useraw = false;
    if (CLIGetUint32Hex(ctx, 14, 0x00, &rawftype, &useraw, 1, "Raw file type must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t sdata[250] = {0};
    int sdatalen = sizeof(sdata);
    CLIGetHexWithReturn(ctx, 15, sdata, &sdatalen);
    if (sdatalen > 20) {
        PrintAndLogEx(ERR, "Rawdata length must be less than 20 bytes instead of %d.", sdatalen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    if (useraw && sdatalen > 0) {
        filetype = rawftype;
        memcpy(&data[1], sdata, sdatalen);
        datalen = 1 + sdatalen;
    } else {
        useraw = false;
    }

    if (useraw == false) {
        uint32_t filesize = 0;
        if (CLIGetUint32Hex(ctx, 23, 0, &filesize, NULL, 3, "File size must have 3 bytes length")) {
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }

        if (filesize == 0) {
            PrintAndLogEx(ERR, "File size must be greater than 0");
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }

        Uint3byteToMemLe(&data[datalen], filesize);
        datalen += 3;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, appid, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (verbose)
        PrintAndLogEx(INFO, "App: %06x. File num: 0x%02x type: 0x%02x data[%zu]: %s", appid, data[0], filetype, datalen, sprint_hex(data, datalen));
    DesfirePrintCreateFileSettings(filetype, data, datalen);


    res = DesfireCreateFile(&dctx, filetype, data, datalen, useraw == false);  // check length only if we nont use raw mode
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "%s file %02x in the app %06x created " _GREEN_("successfully"), GetDesfireFileType(filetype), data[0], appid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesCreateValueFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createvaluefile",
                  "Create Value file in the application. Application master key needs to be provided or flag --no-auth set ( depend on application settings ).",
                  "--rawrights have priority over the separate rights settings.\n"
                  "Key/mode/etc of the authentication depends on application settings\n"
                  "hf mfdes createvaluefile --aid 123456 --fid 01 --lower 00000010 --upper 00010000 --value 00000100 -> create file with parameters. Rights from default. Authentication with defaults from `default` command\n"
                  "hf mfdes createvaluefile --aid 123456 --fid 01 --amode plain --rrights free --wrights free --rwrights free --chrights key0 -> create file app=123456, file=01 and mentioned rights with defaults from `default` command\n"
                  "hf mfdes createvaluefile -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo ( deft: 2TDEA )"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_str0(NULL, "amode",   "<plain|mac|encrypt>", "File access mode"),
        arg_str0(NULL, "rawrights", "<hex>", "Access rights for file ( 2 hex bytes ) R/W/RW/Chg, 0x0 - 0xD Key, 0xE Free, 0xF Denied"),
        arg_str0(NULL, "rrights",  "<key0..key13|free|deny>", "Read file access mode: the specified key, free, deny"),
        arg_str0(NULL, "wrights",  "<key0..key13|free|deny>", "Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "rwrights", "<key0..key13|free|deny>", "Read/Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "chrights", "<key0..key13|free|deny>", "Change file settings access mode: the specified key, free, deny"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0(NULL, "lower",   "<hex>", "Lower limit ( 4 hex bytes, big endian )"),
        arg_str0(NULL, "upper",   "<hex>", "Upper limit ( 4 hex bytes, big endian )"),
        arg_str0(NULL, "value",   "<hex>", "Value ( 4 hex bytes, big endian )"),
        arg_int0(NULL, "lcredit", "<dec>", "Limited Credit enabled ( Bit 0 = Limited Credit, 1 = FreeValue )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 19);

    uint8_t filetype = 0x02; // value file

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    if (appid == 0x000000) {
        PrintAndLogEx(ERR, "Can't create files at card level.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireCreateFileParameters(ctx, 12, 0, 13, 14, 15, 16, 17, 18, data, &datalen);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t lowerlimit = 0;
    if (CLIGetUint32Hex(ctx, 20, 0, &lowerlimit, NULL, 4, "Lower limit value must have 4 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t upperlimit = 0;
    if (CLIGetUint32Hex(ctx, 21, 0, &upperlimit, NULL, 4, "Upper limit value must have 4 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t value = 0;
    if (CLIGetUint32Hex(ctx, 22, 0, &value, NULL, 4, "Value must have 4 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t lcredit = arg_get_int_def(ctx, 23, 0);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);


    Uint4byteToMemLe(&data[datalen], lowerlimit);
    datalen += 4;
    Uint4byteToMemLe(&data[datalen], upperlimit);
    datalen += 4;
    Uint4byteToMemLe(&data[datalen], value);
    datalen += 4;
    data[datalen] = lcredit;
    datalen++;

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, appid, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (verbose)
        PrintAndLogEx(INFO, "App: %06x. File num: 0x%02x type: 0x%02x data[%zu]: %s", appid, data[0], filetype, datalen, sprint_hex(data, datalen));
    DesfirePrintCreateFileSettings(filetype, data, datalen);


    res = DesfireCreateFile(&dctx, filetype, data, datalen, true);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "Value file %02x in the app %06x created " _GREEN_("successfully"), data[0], appid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesCreateRecordFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createrecordfile",
                  "Create Linear/Cyclic Record file in the application. Application master key needs to be provided or flag --no-auth set ( depend on application settings ).",
                  "--rawrights have priority over the separate rights settings.\n"
                  "Key/mode/etc of the authentication depends on application settings\n"
                  "hf mfdes createrecordfile --aid 123456 --fid 01 --size 000010 --maxrecord 000010 --cyclic -> create cyclic record file with parameters. Rights from default. Authentication with defaults from `default` command\n"
                  "hf mfdes createrecordfile --aid 123456 --fid 01 --amode plain --rrights free --wrights free --rwrights free --chrights key0 --size 000010 --maxrecord 000010 -> create linear record file app=123456, file=01 and mentioned rights with defaults from `default` command\n"
                  "hf mfdes createrecordfile -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 --size 000010 --maxrecord 000010 -> execute with default factory setup");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_str0(NULL, "isofid",  "<hex>", "ISO File ID ( 2 hex bytes )"),
        arg_str0(NULL, "amode",   "<plain|mac|encrypt>", "File access mode"),
        arg_str0(NULL, "rawrights", "<hex>", "Access rights for file ( 2 hex bytes ) R/W/RW/Chg, 0x0 - 0xD Key, 0xE Free, 0xF Denied"),
        arg_str0(NULL, "rrights",  "<key0..key13|free|deny>", "Read file access mode: the specified key, free, deny"),
        arg_str0(NULL, "wrights",  "<key0..key13|free|deny>", "Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "rwrights", "<key0..key13|free|deny>", "Read/Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "chrights", "<key0..key13|free|deny>", "Change file settings access mode: the specified key, free, deny"),
        arg_lit0(NULL, "no-auth",   "Execute without authentication"),
        arg_str0(NULL, "size",      "<hex>", "Record size ( 3 hex bytes, big endian, 000001 to FFFFFF )"),
        arg_str0(NULL, "maxrecord", "<hex>", "Max. Number of Records ( 3 hex bytes, big endian )"),
        arg_lit0(NULL, "cyclic", "Create cyclic record file instead of linear record file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 20);

    bool cyclic = arg_get_lit(ctx, 23);
    uint8_t filetype = (cyclic) ? 0x04 : 0x03; // linear(03) / cyclic(04) record file

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t appid = 0x000000;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, &securechann, DCMMACed, &appid, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    if (appid == 0x000000) {
        PrintAndLogEx(ERR, "Can't create files at card level.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireCreateFileParameters(ctx, 12, 13, 14, 15, 16, 17, 18, 19, data, &datalen);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t size = 0;
    if (CLIGetUint32Hex(ctx, 21, 0, &size, NULL, 3, "Record size must have 3 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t maxrecord = 0;
    if (CLIGetUint32Hex(ctx, 22, 0, &maxrecord, NULL, 3, "Max number of records must have 3 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);


    Uint3byteToMemLe(&data[datalen], size);
    datalen += 3;
    Uint3byteToMemLe(&data[datalen], maxrecord);
    datalen += 3;

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, appid, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (verbose)
        PrintAndLogEx(INFO, "App: %06x. File num: 0x%02x type: 0x%02x data[%zu]: %s", appid, data[0], filetype, datalen, sprint_hex(data, datalen));
    DesfirePrintCreateFileSettings(filetype, data, datalen);


    res = DesfireCreateFile(&dctx, filetype, data, datalen, true);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "%s file %02x in the app %06x created " _GREEN_("successfully"), GetDesfireFileType(filetype), data[0], appid);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesCreateTrMACFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createmacfile",
                  "Create Transaction MAC file in the application. Application master key needs to be provided or flag --no-auth set ( depend on application settings ).",
                  "--rawrights have priority over the separate rights settings.\n"
                  "Key/mode/etc of the authentication depends on application settings\n"
                  "Write right should be always 0xF. Read-write right should be 0xF if you not need to submit CommitReaderID command each time transaction starts\n"
                  "\n"
                  "hf mfdes createmacfile --aid 123456 --fid 01 --rawrights 0FF0 --mackey 00112233445566778899aabbccddeeff --mackeyver 01 -> create transaction mac file with parameters. Rights from default. Authentication with defaults from `default` command\n"
                  "hf mfdes createmacfile --aid 123456 --fid 01 --amode plain --rrights free --wrights deny --rwrights free --chrights key0 --mackey 00112233445566778899aabbccddeeff -> create file app=123456, file=01, with key, and mentioned rights with defaults from `default` command\n"
                  "hf mfdes createmacfile -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 -> execute with default factory setup. key and keyver == 0x00..00\n"
                  "hf mfdes createmacfile --isoid df01 --fid 0f --schann lrp -t aes --rawrights 0FF0 --mackey 00112233445566778899aabbccddeeff --mackeyver 01 -> create transaction mac file via lrp channel\n"
                  "hf mfdes createmacfile --isoid df01 --fid 0f --schann lrp -t aes --rawrights 0F10 --mackey 00112233445566778899aabbccddeeff --mackeyver 01 -> create transaction mac file via lrp channel with CommitReaderID command enable");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",      "Show APDU requests and responses"),
        arg_lit0("v",  "verbose",   "Verbose output"),
        arg_int0("n",  "keyno",     "<dec>", "Key number"),
        arg_str0("t",  "algo",      "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",       "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",      "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",     "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",     "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",    "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",       "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",     "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid",       "<hex>", "File ID ( 1 hex byte )"),
        arg_str0(NULL, "amode",     "<plain|mac|encrypt>", "File access mode"),
        arg_str0(NULL, "rawrights", "<hex>", "Access rights for file ( 2 hex bytes ) R/W/RW/Chg, 0x0 - 0xD Key, 0xE Free, 0xF Denied"),
        arg_str0(NULL, "rrights",   "<key0..key13|free|deny>", "Read file access mode: the specified key, free, deny"),
        arg_str0(NULL, "wrights",   "<key0..key13|free|deny>", "Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "rwrights",  "<key0..key13|free|deny>", "Read/Write file access mode: the specified key, free, deny"),
        arg_str0(NULL, "chrights",  "<key0..key13|free|deny>", "Change file settings access mode: the specified key, free, deny"),
        arg_lit0(NULL, "no-auth",   "Execute without authentication"),
        arg_str0(NULL, "mackey",    "<hex>", "AES-128 key for MAC ( 16 hex bytes, big endian ). ( def: all zeros )"),
        arg_str0(NULL, "mackeyver", "<hex>", "AES key version for MAC ( 1 hex byte ). ( def: 0x0 )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 20);

    uint8_t filetype = 0x05; // transaction mac file

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    if (DesfireMFSelected(selectway, id)) {
        PrintAndLogEx(ERR, "Can't create files at card level.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t data[250] = {0};
    size_t datalen = 0;

    res = DesfireCreateFileParameters(ctx, 13, 0, 14, 15, 16, 17, 18, 19, data, &datalen);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint8_t sdata[250] = {0};
    int sdatalen = sizeof(sdata);
    CLIGetHexWithReturn(ctx, 21, sdata, &sdatalen);
    if (sdatalen != 0 && sdatalen != 16) {
        PrintAndLogEx(ERR, "AES-128 key must be 16 bytes instead of %d.", sdatalen);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t keyver = 0x00;
    if (CLIGetUint32Hex(ctx, 22, 0x00, &keyver, NULL, 1, "Key version must have 1 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    data[datalen] = 0x02; // AES key
    datalen++;
    if (sdatalen > 0)
        memcpy(&data[datalen], sdata, sdatalen);
    datalen += 16;
    data[datalen] = keyver & 0xff;
    datalen++;

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (verbose)
        PrintAndLogEx(INFO, "%s. File num: 0x%02x type: 0x%02x data[%zu]: %s", DesfireWayIDStr(selectway, id), data[0], filetype, datalen, sprint_hex(data, datalen));

    DesfirePrintCreateFileSettings(filetype, data, datalen);

    res = DesfireCreateFile(&dctx, filetype, data, datalen, true);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CreateFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "%s file %02x in the %s created " _GREEN_("successfully"), GetDesfireFileType(filetype), data[0], DesfireWayIDStr(selectway, id));

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesDeleteFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes deletefile",
                  "Delete file from application. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes deletefile --aid 123456 --fid 01 -> delete file for: app=123456, file=01 with defaults from `default` command\n"
                  "hf mfdes deletefile --isoid df01 --fid 0f --schann lrp -t aes -> delete file for lrp channel");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fnum = 1;
    if (CLIGetUint32Hex(ctx, 13, 1, &fnum, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (fnum > 0x1F) {
        PrintAndLogEx(ERR, "File number range is invalid ( exp 0x00 - 0x1f ), got 0x%02x", fnum);
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireDeleteFile(&dctx, fnum);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire DeleteFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    PrintAndLogEx(SUCCESS, "File %02x in the %s deleted " _GREEN_("successfully"), fnum, DesfireWayIDStr(selectway, id));

    DropField();
    return PM3_SUCCESS;
}

// Which access rights can grant each value file operation. Credit needs read&write
// only, the others are granted by any of read / write / read&write. The FreeValue
// option bit makes GetValue free whatever the rights say.
// Measured on DESFire EV2 hw, `ev1` and `ev2` secure channels.
static DesfireCommunicationMode DesfireValueOpCommMode(DesfireContext_t *dctx, const FileSettings_t *fsettings, uint8_t vop) {
    if (vop == MFDES_GET_VALUE && (fsettings->limitedCredit & MFDES_VALUE_OPT_FREE_GETVALUE) != 0)
        return DCMPlain;

    if (vop == MFDES_CREDIT) {
        const uint8_t rwonly[] = { fsettings->rwAccess };
        return DesfireEffectiveCommMode(dctx, fsettings->commMode, rwonly, ARRAYLEN(rwonly));
    }

    const uint8_t anyright[] = { fsettings->rAccess, fsettings->wAccess, fsettings->rwAccess };
    return DesfireEffectiveCommMode(dctx, fsettings->commMode, anyright, ARRAYLEN(anyright));
}

static int CmdHF14ADesValueOperations(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes value",
                  "Get File Settings from file from application. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes value --aid 123456 --fid 01  -> get value app=123456, file=01 with defaults from `default` command\n"
                  "hf mfdes value --aid 123456 --fid 01 --op credit -d 00000001 -> credit value app=123456, file=01 with defaults from `default` command\n"
                  "hf mfdes value -n 0 -t des -k 0000000000000000 --kdf none --aid 123456 --fid 01 -> get value with default factory setup\n"
                  "hf mfdes val --isoid df01 --fid 03 --schann lrp -t aes -n 1 --op credit --d 00000001 -m encrypt -> credit value in the lrp encrypted mode\n"
                  "hf mfdes val --isoid df01 --fid 03 --schann lrp -t aes -n 1 --op get -m plain -> get value in plain ( nevertheless of mode ) works for desfire light ( look SetConfiguration option 0x09 )");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo ( deft: 2TDEA )"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_str0("o",  "op",      "<get/credit/limcredit/debit/clear>", "Operation: get(default)/credit/limcredit(limited credit)/debit/clear. Additional operation clear: get-getopt-debit to min value"),
        arg_str0("d",  "data",    "<hex>", "Value for operation ( HEX 4 bytes )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 16);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMPlain, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fileid = 1;
    if (CLIGetUint32Hex(ctx, 13, 1, &fileid, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int op = MFDES_GET_VALUE;
    if (CLIGetOptionList(arg_get_str(ctx, 14), DesfireValueFileOperOpts, &op)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    uint32_t value = 0;
    if (CLIGetUint32Hex(ctx, 15, 0, &value, NULL, 4, "Value must have 4 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    // iso chaining works in the lrp mode
    dctx.isoChaining |= (dctx.secureChannel == DACLRP);

    // select
    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (verbose)
        PrintAndLogEx(INFO, "%s file %02x operation: %s value: 0x%08x", DesfireWayIDStr(selectway, id), fileid, CLIGetOptionListStr(DesfireValueFileOperOpts, op), value);

    // the PICC picks the communication mode from the file settings and the access rights,
    // so read them instead of guessing from the command line
    FileSettings_t fsettings = {0};
    bool havesettings = false;

    DesfireCommunicationMode chmode = dctx.commMode;
    DesfireSetCommMode(&dctx, DCMMACed);
    res = DesfireFileSettingsStruct(&dctx, fileid, &fsettings);
    DesfireSetCommMode(&dctx, chmode);

    if (res == PM3_SUCCESS) {
        havesettings = true;

        if (fsettings.fileType != 0x02) {
            PrintAndLogEx(WARNING, "File %02x is " _RED_("not") " a value file, got %s", fileid, GetDesfireFileType(fsettings.fileType));
        }

        if (verbose) {
            PrintAndLogEx(INFO, "Value file %02x comm mode: %s", fileid, CLIGetOptionListStr(DesfireCommunicationModeOpts, fsettings.commMode));
        }

    } else {
        PrintAndLogEx(WARNING, "GetFileSettings error. Can't get the file communication mode.");
    }

    if (op != 0xff) {
        if (havesettings) {
            DesfireSetCommMode(&dctx, DesfireValueOpCommMode(&dctx, &fsettings, op));
        }

        res = DesfireValueFileOperations(&dctx, fileid, op, &value);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ValueFileOperations ( 0x%02x ) command ( " _RED_("error") " ) Result: %d", op, res);
            DropField();
            return PM3_ESOFT;
        }

        if (verbose) {
            PrintAndLogEx(INFO, "Operation ( %s )" _GREEN_("ok"), CLIGetOptionListStr(DesfireValueFileOperOpts, op));
        }

        if (op == MFDES_GET_VALUE) {
            PrintAndLogEx(SUCCESS, "Value: " _GREEN_("%d") " ( " _GREEN_("0x%08x") " )", value, value);
        } else {

            DesfireSetCommMode(&dctx, DCMMACed);
            res = DesfireCommitTransaction(&dctx, false, 0);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire CommitTransaction command ( " _RED_("error") " ) Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }

            if (verbose) {
                PrintAndLogEx(INFO, "Commit ( " _GREEN_("ok") " )");
            }

            PrintAndLogEx(SUCCESS, "Value changed " _GREEN_("successfully"));
        }
    } else {
        if (havesettings == false || fsettings.fileType != 0x02) {
            PrintAndLogEx(ERR, "Need the value file settings to clear it");
            DropField();
            return PM3_ESOFT;
        }

        DesfireSetCommMode(&dctx, DesfireValueOpCommMode(&dctx, &fsettings, MFDES_GET_VALUE));
        res = DesfireValueFileOperations(&dctx, fileid, MFDES_GET_VALUE, &value);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire GetValue command ( " _RED_("error") " ) Result: %d", res);
            DropField();
            return PM3_ESOFT;
        }
        if (verbose) {
            PrintAndLogEx(INFO, _YELLOW_("GetValue") " command is " _GREEN_("ok") ". Current value: 0x%08x", value);
        }

        int32_t minvalue = (int)fsettings.lowerLimit;
        uint32_t delta = ((int64_t)value > minvalue) ? value - minvalue : 0;
        if (verbose) {
            PrintAndLogEx(INFO, "value: 0x%08x ( %d )", value, value);
            PrintAndLogEx(INFO, "minimum value: 0x%08x ( %d )", minvalue, minvalue);
            PrintAndLogEx(INFO, "delta value  : 0x%08x ( %d )", delta, delta);
        }

        if (delta > 0) {
            DesfireSetCommMode(&dctx, DesfireValueOpCommMode(&dctx, &fsettings, MFDES_DEBIT));

            uint32_t maxdelta = 0x7fffffff;
            if (delta > maxdelta) {

                res = DesfireValueFileOperations(&dctx, fileid, MFDES_DEBIT, &maxdelta);
                if (res != PM3_SUCCESS) {
                    PrintAndLogEx(ERR, "Desfire Debit maxdelta operation ( " _RED_("error") " ) Result: %d", res);
                    DropField();
                    return PM3_ESOFT;
                }

                delta -= maxdelta;
                if (verbose) {
                    PrintAndLogEx(INFO, "Value maxdelta debited " _GREEN_("ok"));
                    PrintAndLogEx(INFO, "delta value  : 0x%08x ( %d )", delta, delta);
                }
            }

            res = DesfireValueFileOperations(&dctx, fileid, MFDES_DEBIT, &delta);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire Debit operation ( " _RED_("error") " ) Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }

            if (verbose) {
                PrintAndLogEx(INFO, "Value debited " _GREEN_("ok"));
            }

            DesfireSetCommMode(&dctx, DCMMACed);
            res = DesfireCommitTransaction(&dctx, false, 0);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire CommitTransaction command ( " _RED_("error") " ) Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }

            if (verbose) {
                PrintAndLogEx(INFO, "Transaction :" _GREEN_("committed"));
            }
        } else {
            if (verbose) {
                PrintAndLogEx(INFO, "Nothing to clear. Value already in the minimum level.");
            }
        }

        PrintAndLogEx(SUCCESS, "Value cleared " _GREEN_("successfully"));
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesClearRecordFile(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes clearrecfile",
                  "Clear record file. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes clearrecfile --aid 123456 --fid 01                          -> clear record file for: app=123456, file=01 with defaults from `default` command\n"
                  "hf mfdes clearrecfile --isoid df01 --fid 01 --schann lrp -t aes -n 3 -> clear record file for lrp channel with key number 3");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID for clearing ( 1 hex byte )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fnum = 1;
    if (CLIGetUint32Hex(ctx, 13, 1, &fnum, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (fnum > 0x1F) {
        PrintAndLogEx(ERR, "File number range is invalid ( exp 0x00 - 0x1f ), got 0x%02x", fnum);
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireClearRecordFile(&dctx, fnum);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire ClearRecordFile command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(INFO, "File cleared");

    DesfireSetCommMode(&dctx, DCMMACed);
    res = DesfireCommitTransaction(&dctx, false, 0);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Desfire CommitTransaction command " _RED_("error") ". Result: %d", res);
        DropField();
        return PM3_ESOFT;
    }

    if (verbose)
        PrintAndLogEx(INFO, "Transaction committed");

    PrintAndLogEx(SUCCESS, "File %02x in the %s cleared " _GREEN_("successfully"), fnum, DesfireWayIDStr(selectway, id));

    DropField();
    return PM3_SUCCESS;
}

/**
 * Parse MFC blocks given on the command line
 *
 * If given for making the license, the blocks must be unique and in ascending order.
 *
 * If given for the CreateMFCMapping command, the blocks must be unique and either all data blocks or all trailer blocks.
 */
static int parse_mfc_blocks(const char *in, uint8_t blocks_out[], size_t *blocks_out_len, bool for_license) {
    if (!in || !blocks_out_len) {
        return PM3_EINVARG;
    }
    *blocks_out_len = 0;
    char blk_str[512];
    if (strlen(in) + 1 > sizeof(blk_str)) {
        PrintAndLogEx(ERR, "Argument too long");
        return PM3_EINVARG;
    }
    strcpy(blk_str, in);

    char *ptr = blk_str;
    char *saveptr = NULL;
    char *token;
    int last = -1;
    uint64_t seen_so_far = 0;
    bool has_data = false;
    bool has_trailer = false;
    for (;;) {
        token = strtok_r(ptr, ",", &saveptr);
        ptr = NULL;

        if (!token) {
            break;
        }

        char *endptr = NULL;
        long blk_val = strtol(token, &endptr, 0);
        if (endptr == NULL || *token == '\0' || *endptr != '\0' || blk_val < 0 || blk_val >= 64) {
            PrintAndLogEx(ERR, "Invalid block number: %s", token);
            return PM3_EINVARG;
        }
        if (for_license) { // check if sorted in ascending order
            if (blk_val <= last) {
                PrintAndLogEx(ERR, "Blocks must be unique and sorted in ascending order");
                return PM3_EINVARG;
            }
        } else { // check if unique and all data / all trailer
            if (seen_so_far & (1ULL << blk_val)) {
                PrintAndLogEx(ERR, "Blocks must be unique");
                return PM3_EINVARG;
            }
            seen_so_far |= (1ULL << blk_val);
            has_data |= !!((blk_val + 1) % 4 != 0);
            has_trailer |= !!((blk_val + 1) % 4 == 0);

            if (has_data && has_trailer) {
                PrintAndLogEx(ERR, "Either data blocks or trailer blocks must be given, not both");
                return PM3_EINVARG;
            }
        }
        blocks_out[(*blocks_out_len)++] = blk_val;
        last = blk_val;

        if (*blocks_out_len > 64) {
            PrintAndLogEx(ERR, "Too many blocks");
            return PM3_EINVARG;
        }
    }

    if (*blocks_out_len == 0) {
        PrintAndLogEx(ERR, "At least one block must be given");
        return PM3_EINVARG;
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesMakeMFCLicense(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes makemfclicense",
                  "Create a Mifare Classic license for DESFire EV3C, as well as a license MAC.\n"
                  "The MFC license MAC key must have the same value as PICC level key 50.\n"
                  "\n"
                  "The permissions are a bitwise-or combination of:\n"
                  "    0x01: allow mapping block\n"
                  "    0x02: allow updating key B ( only for trailers )\n"
                  "    0x04: allow updating ACs ( only for trailers )\n"
                  "    0x08: allow updating key A ( only for trailers )\n"
                  "    0x10: allow the DESFire RestrictMFCUpdate command",
                  "hf mfdes makemfclicense -b 4,5,6,8,9,10 --mfc-keys FFFFFFFFFFFF111111111111222222222222\n"
                  "        -> Create a license for blocks 4, 5, 6, 8, 9, 10 where sector 1 has key A = FFFFFFFFFFFF and key B readable,\n"
                  "        -> and sector 2 has key A = 111111111111, key B = 222222222222 with key B non readable");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose",                     "Show more output"),
        arg_str0("k",  "key", "<hex>",               "Key for computing the MAC ( 16 hex bytes )"),
        arg_str0("b",  "blk", "<num>[,<num>[,...]]", "The MFC blocks to map, must be given in ascending order ( use the special value 'all' for all blocks )"),
        arg_lit0(NULL, "ka",                         "Allow updating key A from inside sector trailers mapped to DESFire files"),
        arg_lit0(NULL, "kb",                         "Allow updating key B from inside sector trailers mapped to DESFire files"),
        arg_lit0(NULL, "restrict",                   "Allow the restriction of data updates by the MFC side"),
        arg_lit0(NULL, "map",                        "Allow mapping the blocks to DESFire files"),
        arg_lit0(NULL, "access-conditions",          "Allow updating the access conditions from inside sector trailers mapped to DESFire files"),
        arg_str0("r",  "raw", "<hex>",               "Raw license in case not all blocks should have the same permissions, of the form num_blocks||block1nr||block1perm||block2nr||block2perm||..."),
        arg_str0(NULL, "mfc-keys", "<hex>",          "The concatenated MFC sector keys, one ( if key B is readable ) or two per sector"),
        arg_lit0("s",  "save",                       "Save the license and license MAC for the next commands in this session"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    logLevel_t loglevel = arg_get_lit(ctx, 1) ? INFO : DEBUG;
    bool allow_key_a_update = arg_get_lit(ctx, 4);
    bool allow_key_b_update = arg_get_lit(ctx, 5);
    bool allow_restrict = arg_get_lit(ctx, 6);
    bool allow_map = arg_get_lit(ctx, 7);
    bool allow_ac = arg_get_lit(ctx, 8);
    bool save = arg_get_lit(ctx, 11);
    struct arg_str *key_arg = arg_get_str(ctx, 2);
    struct arg_str *blk_str_arg = arg_get_str(ctx, 3);
    struct arg_str *raw_arg = arg_get_str(ctx, 9);
    struct arg_str *mfc_keys_arg = arg_get_str(ctx, 10);

    bool has_raw = raw_arg->count == 1;
    bool use_default_keys;
    uint8_t license[192];
    int license_len = 0;
    size_t num_sectors;
    uint8_t mfc_keys[192];
    int mfc_keys_len = 0;
    uint8_t mac_key[16];
    int mac_key_len = 0;

    if (key_arg->count != 1) {
        PrintAndLogEx(ERR, "Exactly one instance of --key is required");
        goto mfclicense_parsing_error;
    }
    if (CLIParamHexToBuf(key_arg, mac_key, sizeof(mac_key), &mac_key_len) != 0) {
        goto mfclicense_parsing_error;
    }
    if (mac_key_len != 16) {
        PrintAndLogEx(ERR, "The MFC License MAC key must be exactly 16 bytes");
        goto mfclicense_parsing_error;
    }

    switch (mfc_keys_arg->count) {
        case 0:
            use_default_keys = true;
            break;
        case 1:
            use_default_keys = false;
            break;
        default:
            PrintAndLogEx(ERR, "At most instance of --mfc-keys is required");
            goto mfclicense_parsing_error;
    }

    if (raw_arg->count + blk_str_arg->count != 1) {
        PrintAndLogEx(ERR, "Exactly one of --raw or --blk are needed");
        goto mfclicense_parsing_error;
    }

    if (has_raw) {
        if (CLIParamHexToBuf(raw_arg, license, sizeof(license), &license_len) != 0) {
            goto mfclicense_parsing_error;
        }
        if (allow_key_a_update || allow_key_b_update || allow_restrict || allow_map || allow_ac) {
            PrintAndLogEx(WARNING, "Permission flags are not used when --raw is used");
        }

        // Verify the license
        size_t num_blocks = license[0];
        if (license_len != 2 * num_blocks + 1) {
            PrintAndLogEx(ERR, "Invalid number of blocks in the license");
            goto mfclicense_parsing_error;
        }

        uint8_t last_sector = license[1] / 4;
        num_sectors = 1;
        int last_block = -1;

        for (int i = 0; i < num_blocks; i++) {
            uint8_t block_nr = license[1 + 2 * i];
            uint8_t permissions = license[1 + 2 * i + 1];

            if (block_nr / 4 != last_sector) {
                num_sectors++;
                last_sector = block_nr / 4;
            }

            if (block_nr <= last_block) {
                PrintAndLogEx(ERR, "Blocks must be unique and sorted in ascending order");
                goto mfclicense_parsing_error;
            }
            last_block = block_nr;

            if (block_nr >= 64) {
                PrintAndLogEx(ERR, "Invalid block number %d", block_nr);
                goto mfclicense_parsing_error;
            }

            if ((((block_nr + 1) % 4 == 0) && (permissions & ~MFDES_EV3C_ALLOWED_TRAILER_PERMISSIONS)) ||
                    (((block_nr + 1) % 4 != 0) && (permissions & ~MFDES_EV3C_ALLOWED_DATA_PERMISSIONS)))  {
                PrintAndLogEx(ERR, "Invalid permissions %02X", permissions);
                goto mfclicense_parsing_error;
            }

            PrintAndLogEx(loglevel, "[%d] Block %d: permissions %02X", i, block_nr, permissions);
        }
    } else {
        uint8_t blocks[64];
        size_t num_blocks = 0;

        if (strcmp("all", blk_str_arg->sval[0]) == 0) {
            PrintAndLogEx(loglevel, "Using all blocks");
            for (int i = 0; i < 64; i++) {
                blocks[i] = i;
            }
            num_blocks = 64;
        } else {
            if (parse_mfc_blocks(blk_str_arg->sval[0], blocks, &num_blocks, true) != PM3_SUCCESS) {
                goto mfclicense_parsing_error;
            }
        }

        uint8_t data_permissions = 0;
        uint8_t trailer_permissions = 0;
        if (allow_map) {
            data_permissions |= 0x01;
            trailer_permissions |= 0x01;
        }
        if (allow_key_b_update) {
            trailer_permissions |= 0x02;
        }
        if (allow_ac) {
            trailer_permissions |= 0x04;
        }
        if (allow_key_a_update) {
            trailer_permissions |= 0x08;
        }
        if (allow_restrict) {
            data_permissions |= 0x10;
            trailer_permissions |= 0x10;
        }

        uint8_t last_sector = blocks[0] / 4;
        num_sectors = 1;
        license[0] = num_blocks;
        for (int i = 0; i < num_blocks; i++) {
            if (blocks[i] / 4 != last_sector) {
                num_sectors++;
                last_sector = blocks[i] / 4;
            }

            license[1 + 2 * i] = blocks[i];
            if ((blocks[i] + 1) % 4 == 0) {
                // mapping a trailer block
                license[1 + 2 * i + 1] = trailer_permissions;
            } else {
                // mapping a data block
                license[1 + 2 * i + 1] = data_permissions;
            }
            PrintAndLogEx(loglevel, "[%d] Block %d: permissions %02X", i, license[1 + 2 * i], license[1 + 2 * i + 1]);
        }
        license_len = 1 + 2 * num_blocks;
    }

    PrintAndLogEx(loglevel, "Covering %zu sector%s in total", num_sectors, num_sectors != 1 ? "s" : "");

    if (use_default_keys) {
        // by default: all key A FFFFFFFFFFFF, all key B readable
        memset(mfc_keys, '\xFF', 6 * num_sectors);
        mfc_keys_len = 6 * num_sectors;
    } else {
        if (CLIParamHexToBuf(mfc_keys_arg, mfc_keys, sizeof(mfc_keys), &mfc_keys_len) != 0) {
            goto mfclicense_parsing_error;
        }
        if (mfc_keys_len % 6 != 0) {
            PrintAndLogEx(ERR, "MFC keys length must be a multiple of 6 bytes");
            goto mfclicense_parsing_error;
        }
        // Quick sanity check: do we have more or less the right number of keys for the number of sectors?
        if (mfc_keys_len / 6 < num_sectors || (mfc_keys_len / 6) > 2 * num_sectors) {
            PrintAndLogEx(ERR, "Not enough or too many keys for the number of sectors ( expecting 1 or 2 keys per sector )");
            goto mfclicense_parsing_error;
        }
    }

    CLIParserFree(ctx);

    // Compute the MAC
    uint8_t license_mac_data[384];
    uint8_t mac[8];
    license_mac_data[0] = 0x01;
    memcpy(license_mac_data + 1, license, license_len);
    memcpy(license_mac_data + 1 + license_len, mfc_keys, mfc_keys_len);

    aes_cmac8(NULL, mac_key, license_mac_data, mac, 1 + license_len + mfc_keys_len);

    PrintAndLogEx(INFO, "License: %s", sprint_hex_inrow(license, license_len));
    PrintAndLogEx(INFO, "MAC: %s", sprint_hex_inrow(mac, 8));

    if (save) {
        memcpy(saved_mfclicense, license, license_len);
        saved_mfclicense_len = license_len;
        saved_mfclicense_set = true;
        memcpy(saved_mfclicense_mac, mac, 8);
        saved_mfclicense_mac_set = true;
        PrintAndLogEx(INFO, "Saved license and license MAC for the next commands in this session");
    }

    return PM3_SUCCESS;

mfclicense_parsing_error:
    CLIParserFree(ctx);
    return PM3_EINVARG;
}

static int CmdHF14ADesCreateMFCMapping(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes createmfcmapping",
                  "Create a Mifare Classic mapping on a DESFire EV3C. The MFC License MAC key ( AES only ) must have been set previously as PICC key number 50.",
                  "hf mfdes createmfcmapping --aid 123456 --fid 01 -b 4,5,6,8\n"
                  "                    -> Map blocks 4, 5, 6, 8 to file 01 of application 123456\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",                            "Show APDU requests and responses"),
        arg_lit0("v",  "verbose",                         "Verbose output"),
        arg_int0("n",  "keyno", "<dec>",                  "Key number"),
        arg_str0("t",  "algo", "<DES|2TDEA|3TDEA|AES>",   "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf", "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi", "<hex>",                   "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode", "<plain|mac|encrypt>",    "Communicaton mode"),
        arg_str0("c",  "ccset", "<native|niso|iso>",      "Communicaton command set"),
        arg_str0(NULL, "schann", "<d40|ev1|ev2|lrp>",     "Secure channel"),
        arg_str0(NULL, "aid", "<hex>",                    "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid", "<hex>",                  "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fid", "<hex>",                    "File ID to map ( 1 hex byte )"),
        arg_str0(NULL, "restore-fid", "<hex>",            "Restore source when mapping value files to value blocks ( 1 hex byte )"),
        arg_str0("b",  "blk", "<num>[,<num>[,...]]",      "The MFC blocks to map, must be unique ( use -b data for all data blocks, and -b trailer for all trailer blocks )"),
        arg_str0(NULL, "mfc-license", "<hex>",            "The MFC license ( omit to use saved license and license MAC )"),
        arg_str0(NULL, "mfc-license-mac", "<hex>",        "The MFC license MAC ( omit to use saved license and license MAC )"),
        arg_lit0(NULL, "ka",                              "Allow updating key A from inside sector trailers mapped to DESFire files"),
        arg_lit0(NULL, "kb",                              "Allow updating key B from inside sector trailers mapped to DESFire files"),
        arg_lit0(NULL, "access-conditions",               "Allow updating the access conditions from inside sector trailers mapped to DESFire files"),
        arg_lit0(NULL, "restore-transfer",                "Enable the RestoreTransfer command for the mapped value blocks"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool key_a = arg_get_lit(ctx, 18);
    bool key_b = arg_get_lit(ctx, 19);
    bool ac = arg_get_lit(ctx, 20);
    bool restore_transfer = arg_get_lit(ctx, 21);

    uint8_t license[192];
    int license_len;
    uint8_t license_mac[8];

    bool use_saved_license;
    struct arg_str *blk_str_arg = arg_get_str(ctx, 15);
    struct arg_str *mfc_license_arg = arg_get_str(ctx, 16);
    struct arg_str *mfc_license_mac_arg = arg_get_str(ctx, 17);

    uint32_t restore_fid = -1;
    uint32_t fid = -1;

    if (!arg_get_u32_hexstr_def_nlen(ctx, 13, 0, &fid, 1, false)) {
        PrintAndLogEx(ERR, "--fid is required");
        goto createmfcmapping_parsing_error;
    }
    if (!arg_get_u32_hexstr_def_nlen(ctx, 14, 0, &restore_fid, 1, false)) {
        if (restore_transfer) {
            PrintAndLogEx(ERR, "--restore-fid is required");
            goto createmfcmapping_parsing_error;
        }
    } else if (!restore_transfer) {
        PrintAndLogEx(WARNING, "--restore-fid is ignored if --restore-transfer is not specified");
    }

    PrintAndLogEx(DEBUG, "FID: %02X", fid);
    PrintAndLogEx(DEBUG, "Restore FID: %02X", restore_fid);

    if (mfc_license_arg->count == 0 && mfc_license_mac_arg->count == 0) {
        if (!saved_mfclicense_set || !saved_mfclicense_mac_set) {
            PrintAndLogEx(ERR, "No saved license, create it with hf mfdes makemfclicense --save");
            goto createmfcmapping_parsing_error;
        }
        use_saved_license = true;
    } else if (mfc_license_arg->count == 1 && mfc_license_mac_arg->count == 1) {
        use_saved_license = false;
    } else {
        PrintAndLogEx(ERR, "--mfc-license and --mfc-license-mac must be given together");
        goto createmfcmapping_parsing_error;
    }

    if (use_saved_license) {
        memcpy(license, saved_mfclicense, saved_mfclicense_len);
        license_len = saved_mfclicense_len;
        memcpy(license_mac, saved_mfclicense_mac, 8);
    } else {
        if (CLIParamHexToBuf(mfc_license_arg, license, sizeof(license), &license_len) != 0) {
            goto createmfcmapping_parsing_error;
        }
        int license_mac_len = 0;
        if (CLIParamHexToBuf(mfc_license_mac_arg, license_mac, 8, &license_mac_len) != 0) {
            goto createmfcmapping_parsing_error;
        }
        if (license_mac_len != 8) {
            PrintAndLogEx(ERR, "The license MAC must be 8 bytes");
            goto createmfcmapping_parsing_error;
        }
    }

    PrintAndLogEx(INFO, "License: %s", sprint_hex_inrow(license, license_len));
    PrintAndLogEx(INFO, "MAC: %s", sprint_hex_inrow(license_mac, 8));

    if (blk_str_arg->count != 1) {
        PrintAndLogEx(ERR, "--blk is mandatory");
        goto createmfcmapping_parsing_error;
    }
    // parse blocks
    uint8_t blocks[64];
    size_t num_blocks = 0;
    if (strcmp(blk_str_arg->sval[0], "data") == 0) {
        for (int i = 0; i < 64; i++) {
            if (((i + 1) % 4) != 0) {
                blocks[num_blocks++] = i;
            }
        }
    } else if (strcmp(blk_str_arg->sval[0], "trailer") == 0) {
        for (int i = 0; i < 64; i++) {
            if (((i + 1) % 4) == 0) {
                blocks[num_blocks++] = i;
            }
        }
    } else if (parse_mfc_blocks(blk_str_arg->sval[0], blocks, &num_blocks, false) != PM3_SUCCESS) {
        goto createmfcmapping_parsing_error;
    }

    bool trailer = ((blocks[0] + 1) % 4) == 0;

    if (trailer && restore_transfer) {
        PrintAndLogEx(ERR, "--restore-transfer not allowed on trailer blocks");
        goto createmfcmapping_parsing_error;
    } else if (!trailer && (key_a || key_b || ac)) {
        PrintAndLogEx(ERR, "--ka, --kb, --access-conditions not allowed on data/value blocks");
        goto createmfcmapping_parsing_error;
    }

    DesfireContext_t dctx = {0};
    int securechann = 0;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, &securechann, DCMEncrypted, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    CLIParserFree(ctx);
    SetAPDULogging(APDULogging);

    uint8_t cmd_data[256];
    size_t cmd_data_len = 0;

    cmd_data[0] = fid & 0x1F;
    cmd_data[1] = trailer ? 0x01 : 0x00;
    if (key_a) {
        cmd_data[1] |= 0x20;
    }
    if (key_b) {
        cmd_data[1] |= 0x08;
    }
    if (restore_transfer) {
        cmd_data[1] |= 0x04;
    }
    if (ac) {
        cmd_data[1] |= 0x10;
    }
    cmd_data[2] = num_blocks;
    cmd_data_len += 3;
    memcpy(cmd_data + cmd_data_len, blocks, num_blocks);
    cmd_data_len += num_blocks;

    if (restore_transfer) {
        cmd_data[cmd_data_len++] = restore_fid & 0x1F;
    }

    memcpy(cmd_data + cmd_data_len, license, license_len);
    cmd_data_len += license_len;

    memcpy(cmd_data + cmd_data_len, license_mac, 8);
    cmd_data_len += 8;

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, false, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    res = DesfireCreateMFCMapping(&dctx, cmd_data, cmd_data_len);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(FAILED, "Create MFC mapping " _RED_("failed") ". Result 0x%02X", res);
    }
    DropField();
    return res;

createmfcmapping_parsing_error:
    CLIParserFree(ctx);
    return PM3_EINVARG;
}

static int DesfileReadISOFileAndPrint(DesfireContext_t *dctx,
                                      bool select_current_file, uint8_t fnum,
                                      uint16_t fisoid, int filetype,
                                      uint32_t offset, uint32_t length,
                                      bool noauth, bool verbose) {

    if (filetype == RFTAuto) {
        PrintAndLogEx(ERR, "ISO mode needs to specify file type");
        return PM3_EINVARG;
    }

    if (filetype == RFTValue) {
        PrintAndLogEx(ERR, "ISO mode can't read Value file type");
        return PM3_EINVARG;
    }

    if (filetype == RFTMAC) {
        PrintAndLogEx(ERR, "ISO mode can't read Transaction MAC file type");
        return PM3_EINVARG;
    }

    if (select_current_file)
        PrintAndLogEx(INFO, "------------------------------- " _CYAN_("File ISO %04x data") " -------------------------------", fisoid);
    else
        PrintAndLogEx(INFO, "---------------------------- " _CYAN_("File ISO short %02x data") " ----------------------------", fnum);

    uint8_t resp[2048] = {0};
    size_t resplen = 0;
    int res;

    if (filetype == RFTData) {
        res = DesfireISOReadBinary(dctx, !select_current_file, (select_current_file) ? 0x00 : fnum, offset, length, resp, &resplen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ISOReadBinary command " _RED_("error") ". Result: %d", res);
            DropField();
            return PM3_ESOFT;
        }

        if (resplen > 0) {
            if (select_current_file)
                PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%04x offset %u", resplen, fisoid, offset);
            else
                PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%02x offset %u", resplen, fnum, offset);
            print_buffer_with_offset(resp, resplen, offset, true);
        } else {
            if (select_current_file)
                PrintAndLogEx(SUCCESS, "Read operation returned no data from file %04x", fisoid);
            else
                PrintAndLogEx(SUCCESS, "Read operation returned no data from file %02x", fnum);
        }
    }

    if (filetype == RFTRecord) {
        size_t reclen = 0;
        res = DesfireISOReadRecords(dctx, offset, false, (select_current_file) ? 0x00 : fnum, 0, resp, &resplen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ISOReadRecords ( one record ) command " _RED_("error") ". Result: %d", res);
            DropField();
            return PM3_ESOFT;
        }
        reclen = resplen;

        if (verbose)
            PrintAndLogEx(INFO, "Record length %zu", reclen);

        if (length != 1) {
            res = DesfireISOReadRecords(dctx, offset, true, (select_current_file) ? 0x00 : fnum, 0, resp, &resplen);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire ISOReadRecords ( one record ) command " _RED_("error") ". Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }
        }

        if (resplen > 0) {
            size_t reccount = resplen / reclen;
            if (select_current_file)
                PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%04x from record %d record count %zu record length %zu", resplen, fisoid, offset, reccount, reclen);
            else
                PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%02x from record %d record count %zu record length %zu", resplen, fnum, offset, reccount, reclen);
            if (reccount > 1)
                PrintAndLogEx(SUCCESS, "Lastest record at the bottom.");
            for (int i = 0; i < reccount; i++) {
                if (i != 0)
                    PrintAndLogEx(SUCCESS, "Record %zu", reccount - (i + offset + 1));
                print_buffer_with_offset(&resp[i * reclen], reclen, offset, (i == 0));
            }
        } else {
            if (select_current_file)
                PrintAndLogEx(SUCCESS, "Read operation returned no data from file %04x", fisoid);
            else
                PrintAndLogEx(SUCCESS, "Read operation returned no data from file %02x", fnum);
        }
    }

    return PM3_SUCCESS;
}

static int DesfileReadFileAndPrint(DesfireContext_t *dctx,
                                   uint8_t fnum, int filetype,
                                   uint32_t offset, uint32_t length,
                                   uint32_t maxdatafilelength, bool noauth, bool verbose) {

    int res;
    // length of record for record file
    size_t reclen = 0;

    // iso chaining works in the lrp mode
    dctx->isoChaining |= (dctx->secureChannel == DACLRP);

    // get file settings
    if (filetype == RFTAuto) {
        FileSettings_t fsettings;

        DesfireCommunicationMode commMode = dctx->commMode;
        DesfireSetCommMode(dctx, DCMMACed);
        res = DesfireFileSettingsStruct(dctx, fnum, &fsettings);
        DesfireSetCommMode(dctx, commMode);

        if (res == PM3_SUCCESS) {
            switch (fsettings.fileType) {
                case 0x00:
                case 0x01: {
                    filetype = RFTData;
                    break;
                }
                case 0x02: {
                    filetype = RFTValue;
                    break;
                }
                case 0x03:
                case 0x04: {
                    filetype = RFTRecord;
                    reclen = fsettings.recordSize;
                    break;
                }
                case 0x05: {
                    filetype = RFTMAC;
                    break;
                }
                default: {
                    break;
                }
            }

            // free access (0x0e) makes the PICC answer in plain, whatever the file comm mode is
            if (filetype == RFTValue) {
                commMode = DesfireValueOpCommMode(dctx, &fsettings, MFDES_GET_VALUE);
            } else {
                const uint8_t rrights[] = { fsettings.rAccess, fsettings.rwAccess };
                commMode = DesfireEffectiveCommMode(dctx, fsettings.commMode, rrights, ARRAYLEN(rrights));
            }

            // lrp needs to point exact mode
            if (dctx->secureChannel == DACLRP) {
                // read right == free
                if (fsettings.rAccess == 0xe)
                    commMode = DCMPlain;
            }

            // calc max length
            if (filetype == RFTData && maxdatafilelength && (maxdatafilelength < fsettings.fileSize)) {
                length = maxdatafilelength;
            }

            DesfireSetCommMode(dctx, commMode);

            if (fsettings.fileCommMode != 0 && noauth)
                PrintAndLogEx(WARNING, "File needs communication mode `%s` but there is no authentication", CLIGetOptionListStr(DesfireCommunicationModeOpts, fsettings.commMode));

            if ((fsettings.rAccess < 0x0e && fsettings.rAccess != dctx->keyNum) && (fsettings.rwAccess < 0x0e && fsettings.rwAccess != dctx->keyNum))
                PrintAndLogEx(WARNING, "File needs to be authenticated with key 0x%02x or 0x%02x but current authentication key is 0x%02x", fsettings.rAccess, fsettings.rwAccess, dctx->keyNum);

            if (fsettings.rAccess == 0x0f && fsettings.rwAccess == 0x0f)
                PrintAndLogEx(WARNING, "File access denied. All read access rights is 0x0F");

            if (verbose) {
                PrintAndLogEx(INFO, _CYAN_("File type:") " %s  Option: %s  comm mode: %s",
                              GetDesfireFileType(fsettings.fileType),
                              CLIGetOptionListStr(DesfireReadFileTypeOpts, filetype),
                              CLIGetOptionListStr(DesfireCommunicationModeOpts, commMode)
                             );
            }
        } else {
            PrintAndLogEx(WARNING, "GetFileSettings error. Can't get file type.");
        }
    }

    PrintAndLogEx(INFO, "------------------------------- " _CYAN_("File %02x data") " -------------------------------", fnum);

    uint8_t *resp  = calloc(DESFIRE_BUFFER_SIZE, 1);
    if (resp == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        DropField();
        return PM3_EMALLOC;
    }
    size_t resplen = 0;

    if (filetype == RFTData) {
        res = DesfireReadFile(dctx, fnum, offset, length, resp, &resplen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ReadFile command " _RED_("error") ". Result: %d", res);
            DropField();
            free(resp);
            return PM3_ESOFT;
        }

        if (resplen > 0) {
            PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%02x offset %u", resplen, fnum, offset);
            print_buffer_with_offset(resp, resplen, offset, true);
        } else {
            PrintAndLogEx(SUCCESS, "Read operation returned no data from file %d", fnum);
        }
    }

    if (filetype == RFTValue) {
        uint32_t value = 0;
        res = DesfireValueFileOperations(dctx, fnum, MFDES_GET_VALUE, &value);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire GetValue operation " _RED_("error") ". Result: %d", res);
            DropField();
            free(resp);
            return PM3_ESOFT;
        }
        PrintAndLogEx(SUCCESS, "Read file 0x%02x value: %d ( 0x%08x )", fnum, value, value);
    }

    if (filetype == RFTRecord) {
        resplen = 0;
        if (reclen == 0) {
            res = DesfireReadRecords(dctx, fnum, offset, 1, resp, &resplen);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire ReadRecords ( len=1 ) command " _RED_("error") ". Result: %d", res);
                DropField();
                free(resp);
                return PM3_ESOFT;
            }
            reclen = resplen;
        }

        if (verbose)
            PrintAndLogEx(INFO, "Record length %zu", reclen);

        // if we got one record via the DesfireReadRecords before -- we not need to get it 2nd time
        if (length != 1 || resplen == 0) {
            res = DesfireReadRecords(dctx, fnum, offset, length, resp, &resplen);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire ReadRecords command " _RED_("error") ". Result: %d", res);
                DropField();
                free(resp);
                return PM3_ESOFT;
            }
        }

        if (resplen > 0 && reclen > 0) {
            size_t reccount = resplen / reclen;
            PrintAndLogEx(SUCCESS, "Read %zu bytes from file 0x%02x from record %d record count %zu record length %zu", resplen, fnum, offset, reccount, reclen);
            if (reccount > 1) {
                PrintAndLogEx(SUCCESS, "Lastest record at the bottom.");
            }

            for (int i = 0; i < reccount; i++) {
                if (i != 0) {
                    PrintAndLogEx(SUCCESS, "Record %zu", reccount - (i + offset + 1));
                }
                print_buffer_with_offset(&resp[i * reclen], reclen, offset, (i == 0));
            }
        } else {
            PrintAndLogEx(SUCCESS, "Read operation returned no data from file %d", fnum);
        }
    }

    if (filetype == RFTMAC) {
        res = DesfireReadFile(dctx, fnum, 0, 0, resp, &resplen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ReadFile command " _RED_("error") ". Result: %d", res);
            DropField();
            free(resp);
            return PM3_ESOFT;
        }

        if (resplen > 0) {
            if (resplen != 12) {
                PrintAndLogEx(WARNING, "Read wrong %zu bytes from file 0x%02x offset %u", resplen, fnum, offset);
                print_buffer_with_offset(resp, resplen, offset, true);
            } else {
                uint32_t cnt = MemLeToUint4byte(&resp[0]);
                transactionCounter = cnt;
                if (dctx->secureChannel != DACLRP) {
                    PrintAndLogEx(SUCCESS, "Transaction counter: %d ( 0x%08x )", cnt, cnt);
                } else {
                    // For composing TMC the two subparts are concatenated as follows: actTMC || sesTMC. Both subparts are represented LSB first.
                    // MF2DLHX0.pdf, 10.3.2.1 Transaction MAC Counter, page 41
                    uint32_t actTMC = MemLeToUint2byte(&resp[0]);
                    uint32_t sessTMC = MemLeToUint2byte(&resp[2]);
                    PrintAndLogEx(SUCCESS, "Session tr counter : %d ( 0x%04x )", sessTMC, sessTMC);
                    PrintAndLogEx(SUCCESS, "Actual tr counter  : %d ( 0x%04x )", actTMC, actTMC);
                }
                PrintAndLogEx(SUCCESS, "Transaction MAC    : %s", sprint_hex(&resp[4], 8));
            }
        } else {
            PrintAndLogEx(SUCCESS, "Read operation returned no data from file %d", fnum);
        }
    }

    free(resp);
    return PM3_SUCCESS;
}

static int CmdHF14ADesReadData(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes read",
                  "Read data from file. Key needs to be provided or flag --no-auth set ( depend on file settings ).",
                  "It reads file via all command sets. \n"
                  "For ISO command set it can be read by specifying full 2-byte iso id or 1-byte short iso id ( first byte of the full iso id ). ISO id lays in the data in BIG ENDIAN format.\n"
                  "ISO record commands: offset - record number ( 0-current, 1..ff-number, 1-lastest ), length - if 0 - all records, if 1 - one\n"
                  "\n"
                  "hf mfdes read --aid 123456 --fid 01 -> read file: app=123456, file=01, offset=0, all the data. use default channel settings from `default` command\n"
                  "hf mfdes read --aid 123456 --fid 01 --type record --offset 000000 --length 000001 -> read one last record from record file. use default channel settings from `default` command\n"
                  "hf mfdes read --aid 123456 --fid 10 --type data -c iso -> read file via ISO channel: app=123456, short iso id=10, offset=0.\n"
                  "hf mfdes read --aid 123456 --fileisoid 1000 --type data -c iso -> read file via ISO channel: app=123456, iso id=1000, offset=0. Select via native ISO wrapper\n"
                  "hf mfdes read --isoid 0102 --fileisoid 1000 --type data -c iso -> read file via ISO channel: app iso id=0102, iso id=1000, offset=0. Select via ISO commands\n"
                  "hf mfdes read --dfname D2760000850100 --fid 01 -> select DF by name and read file 01\n"
                  "hf mfdes read --isoid 0102 --fileisoid 1100 --type record -c iso --offset 000005 --length 000001 -> get one record ( number 5 ) from file 1100 via iso commands\n"
                  "hf mfdes read --isoid 0102 --fileisoid 1100 --type record -c iso --offset 000005 --length 000000 -> get all record ( from 5 to 1 ) from file 1100 via iso commands\n"
                  "hf mfdes read --isoid df01 --fid 00 --schann lrp -t aes --length 000010 -> read via lrp channel\n"
                  "hf mfdes read --isoid df01 --fid 00 --schann ev2 -t aes --length 000010 --isochain -> read Desfire Light via ev2 channel");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL,  "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0(NULL, "type",    "<auto|data|value|record|mac>", "File Type, Auto - check file settings and then read. ( def: auto )"),
        arg_str0("o", "offset",   "<hex>", "File Offset ( 3 hex bytes, big endian ). For records - record number ( 0 - lastest record ). ( def: 0 )"),
        arg_str0("l", "length",   "<hex>", "Length to read ( 3 hex bytes, big endian -> 000000 = Read all data ). For records - records count ( 0 - all ). ( def: 0 )"),
        arg_str0(NULL, "isoid",     "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",    "<hex>", "Application ISO DF Name ( 1-16 hex bytes, big endian )"),
        arg_str0(NULL, "fileisoid", "<hex>", "File ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian ). Works only for ISO read commands"),
        arg_lit0(NULL, "isochain", "use iso chaining commands. Switched on by default if secure channel = lrp"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 13);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 18, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fnum = 1;
    if (CLIGetUint32Hex(ctx, 12, 1, &fnum, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int op = RFTAuto;
    if (CLIGetOptionList(arg_get_str(ctx, 14), DesfireReadFileTypeOpts, &op)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    uint32_t offset = 0;
    if (CLIGetUint32Hex(ctx, 15, 0, &offset, NULL, 3, "Offset must have 3 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t length = 0;
    if (CLIGetUint32Hex(ctx, 16, 0, &length, NULL, 3, "Length parameter must have 3 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint32_t fileisoid = 0x0000;
    bool fileisoidpresent = false;
    if (CLIGetUint32Hex(ctx, 19, 0x0000, &fileisoid, &fileisoidpresent, 2, "File ISO ID (for DF) must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    dctx.isoChaining = arg_get_lit(ctx, 20);

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (fnum > 0x1F) {
        PrintAndLogEx(ERR, "File number range is invalid ( exp 0x00 - 0x1f ), got 0x%02x", fnum);
        return PM3_EINVARG;
    }

    res = DesfireSelectAndAuthenticateW(&dctx, securechann, selectway, id, fileisoidpresent, fileisoid, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (dctx.cmdSet != DCCISO)
        res = DesfileReadFileAndPrint(&dctx, fnum, op, offset, length, 0, noauth, verbose);
    else
        res = DesfileReadISOFileAndPrint(&dctx, fileisoidpresent, fnum, fileisoid, op, offset, length, noauth, verbose);

    DropField();
    return res;
}

static int DesfileWriteISOFile(DesfireContext_t *dctx,
                               bool select_current_file, uint8_t fnum,
                               uint16_t fisoid, int filetype,
                               uint32_t offset, uint8_t *data,
                               uint32_t datalen, bool verbose) {

    if (filetype == RFTAuto) {
        PrintAndLogEx(ERR, "ISO mode needs to specify file type");
        return PM3_EINVARG;
    }

    if (filetype == RFTValue) {
        PrintAndLogEx(ERR, "ISO mode can't write Value file type");
        return PM3_EINVARG;
    }

    if (filetype == RFTMAC) {
        PrintAndLogEx(ERR, "ISO mode can't write Transaction MAC file type");
        return PM3_EINVARG;
    }

    if (dctx->commMode != DCMPlain) {
        PrintAndLogEx(ERR, "ISO mode can write only in plain mode");
        return PM3_EINVARG;
    }

    int res;
    if (filetype == RFTData) {
        res = DesfireISOUpdateBinary(dctx, !select_current_file, (select_current_file) ? 0x00 : fnum, offset, data, datalen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire ISOUpdateBinary command " _RED_("error") ". Result: %d", res);
            return PM3_ESOFT;
        }

        if (select_current_file)
            PrintAndLogEx(INFO, "Write data file %04x " _GREEN_("success"), fisoid);
        else
            PrintAndLogEx(INFO, "Write data file %02x " _GREEN_("success"), fnum);
    }

    if (filetype == RFTRecord) {
        res = DesfireISOAppendRecord(dctx, (select_current_file) ? 0x00 : fnum, data, datalen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire WriteRecord command " _RED_("error") ". Result: %d", res);
            return PM3_ESOFT;
        }
        if (select_current_file)
            PrintAndLogEx(INFO, "Write record to file %04x " _GREEN_("success"), fisoid);
        else
            PrintAndLogEx(INFO, "Write record to file %02x " _GREEN_("success"), fnum);
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesWriteData(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes write",
                  "Write data from file. Key needs to be provided or flag --no-auth set ( depend on file settings ).",
                  "In the mode with CommitReaderID to decode previous reader id command needs to read transaction counter via dump/read command and specify --trkey\n"
                  "\n"
                  "hf mfdes write --aid 123456 --fid 01 -d 01020304 -> AID 123456, file=01, offset=0, get file type from card. use default channel settings from `default` command\n"
                  "hf mfdes write --aid 123456 --fid 01 --type data -d 01020304 --offset 000100 -> write data to std file with offset 0x100\n"
                  "hf mfdes write --aid 123456 --fid 01 --type data -d 01020304 --commit -> write data to backup file with commit\n"
                  "hf mfdes write --aid 123456 --fid 01 --type value -d 00000001 -> increment value file\n"
                  "hf mfdes write --aid 123456 --fid 01 --type value -d 00000001 --debit -> decrement value file\n"
                  "hf mfdes write --aid 123456 --fid 01 -d 01020304 -> write data to file with `auto` type\n"
                  "hf mfdes write --aid 123456 --fid 01 --type record -d 01020304 -> write data to record file\n"
                  "hf mfdes write --aid 123456 --fid 01 --type record -d 01020304 --updaterec 0 -> update record in the record file. record 0 - lastest record.\n"
                  "hf mfdes write --aid 123456 --fid 01 --type record --offset 000000 -d 11223344 -> write record to record file. use default channel settings from `default` command\n"
                  "hf mfdes write --isoid 1234 --fileisoid 1000 --type data -c iso -d 01020304 -> write data to std/backup file via iso commandset\n"
                  "hf mfdes write --isoid 1234 --fileisoid 2000 --type record -c iso -d 01020304 -> send record to record file via iso commandset\n"
                  "hf mfdes write --aid 123456 --fid 01 -d 01020304 --readerid 010203 -> write data to file with CommitReaderID command before write and CommitTransaction after write\n"
                  "hf mfdes write --isoid df01 --fid 04 -d 01020304 --trkey 00112233445566778899aabbccddeeff --readerid 5532 -t aes --schann lrp -> advanced CommitReaderID via lrp channel sample");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "fid",     "<hex>", "File ID ( 1 hex byte )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0(NULL, "type",    "<auto|data|value|record|mac>", "File Type, Auto - check file settings and then write. ( def: auto )"),
        arg_str0("o",  "offset",  "<hex>", "File Offset ( 3 hex bytes, big endian ). For records - record number ( 0 - lastest record ). ( def: 0 )"),
        arg_str0("d",  "data",    "<hex>", "data for write ( data/record file ), credit/debit(value file)"),
        arg_lit0(NULL, "debit",   "use for value file debit operation instead of credit"),
        arg_lit0(NULL, "commit",  "commit needs for backup file only. For the other file types and in the `auto` mode - command set it automatically"),
        arg_int0(NULL, "updaterec", "<dec>", "Record number for update record command. Updates record instead of write. Lastest record - 0"),
        arg_str0(NULL, "isoid",  "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "fileisoid", "<hex>", "File ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian ). Works only for ISO write commands"),
        arg_str0(NULL, "readerid",  "<hex>", "reader id for CommitReaderID command. If present - the command issued before write command"),
        arg_str0(NULL, "trkey",     "<hex>", "key for decode previous reader id"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 13);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 20, 0, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t fnum = 1;
    if (CLIGetUint32Hex(ctx, 12, 1, &fnum, NULL, 1, "File ID must have 1 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int op = RFTAuto;
    if (CLIGetOptionList(arg_get_str(ctx, 14), DesfireReadFileTypeOpts, &op)) {
        CLIParserFree(ctx);
        return PM3_ESOFT;
    }

    uint32_t offset = 0;
    if (CLIGetUint32Hex(ctx, 15, 0, &offset, NULL, 3, "Offset must have 3 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t data[1024] = {0};
    int datalen = sizeof(data);
    CLIGetHexWithReturn(ctx, 16, data, &datalen);
    if (datalen == 0) {
        PrintAndLogEx(ERR, "Data for write must be present.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool debit = arg_get_lit(ctx, 17);
    bool commit = arg_get_lit(ctx, 18);

    int updaterecno = arg_get_int_def(ctx, 19, -1);

    uint32_t fileisoid = 0x0000;
    bool fileisoidpresent = false;
    if (CLIGetUint32Hex(ctx, 21, 0x0000, &fileisoid, &fileisoidpresent, 2, "File ISO ID (for DF) must have 2 bytes length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t readerid[250] = {0};
    int readeridlen = sizeof(readerid);
    CLIGetHexWithReturn(ctx, 22, readerid, &readeridlen);
    if (readeridlen > 16) {
        PrintAndLogEx(ERR, "ReaderID must be up to 16 bytes length.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    uint8_t trkey[250] = {0};
    int trkeylen = sizeof(trkey);
    CLIGetHexWithReturn(ctx, 23, trkey, &trkeylen);
    if (trkeylen > 0 && trkeylen != 16) {
        PrintAndLogEx(ERR, "Transaction key must be 16 bytes length.");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    if (fnum > 0x1F) {
        PrintAndLogEx(ERR, "File number range is invalid ( exp 0x00 - 0x1f ), got 0x%02x", fnum);
        return PM3_EINVARG;
    }

    // get uid
    if (trkeylen > 0)
        DesfireGetCardUID(&dctx);

    res = DesfireSelectAndAuthenticateW(&dctx, securechann, selectway, id, fileisoidpresent, fileisoid, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    // ISO command set
    if (dctx.cmdSet == DCCISO) {
        if (op == RFTRecord && updaterecno >= 0) {
            PrintAndLogEx(ERR, "ISO mode can't update record. Only append.");
            DropField();
            return PM3_EINVARG;
        }

        res = DesfileWriteISOFile(&dctx, fileisoidpresent, fnum, fileisoid, op, offset, data, datalen, verbose);
        DropField();
        return res;
    }

    // get file settings. Needed for the file type in `auto` mode, and always for the
    // communication mode the PICC expects for this operation
    {
        FileSettings_t fsettings;

        DesfireCommunicationMode commMode = dctx.commMode;
        DesfireSetCommMode(&dctx, DCMMACed);
        res = DesfireFileSettingsStruct(&dctx, fnum, &fsettings);
        DesfireSetCommMode(&dctx, commMode);

        if (res == PM3_SUCCESS) {
            if (op == RFTAuto) {
                switch (fsettings.fileType) {
                    case 0x00:
                    case 0x01: {
                        op = RFTData;
                        if (!commit)
                            commit = (fsettings.fileType == 0x01);
                        break;
                    }
                    case 0x02: {
                        op = RFTValue;
                        commit = true;
                        break;
                    }
                    case 0x03:
                    case 0x04: {
                        op = RFTRecord;
                        commit = true;
                        if (datalen > fsettings.recordSize)
                            PrintAndLogEx(WARNING, "Record size ( %d ) " _RED_("is less") " than data length ( %d )", fsettings.recordSize, datalen);
                        break;
                    }
                    case 0x05: {
                        op = RFTMAC;
                        commit = false;
                        break;
                    }
                    default: {
                        break;
                    }
                }
            }

            // free access (0x0e) makes the PICC expect the command in plain, whatever the file comm mode is
            if (op == RFTValue) {
                DesfireSetCommMode(&dctx, DesfireValueOpCommMode(&dctx, &fsettings, (debit) ? MFDES_DEBIT : MFDES_CREDIT));
            } else {
                const uint8_t wrights[] = { fsettings.wAccess, fsettings.rwAccess };
                DesfireSetCommMode(&dctx, DesfireEffectiveCommMode(&dctx, fsettings.commMode, wrights, ARRAYLEN(wrights)));
            }

            if (fsettings.fileCommMode != 0 && noauth)
                PrintAndLogEx(WARNING, "File needs communication mode `%s` but there is no authentication", CLIGetOptionListStr(DesfireCommunicationModeOpts, fsettings.commMode));

            if ((fsettings.rAccess < 0x0e && fsettings.rAccess != dctx.keyNum) && (fsettings.rwAccess < 0x0e && fsettings.rwAccess != dctx.keyNum))
                PrintAndLogEx(WARNING, "File needs to be authenticated with key 0x%02x or 0x%02x but current authentication key is 0x%02x", fsettings.rAccess, fsettings.rwAccess, dctx.keyNum);

            if (fsettings.rAccess == 0x0f && fsettings.rwAccess == 0x0f)
                PrintAndLogEx(WARNING, "File access denied. All read access rights is 0x0f.");

            if (verbose)
                PrintAndLogEx(INFO, "Got file type: %s. Option: %s. comm mode: %s",
                              GetDesfireFileType(fsettings.fileType),
                              CLIGetOptionListStr(DesfireReadFileTypeOpts, op),
                              CLIGetOptionListStr(DesfireCommunicationModeOpts, dctx.commMode));
        } else {
            PrintAndLogEx(WARNING, "GetFileSettings error. Can't get file type.");
        }
    }

    // CommitReaderID command
    bool readeridpushed = false;
    if (readeridlen > 0) {
        uint8_t resp[250] = {0};
        size_t resplen = 0;

        DesfireCommunicationMode commMode = dctx.commMode;
        DesfireSetCommMode(&dctx, DCMMACed);
        res = DesfireCommitReaderID(&dctx, readerid, readeridlen, resp, &resplen);
        DesfireSetCommMode(&dctx, commMode);

        if (res == PM3_SUCCESS) {
            PrintAndLogEx(INFO, _GREEN_("Commit Reader ID: "));
            PrintAndLogEx(INFO, "Prev reader id encoded [%zu]: %s", resplen, sprint_hex(resp, resplen));

            if (trkeylen > 0) {
                uint8_t prevReaderID[CRYPTO_AES_BLOCK_SIZE] = {0};
                DesfireDecodePrevReaderID(&dctx, trkey, transactionCounter, resp, prevReaderID);
                PrintAndLogEx(INFO, "Prev reader id: %s", sprint_hex(prevReaderID, CRYPTO_AES_BLOCK_SIZE));
            }

            readeridpushed = true;
            if (verbose)
                PrintAndLogEx(INFO, "CommitReaderID ( " _GREEN_("ok") " )");
        } else
            PrintAndLogEx(WARNING, "Desfire CommitReaderID command " _RED_("error") ". Result: %d", res);
    }

    // iso chaining works in the lrp mode
    dctx.isoChaining |= (dctx.secureChannel == DACLRP);

    // write
    if (op == RFTData) {
        res = DesfireWriteFile(&dctx, fnum, offset, datalen, data);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire WriteFile command " _RED_("error") ". Result: %d", res);
            DropField();
            return PM3_ESOFT;
        }

        if (verbose)
            PrintAndLogEx(INFO, "Write data file %02x " _GREEN_("success"), fnum);
    }

    if (op == RFTValue) {
        if (datalen != 4) {
            PrintAndLogEx(ERR, "Value " _RED_("should be") " 4 byte length instead of %d", datalen);
            DropField();
            return PM3_EINVARG;
        }

        uint32_t value = MemBeToUint4byte(data);
        uint8_t vop = (debit) ? MFDES_DEBIT : MFDES_CREDIT;
        res = DesfireValueFileOperations(&dctx, fnum, vop, &value);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire %s operation " _RED_("error") ". Result: %d", CLIGetOptionListStr(DesfireValueFileOperOpts, vop), res);
            DropField();
            return PM3_ESOFT;
        }

        if (verbose)
            PrintAndLogEx(INFO, "%s value file %02x ( %s )  " _GREEN_("success"), (debit) ? "Debit" : "Credit", fnum, CLIGetOptionListStr(DesfireValueFileOperOpts, vop));
        commit = true;
    }

    if (op == RFTRecord) {
        if (updaterecno < 0) {
            res = DesfireWriteRecord(&dctx, fnum, offset, datalen, data);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire WriteRecord command " _RED_("error") ". Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }
            if (verbose)
                PrintAndLogEx(INFO, "Write record file %02x " _GREEN_("success"), fnum);
        } else {
            res = DesfireUpdateRecord(&dctx, fnum, updaterecno, offset, datalen, data);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Desfire UpdateRecord command " _RED_("error") ". Result: %d", res);
                DropField();
                return PM3_ESOFT;
            }
            if (verbose)
                PrintAndLogEx(INFO, "Update record %06x in the file %02x " _GREEN_("success"), updaterecno, fnum);
        }

        commit = true;
    }

    if (op == RFTMAC) {
        PrintAndLogEx(ERR, "Can't " _RED_("write") " to transaction MAC file");
        DropField();
        return PM3_EINVARG;
    }

    // commit phase
    if (commit || readeridpushed) {
        uint8_t resp[250] = {0};
        size_t resplen = 0;
        DesfireSetCommMode(&dctx, DCMMACed);
        res = DesfireCommitTransactionEx(&dctx, readeridpushed, 0x01, resp, &resplen);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire CommitTransaction command " _RED_("error") ". Result: %d", res);
            DropField();
            return PM3_ESOFT;
        }

        if (verbose) {
            if (readeridpushed)
                PrintAndLogEx(INFO, "TMC and TMV[%zu]: %s", resplen, sprint_hex(resp, resplen));

            if (dctx.lastRespCode == MFDES_S_NO_CHANGES)
                PrintAndLogEx(INFO, "Commit ( " _YELLOW_("nothing to commit") " )");
            else
                PrintAndLogEx(INFO, "Commit ( " _GREEN_("ok") " )");
        }

        if (resplen == 4 + 8) {
            PrintAndLogEx(INFO, _GREEN_("Commit result:"));
            uint32_t cnt = MemLeToUint4byte(&resp[0]);
            transactionCounter = cnt;
            if (dctx.secureChannel != DACLRP) {
                PrintAndLogEx(SUCCESS, "Transaction counter: %d ( 0x%08x )", cnt, cnt);
            } else {
                // For composing TMC the two subparts are concatenated as follows: actTMC || sesTMC. Both subparts are represented LSB first.
                // MF2DLHX0.pdf, 10.3.2.1 Transaction MAC Counter, page 41
                uint32_t actTMC = MemLeToUint2byte(&resp[0]);
                uint32_t sessTMC = MemLeToUint2byte(&resp[2]);
                PrintAndLogEx(SUCCESS, "Session tr counter : %d ( 0x%04x )", sessTMC, sessTMC);
                PrintAndLogEx(SUCCESS, "Actual tr counter  : %d ( 0x%04x )", actTMC, actTMC);
            }
            PrintAndLogEx(SUCCESS, "Transaction MAC    : %s", sprint_hex(&resp[4], 8));
        }
    }

    PrintAndLogEx(INFO, "Write %s file %02x " _GREEN_("success"), CLIGetOptionListStr(DesfireReadFileTypeOpts, op), fnum);

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesLsFiles(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes lsfiles",
                  "This commands List files inside application AID / ISOID.\n"
                  "Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes lsfiles --aid 123456            -> AID 123456, list files using `default` command creds\n"
                  "hf mfdes lsfiles --isoid df01 --no-auth  -> list files for DESFire light\n"
                  "hf mfdes lsfiles --dfname D2760000850100 -> select DF by name and list files");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 14);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    FileList_t FileList = {{0}};
    size_t filescount = 0;
    bool isopresent = false;
    res = DesfireFillFileList(&dctx, FileList, &filescount, &isopresent);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    if (filescount == 0) {
        PrintAndLogEx(INFO, "There are no files in the %s", DesfireWayIDStr(selectway, id));
        DropField();
        return PM3_SUCCESS;
    }

    PrintAndLogEx(INFO, "------------------------------------------ " _CYAN_("File list") " -----------------------------------------------------");
    for (int i = 0; i < filescount; i++) {
        if (FileList[i].fileSettingsRead == false) {
            PrintAndLogEx(WARNING, "File " _YELLOW_("0x%02x") " settings could not be read", FileList[i].fileNum);
            continue;
        }
        DesfirePrintFileSettingsTable((i == 0), FileList[i].fileNum, isopresent, FileList[i].fileISONum, &FileList[i].fileSettings);
    }

    DropField();
    return PM3_SUCCESS;
}

static int CmdHF14ADesLsApp(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes lsapp",
                  "Show application list. Master key needs to be provided or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes lsapp           -> show application list with defaults from `default` command\n"
                  "hf mfdes lsapp --files   -> show application list and show each file type/settings/etc\n"
                  "hf mfdes lsapp --dfname D2760000850100 -> list apps after selecting DF by name");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_lit0(NULL, "no-deep", "not to check authentication commands that avail for any application"),
        arg_lit0(NULL, "files",   "scan files and print file settings"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 11);
    bool nodeep = arg_get_lit(ctx, 12);
    bool scanfiles = arg_get_lit(ctx, 13);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 14, &securechann, (noauth) ? DCMPlain : DCMMACed, NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    PrintAndLogEx(INFO, "It may take up to " _YELLOW_("15") " seconds. Processing...");

    res = DesfireSelectAndAuthenticateEx(&dctx, securechann, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        return res;
    }

    PICCInfo_t PICCInfo = {0};
    AppListS AppList = {{0}};
    DesfireFillAppList(&dctx, &PICCInfo, AppList, !nodeep, scanfiles, true);

    PrintAndLogEx(NORMAL, "");

    // print zone
    DesfirePrintPICCInfo(&dctx, &PICCInfo);
    DesfirePrintAppList(&dctx, &PICCInfo, AppList);

    DropField();
    return PM3_SUCCESS;
}

//-----------------------------------------------------------------------------
// DESFire card image collection.
//
// `hf mfdes dump` walks the whole PICC into a desfire_dump_t and writes it out
// as a jsfMfDesfire_v1 json file.  `hf mfdes view` reads one back.
// See doc/mfdes_dump_format.md for the on-disk schema.
//-----------------------------------------------------------------------------

// the 14a select answer carries UID/ATQA/SAK/ATS,  none of which the DESFire
// layer keeps around
static int DesfireDumpFillCardInfo(iso14a_card_select_t *card_info) {

    DropField();
    SendIso14aReader(ISO14A_CONNECT | ISO14A_CLEARTRACE, NULL, 0);

    PacketResponseNG resp;
    uint8_t select_status = 0;
    if (WaitForIso14aReply(&resp, 2500, NULL, &select_status) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for card select");
        return PM3_ETIMEOUT;
    }

    // 0: couldn't read, 1: OK with ATS, 2: OK no ATS, 3: proprietary anticollision
    if (select_status != 1 && select_status != 2) {
        return PM3_ESOFT;
    }

    memcpy(card_info, (iso14a_card_select_t *)resp.data.asBytes, sizeof(iso14a_card_select_t));
    return PM3_SUCCESS;
}

// record a key we authenticated with.  The algo is the application's, not the
// key's, so it is not stored here -- see desfire_dump_app_t.keytype
static void DesfireDumpStoreKey(desfire_dump_app_t *app, uint8_t keyno, uint8_t algo, const uint8_t *key) {

    if (keyno >= DESFIRE_MAX_KEY_COUNT) {
        return;
    }

    app->keytype = algo;
    app->keys.present[keyno] = 1;
    memcpy(app->keys.key[keyno], key, desfire_get_key_length(algo));
}

// pull keyno for `aid` out of a `hf mfdes chk` key file,  NULL when we have none
static const uint8_t *DesfireDumpFindKey(const desfire_keys_dump_t *keyfile, uint32_t aid, uint8_t algo, uint8_t keyno) {

    if (keyfile == NULL || keyno >= DESFIRE_MAX_KEY_COUNT || algo >= DESFIRE_MAX_ALGO_COUNT) {
        return NULL;
    }

    for (uint8_t i = 0; i < keyfile->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        if (keyfile->app[i].aid != aid) {
            continue;
        }
        if (keyfile->app[i].keys[algo][keyno][0] == 0) {
            return NULL;
        }
        return &keyfile->app[i].keys[algo][keyno][1];
    }
    return NULL;
}

static void DesfireDumpFillAppMeta(desfire_dump_app_t *app, const AppListElm_t *src) {

    app->aid = src->appNum;
    app->isofid = src->appISONum;
    app->keysettings = src->keySettings;
    app->numkeysraw = src->numKeysRaw;
    app->numkeys = src->numberOfKeys;
    app->keytype = src->keyType;
    app->settings_ok = (src->numKeysRaw != 0);

    for (uint8_t i = 0; i < src->numberOfKeys && i < DESFIRE_MAX_KEY_COUNT; i++) {
        app->keys.version[i] = src->keyVersions[i];
        app->keys.versionknown[i] = 1;
    }

    app->dfnamelen = str_nlen((char *)src->appDFName, sizeof(src->appDFName));
    memcpy(app->dfname, src->appDFName, app->dfnamelen);
}

// find the application the user named on the command line in the PICC's own
// list, so an --isoid or --dfname dump still records the AID and key settings
static int DesfireDumpFindApp(const AppListS appList, size_t appcount, const DesfireContext_t *dctx,
                              DesfireISOSelectWay selectway, uint32_t id) {

    for (size_t i = 0; i < appcount && i < DESFIRE_MAX_APP_COUNT; i++) {

        switch (selectway) {
            case ISW6bAID:
                if (appList[i].appNum == id) {
                    return i;
                }
                break;
            case ISWIsoID:
                if (appList[i].appISONum == id) {
                    return i;
                }
                break;
            case ISWDFName:
                if (dctx->selectedDFNameLen > 0 &&
                        memcmp(appList[i].appDFName, dctx->selectedDFName, dctx->selectedDFNameLen) == 0) {
                    return i;
                }
                break;
            case ISWMF:
                break;
        }
    }
    return -1;
}

static void DesfireDumpFillFileSettings(const FileSettings_t *fs, desfire_dump_file_t *f, bool settings_ok) {

    // Settings we never read are not a 0 byte standard data file. Leave the
    // whole record at its defaults and say so, the same way read_ok does for
    // contents -- a simulator built from this image must not invent a file.
    if (settings_ok == false) {
        f->settings_ok = false;
        return;
    }

    f->type = fs->fileType;
    f->commmode = fs->fileCommMode;
    f->accessrights = fs->rawAccessRights;
    f->size = fs->fileSize;
    f->lowerlimit = fs->lowerLimit;
    f->upperlimit = fs->upperLimit;
    f->limitedcredit = fs->limitedCredit;
    f->recordsize = fs->recordSize;
    f->maxrecords = fs->maxRecordCount;
    f->currecords = fs->curRecordCount;

    f->addrights_len = fs->additionalAccessRightsLength;
    if (f->addrights_len > ARRAYLEN(f->addrights)) {
        f->addrights_len = ARRAYLEN(f->addrights);
    }
    for (uint8_t i = 0; i < f->addrights_len; i++) {
        f->addrights[i] = fs->additionalAccessRights[i];
    }

    f->settings_ok = true;
}

// read one file into the image.  Leaves f->read_ok false when the contents
// could not be fetched -- the caller must not turn that into zeroed data
static int DesfireDumpReadFile(DesfireContext_t *dctx, const FileSettings_t *fs, desfire_dump_file_t *f,
                               uint32_t maxdatafilelength, bool verbose) {

    f->read_ok = false;

    int filetype;
    switch (fs->fileType) {
        case 0x00:
        case 0x01:
            filetype = RFTData;
            break;
        case 0x02:
            filetype = RFTValue;
            break;
        case 0x03:
        case 0x04:
            filetype = RFTRecord;
            break;
        case 0x05:
            filetype = RFTMAC;
            break;
        default:
            // nothing was sent, the session is still good
            return PM3_EINVARG;
    }

    // iso chaining works in the lrp mode
    dctx->isoChaining |= (dctx->secureChannel == DACLRP);

    DesfireCommunicationMode commMode;
    if (filetype == RFTValue) {
        commMode = DesfireValueOpCommMode(dctx, fs, MFDES_GET_VALUE);
    } else {
        const uint8_t rrights[] = { fs->rAccess, fs->rwAccess };
        commMode = DesfireEffectiveCommMode(dctx, fs->commMode, rrights, ARRAYLEN(rrights));
    }

    // lrp needs to point exact mode
    if (dctx->secureChannel == DACLRP && fs->rAccess == 0x0e) {
        commMode = DCMPlain;
    }

    if (fs->rAccess == 0x0f && fs->rwAccess == 0x0f) {
        if (verbose) {
            PrintAndLogEx(INFO, "File 0x%02x read access is denied ( 0x0F ), skipping contents", f->num);
        }
        // nothing was sent, the session is still good
        return PM3_EINVARG;
    }

    DesfireSetCommMode(dctx, commMode);

    if (filetype == RFTValue) {
        uint32_t value = 0;
        if (DesfireValueFileOperations(dctx, f->num, MFDES_GET_VALUE, &value) != PM3_SUCCESS) {
            return PM3_ESOFT;
        }
        f->value = value;
        f->read_ok = true;
        return PM3_SUCCESS;
    }

    uint8_t *resp = calloc(DESFIRE_BUFFER_SIZE, sizeof(uint8_t));
    if (resp == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    size_t resplen = 0;
    int res;

    if (filetype == RFTRecord) {

        size_t reclen = fs->recordSize;
        res = DesfireReadRecords(dctx, f->num, 0, 0, resp, &resplen);
        if (res != PM3_SUCCESS) {
            free(resp);
            return PM3_ESOFT;
        }

        if (reclen == 0 && resplen > 0) {
            reclen = resplen;
        }
        f->recordsize = reclen;

    } else {
        uint32_t length = 0;
        if (filetype == RFTData && maxdatafilelength && (maxdatafilelength < fs->fileSize)) {
            length = maxdatafilelength;
        }

        res = DesfireReadFile(dctx, f->num, 0, length, resp, &resplen);
        if (res != PM3_SUCCESS) {
            free(resp);
            return PM3_ESOFT;
        }
    }

    if (resplen == 0) {
        // an empty answer is a successful read of nothing,  keep read_ok true
        // so a reader can tell it apart from "we never got there"
        free(resp);
        f->read_ok = true;
        return PM3_SUCCESS;
    }

    f->data = calloc(resplen, sizeof(uint8_t));
    if (f->data == NULL) {
        PrintAndLogEx(WARNING, "Failed to allocate memory");
        free(resp);
        return PM3_EMALLOC;
    }

    memcpy(f->data, resp, resplen);
    f->datalen = resplen;
    f->read_ok = true;
    free(resp);
    return PM3_SUCCESS;
}

static void DesfireDumpPrintFile(const desfire_dump_file_t *f, bool isopresent) {

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--------------------------------- " _CYAN_("File %02x") " ----------------------------------", f->num);
    PrintAndLogEx(SUCCESS, "File ID         : " _GREEN_("%02x"), f->num);
    if (isopresent) {
        if (f->isofid != 0) {
            PrintAndLogEx(SUCCESS, "File ISO ID     : %04x", f->isofid);
        } else {
            PrintAndLogEx(SUCCESS, "File ISO ID     : " _YELLOW_("n/a"));
        }
    }

    if (f->read_ok == false) {
        PrintAndLogEx(WARNING, "Contents        : " _YELLOW_("not read"));
        return;
    }

    if (f->type == 0x02) {
        PrintAndLogEx(SUCCESS, "Value           : %u ( 0x%08x )", f->value, f->value);
        return;
    }

    if (f->datalen == 0) {
        PrintAndLogEx(SUCCESS, "Contents        : " _YELLOW_("empty"));
        return;
    }

    if ((f->type == 0x03 || f->type == 0x04) && f->recordsize > 0 && (f->datalen % f->recordsize) == 0) {
        uint32_t reccount = f->datalen / f->recordsize;
        PrintAndLogEx(SUCCESS, "Read %u bytes from file 0x%02x, %u record(s) of %u bytes", f->datalen, f->num, reccount, f->recordsize);
        for (uint32_t i = 0; i < reccount; i++) {
            if (i != 0) {
                PrintAndLogEx(SUCCESS, "Record %u", i);
            }
            print_buffer_with_offset(f->data + (i * f->recordsize), f->recordsize, 0, (i == 0));
        }
        return;
    }

    PrintAndLogEx(SUCCESS, "Read %u bytes from file 0x%02x", f->datalen, f->num);
    print_buffer_with_offset(f->data, f->datalen, 0, true);
}

// collect one application.  The caller has already selected and authenticated
static int DesfireDumpCollectApp(DesfireContext_t *dctx, desfire_dump_app_t *app, uint32_t maxlength,
                                 DesfireISOSelectWay selectway, uint32_t id, int securechann,
                                 bool noauth, bool verbose) {

    FileList_t FileList = {{0}};
    size_t filescount = 0;
    bool isopresent = false;

    int res = DesfireFillFileList(dctx, FileList, &filescount, &isopresent);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Can't get file list for application " _YELLOW_("%06X"), app->aid);
        return res;
    }

    // the ISO file id probe in DesfireFillFileList makes the PICC end the session on
    // applications without ISO file ids, so get it back before reading the files
    if (noauth == false && DesfireIsAuthenticated(dctx) == false) {
        DesfireSetCommMode(dctx, DCMPlain);
        res = DesfireSelectAndAuthenticateAppW(dctx, securechann, selectway, id, noauth, verbose);
        if (res != PM3_SUCCESS) {
            return res;
        }
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(SUCCESS, "Application " _CYAN_("%s") " have " _GREEN_("%zu") " files", DesfireWayIDStr(selectway, id), filescount);

    if (selectway == ISW6bAID) {
        DesfirePrintAIDFunctions(id);
    }

    app->filecount = 0;
    bool session_lost = false;

    for (size_t i = 0; i < filescount && i < DESFIRE_MAX_FILE_COUNT; i++) {

        // a refused exchange ends the PICC session,  re-open it before the next file.
        // a file we chose not to read never reached the card and costs us nothing
        if (session_lost) {
            DesfireSetCommMode(dctx, DCMPlain);
            if (DesfireSelectAndAuthenticateAppW(dctx, securechann, selectway, id, noauth, verbose) != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Lost the session on application " _YELLOW_("%06X") ", stopping here", app->aid);
                break;
            }
            session_lost = false;
        }

        desfire_dump_file_t *f = &app->files[app->filecount];
        f->num = FileList[i].fileNum;
        f->isofid = FileList[i].fileISONum;
        DesfireDumpFillFileSettings(&FileList[i].fileSettings, f, FileList[i].fileSettingsRead);
        app->filecount++;

        if (FileList[i].fileSettingsRead == false) {
            // without the settings we do not know the file's type, so there is
            // no sensible read command to send
            PrintAndLogEx(WARNING, "File " _YELLOW_("0x%02x") " settings could not be read, contents skipped", f->num);
            continue;
        }

        session_lost = (DesfireDumpReadFile(dctx, &FileList[i].fileSettings, f, maxlength, verbose) == PM3_ESOFT);

        DesfireDumpPrintFile(f, isopresent);
        DesfirePrintFileSettingsExtended(&FileList[i].fileSettings);
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesDump(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes dump",
                  "Dump a DESFire card to a json file. Walks every application and every file\n"
                  "unless an application is named with --aid / --isoid / --dfname.\n"
                  "Key needs to be provided for authentication or flag --no-auth set ( depend on cards settings ).",
                  "hf mfdes dump                  -> dump the whole PICC with channel defaults from `default` command\n"
                  "hf mfdes dump --aid 123456     -> dump only application 123456\n"
                  "hf mfdes dump --keys hf-mfdes-0102030405-keys.json  -> use recovered keys per application\n"
                  "hf mfdes dump --isoid df01 --schann lrp -t aes --length 000090    -> lrp default settings with length limit");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("v",  "verbose", "Verbose output"),
        arg_int0("n",  "keyno",   "<dec>", "Key number"),
        arg_str0("t",  "algo",    "<DES|2TDEA|3TDEA|AES>",  "Crypt algo"),
        arg_str0("k",  "key",     "<hex>",   "Key for authenticate ( 8|16|24 hex bytes )"),
        arg_str0(NULL, "kdf",     "<none|AN10922|gallagher>",   "Key Derivation Function ( KDF )"),
        arg_str0("i",  "kdfi",    "<hex>",  "KDF input ( 1-31 hex bytes )"),
        arg_str0("m",  "cmode",   "<plain|mac|encrypt>", "Communicaton mode"),
        arg_str0("c",  "ccset",   "<native|niso|iso>", "Communicaton command set"),
        arg_str0(NULL, "schann",  "<d40|ev1|ev2|lrp>", "Secure channel"),
        arg_str0(NULL, "aid",     "<hex>", "Application ID ( 3 hex bytes, big endian )"),
        arg_str0(NULL, "isoid",   "<hex>", "Application ISO ID ( ISO DF ID ) ( 2 hex bytes, big endian )"),
        arg_str0(NULL, "dfname",  "<hex>", "Application ISO DF Name ( 5-16 hex bytes, big endian )"),
        arg_str0("l", "length",   "<hex>", "Maximum length for read data files ( 3 hex bytes, big endian )"),
        arg_lit0(NULL, "no-auth", "Execute without authentication"),
        arg_str0("f",  "file",    "<fn>", "Save dump to file, if no <fn> UID will be used as filename"),
        arg_str0(NULL, "keys",    "<fn>", "Load application keys from a `hf mfdes chk` key file"),
        arg_lit0(NULL, "ns",      "No save to file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);
    bool noauth = arg_get_lit(ctx, 15);

    // an application was named on the command line?  then dump only that one
    bool single_app = (arg_get_str(ctx, 11)->count > 0) ||
                      (arg_get_str(ctx, 12)->count > 0) ||
                      (arg_get_str(ctx, 13)->count > 0);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 16), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);

    int keyfnlen = 0;
    char keyfilename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 17), (uint8_t *)keyfilename, FILE_PATH_SIZE, &keyfnlen);

    bool nosave = arg_get_lit(ctx, 18);

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    uint32_t id = 0x000000;
    DesfireISOSelectWay selectway = ISW6bAID;
    int res = CmdDesGetSessionParameters(ctx, &dctx, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, &securechann, (noauth) ? DCMPlain : DCMMACed, &id, &selectway);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }

    uint32_t maxlength = 0;
    if (CLIGetUint32Hex(ctx, 14, 0, &maxlength, NULL, 3, "Length parameter must have 3 byte length")) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    // UID / ATQA / SAK / ATS come from the 14a layer, grab them before we talk DESFire
    DesfireDumpFillCardInfo(&dump->card_info);
    DropField();

    // no --keys given?  look for the key file this card would have been saved
    // under, the same `hf-mfdes-<UID>-...` template the dump itself uses
    bool autokeys = false;
    if (keyfnlen == 0 && dump->card_info.uidlen > 0) {
        strcat(keyfilename, "hf-mfdes-");
        FillFileNameByUID(keyfilename, dump->card_info.uid, "-keys", dump->card_info.uidlen);
        keyfnlen = strlen(keyfilename);
        autokeys = true;
    }

    // optional key file from `hf mfdes chk`
    desfire_keys_dump_t *keyfile = NULL;
    if (keyfnlen > 0) {
        keyfile = calloc(1, sizeof(desfire_keys_dump_t));
        if (keyfile == NULL) {
            PrintAndLogEx(ERR, "Failed to allocate memory");
            free(dump);
            return PM3_EMALLOC;
        }

        // a key file we went looking for on our own is not expected to exist,
        // so probe quietly first rather than let loadFileJSON complain
        char *found = NULL;
        bool exists = (searchFile(&found, RESOURCES_SUBDIR, keyfilename, ".json", autokeys) == PM3_SUCCESS);
        free(found);

        size_t klen = 0;
        if (exists == false || loadFileJSON(keyfilename, keyfile, sizeof(desfire_keys_dump_t), &klen, NULL) != PM3_SUCCESS) {
            if (autokeys == false) {
                PrintAndLogEx(WARNING, "Could not load key file `" _YELLOW_("%s") "`, continuing without it", keyfilename);
            } else if (verbose) {
                PrintAndLogEx(INFO, "No key file `" _YELLOW_("%s") "` found", keyfilename);
            }
            free(keyfile);
            keyfile = NULL;
        } else {
            PrintAndLogEx(INFO, "Loaded keys for " _YELLOW_("%u") " application(s) from `" _YELLOW_("%s") "`", keyfile->appcount, keyfilename);
        }
    }

    uint8_t buf[255] = {0};
    size_t buflen = 0;

    // GetVersion and the originality signature are answered unauthenticated.
    // Asking for them from inside the authenticated session instead would put
    // them in the wrong communication mode and every answer would come back
    // looking like a MAC failure
    DesfireContext_t plainctx = {0};
    plainctx.commMode = DCMPlain;
    plainctx.cmdSet = DCCNative;

    if (DesfireAnticollision(verbose) == PM3_SUCCESS) {

        // GetVersion answers 7 + 7 + 14 bytes over three chained frames. Split
        // them here rather than storing one blob: the third frame is not the
        // same shape across generations, and HW major/minor is what identifies
        // which generation we are impersonating
        if (DesfireGetVersion(&plainctx, buf, &buflen) == PM3_SUCCESS) {

            size_t off = 0;
            struct {
                uint8_t *dst;
                uint8_t *dstlen;
                size_t   want;
            } part[] = {
                { dump->versionhw,   &dump->versionhwlen,   sizeof(dump->versionhw)   },
                { dump->versionsw,   &dump->versionswlen,   sizeof(dump->versionsw)   },
                { dump->versionprod, &dump->versionprodlen, sizeof(dump->versionprod) },
            };

            for (size_t i = 0; i < ARRAYLEN(part) && off < buflen; i++) {
                size_t n = MIN(part[i].want, buflen - off);
                memcpy(part[i].dst, buf + off, n);
                *part[i].dstlen = n;
                off += n;
            }
        }

        buflen = 0;
        if (DesfireReadSignature(&plainctx, 0x00, buf, &buflen) == PM3_SUCCESS && buflen <= sizeof(dump->signature)) {
            memcpy(dump->signature, buf, buflen);
            dump->signaturelen = buflen;
        }
    }

    DropField();

    res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, ISW6bAID, 0x000000, noauth, verbose);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "PICC level select/auth " _RED_("failed"));
        DropField();
        free(keyfile);
        free(dump);
        return res;
    }

    // the PICC level is application 000000
    dump->picc.aid = 0x000000;
    dump->picc.auth_ok = (noauth == false);
    if (dump->picc.auth_ok) {
        DesfireDumpStoreKey(&dump->picc, dctx.keyNum, dctx.keyType, dctx.key);
    }

    // DesfireFillAppList() -> DesfireFillPICCInfo() already asks for free memory,
    // key settings and key version 0, so don't ask a second time
    PICCInfo_t PICCInfo = {0};
    AppListS AppList = {{0}};
    DesfireFillAppList(&dctx, &PICCInfo, AppList, false, false, true);

    // no answer, don't save it as an empty card
    if (PICCInfo.appListRead == false && PICCInfo.appListRefused == false) {
        PrintAndLogEx(ERR, "Lost the card while reading the application list, nothing saved");
        DropField();
        free(keyfile);
        free(dump);
        return PM3_ECARDEXCHANGE;
    }

    // DesfireFillPICCInfo() reports a refused GetFreeMem as 0xffffffff
    dump->freemem_ok = (PICCInfo.freemem != 0xffffffff);
    if (dump->freemem_ok) {
        dump->freemem = PICCInfo.freemem;
    }

    dump->picc.keysettings = PICCInfo.keySettings;
    dump->picc.numkeysraw = PICCInfo.numKeysRaw;
    dump->picc.numkeys = PICCInfo.numberOfKeys;
    dump->picc.settings_ok = PICCInfo.keySettingsRead;
    dump->applist_refused = PICCInfo.appListRefused;

    // the PICC only hands out the version of key 0
    dump->picc.keys.version[0] = PICCInfo.keyVersion0;
    dump->picc.keys.versionknown[0] = PICCInfo.keyVersion0Read;

    PrintAndLogEx(NORMAL, "");
    DesfirePrintPICCInfo(&dctx, &PICCInfo);

    if (single_app) {

        // only the application the user named
        desfire_dump_app_t *app = &dump->app[0];
        dump->appcount = 1;

        int idx = DesfireDumpFindApp(AppList, PICCInfo.appCount, &dctx, selectway, id);
        if (idx >= 0) {
            DesfireDumpFillAppMeta(app, &AppList[idx]);
        } else {
            // not in the PICC's list, record what the selector told us
            app->aid = (selectway == ISW6bAID) ? id : 0;
            app->isofid = (selectway == ISWIsoID) ? id : 0;
            app->dfnamelen = dctx.selectedDFNameLen;
            memcpy(app->dfname, dctx.selectedDFName, app->dfnamelen);
        }

        res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, selectway, id, noauth, verbose);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Select/auth of %s " _RED_("failed"), DesfireWayIDStr(selectway, id));
            DropField();
            desfire_dump_free(dump);
            free(keyfile);
            free(dump);
            return res;
        }

        app->auth_ok = (noauth == false);
        if (app->auth_ok) {
            DesfireDumpStoreKey(app, dctx.keyNum, dctx.keyType, dctx.key);
        }

        DesfireDumpCollectApp(&dctx, app, maxlength, selectway, id, securechann, noauth, verbose);

    } else {

        uint8_t appcount = (PICCInfo.appCount > DESFIRE_MAX_APP_COUNT) ? DESFIRE_MAX_APP_COUNT : PICCInfo.appCount;
        if (PICCInfo.appCount > DESFIRE_MAX_APP_COUNT) {
            PrintAndLogEx(WARNING, "PICC has %zu applications, dumping the first %d", PICCInfo.appCount, DESFIRE_MAX_APP_COUNT);
        }

        dump->appcount = appcount;

        if (PICCInfo.appListRead == false) {
            PrintAndLogEx(WARNING, "Can't get list of applications on tag, only PICC level data to dump");
        } else if (appcount == 0) {
            PrintAndLogEx(INFO, "No applications on the card, only PICC level data to dump");
        }

        // the key we authenticated the PICC with is the fallback for every
        // application, so keep a copy -- picking a key out of the key file for
        // one application must not carry over into the next
        uint8_t basekey[DESFIRE_MAX_KEY_SIZE] = {0};
        memcpy(basekey, dctx.key, sizeof(basekey));
        DesfireCryptoAlgorithm basealgo = dctx.keyType;

        for (uint8_t i = 0; i < appcount; i++) {

            desfire_dump_app_t *app = &dump->app[i];
            DesfireDumpFillAppMeta(app, &AppList[i]);

            // a key from the key file beats the one on the command line
            // DesfireSetKey() would clear the whole context -- command set,
            // comm mode, KDF and UID all came from the command line and have to
            // survive, so only the key itself is swapped
            const uint8_t *appkey = DesfireDumpFindKey(keyfile, app->aid, app->keytype, dctx.keyNum);
            if (appkey != NULL) {
                DesfireSetKeyNoClear(&dctx, dctx.keyNum, app->keytype, (uint8_t *)appkey);
                if (verbose) {
                    PrintAndLogEx(INFO, "Application " _YELLOW_("%06X") " using key %u from the key file", app->aid, dctx.keyNum);
                }
            } else {
                DesfireSetKeyNoClear(&dctx, dctx.keyNum, basealgo, basekey);
            }

            res = DesfireSelectAndAuthenticateAppW(&dctx, securechann, ISW6bAID, app->aid, noauth, verbose);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "Application " _YELLOW_("%06X") " select/auth " _RED_("failed") ", skipping", app->aid);
                continue;
            }

            app->auth_ok = (noauth == false);
            if (app->auth_ok) {
                DesfireDumpStoreKey(app, dctx.keyNum, dctx.keyType, dctx.key);
            }

            DesfireDumpCollectApp(&dctx, app, maxlength, ISW6bAID, app->aid, securechann, noauth, verbose);
        }
    }

    DropField();

    (void)transit_mfdes_parse(dump);

    if (nosave) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "Called with no save option");
        PrintAndLogEx(NORMAL, "");
        desfire_dump_free(dump);
        free(keyfile);
        free(dump);
        return PM3_SUCCESS;
    }

    if (fnlen < 1) {
        if (dump->card_info.uidlen == 0) {
            PrintAndLogEx(WARNING, "No UID to build a filename from, use " _YELLOW_("-f <fn>"));
            desfire_dump_free(dump);
            free(keyfile);
            free(dump);
            return PM3_ESOFT;
        }
        PrintAndLogEx(INFO, "Using UID as filename");
        strcat(filename, "hf-mfdes-");
        FillFileNameByUID(filename, dump->card_info.uid, "-dump", dump->card_info.uidlen);
    }

    PrintAndLogEx(NORMAL, "");
    pm3_save_dump_json(filename, (uint8_t *)dump, sizeof(desfire_dump_t), jsfMfDesfire_v1);

    desfire_dump_free(dump);
    free(keyfile);
    free(dump);
    return PM3_SUCCESS;
}

static void DesfireViewPrintKeys(const desfire_dump_app_t *app) {

    for (uint8_t keyno = 0; keyno < DESFIRE_MAX_KEY_COUNT; keyno++) {

        const desfire_dump_keys_t *keys = &app->keys;

        if (keys->versionknown[keyno] == 0 && keys->present[keyno] == 0) {
            continue;
        }

        char ver[16] = "??";
        if (keys->versionknown[keyno]) {
            snprintf(ver, sizeof(ver), "%02X", keys->version[keyno]);
        }

        if (keys->present[keyno]) {
            PrintAndLogEx(SUCCESS, "    Key %02u ( ver %s ). " _GREEN_("%s")
                          , keyno
                          , ver
                          , sprint_hex_inrow(keys->key[keyno], desfire_get_key_length(app->keytype))
                         );
        } else {
            PrintAndLogEx(SUCCESS, "    Key %02u ( ver %s ). " _YELLOW_("not recovered"), keyno, ver);
        }
    }
}

// the PICC is application 000000 and prints the same way as the rest
static void DesfireViewPrintApp(const desfire_dump_app_t *app) {

    PrintAndLogEx(NORMAL, "");
    if (app->aid == 0x000000) {
        PrintAndLogEx(INFO, "--- " _CYAN_("AID 000000") " ( PICC level ) ---------------------");
    } else {
        // name it from the aid_desfire dictionary when we know it
        const char *known = AIDDFGetCommentStr(app->aid);
        if (known && known[0] != '\0') {
            PrintAndLogEx(INFO, "--- " _CYAN_("AID %06X") " --- " _YELLOW_("%s"), app->aid, known);
        } else {
            PrintAndLogEx(INFO, "--- " _CYAN_("AID %06X") " --------------------------------", app->aid);
        }
    }

    if (app->isofid != 0) {
        PrintAndLogEx(SUCCESS, "    ISO DF ID.... %04X", app->isofid);
    }
    if (app->dfnamelen > 0) {
        // DF names are often plain ascii, show both the way `lsapp` does
        PrintAndLogEx(SUCCESS, "    DF name...... " _YELLOW_("%s") " ( %s )"
                      , sprint_ascii(app->dfname, app->dfnamelen)
                      , sprint_hex_inrow(app->dfname, app->dfnamelen)
                     );
    }
    if (app->settings_ok) {
        PrintAndLogEx(SUCCESS, "    Key settings. %02X, %u %s key(s)"
                      , app->keysettings
                      , app->numkeys
                      , CLIGetOptionListStr(DesfireAlgoOpts, app->keytype)
                     );
    }
    PrintAndLogEx(SUCCESS, "    Authenticated %s", app->auth_ok ? _GREEN_("yes") : _YELLOW_("no"));

    DesfireViewPrintKeys(app);

    PrintAndLogEx(SUCCESS, "    Files........ %u", app->filecount);

    for (uint8_t n = 0; n < app->filecount && n < DESFIRE_MAX_FILE_COUNT; n++) {

        const desfire_dump_file_t *f = &app->files[n];

        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(SUCCESS, "  File " _GREEN_("%02X") " - %s", f->num, GetDesfireFileType(f->type));

        if (f->isofid != 0) {
            PrintAndLogEx(SUCCESS, "    ISO file ID.. %04X", f->isofid);
        }

        if (f->settings_ok) {
            // f->commmode is the raw file comm mode byte, not a DesfireCommunicationMode
            PrintAndLogEx(SUCCESS, "    Comm mode.... %s", CLIGetOptionListStr(DesfireCommunicationModeOpts, DesfireFileCommModeToCommMode(f->commmode)));
            PrintAndLogEx(SUCCESS, "    Access rights %04X", f->accessrights);
        }

        switch (f->type) {
            case 0x00:
            case 0x01:
                PrintAndLogEx(SUCCESS, "    File size.... %u", f->size);
                break;
            case 0x02:
                PrintAndLogEx(SUCCESS, "    Limits....... %u ... %u", f->lowerlimit, f->upperlimit);
                break;
            case 0x03:
            case 0x04:
                PrintAndLogEx(SUCCESS, "    Records...... %u of %u, %u bytes each", f->currecords, f->maxrecords, f->recordsize);
                break;
            default:
                break;
        }

        if (f->read_ok == false) {
            PrintAndLogEx(WARNING, "    Contents..... " _YELLOW_("not read"));
            continue;
        }

        if (f->type == 0x02) {
            PrintAndLogEx(SUCCESS, "    Value........ " _GREEN_("%u") " ( 0x%08X )", f->value, f->value);
            continue;
        }

        if (f->datalen == 0) {
            PrintAndLogEx(SUCCESS, "    Contents..... " _YELLOW_("empty"));
            continue;
        }

        PrintAndLogEx(NORMAL, "");
        if ((f->type == 0x03 || f->type == 0x04) && f->recordsize > 0 && (f->datalen % f->recordsize) == 0) {
            for (uint32_t r = 0; r < f->datalen / f->recordsize; r++) {
                PrintAndLogEx(SUCCESS, "    Record %u", r);
                print_buffer_with_offset(f->data + (r * f->recordsize), f->recordsize, 0, (r == 0));
            }
        } else {
            print_buffer_with_offset(f->data, f->datalen, 0, true);
        }
    }
}

static int desfire_etest_probe_result(const PacketResponseNG *resp, bool json,
                                      char *fields, size_t fields_len);

static int CmdHF14ADesSim(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes sim",
                  "Simulate the DESFire card image currently in emulator memory.\n"
                  "Load one first with `hf mfdes eload`, and read back what a reader\n"
                  "changed with `hf mfdes esave`.\n"
                  "\n"
                  "UID, ATQA, SAK and ATS all come out of the loaded image.\n"
                  "--probe tests a reader with a candidate AES key in the loaded image;\n"
                  "supply a fresh nonce for each live run.",
                  "hf mfdes sim\n"
                  "hf mfdes sim --probe <33-byte-payload>");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "probe", "<hex>", "Candidate-key probe payload ( 33 bytes )"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool has_probe = arg_get_str(ctx, 1)->count > 0;
    uint8_t probe[sizeof(desfire_sim_probe_cmd_t)] = {0};
    int probe_len = 0;
    if (CLIParamHexToBuf(arg_get_str(ctx, 1), probe, sizeof(probe), &probe_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (has_probe && probe_len != sizeof(probe)) {
        PrintAndLogEx(WARNING, "Probe payload must be %zu bytes", sizeof(probe));
        return PM3_EINVARG;
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_DESFIRE_SIMULATE, has_probe ? probe : NULL, has_probe ? probe_len : 0);

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort simulation");

    PacketResponseNG resp;
    bool stop_requested = false;
    for (;;) {
        if (stop_requested == false && kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            stop_requested = true;
        }
        if (WaitForResponseTimeout(CMD_HF_DESFIRE_SIMULATE, &resp, stop_requested ? 3000 : 1500) == false) {
            if (stop_requested) {
                PrintAndLogEx(WARNING, "No simulation stop response");
                return PM3_ETIMEOUT;
            }
            continue;
        }

        if (resp.status != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Simulation stopped ( status %d )", resp.status);
            if (resp.status == PM3_EINVARG) {
                PrintAndLogEx(HINT, "Hint: Check tag image and probe payload");
            }
            return resp.status;
        }
        if (has_probe) {
            int res = desfire_etest_probe_result(&resp, false, NULL, 0);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(FAILED, "Probe result missing or invalid");
                return res;
            }
        }
        break;
    }

    PrintAndLogEx(INFO, "Done!");
    if (has_probe == false) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfdes esave") "` to see what a reader changed");
    }
    return PM3_SUCCESS;
}

// One `hf mfdes etest` operation: send it and hand back the answer
static int desfire_etest_exchange(uint8_t op, const uint8_t *data, uint16_t len, PacketResponseNG *resp) {

    uint8_t buf[PM3_CMD_DATA_SIZE] = {0};
    desfire_sim_test_cmd_t *cmd = (desfire_sim_test_cmd_t *)buf;

    if (len > sizeof(buf) - sizeof(*cmd)) {
        return PM3_EINVARG;
    }

    cmd->op = op;
    cmd->len = len;
    if (len) {
        memcpy(cmd->data, data, len);
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_DESFIRE_SIM_TEST, buf, sizeof(*cmd) + len);

    if (WaitForResponseTimeout(CMD_HF_DESFIRE_SIM_TEST, resp, 2000) == false) {
        return PM3_ETIMEOUT;
    }

    return resp->status;
}

// uppercase hex into a caller's buffer, sprint_hex_inrow() has one static one
static void desfire_etest_hex(char *dst, size_t dstlen, const uint8_t *src, size_t n) {
    size_t i = 0;
    for (; i < n && (2 * i + 2) < dstlen; i++) {
        snprintf(dst + 2 * i, dstlen - 2 * i, "%02X", src[i]);
    }
    dst[2 * i] = 0;
}

static int desfire_etest_probe_result(const PacketResponseNG *resp, bool json,
                                      char *fields, size_t fields_len) {
    if (resp->length != sizeof(desfire_sim_probe_result_t)) {
        return PM3_EFAILED;
    }

    desfire_sim_probe_result_t result;
    memcpy(&result, resp->data.asBytes, sizeof(result));
    if (result.outcome > DESFIRE_SIM_PROBE_UNSUPPORTED
            || result.continuation_len > sizeof(result.continuation)) {
        return PM3_EFAILED;
    }
    static const char *outcome_names[] = {
        "discovery failed", "no response", "no match", "match", "unsupported authentication"
    };
    char rndb[33] = {0};
    char continuation[65] = {0};
    desfire_etest_hex(rndb, sizeof(rndb), result.rndb, sizeof(result.rndb));
    desfire_etest_hex(continuation, sizeof(continuation), result.continuation,
                      MIN(result.continuation_len, sizeof(result.continuation)));
    if (json) {
        snprintf(fields, fields_len,
                 ",\"outcome\":%u,\"flags\":%u,\"aid\":\"%02X%02X%02X\",\"keyno\":%u,"
                 "\"candidate_id\":%" PRIu32 ",\"rndb\":\"%s\",\"continuation\":\"%s\"",
                 result.outcome, result.flags, result.aid[2], result.aid[1], result.aid[0],
                 result.keyno, result.candidate_id, rndb, continuation);
    } else {
        PrintAndLogEx(SUCCESS, "Probe outcome..... %s ( %u )", outcome_names[result.outcome], result.outcome);
        PrintAndLogEx(SUCCESS, "Evidence flags..... 0x%02X", result.flags);
        PrintAndLogEx(SUCCESS, "AID/key............ %02X%02X%02X / %u",
                      result.aid[2], result.aid[1], result.aid[0], result.keyno);
        PrintAndLogEx(SUCCESS, "Candidate ID....... %" PRIu32, result.candidate_id);
        PrintAndLogEx(SUCCESS, "CAD selected/read.. %s / %s",
                      result.flags & DESFIRE_SIM_PROBE_DISCOVERY_SELECTED ? "yes" : "no",
                      result.flags & DESFIRE_SIM_PROBE_DISCOVERY_READ ? "yes" : "no");
        PrintAndLogEx(SUCCESS, "RndB............... %s", rndb);
        PrintAndLogEx(SUCCESS, "Reader continuation %s", continuation);
        PrintAndLogEx(SUCCESS, "Challenge/reader ms %" PRIu32 " / %" PRIu32,
                      result.challenge_ms, result.continuation_ms);
        PrintAndLogEx(SUCCESS, "Last command....... 0x%02X", result.last_command);
    }
    return PM3_SUCCESS;
}

static int CmdHF14ADesETest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes etest",
                  "Drive the DESFire simulation from the host over USB, no RF involved.\n"
                  "The card image in emulator memory answers each --apdu, native or ISO 7816\n"
                  "wrapped, as `hf mfdes sim` would over the air. Bytes given with --random are\n"
                  "drawn in order by the next random UID ( 3, at --scan on a random-id image ) and\n"
                  "RndB ( 8 or 16, at the next authentication ), so a recorded session can be replayed.\n"
                  "\n"
                  "One action per call. Load an image first with `hf mfdes eload`",
                  "hf mfdes etest --begin\n"
                  "hf mfdes etest --scan\n"
                  "hf mfdes etest --random 0102030405060708\n"
                  "hf mfdes etest --apdu 900A0000010000 -j\n"
                  "hf mfdes etest --probe F48120FF03010000000102030405060708090A0B0C0D0E0F10F4812F0030758813\n"
                  "hf mfdes etest --probe-result -j\n"
                  "hf mfdes etest --state -j\n"
                  "hf mfdes etest --end");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "begin",    "Check the image, clear the random queue"),
        arg_lit0(NULL, "end",      "Drop the state and the random queue"),
        arg_lit0(NULL, "scan",     "RF reset and activation, show UID/ATQA/SAK/ATS"),
        arg_str0(NULL, "apdu",     "<hex>", "Send one command, show the answer"),
        arg_str0(NULL, "random",   "<hex>", "Queue bytes for the next RndB / random UID draws"),
        arg_lit0(NULL, "fieldoff", "RF reset, session dropped"),
        arg_lit0(NULL, "state",    "Show session and random queue state"),
        arg_str0(NULL, "probe",    "<hex>", "Configure a 33-byte candidate-key probe payload"),
        arg_lit0(NULL, "probe-result", "Read probe evidence and outcome"),
        arg_lit0("j",  "json",     "One line of JSON instead of text"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool begin = arg_get_lit(ctx, 1);
    bool end = arg_get_lit(ctx, 2);
    bool scan = arg_get_lit(ctx, 3);
    bool has_apdu = (arg_get_str(ctx, 4)->count > 0);
    bool has_random = (arg_get_str(ctx, 5)->count > 0);
    bool fieldoff = arg_get_lit(ctx, 6);
    bool state = arg_get_lit(ctx, 7);
    bool has_probe = (arg_get_str(ctx, 8)->count > 0);
    bool probe_result = arg_get_lit(ctx, 9);
    bool json = arg_get_lit(ctx, 10);

    int apdulen = 0;
    uint8_t apdu[PM3_CMD_DATA_SIZE - sizeof(desfire_sim_test_cmd_t)] = {0};
    if (CLIParamHexToBuf(arg_get_str(ctx, 4), apdu, sizeof(apdu), &apdulen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int rndlen = 0;
    uint8_t rnd[DESFIRE_SIM_TEST_RANDOM_MAX] = {0};
    if (CLIParamHexToBuf(arg_get_str(ctx, 5), rnd, sizeof(rnd), &rndlen)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    int probe_len = 0;
    uint8_t probe[sizeof(desfire_sim_probe_cmd_t)] = {0};
    if (CLIParamHexToBuf(arg_get_str(ctx, 8), probe, sizeof(probe), &probe_len)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (begin + end + scan + has_apdu + has_random + fieldoff + state + has_probe + probe_result != 1) {
        PrintAndLogEx(WARNING, "Give exactly one action");
        return PM3_EINVARG;
    }

    if ((has_apdu && apdulen == 0) || (has_random && rndlen == 0)) {
        PrintAndLogEx(WARNING, "Need at least one byte");
        return PM3_EINVARG;
    }
    if (has_probe && probe_len != sizeof(desfire_sim_probe_cmd_t)) {
        PrintAndLogEx(WARNING, "Probe configuration must be %zu bytes", sizeof(desfire_sim_probe_cmd_t));
        return PM3_EINVARG;
    }

    uint8_t op;
    const char *name;
    const uint8_t *data = NULL;
    uint16_t len = 0;

    if (begin) {
        op = DESFIRE_SIM_TEST_BEGIN;
        name = "begin";
    } else if (end) {
        op = DESFIRE_SIM_TEST_END;
        name = "end";
    } else if (scan) {
        op = DESFIRE_SIM_TEST_SCAN;
        name = "scan";
    } else if (has_apdu) {
        op = DESFIRE_SIM_TEST_APDU;
        name = "apdu";
        data = apdu;
        len = apdulen;
    } else if (has_random) {
        op = DESFIRE_SIM_TEST_RANDOM;
        name = "random";
        data = rnd;
        len = rndlen;
    } else if (fieldoff) {
        op = DESFIRE_SIM_TEST_FIELDOFF;
        name = "fieldoff";
    } else if (has_probe) {
        op = DESFIRE_SIM_TEST_PROBE_CONFIG;
        name = "probe";
        data = probe;
        len = probe_len;
    } else if (probe_result) {
        op = DESFIRE_SIM_TEST_PROBE_RESULT;
        name = "probe-result";
    } else {
        op = DESFIRE_SIM_TEST_STATE;
        name = "state";
    }

    PacketResponseNG resp;
    int res = desfire_etest_exchange(op, data, len, &resp);

    // the JSON fields of a successful answer, nothing for the plain acks
    char fields[2 * PM3_CMD_DATA_SIZE + 128] = {0};

    if (res == PM3_SUCCESS && op == DESFIRE_SIM_TEST_SCAN) {
        if (resp.length < sizeof(iso14a_card_select_t)) {
            res = PM3_EFAILED;
        } else {
            iso14a_card_select_t card;
            memcpy(&card, resp.data.asBytes, sizeof(card));

            char uid[2 * sizeof(card.uid) + 1];
            char atqa[2 * sizeof(card.atqa) + 1];
            char ats[2 * sizeof(card.ats) + 1];
            desfire_etest_hex(uid, sizeof(uid), card.uid, card.uidlen);
            desfire_etest_hex(atqa, sizeof(atqa), card.atqa, sizeof(card.atqa));
            desfire_etest_hex(ats, sizeof(ats), card.ats, card.ats_len);

            if (json) {
                snprintf(fields, sizeof(fields), ",\"uid\":\"%s\",\"atqa\":\"%s\",\"sak\":\"%02X\",\"ats\":\"%s\"", uid, atqa, card.sak, ats);
            } else {
                PrintAndLogEx(SUCCESS, "UID.... %s", uid);
                PrintAndLogEx(SUCCESS, "ATQA... %s", atqa);
                PrintAndLogEx(SUCCESS, "SAK.... %02X", card.sak);
                PrintAndLogEx(SUCCESS, "ATS.... %s", ats);
            }
        }
    }

    if (res == PM3_SUCCESS && op == DESFIRE_SIM_TEST_APDU) {
        char hex[2 * PM3_CMD_DATA_SIZE + 1];
        desfire_etest_hex(hex, sizeof(hex), resp.data.asBytes, resp.length);
        if (json) {
            snprintf(fields, sizeof(fields), ",\"data\":\"%s\"", hex);
        } else {
            PrintAndLogEx(INFO, "<- %s", resp.length ? hex : "( no answer )");
        }
    }

    if (res == PM3_SUCCESS && op == DESFIRE_SIM_TEST_STATE) {
        if (resp.length < sizeof(desfire_sim_test_state_t)) {
            res = PM3_EFAILED;
        } else {
            desfire_sim_test_state_t st;
            memcpy(&st, resp.data.asBytes, sizeof(st));
            if (json) {
                snprintf(fields, sizeof(fields),
                         ",\"ready\":%s,\"authenticated\":%s,\"auth_keyno\":%u,\"aid\":\"%02X%02X%02X\",\"random_remaining\":%u,\"random_underflow\":%s",
                         st.ready ? "true" : "false",
                         st.authenticated ? "true" : "false",
                         st.auth_keyno,
                         st.aid[0], st.aid[1], st.aid[2],
                         st.random_remaining,
                         st.random_underflow ? "true" : "false");
            } else {
                PrintAndLogEx(SUCCESS, "Ready............ %s", st.ready ? _GREEN_("yes") : _RED_("no"));
                PrintAndLogEx(SUCCESS, "Selected AID..... %02X%02X%02X", st.aid[0], st.aid[1], st.aid[2]);
                PrintAndLogEx(SUCCESS, "Authenticated.... %s", st.authenticated ? _GREEN_("yes") : "no");
                if (st.authenticated) {
                    PrintAndLogEx(SUCCESS, "Key number....... %u", st.auth_keyno);
                }
                PrintAndLogEx(SUCCESS, "Random queued.... %u byte(s)", st.random_remaining);
                PrintAndLogEx(SUCCESS, "Random underflow. %s", st.random_underflow ? _RED_("yes") : "no");
            }
        }
    }

    if (res == PM3_SUCCESS && op == DESFIRE_SIM_TEST_PROBE_RESULT) {
        res = desfire_etest_probe_result(&resp, json, fields, sizeof(fields));
    }

    if (res != PM3_SUCCESS) {
        const char *why;
        switch (res) {
            case PM3_ENODATA:
                why = "no card image in emulator memory";
                break;
            case PM3_EOVFLOW:
                why = "random queue full";
                break;
            case PM3_ETIMEOUT:
                why = "no answer, firmware too old or built without DESFire simulation";
                break;
            case PM3_EFAILED:
                why = "short answer";
                break;
            default:
                why = (op == DESFIRE_SIM_TEST_APDU) ? "not activated, --scan first" : "invalid request";
                break;
        }

        if (json) {
            PrintAndLogEx(NORMAL, "{\"command\":\"%s\",\"ok\":false,\"error\":\"%s\"}", name, why);
        } else {
            PrintAndLogEx(FAILED, "%s failed, %s", name, why);
            if (res == PM3_ENODATA) {
                PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("hf mfdes eload -f <fn>") "`");
            }
        }
        return res;
    }

    bool plain_ack = (op == DESFIRE_SIM_TEST_BEGIN
                      || op == DESFIRE_SIM_TEST_END
                      || op == DESFIRE_SIM_TEST_RANDOM
                      || op == DESFIRE_SIM_TEST_FIELDOFF
                      || op == DESFIRE_SIM_TEST_PROBE_CONFIG);
    if (json) {
        PrintAndLogEx(NORMAL, "{\"command\":\"%s\",\"ok\":true%s}", name, fields);
    } else if (plain_ack) {
        PrintAndLogEx(SUCCESS, "%s ( " _GREEN_("ok") " )", name);
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesELoad(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes eload",
                  "Load a DESFire card dump into emulator memory.\n"
                  "The dump is packed into the on-device card image, see doc/mfdes_dump_format.md",
                  "hf mfdes eload -f hf-mfdes-01020304050607-dump.json");

    void *argtable[] = {
        arg_param_begin,
        arg_str1("f", "file", "<fn>", "Filename of dump"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    size_t dlen = 0;
    int res = loadFileJSON(filename, dump, sizeof(desfire_dump_t), &dlen, NULL);
    if (res != PM3_SUCCESS) {
        free(dump);
        return res;
    }

    if (dlen != sizeof(desfire_dump_t)) {
        PrintAndLogEx(ERR, "`" _YELLOW_("%s") "` is not a DESFire card dump", filename);
        desfire_dump_free(dump);
        free(dump);
        return PM3_EINVARG;
    }

    // the device tells us how much emulator memory it has, so a platform with
    // more of it holds a bigger card with no change here
    size_t emsize = g_conn.em_size;
    if (emsize == 0) {
        PrintAndLogEx(ERR, "Device did not report an emulator memory size");
        desfire_dump_free(dump);
        free(dump);
        return PM3_EDEVNOTSUPP;
    }

    uint8_t *img = calloc(emsize, sizeof(uint8_t));
    if (img == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        desfire_dump_free(dump);
        free(dump);
        return PM3_EMALLOC;
    }

    size_t used = 0;
    res = desfire_em_pack(dump, img, emsize, &used);
    desfire_dump_free(dump);
    free(dump);

    if (res != PM3_SUCCESS) {
        free(img);
        return res;
    }

    if (verbose) {
        desfire_em_print(img, emsize);
    }

    res = desfire_em_upload(img, emsize);
    free(img);

    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(SUCCESS, "Done!");
    PrintAndLogEx(HINT, "Hint: try " _YELLOW_("`hf mfdes eview`") " to verify");
    return PM3_SUCCESS;
}

static int CmdHF14ADesESave(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes esave",
                  "Save the card image in emulator memory to a dump file.\n"
                  "Shows what a reader left behind if one has been talking to the simulation.\n"
                  "A deleted application or file is kept in the image as a tombstone, because the\n"
                  "memory it held stays spent until a FormatPICC. By default those are left out, so\n"
                  "the dump is the card as a reader sees it. Use `--keep` to save them as well, which\n"
                  "is what you want to see everything a reader did rather than only the result",
                  "hf mfdes esave -f myfile\n"
                  "hf mfdes esave -f myfile --keep   -> keep applications and files a reader deleted");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Filename, if no <fn> UID will be used as filename"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_lit0(NULL, "keep", "Keep applications and files that were deleted"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    bool keep_deleted = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    size_t emsize = g_conn.em_size;
    if (emsize == 0) {
        PrintAndLogEx(ERR, "Device did not report an emulator memory size");
        return PM3_EDEVNOTSUPP;
    }

    uint8_t *img = calloc(emsize, sizeof(uint8_t));
    if (img == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    int res = desfire_em_download(img, emsize);
    if (res != PM3_SUCCESS) {
        free(img);
        return res;
    }

    if (verbose) {
        desfire_em_print(img, emsize);
    }

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        free(img);
        return PM3_EMALLOC;
    }

    res = desfire_em_unpack_ex(img, emsize, dump, keep_deleted);
    free(img);

    if (res != PM3_SUCCESS) {
        PrintAndLogEx(HINT, "Hint: No DESFire card image in emulator, try `" _YELLOW_("hf mfdes eload") "`");
        free(dump);
        return res;
    }

    if (fnlen < 1) {
        if (dump->card_info.uidlen == 0) {
            PrintAndLogEx(WARNING, "No UID to build a filename from, use " _YELLOW_("-f <fn>"));
            desfire_dump_free(dump);
            free(dump);
            return PM3_ESOFT;
        }
        PrintAndLogEx(INFO, "Using UID as filename");
        strcat(filename, "hf-mfdes-");
        FillFileNameByUID(filename, dump->card_info.uid, "-dump", dump->card_info.uidlen);
    }

    pm3_save_dump_json(filename, (uint8_t *)dump, sizeof(desfire_dump_t), jsfMfDesfire_v1);

    desfire_dump_free(dump);
    free(dump);
    return PM3_SUCCESS;
}

static int CmdHF14ADesEView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes eview",
                  "Show the DESFire card image currently in emulator memory",
                  "hf mfdes eview");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "Also print every application and file"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool verbose = arg_get_lit(ctx, 1);
    CLIParserFree(ctx);

    size_t emsize = g_conn.em_size;
    if (emsize == 0) {
        PrintAndLogEx(ERR, "Device did not report an emulator memory size");
        return PM3_EDEVNOTSUPP;
    }

    uint8_t *img = calloc(emsize, sizeof(uint8_t));
    if (img == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    int res = desfire_em_download(img, emsize);
    if (res != PM3_SUCCESS) {
        free(img);
        return res;
    }

    PrintAndLogEx(NORMAL, "");
    desfire_em_print(img, emsize);

    if (verbose) {
        desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
        if (dump != NULL) {
            if (desfire_em_unpack(img, emsize, dump) == PM3_SUCCESS) {
                DesfireViewPrintApp(&dump->picc);
                for (uint8_t i = 0; i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
                    DesfireViewPrintApp(&dump->app[i]);
                }
            }
            desfire_dump_free(dump);
            free(dump);
        }
    }

    free(img);
    PrintAndLogEx(NORMAL, "");
    return PM3_SUCCESS;
}

static int CmdHF14ADesView(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes view",
                  "Print a DESFire card dump file ( json )",
                  "hf mfdes view -f hf-mfdes-01020304050607-dump.json\n"
                  "hf mfdes view --selftest");

    void *argtable[] = {
        arg_param_begin,
        arg_str0("f", "file", "<fn>", "Filename of dump"),
        arg_lit0("v", "verbose", "Verbose output"),
        arg_lit0(NULL, "selftest", "Run the dump parsers self tests and exit"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    bool verbose = arg_get_lit(ctx, 2);
    bool selftest = arg_get_lit(ctx, 3);
    CLIParserFree(ctx);

    if (selftest) {
        int res = nortic_selftest();
        if (res != PM3_SUCCESS) {
            return res;
        }
        return transit_mfdes_selftest();
    }

    if (fnlen == 0) {
        PrintAndLogEx(ERR, "Specify a filename with `-f` or run `--selftest`");
        return PM3_EINVARG;
    }

    desfire_dump_t *dump = calloc(1, sizeof(desfire_dump_t));
    if (dump == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }

    size_t dlen = 0;
    int res = loadFileJSON(filename, dump, sizeof(desfire_dump_t), &dlen, NULL);
    if (res != PM3_SUCCESS) {
        free(dump);
        return res;
    }

    if (dlen != sizeof(desfire_dump_t)) {
        PrintAndLogEx(ERR, "`" _YELLOW_("%s") "` is not a DESFire card dump", filename);
        desfire_dump_free(dump);
        free(dump);
        return PM3_EINVARG;
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Tag Information") " ---------------------------");

    if (dump->card_info.uidlen > 0) {
        PrintAndLogEx(SUCCESS, "UID.............. " _GREEN_("%s"), sprint_hex_inrow(dump->card_info.uid, dump->card_info.uidlen));
        // the file keeps ATQA in wire order, `hf 14a info` prints it the other way round
        PrintAndLogEx(SUCCESS, "ATQA............. %02X %02X", dump->card_info.atqa[1], dump->card_info.atqa[0]);
        PrintAndLogEx(SUCCESS, "SAK.............. %02X", dump->card_info.sak);
        if (dump->card_info.ats_len > 0) {
            PrintAndLogEx(SUCCESS, "ATS.............. %s", sprint_hex_inrow(dump->card_info.ats, dump->card_info.ats_len));
        }
    }

    if (dump->versionhwlen > 0) {
        PrintAndLogEx(SUCCESS, "Version HW....... %s", sprint_hex_inrow(dump->versionhw, dump->versionhwlen));
        if (dump->versionhwlen >= 5) {
            PrintAndLogEx(SUCCESS, "                  %s", mifare_prime_get_version_str(dump->versionhw[1], dump->versionhw[3], dump->versionhw[4]));
        }
        if (dump->versionhwlen >= 6) {
            PrintAndLogEx(SUCCESS, "Storage size..... %s", mifare_prime_get_card_size_str(dump->versionhw[5]));
        }
    }

    if (dump->versionswlen > 0) {
        PrintAndLogEx(SUCCESS, "Version SW....... %s", sprint_hex_inrow(dump->versionsw, dump->versionswlen));
    }

    if (dump->versionprodlen > 0) {
        PrintAndLogEx(SUCCESS, "Production....... %s", sprint_hex_inrow(dump->versionprod, dump->versionprodlen));
    }

    if (dump->signaturelen > 0) {
        PrintAndLogEx(SUCCESS, "Signature........ %s", sprint_hex_inrow(dump->signature, dump->signaturelen));
    }

    if (dump->freemem_ok) {
        PrintAndLogEx(SUCCESS, "Free memory...... " _GREEN_("%u") " bytes", dump->freemem);
    }

    PrintAndLogEx(NORMAL, "");
    PrintAndLogEx(INFO, "--- " _CYAN_("Applications") " ------------------------------");

    if (dump->applist_refused) {
        PrintAndLogEx(SUCCESS, _YELLOW_("n/a") " application(s) plus the PICC level");
        PrintAndLogEx(WARNING, "The card did not give its application list, there may be more");
    } else {
        PrintAndLogEx(SUCCESS, "%u application(s) plus the PICC level", dump->appcount);
    }

    DesfireViewPrintApp(&dump->picc);

    for (uint8_t i = 0; i < dump->appcount && i < DESFIRE_MAX_APP_COUNT; i++) {
        DesfireViewPrintApp(&dump->app[i]);
    }

    if (is_valid_nortic_card(dump)) {
        (void)nortic_parser_parse(dump);
    }

    (void)transit_mfdes_parse(dump);

    if (verbose) {
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "Loaded `" _YELLOW_("%s") "`", filename);
    }

    PrintAndLogEx(NORMAL, "");
    desfire_dump_free(dump);
    free(dump);
    return PM3_SUCCESS;
}

static bool MfdSelectionHasAny(const mfd_app_select *select) {
    return select != NULL && (select->dfname_present || select->isoid_present || select->aid_present);
}

static mfd_app_select MfdSelectionInitAID(uint32_t aid) {
    mfd_app_select select = {0};
    select.aid_present = true;
    select.aid = aid;
    return select;
}

static mfd_app_select MfdSelectionInitDFName(const uint8_t *dfname, size_t dfname_len) {
    mfd_app_select select = {0};
    if (dfname != NULL && dfname_len > 0 && dfname_len <= sizeof(select.dfname)) {
        select.dfname_present = true;
        select.dfname_len = (uint8_t)dfname_len;
        memcpy(select.dfname, dfname, dfname_len);
    }
    return select;
}

static int MfdSelectionApplyCmdParameters(CLIParserContext *ctx, uint8_t aidid, uint8_t isoidid, uint8_t dfnameid, mfd_app_select *select) {

    if (ctx == NULL || select == NULL) {
        return PM3_EINVARG;
    }

    mfd_app_select cmd_select = {0};

    if (dfnameid) {
        uint8_t dfname[64] = {0};
        int dfname_len = 0;
        if (CLIParamHexToBuf(arg_get_str(ctx, dfnameid), dfname, sizeof(dfname), &dfname_len)) {
            return PM3_EINVARG;
        }

        if (dfname_len > 0) {

            if (dfname_len > (int)sizeof(cmd_select.dfname)) {
                PrintAndLogEx(ERR, "DF name must be 1-16 bytes, got %d", dfname_len);
                return PM3_EINVARG;
            }

            cmd_select.dfname_present = true;
            cmd_select.dfname_len = dfname_len;
            memcpy(cmd_select.dfname, dfname, dfname_len);
        }
    }

    if (isoidid) {
        uint32_t isoid = 0;
        bool isoid_present = false;
        if (CLIGetUint32Hex(ctx, isoidid, 0x0000, &isoid, &isoid_present, 2, "Application ISO ID (ISO DF FID) must have 2 bytes length") != PM3_SUCCESS) {
            return PM3_EINVARG;
        }

        if (isoid_present) {
            cmd_select.isoid_present = true;
            cmd_select.isoid = isoid & 0xFFFFU;
        }
    }

    if (aidid) {
        uint8_t aid_bytes[3] = {0};
        int aid_len = 0;
        CLIGetHexWithReturn(ctx, aidid, aid_bytes, &aid_len);
        if (CLIParamHexToBuf(arg_get_str(ctx, aidid), aid_bytes, sizeof(aid_bytes), &aid_len)) {
            return PM3_EINVARG;
        }

        if (aid_len > 0) {

            if (aid_len != (int)sizeof(aid_bytes)) {
                PrintAndLogEx(ERR, "AID must be exactly 3 bytes, got %d", aid_len);
                return PM3_EINVARG;
            }

            cmd_select.aid_present = true;
            cmd_select.aid = DesfireAIDByteToUint(aid_bytes);
        }
    }

    if (MfdSelectionHasAny(&cmd_select)) {
        *select = cmd_select;
    }

    return PM3_SUCCESS;
}

static void MfdSelectionPrint(const mfd_app_select *select) {
    if (select == NULL) {
        return;
    }
    if (select->dfname_present) {
        PrintAndLogEx(INFO, "DF name...... " _YELLOW_("%s"), sprint_hex_inrow(select->dfname, select->dfname_len));
    }
    if (select->isoid_present) {
        PrintAndLogEx(INFO, "ISO DF ID.... " _YELLOW_("%04X"), select->isoid);
    }
    if (select->aid_present) {
        uint8_t aid_bytes[3] = {0};
        DesfireAIDUintToByte(select->aid, aid_bytes);
        PrintAndLogEx(INFO, "AID.......... " _YELLOW_("%02X%02X%02X"), aid_bytes[0], aid_bytes[1], aid_bytes[2]);
    }
}

static void MfdSelectionPrintPrefixed(const mfd_app_select *select, const char *prefix) {
    if (select == NULL) {
        return;
    }
    if (prefix == NULL) {
        prefix = "";
    }
    if (select->dfname_present) {
        PrintAndLogEx(INFO, "%sDF name...........: " _YELLOW_("%s"), prefix, sprint_hex_inrow(select->dfname, select->dfname_len));
    }
    if (select->isoid_present) {
        PrintAndLogEx(INFO, "%sISO DF ID.........: " _YELLOW_("%04X"), prefix, select->isoid);
    }
    if (select->aid_present) {
        uint8_t aid_bytes[3] = {0};
        DesfireAIDUintToByte(select->aid, aid_bytes);
        PrintAndLogEx(INFO, "%sAID...............: " _YELLOW_("%02X%02X%02X"), prefix, aid_bytes[0], aid_bytes[1], aid_bytes[2]);
    }
}

static int MfdSelectionSelectApplicationEx(DesfireContext_t *dctx, const mfd_app_select *select, bool verbose, bool fieldon) {
    if (dctx == NULL || MfdSelectionHasAny(select) == false) {
        return PM3_EINVARG;
    }

    if (select->dfname_present) {
        uint8_t resp[250] = {0};
        size_t resplen = 0;
        if (DesfireISOSelectEx(dctx, fieldon, ISSDFName, (uint8_t *)select->dfname, select->dfname_len, resp, &resplen) != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Select DF name " _RED_("failed"));
            return PM3_ESOFT;
        }
        fieldon = false;
    }

    if (select->isoid_present) {
        if (DesfireSelectEx(dctx, fieldon, ISWIsoID, select->isoid, NULL) != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Select ISO DF ID %04X " _RED_("failed"), select->isoid);
            return PM3_ESOFT;
        }
        fieldon = false;
    }

    if (select->aid_present) {
        if (DesfireSelectEx(dctx, fieldon, ISW6bAID, select->aid, NULL) != PM3_SUCCESS) {
            uint8_t aid_bytes[3] = {0};
            DesfireAIDUintToByte(select->aid, aid_bytes);
            PrintAndLogEx(ERR, "Select application %02X%02X%02X " _RED_("failed"),
                          aid_bytes[0], aid_bytes[1], aid_bytes[2]);
            return PM3_ESOFT;
        }
    }

    if (verbose) {
        PrintAndLogEx(SUCCESS, "Application selected " _GREEN_("ok"));
    }
    return PM3_SUCCESS;
}

static int MfdSelectionSelectApplication(DesfireContext_t *dctx, const mfd_app_select *select, bool verbose) {
    return MfdSelectionSelectApplicationEx(dctx, select, verbose, true);
}

// Build and send ISO Internal Authenticate (INS 88), then parse the TLV response.
// Assumes the application is already selected.
// On PM3_SUCCESS: out_card_random[DUOX_INTAUTH_CHALLENGE_LEN] and out_sig_rs[DUOX_INTAUTH_SIG_LEN] are filled.
static int duox_intauth_exchange(bool apdu_logging, bool verbose, uint8_t keynum,
                                 const uint8_t *challenge,
                                 uint8_t *out_card_random, uint8_t *out_sig_rs) {
    // Build ISO Internal Authenticate APDU
    //
    // Data field:
    //   80 00           - OptsA TLV (tag=0x80, len=0x00, empty value)
    //   7C 12           - Dynamic Authentication Data wrapper (tag=0x7C, len=18)
    //     81 10 [16B]   - Challenge TLV (tag=0x81, len=16, value=RndA)
    //
    // APDU: CLA=00 INS=88 P1=00 P2=00 Lc=16 [data] Le=00
    static const uint8_t optsa_tlv[] = {DUOX_TAG_OPTSA, 0x00};
    uint8_t apdu_data[22];
    size_t apdu_data_len = 0;

    memcpy(apdu_data, optsa_tlv, 2);
    apdu_data_len += 2;
    apdu_data[apdu_data_len++] = DUOX_TAG_DYNAMIC_AUTH_DATA;
    apdu_data[apdu_data_len++] = 2 + DUOX_INTAUTH_CHALLENGE_LEN;
    apdu_data[apdu_data_len++] = DUOX_TAG_CHALLENGE;
    apdu_data[apdu_data_len++] = DUOX_INTAUTH_CHALLENGE_LEN;
    memcpy(apdu_data + apdu_data_len, challenge, DUOX_INTAUTH_CHALLENGE_LEN);
    apdu_data_len += DUOX_INTAUTH_CHALLENGE_LEN;

    // Encode full APDU: 00 88 00 [keynum] [Lc] [data] 00
    sAPDU_t apdu = {0x00, ISO7816_INTERNAL_AUTHENTICATION, 0x00, keynum, apdu_data_len, apdu_data};
    uint8_t encoded[50] = {0};
    int encoded_len = 0;
    if (APDUEncodeS(&apdu, false, APDU_INCLUDE_LE_00, encoded, &encoded_len)) {
        PrintAndLogEx(ERR, "APDU encoding error");
        return PM3_ESOFT;
    }

    if (apdu_logging)
        PrintAndLogEx(SUCCESS, ">>>> %s", sprint_hex(encoded, encoded_len));

    uint8_t response[PM3_CMD_DATA_SIZE] = {0};
    int resplen = 0;
    int res = ExchangeAPDU14a(encoded, encoded_len, false, true, response, sizeof(response), &resplen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "APDU exchange " _RED_("failed") " ( %d )", res);
        return res;
    }

    if (apdu_logging)
        PrintAndLogEx(SUCCESS, "<<<< %s", sprint_hex(response, resplen));

    // Check status word
    if (resplen < 2) {
        PrintAndLogEx(ERR, "Response too short");
        return PM3_ESOFT;
    }

    uint16_t sw = get_sw(response, resplen);
    if (sw != ISO7816_OK) {
        PrintAndLogEx(ERR, "Internal Authenticate " _RED_("failed") " ( SW=%04X )", sw);
        return PM3_ESOFT;
    }

    // Strip SW from response data
    int resp_data_len = resplen - 2;
    PrintAndLogEx(SUCCESS, "Internal Authenticate " _GREEN_("ok") " ( SW=%04X )", sw);

    if (verbose)
        PrintAndLogEx(INFO, "Response data: %s", sprint_hex(response, resp_data_len));

    // Parse TLV response
    // Expected: 7C [len] 81 10 [card_random(16)] 82 [sig_len] [signature]
    uint8_t *resp = response;
    if (resp_data_len < 4 || resp[0] != DUOX_TAG_DYNAMIC_AUTH_DATA) {
        PrintAndLogEx(ERR, "Invalid response: missing 0x7C tag");
        return PM3_ESOFT;
    }

    uint8_t outer_len = resp[1];
    if (outer_len + 2 > resp_data_len) {
        PrintAndLogEx(ERR, "Invalid response: truncated 0x7C data");
        return PM3_ESOFT;
    }

    uint8_t *inner = resp + 2;
    int inner_len = outer_len;
    int idx = 0;

    bool card_random_found = false;
    bool signature_found = false;

    while (idx < inner_len) {
        if (idx + 2 > inner_len) break;
        uint8_t tag = inner[idx++];
        uint8_t tlen = inner[idx++];
        if (idx + tlen > inner_len) break;

        if (tag == DUOX_TAG_CHALLENGE && tlen == DUOX_INTAUTH_CHALLENGE_LEN) {
            memcpy(out_card_random, inner + idx, DUOX_INTAUTH_CHALLENGE_LEN);
            card_random_found = true;
        } else if (tag == DUOX_TAG_SIGNATURE) {
            // Signature: raw r||s. Some implementations may return 0x44 bytes with padding.
            if (tlen >= DUOX_INTAUTH_SIG_LEN) {
                memcpy(out_sig_rs, inner + idx + (tlen - DUOX_INTAUTH_SIG_LEN), DUOX_INTAUTH_SIG_LEN);
                signature_found = true;
            }
        }
        idx += tlen;
    }
    if (!card_random_found) {
        PrintAndLogEx(ERR, "Failed to parse card random ( tag 0x81 ) from response");
        return PM3_ESOFT;
    }
    if (!signature_found) {
        PrintAndLogEx(ERR, "Failed to parse signature ( tag 0x82 ) from response");
        return PM3_ESOFT;
    }

    PrintAndLogEx(INFO, "Card random.. " _YELLOW_("%s"), sprint_hex_inrow(out_card_random, DUOX_INTAUTH_CHALLENGE_LEN));
    PrintAndLogEx(INFO, "Signature r.. " _YELLOW_("%s"), sprint_hex_inrow(out_sig_rs, DUOX_INTAUTH_SIG_LEN / 2));
    PrintAndLogEx(INFO, "Signature s.. " _YELLOW_("%s"), sprint_hex_inrow(out_sig_rs + DUOX_INTAUTH_SIG_LEN / 2, DUOX_INTAUTH_SIG_LEN / 2));
    return PM3_SUCCESS;
}

// Build the Internal Authenticate verify message (F0F0 || OptsA || RndB || RndA)
// and verify the ECDSA-P256-SHA256 signature. Returns PM3_SUCCESS if valid.
static int duox_intauth_verify_sig(bool verbose, const uint8_t *pubkey_point,
                                   const uint8_t *challenge, const uint8_t *card_random,
                                   const uint8_t *sig_rs) {
    // Message = F0F0 || OptsA TLV || RndB (card random) || RndA (our challenge)
    static const uint8_t optsa_tlv[] = {DUOX_TAG_OPTSA, 0x00};
    uint8_t message[2 + 2 + DUOX_INTAUTH_CHALLENGE_LEN + DUOX_INTAUTH_CHALLENGE_LEN];
    message[0] = DUOX_INTAUTH_MSG_PREFIX;
    message[1] = DUOX_INTAUTH_MSG_PREFIX;
    memcpy(message + 2, optsa_tlv, 2);
    memcpy(message + 4, card_random, DUOX_INTAUTH_CHALLENGE_LEN);
    memcpy(message + 20, challenge, DUOX_INTAUTH_CHALLENGE_LEN);

    if (verbose)
        PrintAndLogEx(INFO, "Verify msg... %s", sprint_hex_inrow(message, sizeof(message)));

    return ecdsa_signature_r_s_verify(
               MBEDTLS_ECP_DP_SECP256R1,
               (uint8_t *)pubkey_point,
               message,
               (int)sizeof(message),
               (uint8_t *)sig_rs,
               DUOX_INTAUTH_SIG_LEN,
               true // hash message with SHA-256 before verifying
           );
}

static int CmdHF14ADesIntAuth(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes intauth",
                  "Perform ISO Internal Authenticate ( ECDSA challenge-response ) on MIFARE DUOX.\n"
                  "Card signs a fresh challenge to prove it possesses its private key.\n"
                  "Optionally verifies the card's ECDSA-P256 signature with a given public key.",
                  "hf mfdes intauth                                    -> authenticate with default AID ( 000000 ), random challenge\n"
                  "hf mfdes intauth --aid D61CF5                       -> explicit AID\n"
                  "hf mfdes intauth --isoid DF01                       -> select by ISO DF FID\n"
                  "hf mfdes intauth --dfname D2760000850100            -> select by DF name\n"
                  "hf mfdes intauth -d 00112233445566778899AABBCCDDEEFF -> explicit 16-byte challenge\n"
                  "hf mfdes intauth -p 04AABB...                       -> verify signature with given EC public key ( hex, PEM, DER, file path )\n"
                  "hf mfdes intauth -n 1                               -> use key number 1\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",      "Show APDU requests and responses"),            // 1
        arg_lit0("v",  "verbose",   "Verbose output"),                              // 2
        arg_str0("d",  "challenge", "<hex>", "Challenge / RndA ( 16 bytes, random if omitted )"), // 3
        arg_str0("p",  "pubkey",    "<hex|pem|der|path>", "EC public key for signature verification"), // 4
        arg_str0(NULL, "aid",       "<hex>", "Application ID ( 3 bytes, default 000000 )"), // 5
        arg_int0("n",  "keynum",   "<dec>", "Key number ( P2, default 0 )"),          // 6
        arg_str0(NULL, "dfname",   "<hex>", "Application ISO DF Name ( 1-16 hex bytes )"), // 7
        arg_str0(NULL, "isoid",    "<hex>", "Application ISO ID / ISO DF FID ( 2 bytes )"), // 8
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    // Parse challenge
    uint8_t challenge[DUOX_INTAUTH_CHALLENGE_LEN] = {0};
    int challenge_len = 0;
    CLIGetHexWithReturn(ctx, 3, challenge, &challenge_len);
    bool challenge_provided = (challenge_len > 0);

    if (challenge_provided && challenge_len != DUOX_INTAUTH_CHALLENGE_LEN) {
        PrintAndLogEx(ERR, "Challenge must be exactly 16 bytes, got %d", challenge_len);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    // Parse public key input (flexible: hex, PEM, DER, file path)
    char pubkey_input[DUOX_MAX_KEY_INPUT] = {0};
    int pubkey_input_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 4), (uint8_t *)pubkey_input, sizeof(pubkey_input), &pubkey_input_len);

    bool pubkey_provided = (pubkey_input_len > 0);

    int keynum = arg_get_int_def(ctx, 6, 0);
    if (keynum < 0 || keynum > 255) {
        PrintAndLogEx(ERR, "Key number must be 0..255");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    mfd_app_select app_select = MfdSelectionInitAID(0x000000);
    if (MfdSelectionApplyCmdParameters(ctx, 5, 8, 7, &app_select) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    // Load and validate public key if provided
    uint8_t pubkey_point[65] = {0}; // 04 || X || Y
    if (pubkey_provided) {
        int pk_res = ensure_ec_public_key(pubkey_input, MBEDTLS_ECP_DP_SECP256R1, pubkey_point, sizeof(pubkey_point));
        if (pk_res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to load EC public key");
            PrintAndLogEx(INFO, "Accepted formats: raw hex ( 64/65/33 bytes ), PEM, DER, base64, or file path");
            return pk_res;
        }
    }

    // Generate random challenge if not provided
    if (!challenge_provided) {
        int res = pcrypto_rng_fill_oneshot(challenge, sizeof(challenge), "hf_mfdes_intauth");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to generate random challenge");
            return res;
        }
    }

    PrintAndLogEx(INFO, "--- " _CYAN_("ISO Internal Authenticate"));
    PrintAndLogEx(INFO, "Challenge.... " _YELLOW_("%s"), sprint_hex_inrow(challenge, DUOX_INTAUTH_CHALLENGE_LEN));
    if (verbose) {
        MfdSelectionPrint(&app_select);
        PrintAndLogEx(INFO, "Key number... " _YELLOW_("%d"), keynum);
    }

    // Step 1: Select application using the requested/default route.
    DesfireContext_t dctx = {0};
    dctx.commMode = DCMPlain;
    dctx.cmdSet = DCCNativeISO;

    if (MfdSelectionSelectApplication(&dctx, &app_select, verbose) != PM3_SUCCESS) {
        DropField();
        return PM3_ESOFT;
    }
    // Step 2: Build ISO Internal Authenticate APDU
    // Step 3: Parse TLV response

    uint8_t card_random[DUOX_INTAUTH_CHALLENGE_LEN] = {0};
    uint8_t signature_rs[DUOX_INTAUTH_SIG_LEN] = {0};
    int res = duox_intauth_exchange(APDULogging, verbose, (uint8_t)keynum, challenge, card_random, signature_rs);
    DropField();
    if (res != PM3_SUCCESS)
        return res;

    // Step 4: Verify signature if public key provided
    if (pubkey_provided) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Signature Verification"));
        int sig_res = duox_intauth_verify_sig(verbose, pubkey_point, challenge, card_random, signature_rs);
        if (sig_res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "ECDSA signature " _GREEN_("verified"));
        } else {
            PrintAndLogEx(ERR, "ECDSA signature " _RED_("verification failed"));
        }
    }

    return PM3_SUCCESS;
}

static int CmdHF14ADesVdeSign(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes vdesign",
                  "Perform VDE_ECDSASign on MIFARE DUOX EV charging application.\n"
                  "Card signs a 32-byte challenge with the EV charging key ( KeyNo 0x00 ).\n"
                  "Optionally verifies the returned ECDSA signature with a BrainpoolP256r1 public key.",
                  "hf mfdes vdesign                                             -> sign random 32-byte challenge using default EV DF name\n"
                  "hf mfdes vdesign --aid 1010F6                                -> select EV app by native AID\n"
                  "hf mfdes vdesign --isoid 00DF                               -> select EV app by ISO DF FID\n"
                  "hf mfdes vdesign --dfname A0000008450000000000000000000001   -> select EV app by ISO DF name\n"
                  "hf mfdes vdesign -d 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF -> explicit 32-byte challenge\n"
                  "hf mfdes vdesign -p 04A7C6...                                -> verify signature with given EC public key ( hex, PEM, DER, file path )\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",      "Show APDU requests and responses"),            // 1
        arg_lit0("v",  "verbose",   "Verbose output"),                              // 2
        arg_str0("d",  "challenge", "<hex>", "Challenge to sign ( 32 bytes, random if omitted )"), // 3
        arg_str0("p",  "pubkey",    "<hex|pem|der|path>", "BrainpoolP256r1 public key for signature verification"), // 4
        arg_str0(NULL, "aid",       "<hex>", "Application ID ( 3 bytes, native DESFire select )"), // 5
        arg_str0(NULL, "isoid",     "<hex>", "Application ISO ID / ISO DF FID ( 2 bytes )"), // 6
        arg_str0(NULL, "dfname",    "<hex>", "Application ISO DF Name ( 1-16 hex bytes, default EV DF name )"), // 7
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool APDULogging = arg_get_lit(ctx, 1);
    bool verbose = arg_get_lit(ctx, 2);

    uint8_t challenge[DUOX_VDE_CHALLENGE_LEN] = {0};
    int challenge_len = 0;
    CLIGetHexWithReturn(ctx, 3, challenge, &challenge_len);
    bool challenge_provided = (challenge_len > 0);
    if (challenge_provided && challenge_len != DUOX_VDE_CHALLENGE_LEN) {
        PrintAndLogEx(ERR, "Challenge must be exactly 32 bytes, got %d", challenge_len);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    char pubkey_input[DUOX_MAX_KEY_INPUT] = {0};
    int pubkey_input_len = 0;
    CLIParamStrToBuf(arg_get_str(ctx, 4), (uint8_t *)pubkey_input, sizeof(pubkey_input), &pubkey_input_len);
    bool pubkey_provided = (pubkey_input_len > 0);

    mfd_app_select app_select = MfdSelectionInitDFName(kDuoxVDEDefaultDFName, ARRAYLEN(kDuoxVDEDefaultDFName));
    if (MfdSelectionApplyCmdParameters(ctx, 5, 6, 7, &app_select) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    uint8_t pubkey_point[65] = {0}; // 04 || X || Y
    if (pubkey_provided) {
        int pk_res = ensure_ec_public_key(pubkey_input, MBEDTLS_ECP_DP_BP256R1, pubkey_point, sizeof(pubkey_point));
        if (pk_res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to load BrainpoolP256r1 public key");
            PrintAndLogEx(INFO, "Accepted formats: raw hex ( 64/65/33 bytes ), PEM, DER, base64, or file path");
            return pk_res;
        }
    }

    if (!challenge_provided) {
        int res = pcrypto_rng_fill_oneshot(challenge, sizeof(challenge), "hf_mfdes_vdesign");
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Failed to generate random challenge");
            return res;
        }
    }

    PrintAndLogEx(INFO, "--- " _CYAN_("VDE_ECDSASign"));
    if (verbose) {
        MfdSelectionPrint(&app_select);
    }

    DesfireContext_t dctx = {0};
    dctx.commMode = DCMPlain;
    dctx.cmdSet = DCCNativeISO;

    if (MfdSelectionSelectApplication(&dctx, &app_select, verbose) != PM3_SUCCESS) {
        DropField();
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "Challenge.... " _YELLOW_("%s"), sprint_hex_inrow(challenge, sizeof(challenge)));

    sAPDU_t apdu = {0x80, 0x03, 0x0C, 0x09, sizeof(challenge), challenge};
    uint8_t encoded[64] = {0};
    int encoded_len = 0;
    if (APDUEncodeS(&apdu, false, APDU_INCLUDE_LE_00, encoded, &encoded_len)) {
        PrintAndLogEx(ERR, "APDU encoding error");
        DropField();
        return PM3_ESOFT;
    }

    if (APDULogging)
        PrintAndLogEx(SUCCESS, ">>>> %s", sprint_hex(encoded, encoded_len));

    uint8_t response[PM3_CMD_DATA_SIZE] = {0};
    int resplen = 0;
    int res = ExchangeAPDU14a(encoded, encoded_len, false, true, response, sizeof(response), &resplen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "APDU exchange " _RED_("failed") " ( %d )", res);
        DropField();
        return res;
    }

    if (APDULogging)
        PrintAndLogEx(SUCCESS, "<<<< %s", sprint_hex(response, resplen));

    DropField();

    if (resplen < 2) {
        PrintAndLogEx(ERR, "Response too short");
        return PM3_ESOFT;
    }

    uint16_t sw = get_sw(response, resplen);
    if (sw != ISO7816_OK) {
        PrintAndLogEx(ERR, "VDE_ECDSASign " _RED_("failed") " ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
        return PM3_ESOFT;
    }

    int resp_data_len = resplen - 2;
    if (resp_data_len != DUOX_VDE_SIG_LEN) {
        PrintAndLogEx(ERR, "Unexpected signature length: %d bytes", resp_data_len);
        return PM3_ESOFT;
    }

    uint8_t signature_rs[DUOX_VDE_SIG_LEN] = {0};
    memcpy(signature_rs, response, sizeof(signature_rs));

    PrintAndLogEx(SUCCESS, "VDE_ECDSASign " _GREEN_("ok") " ( SW=%04X )", sw);
    if (verbose)
        PrintAndLogEx(INFO, "Signature.... %s", sprint_hex_inrow(signature_rs, sizeof(signature_rs)));
    PrintAndLogEx(INFO, "Signature r.. " _YELLOW_("%s"), sprint_hex_inrow(signature_rs, DUOX_VDE_SIG_LEN / 2));
    PrintAndLogEx(INFO, "Signature s.. " _YELLOW_("%s"), sprint_hex_inrow(signature_rs + (DUOX_VDE_SIG_LEN / 2), DUOX_VDE_SIG_LEN / 2));

    if (pubkey_provided) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Signature Verification"));
        if (verbose)
            PrintAndLogEx(INFO, "Verify msg... %s", sprint_hex_inrow(challenge, sizeof(challenge)));

        int sig_res = ecdsa_signature_r_s_verify(
                          MBEDTLS_ECP_DP_BP256R1,
                          pubkey_point,
                          challenge,
                          (int)sizeof(challenge),
                          signature_rs,
                          sizeof(signature_rs),
                          true
                      );

        if (sig_res == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "ECDSA signature " _GREEN_("verified"));
        } else {
            PrintAndLogEx(ERR, "ECDSA signature " _RED_("verification failed"));
        }
    }

    return PM3_SUCCESS;
}

// Look up an attribute in a DN by OID. Returns pointer to mbedtls value buf or NULL.
static const CLIParserOption mfdesValidateMethodOpts[] = {
    {MFDES_VALIDATE_METHOD_AUTO, "auto"},
    {MFDES_VALIDATE_METHOD_INTAUTH, "intauth"},
    {MFDES_VALIDATE_METHOD_INTAUTH, "internal-auth"},
    {MFDES_VALIDATE_METHOD_INTAUTH, "internal"},
    {MFDES_VALIDATE_METHOD_VDE, "vde"},
    {MFDES_VALIDATE_METHOD_VDE, "vdesign"},
    {MFDES_VALIDATE_METHOD_VDE, "vde-sign"},
    {MFDES_VALIDATE_METHOD_SKIP, "skip"},
    {MFDES_VALIDATE_METHOD_SKIP, "none"},
    {-1, NULL},
};

static const CLIParserOption mfdesReadMethodOpts[] = {
    {MFDES_READ_METHOD_AUTO, "auto"},
    {MFDES_READ_METHOD_DESFIRE, "desfire"},
    {-1, NULL},
};

static const mfdes_certificate_profile_data_t kMfdesVerifyCertLeafCertificateProfileData[] = {
    {
        .label = "Open ID",
        .source = MFDES_VERIFYCERT_CERTIFICATE_PROFILE_DATA_SUBJECT_DN,
        .dn_component = "serialNumber",
    },
    {0},
};

static const mfdes_verifycert_profile_t kMfdesVerifyCertProfiles[] = {
    {
        .names = {"generic"},
        .cert_select = {.aid_present = true, .aid = 0x000000},
        .fid = MFDES_VERIFYCERT_NO_FID,
        .keyidx = 0x00,
        .validate_methods = {MFDES_VALIDATE_METHOD_INTAUTH, MFDES_VALIDATE_METHOD_VDE},
    },
    {
        .names = {"leaf"},
        .cert_select = {.aid_present = true, .aid = LEAF_VERIFIED_DEFAULT_AID},
        .fid = LEAF_VERIFIED_CERT_FILE,
        .keyidx = 0x00,
        .validate_methods = {MFDES_VALIDATE_METHOD_INTAUTH},
        .certificate_profile_data = kMfdesVerifyCertLeafCertificateProfileData,
    },
    {
        .names = {"vde"},
        .cert_select = {.aid_present = true, .aid = DUOX_VDE_DEFAULT_AID},
        .fid = DUOX_VDE_CERT_FILE,
        .keyidx = 0x00,
        .validate_methods = {MFDES_VALIDATE_METHOD_VDE, MFDES_VALIDATE_METHOD_INTAUTH},
    },
    {
        .names = {"orig", "originality"},
        .cert_select = {.aid_present = true, .aid = 0x000000},
        .fid = 0x01,
        .keyidx = 0x01,
        .validate_methods = {MFDES_VALIDATE_METHOD_INTAUTH, MFDES_VALIDATE_METHOD_VDE},
    },
    {
        .names = {"picc"},
        .cert_select = {.aid_present = true, .aid = 0x000000},
        .fid = 0x00,
        .keyidx = 0x00,
        .validate_methods = {MFDES_VALIDATE_METHOD_SKIP},
    },
};

static const mfdes_verifycert_profile_t *mfdes_find_verifycert_profile(const char *value) {
    if (value == NULL || value[0] == '\0') {
        return &kMfdesVerifyCertProfiles[0];
    }

    for (size_t i = 0; i < ARRAYLEN(kMfdesVerifyCertProfiles); i++) {
        const mfdes_verifycert_profile_t *profile = &kMfdesVerifyCertProfiles[i];
        for (size_t n = 0; n < ARRAYLEN(profile->names); n++) {
            if (profile->names[n] != NULL && str_equal_case_insensitive(value, profile->names[n])) {
                return profile;
            }
        }
    }
    return NULL;
}

static int mfdes_prepare_data_file_read(DesfireContext_t *dctx, uint8_t fnum, bool noauth, bool verbose, bool *auth_needed) {
    if (dctx == NULL) {
        return PM3_EINVARG;
    }
    if (auth_needed != NULL) {
        *auth_needed = false;
    }

    dctx->isoChaining |= (dctx->secureChannel == DACLRP);

    FileSettings_t fsettings = {0};
    DesfireCommunicationMode comm_mode = dctx->commMode;
    DesfireSetCommMode(dctx, DCMMACed);
    int res = DesfireFileSettingsStruct(dctx, fnum, &fsettings);
    DesfireSetCommMode(dctx, comm_mode);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "GetFileSettings error. Reading certificate file with current communication mode.");
        return PM3_SUCCESS;
    }

    if (fsettings.fileType != 0x00 && fsettings.fileType != 0x01) {
        PrintAndLogEx(ERR, "Certificate file must be a standard or backup data file, got %s",
                      GetDesfireFileType(fsettings.fileType));
        return PM3_EINVARG;
    }

    bool read_free = (fsettings.rAccess == 0x0e || fsettings.rwAccess == 0x0e);
    bool read_denied = (fsettings.rAccess == 0x0f && fsettings.rwAccess == 0x0f);
    bool read_needs_auth = (!read_free && !read_denied && (fsettings.rAccess < 0x0e || fsettings.rwAccess < 0x0e));

    comm_mode = fsettings.commMode;
    if (read_free && !DesfireIsAuthenticated(dctx)) {
        comm_mode = DCMPlain;
    }
    DesfireSetCommMode(dctx, comm_mode);

    if (fsettings.fileCommMode != 0 && noauth && !read_free) {
        PrintAndLogEx(WARNING, "File needs communication mode `%s` but there is no authentication",
                      CLIGetOptionListStr(DesfireCommunicationModeOpts, fsettings.commMode));
    }
    if (auth_needed != NULL && read_needs_auth && !DesfireIsAuthenticated(dctx)) {
        *auth_needed = true;
    }
    if ((fsettings.rAccess < 0x0e && fsettings.rAccess != dctx->keyNum) &&
            (fsettings.rwAccess < 0x0e && fsettings.rwAccess != dctx->keyNum)) {
        PrintAndLogEx(WARNING, "File needs to be authenticated with key 0x%02x or 0x%02x but current authentication key is 0x%02x",
                      fsettings.rAccess, fsettings.rwAccess, dctx->keyNum);
    }
    if (fsettings.rAccess == 0x0f && fsettings.rwAccess == 0x0f) {
        PrintAndLogEx(WARNING, "File access denied. All read access rights is 0x0F");
    }

    if (verbose) {
        PrintAndLogEx(INFO, _CYAN_("Certificate file type:") " %s  comm mode: %s",
                      GetDesfireFileType(fsettings.fileType),
                      CLIGetOptionListStr(DesfireCommunicationModeOpts, fsettings.commMode));
    }
    return PM3_SUCCESS;
}

static int mfdes_read_cert_file_once(const DesfireContext_t *base_dctx, DesfireSecureChannel securechann,
                                     uint8_t fid, bool authenticate, bool verbose,
                                     uint8_t *cert_buf, size_t *cert_buf_len, bool *auth_needed) {
    if (base_dctx == NULL || cert_buf == NULL || cert_buf_len == NULL) {
        return PM3_EINVARG;
    }

    DesfireContext_t dctx = *base_dctx;
    int res = PM3_SUCCESS;

    if (authenticate) {
        res = DesfireAuthenticate(&dctx, securechann, verbose);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Desfire authenticate " _RED_("error") ". Result: [%d] %s", res, DesfireAuthErrorToStr(res));
            return res;
        }
        if (!DesfireIsAuthenticated(&dctx)) {
            return 201;
        }
    }

    res = mfdes_prepare_data_file_read(&dctx, fid, !authenticate, verbose, auth_needed);
    if (res != PM3_SUCCESS) {
        return res;
    }

    *cert_buf_len = 0;
    res = DesfireReadFile(&dctx, fid, 0, 0, cert_buf, cert_buf_len);
    return res;
}

static int mfdes_read_cert_file_desfire(const DesfireContext_t *base_dctx, DesfireSecureChannel securechann,
                                        uint8_t fid, bool noauth, bool force_auth, bool verbose,
                                        uint8_t *cert_buf, size_t *cert_buf_len) {
    if (base_dctx == NULL || cert_buf == NULL || cert_buf_len == NULL) {
        return PM3_EINVARG;
    }

    bool auth_needed = false;
    int res = PM3_SUCCESS;
    if (noauth || !force_auth) {
        res = mfdes_read_cert_file_once(base_dctx, securechann, fid, false, verbose,
                                        cert_buf, cert_buf_len, &auth_needed);
        if (res == PM3_SUCCESS) {
            return PM3_SUCCESS;
        }
        if (noauth) {
            return res;
        }
        if (auth_needed) {
            PrintAndLogEx(INFO, "File settings indicate authentication is needed; retrying with authentication");
        } else {
            PrintAndLogEx(WARNING, "Unauthenticated ReadFile failed ( %d ); retrying with authentication", res);
        }
    }

    res = mfdes_read_cert_file_once(base_dctx, securechann, fid, true, verbose,
                                    cert_buf, cert_buf_len, NULL);
    return res;
}

static void mfdes_print_certificate_info(const mfdes_verified_cert_t *cert_info) {
    if (cert_info == NULL) {
        return;
    }

    PrintAndLogEx(INFO, _CYAN_("Certificate"));
    PrintAndLogEx(INFO, "  format............: " _YELLOW_("%s"), duox_certificate_format_name(cert_info->format));
    PrintAndLogEx(INFO, "  issuer............: " _YELLOW_("%s"), (cert_info->issuer[0] != '\0') ? cert_info->issuer : "n/a");
    PrintAndLogEx(INFO, "  subject...........: " _YELLOW_("%s"), (cert_info->subject[0] != '\0') ? cert_info->subject : "n/a");
    PrintAndLogEx(INFO, "  serial number.....: " _YELLOW_("%s"), (cert_info->serial[0] != '\0') ? cert_info->serial : "n/a");
    PrintAndLogEx(INFO, "  valid from........: " _YELLOW_("%s"), (cert_info->valid_from[0] != '\0') ? cert_info->valid_from : "n/a");
    PrintAndLogEx(INFO, "  valid to..........: " _YELLOW_("%s"), (cert_info->valid_to[0] != '\0') ? cert_info->valid_to : "n/a");
    if (cert_info->certificate_profile_note[0] != '\0') {
        PrintAndLogEx(INFO, "  profile data......: " _YELLOW_("%s"), cert_info->certificate_profile_note);
    }
    for (size_t i = 0; i < cert_info->certificate_profile_data_count && i < ARRAYLEN(cert_info->certificate_profile_data); i++) {
        const mfdes_certificate_profile_value_t *item = &cert_info->certificate_profile_data[i];
        if (item->label[0] != '\0' && item->value[0] != '\0') {
            PrintAndLogEx(INFO, "  profile data......: " _YELLOW_("%s %s"), item->label, item->value);
        }
    }
    PrintAndLogEx(INFO, "  public key........: " _YELLOW_("%s"), (cert_info->pubkey_len > 0) ? sprint_hex_inrow(cert_info->pubkey, cert_info->pubkey_len) : "n/a");
}

static void mfdes_cert_info_from_duox(const duox_cert_info_t *src, mfdes_verified_cert_t *dst) {
    if (src == NULL || dst == NULL) {
        return;
    }

    memset(dst, 0, sizeof(*dst));
    dst->format = src->format;
    dst->curveid = src->curveid;
    dst->pubkey_len = MIN(src->pubkey_len, sizeof(dst->pubkey));
    if (dst->pubkey_len > 0) {
        memcpy(dst->pubkey, src->pubkey, dst->pubkey_len);
    }
    snprintf(dst->issuer, sizeof(dst->issuer), "%s", src->issuer);
    snprintf(dst->subject, sizeof(dst->subject), "%s", src->subject);
    snprintf(dst->serial, sizeof(dst->serial), "%s", src->serial);
    snprintf(dst->valid_from, sizeof(dst->valid_from), "%s", src->valid_from);
    snprintf(dst->valid_to, sizeof(dst->valid_to), "%s", src->valid_to);
    snprintf(dst->certificate_profile_note, sizeof(dst->certificate_profile_note), "%s", src->certificate_profile_note);
}

static bool mfdes_extract_dn_component(const char *dn, const char *key, char *out, size_t out_len) {
    if (dn == NULL || key == NULL || out == NULL || out_len == 0) {
        return false;
    }

    out[0] = '\0';
    const char *p = strstr(dn, key);
    if (p == NULL) {
        return false;
    }
    p += strlen(key);
    while (*p == ' ' || *p == '=') {
        p++;
    }
    if (*p == '"') {
        p++;
    }

    size_t n = 0;
    while (p[n] != '\0' && p[n] != ',' && p[n] != '"' && n + 1 < out_len) {
        out[n] = p[n];
        n++;
    }
    out[n] = '\0';
    return n > 0;
}

static bool mfdes_add_certificate_profile_data(mfdes_verified_cert_t *cert_info, const char *label, const char *value) {
    if (cert_info == NULL || label == NULL || value == NULL || value[0] == '\0' ||
            cert_info->certificate_profile_data_count >= ARRAYLEN(cert_info->certificate_profile_data)) {
        return false;
    }

    mfdes_certificate_profile_value_t *item = &cert_info->certificate_profile_data[cert_info->certificate_profile_data_count++];
    snprintf(item->label, sizeof(item->label), "%s", label);
    snprintf(item->value, sizeof(item->value), "%s", value);
    return true;
}

static void mfdes_apply_certificate_profile_data(const mfdes_verifycert_profile_t *profile, mfdes_verified_cert_t *cert_info) {
    if (profile == NULL || cert_info == NULL || profile->certificate_profile_data == NULL) {
        return;
    }

    cert_info->certificate_profile_data_count = 0;
    memset(cert_info->certificate_profile_data, 0, sizeof(cert_info->certificate_profile_data));

    for (const mfdes_certificate_profile_data_t *item = profile->certificate_profile_data; item->label != NULL; item++) {
        if (item->dn_component == NULL) {
            continue;
        }

        const char *dn = NULL;
        switch (item->source) {
            case MFDES_VERIFYCERT_CERTIFICATE_PROFILE_DATA_SUBJECT_DN:
                dn = cert_info->subject;
                break;
            case MFDES_VERIFYCERT_CERTIFICATE_PROFILE_DATA_ISSUER_DN:
                dn = cert_info->issuer;
                break;
            default:
                break;
        }
        if (dn == NULL || dn[0] == '\0') {
            continue;
        }

        char value[DUOX_CERT_TEXT_LEN] = {0};
        if (mfdes_extract_dn_component(dn, item->dn_component, value, sizeof(value))) {
            mfdes_add_certificate_profile_data(cert_info, item->label, value);
        }
    }
}

static int mfdes_verify_certificate_variants(const uint8_t *data, size_t data_len,
                                             const duox_certificate_anchor_t *ca_anchors, size_t ca_anchor_count,
                                             bool verify_signature,
                                             bool verbose, mfdes_verified_cert_t *out, size_t *matched_index) {
    duox_cert_info_t cert = {0};
    int res = duox_parse_or_verify_certificate_variants(data, data_len,
                                                        ca_anchors, ca_anchor_count,
                                                        verify_signature,
                                                        verbose, &cert, matched_index);
    if (res == PM3_SUCCESS || res == PM3_ECRYPTO) {
        mfdes_cert_info_from_duox(&cert, out);
    }
    return res;
}

static int duox_vde_sign_exchange(bool apdu_logging, bool verbose,
                                  const uint8_t challenge[DUOX_VDE_CHALLENGE_LEN],
                                  uint8_t signature_rs[DUOX_VDE_SIG_LEN]) {
    if (challenge == NULL || signature_rs == NULL) {
        return PM3_EINVARG;
    }

    sAPDU_t apdu = {0x80, 0x03, 0x0C, 0x09, DUOX_VDE_CHALLENGE_LEN, (uint8_t *)challenge};
    uint8_t encoded[64] = {0};
    int encoded_len = 0;
    if (APDUEncodeS(&apdu, false, APDU_INCLUDE_LE_00, encoded, &encoded_len)) {
        PrintAndLogEx(ERR, "APDU encoding error");
        return PM3_ESOFT;
    }

    if (apdu_logging) {
        PrintAndLogEx(SUCCESS, ">>>> %s", sprint_hex(encoded, encoded_len));
    }

    uint8_t response[PM3_CMD_DATA_SIZE] = {0};
    int resplen = 0;
    int res = ExchangeAPDU14a(encoded, encoded_len, false, true, response, sizeof(response), &resplen);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "APDU exchange " _RED_("failed") " ( %d )", res);
        return res;
    }

    if (apdu_logging) {
        PrintAndLogEx(SUCCESS, "<<<< %s", sprint_hex(response, resplen));
    }

    if (resplen < 2) {
        PrintAndLogEx(ERR, "Response too short");
        return PM3_ESOFT;
    }

    uint16_t sw = get_sw(response, resplen);
    if (sw != ISO7816_OK) {
        PrintAndLogEx(ERR, "VDE_ECDSASign " _RED_("failed") " ( %04X - %s )", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
        return PM3_ESOFT;
    }

    int resp_data_len = resplen - 2;
    if (resp_data_len != DUOX_VDE_SIG_LEN) {
        PrintAndLogEx(ERR, "Unexpected signature length: %d bytes", resp_data_len);
        return PM3_ESOFT;
    }

    memcpy(signature_rs, response, DUOX_VDE_SIG_LEN);
    PrintAndLogEx(SUCCESS, "VDE_ECDSASign " _GREEN_("ok") " ( SW=%04X )", sw);
    if (verbose) {
        PrintAndLogEx(INFO, "Signature.... %s", sprint_hex_inrow(signature_rs, DUOX_VDE_SIG_LEN));
    }
    return PM3_SUCCESS;
}

static int mfdes_verify_vde_signature(const uint8_t challenge[DUOX_VDE_CHALLENGE_LEN],
                                      const uint8_t signature_rs[DUOX_VDE_SIG_LEN],
                                      const uint8_t pubkey_point[65],
                                      bool verbose) {
    if (challenge == NULL || signature_rs == NULL || pubkey_point == NULL) {
        return PM3_EINVARG;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Verify msg... %s", sprint_hex_inrow(challenge, DUOX_VDE_CHALLENGE_LEN));
    }

    int sig_res = ecdsa_signature_r_s_verify(
                      MBEDTLS_ECP_DP_BP256R1,
                      (uint8_t *)pubkey_point,
                      (uint8_t *)challenge,
                      DUOX_VDE_CHALLENGE_LEN,
                      (uint8_t *)signature_rs,
                      DUOX_VDE_SIG_LEN,
                      true
                  );
    return (sig_res == PM3_SUCCESS) ? PM3_SUCCESS : PM3_ESOFT;
}

static bool mfdes_validate_method_is_compatible(mfdes_validate_method_t method, const mfdes_verified_cert_t *cert_info, int keyidx, char *reason, size_t reason_len) {
    if (cert_info == NULL) {
        return false;
    }
    if (reason != NULL && reason_len > 0) {
        reason[0] = '\0';
    }

    switch (method) {
        case MFDES_VALIDATE_METHOD_INTAUTH:
            if (cert_info->curveid != MBEDTLS_ECP_DP_SECP256R1 || cert_info->pubkey_len != 65) {
                if (reason != NULL && reason_len > 0) {
                    snprintf(reason, reason_len, "Internal Authenticate needs a secp256r1 65-byte public key");
                }
                return false;
            }
            return true;
        case MFDES_VALIDATE_METHOD_VDE:
            if (keyidx != 0) {
                if (reason != NULL && reason_len > 0) {
                    snprintf(reason, reason_len, "VDE_ECDSASign supports key index 00");
                }
                return false;
            }
            if (cert_info->curveid != MBEDTLS_ECP_DP_BP256R1 || cert_info->pubkey_len != 65) {
                if (reason != NULL && reason_len > 0) {
                    snprintf(reason, reason_len, "VDE_ECDSASign needs a BrainpoolP256r1 65-byte public key");
                }
                return false;
            }
            return true;
        case MFDES_VALIDATE_METHOD_SKIP:
            return true;
        case MFDES_VALIDATE_METHOD_AUTO:
        default:
            return false;
    }
}

static size_t mfdes_copy_validate_methods(const mfdes_verifycert_profile_t *profile,
                                          mfdes_validate_method_t *methods, size_t max_methods) {
    if (profile == NULL || methods == NULL || max_methods == 0) {
        return 0;
    }

    size_t count = 0;
    while (count < max_methods && profile->validate_methods[count] != MFDES_VALIDATE_METHOD_AUTO) {
        methods[count] = profile->validate_methods[count];
        count++;
    }
    return count;
}

static int mfdes_run_intauth_validation(bool APDULogging, bool verbose, const mfd_app_select *key_select,
                                        int keyidx, const mfdes_verified_cert_t *cert_info) {
    uint8_t challenge[DUOX_INTAUTH_CHALLENGE_LEN] = {0};
    int res = pcrypto_rng_fill_oneshot(challenge, sizeof(challenge), "hf_mfdes_verifycert_intauth");
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to generate challenge");
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "  method............: " _YELLOW_("ISO Internal Authenticate"));
    }

    uint8_t card_random[DUOX_INTAUTH_CHALLENGE_LEN] = {0};
    uint8_t signature_rs[DUOX_INTAUTH_SIG_LEN] = {0};
    DesfireContext_t verify_dctx = {0};
    verify_dctx.commMode = DCMPlain;
    verify_dctx.cmdSet = DCCNativeISO;
    res = MfdSelectionSelectApplicationEx(&verify_dctx, key_select, verbose, false);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Challenge.... " _YELLOW_("%s"), sprint_hex_inrow(challenge, DUOX_INTAUTH_CHALLENGE_LEN));
    }
    res = duox_intauth_exchange(APDULogging, verbose, (uint8_t)keyidx, challenge, card_random, signature_rs);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Card random...... " _YELLOW_("%s"), sprint_hex_inrow(card_random, DUOX_INTAUTH_CHALLENGE_LEN));
        PrintAndLogEx(INFO, "Signature r...... " _YELLOW_("%s"), sprint_hex_inrow(signature_rs, DUOX_INTAUTH_SIG_LEN / 2));
        PrintAndLogEx(INFO, "Signature s...... " _YELLOW_("%s"), sprint_hex_inrow(signature_rs + DUOX_INTAUTH_SIG_LEN / 2, DUOX_INTAUTH_SIG_LEN / 2));
    }

    res = duox_intauth_verify_sig(verbose, cert_info->pubkey, challenge, card_random, signature_rs);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "Internal Authenticate signature " _GREEN_("verified"));
        return PM3_SUCCESS;
    }

    PrintAndLogEx(ERR, "Internal Authenticate signature " _RED_("verification failed"));
    return PM3_ESOFT;
}

static int mfdes_run_vde_validation(bool APDULogging, bool verbose, const mfd_app_select *key_select,
                                    const mfdes_verified_cert_t *cert_info) {
    uint8_t challenge[DUOX_VDE_CHALLENGE_LEN] = {0};
    int res = pcrypto_rng_fill_oneshot(challenge, sizeof(challenge), "hf_mfdes_verifycert_vde");
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Failed to generate VDE challenge");
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "  method............: " _YELLOW_("VDE_ECDSASign"));
    }

    uint8_t signature_rs[DUOX_VDE_SIG_LEN] = {0};
    DesfireContext_t verify_dctx = {0};
    verify_dctx.commMode = DCMPlain;
    verify_dctx.cmdSet = DCCNativeISO;
    res = MfdSelectionSelectApplicationEx(&verify_dctx, key_select, verbose, false);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "Challenge.... " _YELLOW_("%s"), sprint_hex_inrow(challenge, DUOX_VDE_CHALLENGE_LEN));
    }
    res = duox_vde_sign_exchange(APDULogging, verbose, challenge, signature_rs);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "VDE signature r... " _YELLOW_("%s"), sprint_hex_inrow(signature_rs, DUOX_VDE_SIG_LEN / 2));
        PrintAndLogEx(INFO, "VDE signature s... " _YELLOW_("%s"), sprint_hex_inrow(signature_rs + DUOX_VDE_SIG_LEN / 2, DUOX_VDE_SIG_LEN / 2));
    }

    res = mfdes_verify_vde_signature(challenge, signature_rs, cert_info->pubkey, verbose);
    if (res == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "VDE_ECDSASign signature " _GREEN_("verified"));
        return PM3_SUCCESS;
    }

    PrintAndLogEx(ERR, "VDE_ECDSASign signature " _RED_("verification failed"));
    return PM3_ESOFT;
}

static int mfdes_run_key_possession_verification(bool APDULogging, bool verbose,
                                                 const mfdes_validate_method_t *methods,
                                                 size_t method_count,
                                                 bool forced_method,
                                                 const mfd_app_select *key_select,
                                                 int keyidx,
                                                 const mfdes_verified_cert_t *cert_info) {
    if (methods == NULL || method_count == 0 || key_select == NULL || cert_info == NULL) {
        return PM3_EINVARG;
    }

    if (method_count == 1 && methods[0] == MFDES_VALIDATE_METHOD_SKIP) {
        PrintAndLogEx(SUCCESS, "Key possession verification " _YELLOW_("skipped"));
        return PM3_SUCCESS;
    }

    int last_res = PM3_ENOTIMPL;
    bool tried_any = false;
    for (size_t i = 0; i < method_count; i++) {
        char reason[128] = {0};
        if (!mfdes_validate_method_is_compatible(methods[i], cert_info, keyidx, reason, sizeof(reason))) {
            if (forced_method) {
                PrintAndLogEx(ERR, "%s is not compatible with this certificate/key selection: %s",
                              CLIGetOptionListStr(mfdesValidateMethodOpts, methods[i]), reason);
                return PM3_ENOTIMPL;
            }
            if (verbose && reason[0] != '\0') {
                PrintAndLogEx(INFO, "Skipping %s: %s", CLIGetOptionListStr(mfdesValidateMethodOpts, methods[i]), reason);
            }
            continue;
        }

        tried_any = true;
        if (methods[i] == MFDES_VALIDATE_METHOD_INTAUTH) {
            last_res = mfdes_run_intauth_validation(APDULogging, verbose, key_select, keyidx, cert_info);
        } else if (methods[i] == MFDES_VALIDATE_METHOD_VDE) {
            last_res = mfdes_run_vde_validation(APDULogging, verbose, key_select, cert_info);
        }

        if (last_res == PM3_SUCCESS) {
            return PM3_SUCCESS;
        }
        if (forced_method) {
            return last_res;
        }
        PrintAndLogEx(WARNING, "%s validation failed; trying next compatible method", CLIGetOptionListStr(mfdesValidateMethodOpts, methods[i]));
    }

    if (!tried_any) {
        PrintAndLogEx(ERR, "Certificate key is unsupported for key possession verification");
        PrintAndLogEx(INFO, "Supported methods: secp256r1 via ISO Internal Authenticate, or BrainpoolP256r1 key index 00 via VDE_ECDSASign");
        return PM3_ENOTIMPL;
    }

    return last_res;
}

static int CmdHF14ADesVerifyCert(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes verifycert",
                  "Read a certificate from DESFire file,\n"
                  "validate it against root CA keys, extract device public key,\n"
                  "then verify key possession with ISO Internal Authenticate or VDE_ECDSASign.",
                  "hf mfdes verifycert leaf\n"
                  "hf mfdes verifycert vde\n"
                  "hf mfdes verifycert orig\n"
                  "hf mfdes verifycert picc\n"
                  "hf mfdes verifycert --fid 01\n"
                  "hf mfdes verifycert leaf --aid D61CF5 --keyidx 0\n"
                  "hf mfdes verifycert vde --dfname A0000008450000000000000000000001 --aid F61010\n"
                  "hf mfdes verifycert orig --ca nxp-orig-e200\n"
                  "hf mfdes verifycert vde --ca skip\n"
                  "hf mfdes verifycert --fid 01 --ca ./rootca.pem --ca ./backup_root.der\n"
                  "hf mfdes verifycert --fid 01 --ca 04AABB... ( public key )\n"
                  "hf mfdes verifycert --fid 01 --keyaid 123456 --keyidx 2");

    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, NULL,        "<profile>", "Profile: leaf, vde, orig, originality, picc"), // 1
        arg_lit0("a",  "apdu",      "Show APDU requests and responses"), // 2
        arg_lit0("v",  "verbose",   "Verbose output"), // 3
        arg_int0("n",  "keyno",     "<dec>", "Key number for DESFire authentication"), // 4
        arg_str0("t",  "algo",      "<DES|2TDEA|3TDEA|AES>",  "DESFire auth crypt algo"), // 5
        arg_str0("k",  "key",       "<hex>", "Key for authenticate ( 8|16|24 hex bytes )"), // 6
        arg_str0(NULL, "kdf",       "<none|AN10922|gallagher>", "Key Derivation Function ( KDF )"), // 7
        arg_str0("i",  "kdfi",      "<hex>", "KDF input ( 1-31 hex bytes )"), // 8
        arg_str0("m",  "cmode",     "<plain|mac|encrypt>", "Communication mode"), // 9
        arg_str0("c",  "ccset",     "<native|niso|iso>", "Communication command set"), // 10
        arg_str0(NULL, "schann",    "<ev2>", "Secure channel ( verifycert supports only ev2 for auth )"), // 11
        arg_str0(NULL, "aid",       "<hex>", "Certificate application ID ( 3 bytes )"), // 12
        arg_str0(NULL, "isoid",     "<hex>", "Certificate application ISO DF ID ( 2 bytes )"), // 13
        arg_str0(NULL, "dfname",    "<hex>", "Certificate application DF name ( 1-16 bytes )"), // 14
        arg_str0(NULL, "fid",       "<hex>", "Certificate file ID ( 1 byte )"), // 15
        arg_lit0(NULL, "no-auth",   "Read certificate file without authentication"), // 16
        arg_strn(NULL, "ca", "<name|cert|pubkey|path|skip>", 0, MFDES_VERIFYCERT_MAX_CAS, "CA input, or `skip` to skip validation"), // 17
        arg_str0(NULL, "keyaid",    "<hex>", "Key application ID ( default: cert app )"), // 18
        arg_str0(NULL, "keyisoid",  "<hex>", "Key application ISO DF ID ( 2 bytes )"), // 19
        arg_str0(NULL, "keydfname", "<hex>", "Key application DF name ( default: cert app )"), // 20
        arg_int0(NULL, "keyidx",    "<dec>", "Key index for possession verification ( profile default )"), // 21
        arg_str0(NULL, "validatemethod", "<auto|intauth|vde|skip>", "Key possession verification method ( default: profile/auto )"), // 22
        arg_str0(NULL, "readmethod", "<auto|desfire>", "Certificate read method ( reserved for future methods )"), // 23
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool APDULogging = arg_get_lit(ctx, 2);
    bool verbose = arg_get_lit(ctx, 3);
    bool noauth = arg_get_lit(ctx, 16);
    bool secure_channel_present = (arg_get_str(ctx, 11)->count > 0);
    bool auth_params_present = (arg_get_int_count(ctx, 4) > 0 ||
                                arg_get_str(ctx, 5)->count > 0 ||
                                arg_get_str(ctx, 6)->count > 0 ||
                                arg_get_str(ctx, 7)->count > 0 ||
                                arg_get_str(ctx, 8)->count > 0 ||
                                arg_get_str(ctx, 9)->count > 0 ||
                                arg_get_str(ctx, 10)->count > 0 ||
                                secure_channel_present);
    bool force_auth = auth_params_present && !noauth;

    const char *profile_arg = (arg_get_str(ctx, 1)->count > 0) ? arg_get_str(ctx, 1)->sval[0] : NULL;
    const mfdes_verifycert_profile_t *profile = mfdes_find_verifycert_profile(profile_arg);
    if (profile == NULL) {
        PrintAndLogEx(ERR, "Unknown verifycert profile `%s`", profile_arg);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    mfd_app_select cert_select = profile->cert_select;
    mfd_app_select key_select = profile->key_select_present ? profile->key_select : profile->cert_select;
    uint8_t cert_fid = profile->fid;
    uint8_t default_keyidx = profile->keyidx;
    mfdes_validate_method_t validate_methods[MFDES_VERIFYCERT_PROFILE_MAX_METHODS] = {0};
    size_t validate_method_count = mfdes_copy_validate_methods(profile, validate_methods, ARRAYLEN(validate_methods));
    bool validate_method_forced = false;
    int res = PM3_SUCCESS;

    if (MfdSelectionApplyCmdParameters(ctx, 12, 13, 14, &cert_select) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool key_selector_present = (arg_get_str(ctx, 18)->count > 0 ||
                                 arg_get_str(ctx, 19)->count > 0 ||
                                 arg_get_str(ctx, 20)->count > 0);
    if (!key_selector_present) {
        if (!profile->key_select_present) {
            key_select = cert_select;
        }
    } else if (MfdSelectionApplyCmdParameters(ctx, 18, 19, 20, &key_select) != PM3_SUCCESS) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    bool fid_present = (arg_get_str(ctx, 15)->count > 0);
    if (fid_present) {
        uint32_t parsed_fid = 0;
        if (CLIGetUint32Hex(ctx, 15, 0, &parsed_fid, NULL, 1, "File ID must have 1 byte length")) {
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
        cert_fid = parsed_fid & 0xFF;
    } else if (cert_fid == MFDES_VERIFYCERT_NO_FID) {
        PrintAndLogEx(ERR, "Verifycert profile has no default certificate file; specify --fid");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (cert_fid == MFDES_VERIFYCERT_NO_FID || cert_fid > 0x1F) {
        PrintAndLogEx(ERR, "File number range is invalid ( exp 0x00 - 0x1f ), got 0x%02x", cert_fid);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    int keyidx = arg_get_int_def(ctx, 21, default_keyidx);
    if (keyidx < 0 || keyidx > 255) {
        PrintAndLogEx(ERR, "Key index must be 0..255");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    mfdes_validate_method_t cli_validate_method = MFDES_VALIDATE_METHOD_AUTO;
    if (CLIGetOptionList(arg_get_str(ctx, 22), mfdesValidateMethodOpts, (int *)&cli_validate_method)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (arg_get_str(ctx, 22)->count > 0 && cli_validate_method != MFDES_VALIDATE_METHOD_AUTO) {
        validate_methods[0] = cli_validate_method;
        validate_method_count = 1;
        validate_method_forced = true;
    }
    if (validate_method_count == 0) {
        PrintAndLogEx(ERR, "Verifycert profile has no validation methods configured");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    mfdes_read_method_t read_method = MFDES_READ_METHOD_AUTO;
    if (CLIGetOptionList(arg_get_str(ctx, 23), mfdesReadMethodOpts, (int *)&read_method)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    char ca_inputs[MFDES_VERIFYCERT_MAX_CAS][DUOX_MAX_KEY_INPUT] = {{0}};
    int ca_input_count = arg_get_str(ctx, 17)->count;
    bool ca_validation_skipped = false;
    if (ca_input_count > MFDES_VERIFYCERT_MAX_CAS) {
        PrintAndLogEx(ERR, "Too many --ca options ( %d ), max %d", ca_input_count, MFDES_VERIFYCERT_MAX_CAS);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    for (int i = 0; i < ca_input_count; i++) {
        const char *src = arg_get_str(ctx, 17)->sval[i];
        if (src == NULL || src[0] == '\0') {
            PrintAndLogEx(ERR, "Empty --ca argument");
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
        if (str_equal_case_insensitive(src, "skip")) {
            if (ca_input_count != 1) {
                PrintAndLogEx(ERR, "`--ca skip` cannot be combined with other CA inputs");
                CLIParserFree(ctx);
                return PM3_EINVARG;
            }
            ca_validation_skipped = true;
            continue;
        }
        snprintf(ca_inputs[i], sizeof(ca_inputs[i]), "%s", src);
    }

    DesfireContext_t dctx = {0};
    int securechann = defaultSecureChannel;
    res = CmdDesGetSessionParameters(ctx, &dctx,
                                     4, 5, 6, 7, 8, 9, 10, 11,
                                     0, 0, 0,
                                     &securechann,
                                     force_auth ? DCMMACed : DCMPlain,
                                     NULL, NULL);
    if (res) {
        CLIParserFree(ctx);
        return res;
    }
    if (secure_channel_present && securechann != DACEV2) {
        PrintAndLogEx(ERR, "DUOX verifycert supports only EV2 secure channel, got %s",
                      CLIGetOptionListStr(DesfireSecureChannelOpts, securechann));
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    securechann = DACEV2;
    if (!noauth && !auth_params_present) {
        uint8_t zero_key[CRYPTO_AES128_KEY_SIZE] = {0};
        DesfireSetKeyNoClear(&dctx, dctx.keyNum, T_AES, zero_key);
    }

    SetAPDULogging(APDULogging);
    CLIParserFree(ctx);

    duox_certificate_anchor_t ca_list[MFDES_VERIFYCERT_MAX_CAS] = {0};
    size_t ca_count = 0;
    if (ca_validation_skipped) {
        ca_count = 0;
    } else if (ca_input_count > 0) {
        for (int i = 0; i < ca_input_count; i++) {
            if (ca_count >= ARRAYLEN(ca_list)) {
                PrintAndLogEx(ERR, "Too many CA entries, max %d", MFDES_VERIFYCERT_MAX_CAS);
                return PM3_EOVFLOW;
            }
            res = duox_load_certificate_anchor_from_input(ca_inputs[i], DUOX_DEFAULT_CA_DIR, &ca_list[ca_count]);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(ERR, "Unable to parse `--ca %s` as X.509 certificate or EC public key", ca_inputs[i]);
                return PM3_EINVARG;
            }
            ca_count++;
        }
    } else {
        res = duox_load_certificate_anchors_from_store(DUOX_DEFAULT_CA_DIR, ca_list, ARRAYLEN(ca_list), &ca_count);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Unable to load default DUOX CA files from resources");
            return PM3_ESOFT;
        }
    }

    if (!ca_validation_skipped && ca_count == 0) {
        PrintAndLogEx(ERR, "No CA entries available for certificate validation");
        return PM3_EINVARG;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Certificate read"));
        MfdSelectionPrintPrefixed(&cert_select, "  ");
        PrintAndLogEx(INFO, "  file id...........: " _YELLOW_("%02X"), (uint8_t)cert_fid);
        PrintAndLogEx(INFO, "  read method.......: " _YELLOW_("%s"), CLIGetOptionListStr(mfdesReadMethodOpts, read_method));
        PrintAndLogEx(INFO, "  auth mode.........: " _YELLOW_("%s"), noauth ? "no-auth" : (force_auth ? "forced" : "auto"));
    }

    uint8_t *cert_buf = calloc(DESFIRE_BUFFER_SIZE, sizeof(uint8_t));
    if (cert_buf == NULL) {
        PrintAndLogEx(ERR, "Failed to allocate memory");
        return PM3_EMALLOC;
    }
    size_t cert_buf_len = 0;
    mfdes_verified_cert_t cert_info = {0};
    size_t matched_ca_index = 0;

    int retval = PM3_SUCCESS;
    bool field_active = false;

    res = MfdSelectionSelectApplication(&dctx, &cert_select, verbose);
    if (res != PM3_SUCCESS) {
        DropField();
        PrintAndLogEx(ERR, "Certificate application selection failed");
        retval = res;
        goto out;
    }
    field_active = true;

    res = mfdes_read_cert_file_desfire(&dctx, (DesfireSecureChannel)securechann, cert_fid,
                                       noauth, force_auth, verbose, cert_buf, &cert_buf_len);
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Certificate file read " _RED_("failed") ". Result: %d", res);
        retval = res;
        goto out;
    }

    if (cert_buf_len == 0) {
        PrintAndLogEx(ERR, "Certificate file is empty");
        retval = PM3_ESOFT;
        goto out;
    }

    if (verbose) {
        PrintAndLogEx(INFO, "  file size.........: " _YELLOW_("%zu bytes"), cert_buf_len);
        PrintAndLogEx(INFO, "  raw certificate data:");
        print_hex_break(cert_buf, cert_buf_len, 16);
    }

    res = mfdes_verify_certificate_variants(cert_buf, cert_buf_len,
                                            ca_list, ca_count,
                                            !ca_validation_skipped,
                                            verbose, &cert_info, &matched_ca_index);
    if (res == PM3_ENODATA && !noauth && !auth_params_present) {
        PrintAndLogEx(WARNING, "Certificate data was not parseable; retrying read with default AES authentication");
        DesfireContext_t aes_dctx = dctx;
        uint8_t zero_key[CRYPTO_AES128_KEY_SIZE] = {0};
        DesfireSetKeyNoClear(&aes_dctx, aes_dctx.keyNum, T_AES, zero_key);
        cert_buf_len = 0;
        int read_res = mfdes_read_cert_file_desfire(&aes_dctx, (DesfireSecureChannel)securechann, cert_fid,
                                                    false, true, verbose, cert_buf, &cert_buf_len);
        if (read_res == PM3_SUCCESS && cert_buf_len > 0) {
            if (verbose) {
                PrintAndLogEx(INFO, "  retry file size....: " _YELLOW_("%zu bytes"), cert_buf_len);
                PrintAndLogEx(INFO, "  retry certificate data:");
                print_hex_break(cert_buf, cert_buf_len, 16);
            }
            memset(&cert_info, 0, sizeof(cert_info));
            matched_ca_index = 0;
            res = mfdes_verify_certificate_variants(cert_buf, cert_buf_len,
                                                    ca_list, ca_count,
                                                    !ca_validation_skipped,
                                                    verbose, &cert_info, &matched_ca_index);
        } else if (verbose) {
            PrintAndLogEx(INFO, "Default AES authenticated retry did not return certificate data ( %d )", read_res);
        }
    }

    if (cert_info.format != DUOX_CERTIFICATE_FORMAT_UNKNOWN) {
        mfdes_apply_certificate_profile_data(profile, &cert_info);
        mfdes_print_certificate_info(&cert_info);
    }

    if (res != PM3_SUCCESS) {
        if (res == PM3_ENODATA) {
            PrintAndLogEx(ERR, "Unable to parse certificate file data as X.509 or GP VDE certificate");
        } else if (res == PM3_ECRYPTO) {
            PrintAndLogEx(ERR, ca_validation_skipped
                          ? "Certificate parsed, but public key extraction failed"
                          : "Certificate parsed, but signature validation failed with CA entries");
        } else {
            PrintAndLogEx(ERR, "Certificate validation failed ( %d )", res);
        }
        retval = res;
        goto out;
    }

    if (ca_validation_skipped) {
        PrintAndLogEx(WARNING, "Certificate signature validation skipped ( --ca skip )");
    } else {
        const duox_certificate_anchor_t *matched_ca = &ca_list[matched_ca_index];
        const char *verified_ca_name = duox_certificate_anchor_display_name(matched_ca);
        PrintAndLogEx(SUCCESS, "Certificate signature verified successfully using " _GREEN_("%s"), verified_ca_name);
    }

    if (verbose) {
        PrintAndLogEx(INFO, _CYAN_("Key possession verification"));
        MfdSelectionPrintPrefixed(&key_select, "  ");
        PrintAndLogEx(INFO, "  key index.........: " _YELLOW_("%d"), keyidx);
        PrintAndLogEx(INFO, "  method............: " _YELLOW_("%s"),
                      (validate_method_count == 1) ? CLIGetOptionListStr(mfdesValidateMethodOpts, validate_methods[0]) : "auto");
    }

    res = mfdes_run_key_possession_verification(APDULogging, verbose, validate_methods,
                                                validate_method_count, validate_method_forced,
                                                &key_select, keyidx, &cert_info);
    if (res != PM3_SUCCESS) {
        retval = res;
        goto out;
    }

    bool key_possession_skipped = (validate_method_count == 1 && validate_methods[0] == MFDES_VALIDATE_METHOD_SKIP);
    if (ca_validation_skipped && key_possession_skipped) {
        PrintAndLogEx(SUCCESS, "Certificate parsed; signature validation and key possession verification " _GREEN_("skipped"));
    } else if (ca_validation_skipped) {
        PrintAndLogEx(SUCCESS, "Certificate parsed and key possession " _GREEN_("verified"));
    } else if (key_possession_skipped) {
        PrintAndLogEx(SUCCESS, "Certificate chain validated; key possession verification " _GREEN_("skipped"));
    } else {
        PrintAndLogEx(SUCCESS, "Certificate chain validated; key possession " _GREEN_("verified"));
    }

out:
    if (field_active) {
        DropField();
    }
    free(cert_buf);
    return retval;
}

static int CmdHF14ADesTest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf mfdes test",
                  "Regression crypto tests",
                  "hf mfdes test");

    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);
    DesfireTest(true);
    return PM3_SUCCESS;
}

static command_t CommandTable[] = {
    {"help",             CmdHelp,                     AlwaysAvailable, "This help"},
    {"list",             CmdHF14ADesList,             AlwaysAvailable, "List DESFire ( ISO 14443A ) history"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "---------------------- " _CYAN_("General") " ----------------------"},
    {"auth",             CmdHF14ADesAuth,             IfPm3Iso14443a,  "MIFARE DesFire Authentication"},
    {"chk",              CmdHF14aDesChk,              IfPm3Iso14443a,  "Check keys"},
    {"default",          CmdHF14ADesDefault,          IfPm3Iso14443a,  "Set defaults for all the commands"},
    {"detect",           CmdHF14aDesDetect,           IfPm3Iso14443a,  "Detect key type and tries to find one from the list"},
    {"formatpicc",       CmdHF14ADesFormatPICC,       IfPm3Iso14443a,  "Format PICC"},
    {"freemem",          CmdHF14ADesGetFreeMem,       IfPm3Iso14443a,  "Get free memory size"},
    {"getversion",       CmdHF14ADesGetVersion,       IfPm3Iso14443a,  "Get version/type information"},
    {"getuid",           CmdHF14ADesGetUID,           IfPm3Iso14443a,  "Get uid from card"},
    {"pc",               CmdHF14ADesPC,               IfPm3Iso14443a,  "Run proximity check"},
    {"sam",              CmdHF14ADesSAM,              IfPm3Smartcard,  "Extract PACS via a HID SAM"},
    {"info",             CmdHF14ADesInfo,             IfPm3Iso14443a,  "Tag information"},
    {"mad",              CmdHF14aDesMAD,              IfPm3Iso14443a,  "Prints MAD records / files from the card"},
    {"setconfig",        CmdHF14ADesSetConfiguration, IfPm3Iso14443a,  "Set card configuration"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "-------------------- " _CYAN_("Applications") " -------------------"},
    {"lsapp",            CmdHF14ADesLsApp,            IfPm3Iso14443a,  "Show all applications with files list"},
    {"getaids",          CmdHF14ADesGetAIDs,          IfPm3Iso14443a,  "Get Application IDs list"},
    {"getappnames",      CmdHF14ADesGetAppNames,      IfPm3Iso14443a,  "Get Applications list"},
    {"bruteaid",         CmdHF14ADesBruteApps,        IfPm3Iso14443a,  "Recover AIDs by bruteforce"},
    {"brutedamslot",     CmdHF14ADesBruteDAMSlots,    IfPm3Iso14443a,  "Recover DAM slots to delegated AIDs by bruteforce"},
    {"createapp",        CmdHF14ADesCreateApp,        IfPm3Iso14443a,  "Create Application"},
    {"createdelegateapp", CmdHF14ADesCreateDelegateApp, IfPm3Iso14443a, "Create Delegated Application"},
    {"getdelegateappinfo", CmdHF14ADesGetDelegateAppInfo, IfPm3Iso14443a,  "Get Delegated Application info by DAM slot"},
    {"deleteapp",        CmdHF14ADesDeleteApp,        IfPm3Iso14443a,  "Delete Application"},
    {"selectapp",        CmdHF14ADesSelectApp,        IfPm3Iso14443a,  "Select Application ID"},
    {"selectisofid",     CmdHF14ADesSelectISOFID,     IfPm3Iso14443a,  "Select file by ISO ID"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "------------------------ " _CYAN_("Keys") " -----------------------"},
    {"changekey",        CmdHF14ADesChangeKey,        IfPm3Iso14443a,  "Change Key"},
    {"chkeysettings",    CmdHF14ADesChKeySettings,    IfPm3Iso14443a,  "Change Key Settings"},
    {"getkeysettings",   CmdHF14ADesGetKeySettings,   IfPm3Iso14443a,  "Get Key Settings"},
    {"getkeyversions",   CmdHF14ADesGetKeyVersions,   IfPm3Iso14443a,  "Get Key Versions"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "----------------------- " _CYAN_("Files") " -----------------------"},
    {"bruteisofid",      CmdHF14ADesBruteISOFIDs,     IfPm3Iso14443a,  "Recover file ISO IDs by bruteforce"},
    {"getfileids",       CmdHF14ADesGetFileIDs,       IfPm3Iso14443a,  "Get File IDs list"},
    {"getfileisoids",    CmdHF14ADesGetFileISOIDs,    IfPm3Iso14443a,  "Get File ISO IDs list"},
    {"lsfiles",          CmdHF14ADesLsFiles,          IfPm3Iso14443a,  "Show all files list"},
    {"dump",             CmdHF14ADesDump,             IfPm3Iso14443a,  "Dump all files"},
    {"view",             CmdHF14ADesView,             AlwaysAvailable, "Display content from tag dump file"},
    {"eload",            CmdHF14ADesELoad,            IfPm3Iso14443a,  "Upload file into emulator memory"},
    {"esave",            CmdHF14ADesESave,            IfPm3Iso14443a,  "Save emulator memory to file"},
    {"eview",            CmdHF14ADesEView,            IfPm3Iso14443a,  "View emulator memory"},
    {"sim",              CmdHF14ADesSim,              IfPm3Iso14443a,  "Simulate DESFire card from emulator memory"},
    {"etest",            CmdHF14ADesETest,            IfPm3Iso14443a,  "Drive the simulation from the host, no RF"},
    {"createfile",       CmdHF14ADesCreateFile,       IfPm3Iso14443a,  "Create Standard/Backup File"},
    {"createvaluefile",  CmdHF14ADesCreateValueFile,  IfPm3Iso14443a,  "Create Value File"},
    {"createrecordfile", CmdHF14ADesCreateRecordFile, IfPm3Iso14443a,  "Create Linear/Cyclic Record File"},
    {"createmacfile",    CmdHF14ADesCreateTrMACFile,  IfPm3Iso14443a,  "Create Transaction MAC File"},
    {"deletefile",       CmdHF14ADesDeleteFile,       IfPm3Iso14443a,  "Delete File"},
    {"getfilesettings",  CmdHF14ADesGetFileSettings,  IfPm3Iso14443a,  "Get file settings"},
    {"chfilesettings",   CmdHF14ADesChFileSettings,   IfPm3Iso14443a,  "Change file settings"},
    {"read",             CmdHF14ADesReadData,         IfPm3Iso14443a,  "Read data from standard/backup/record/value/mac file"},
    {"write",            CmdHF14ADesWriteData,        IfPm3Iso14443a,  "Write data to standard/backup/record/value file"},
    {"value",            CmdHF14ADesValueOperations,  IfPm3Iso14443a,  "Operations with value file ( get/credit/limited credit/debit/clear )"},
    {"clearrecfile",     CmdHF14ADesClearRecordFile,  IfPm3Iso14443a,  "Clear record File"},
    {"makemfclicense",   CmdHF14ADesMakeMFCLicense,   AlwaysAvailable, "Generate a Mifare Classic license for DESFire EV3C"},
    {"createmfcmapping", CmdHF14ADesCreateMFCMapping, IfPm3Iso14443a,  "Create a Mifare Classic mapping on a DESFire EV3C"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "----------------------- " _CYAN_("DUOX") " ------------------------"},
    {"verifycert",       CmdHF14ADesVerifyCert,       IfPm3Iso14443a,  "Validate cert from file and verify key possession"},
    {"intauth",          CmdHF14ADesIntAuth,          IfPm3Iso14443a,  "ISO Internal Authenticate ( ECDSA challenge-response )"},
    {"vdesign",          CmdHF14ADesVdeSign,          IfPm3Iso14443a,  "VDE ECDSASign ( EV charging signature over 32-byte challenge )"},
    {"-----------",      CmdHelp,                     IfPm3Iso14443a,  "----------------------- " _CYAN_("System") " -----------------------"},
    {"test",             CmdHF14ADesTest,             AlwaysAvailable, "Regression crypto tests"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdHFMFDes(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
