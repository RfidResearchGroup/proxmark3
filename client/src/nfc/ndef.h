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

#ifndef _NDEF_H_
#define _NDEF_H_

#include <stdbool.h>
#include "common.h"

#define NDEF_MFC_AID    0xE103

// NDEF record header byte
#define NDEF_HDR_MB         0x80    // message begin
#define NDEF_HDR_ME         0x40    // message end
#define NDEF_HDR_CF         0x20    // chunked
#define NDEF_HDR_SR         0x10    // short record
#define NDEF_HDR_IL         0x08    // ID length present
#define NDEF_HDR_TNF_MASK   0x07

typedef enum {
    tnfEmptyRecord          = 0x00,
    tnfWellKnownRecord      = 0x01,
    tnfMIMEMediaRecord      = 0x02,
    tnfAbsoluteURIRecord    = 0x03,
    tnfExternalRecord       = 0x04,
    tnfUnknownRecord        = 0x05,
    tnfUnchangedRecord      = 0x06,
    tnfReservedRecord       = 0x07,
} TypeNameFormat_t;

typedef enum {
    stNotPresent              = 0x00,
    stRSASSA_PSS_SHA_1        = 0x01,
    stRSASSA_PKCS1_v1_5_WITH_SHA_1 = 0x02,
    stDSA_1024                = 0x03,
    stECDSA_P192              = 0x04,
    stRSASSA_PSS_2048         = 0x05,
    stRSASSA_PKCS1_v1_5_2048  = 0x06,
    stDSA_2048                = 0x07,
    stECDSA_P224              = 0x08,
    stECDSA_K233              = 0x09,
    stECDSA_B233              = 0x0a,
    stECDSA_P256              = 0x0b,
    stNA                      = 0x0c
} ndefSigType_t;

typedef enum {
    sfX_509 = 0x00,
    sfX9_68 = 0x01,
    sfNA    = 0x02
} ndefCertificateFormat_t;

typedef struct {
    bool MessageBegin;
    bool MessageEnd;
    bool ChunkFlag;
    bool ShortRecordBit;
    bool IDLenPresent;
    TypeNameFormat_t TypeNameFormat;
    size_t TypeLen;
    size_t PayloadLen;
    size_t IDLen;
    size_t len;
    size_t RecLen;
    uint8_t *Type;
    uint8_t *Payload;
    uint8_t *ID;
    uint8_t *SignedData;    // records in front of a signature record, NULL if unknown
    size_t SignedLen;
} NDEFHeader_t;

int NDEFDecodeAndPrint(uint8_t *ndef, size_t ndefLen, bool verbose);
int NDEFRecordsDecodeAndPrint(uint8_t *ndefRecord, size_t ndefRecordLen, bool verbose);
int NDEFGetTotalLength(uint8_t *ndef, size_t ndeflen, size_t *outlen);

// NFC Forum well known types
#define NDEF_TYPE_URI       "U"
#define NDEF_TYPE_TEXT      "T"

// Android Application Record,  TNF external
#define NDEF_ANDROID_AAR    "android.com:pkg"

// Describes one record to be encoded.
// Field order intentionally matches gst_ndef_record_t in cmdhfgst.c so the two
// can eventually be folded together.
typedef struct {
    TypeNameFormat_t tnf;
    const uint8_t *type;
    size_t typeLen;
    const uint8_t *id;
    size_t idLen;
    const uint8_t *payload;
    size_t payloadLen;
} NDEFRecordDesc_t;

// payload builders
int NDEFEncodePayloadURI(const char *uri, uint8_t *buf, size_t bufLen, size_t *outLen);
int NDEFEncodePayloadText(const char *text, const char *lang, uint8_t *buf, size_t bufLen, size_t *outLen);
int NDEFEncodePayloadAAR(const char *pkg, uint8_t *buf, size_t bufLen, size_t *outLen);

// record / message / TLV assembly
int NDEFEncodeRecord(const NDEFRecordDesc_t *rec, bool mb, bool me, uint8_t *buf, size_t bufLen, size_t *outLen);
int NDEFEncodeMessage(const NDEFRecordDesc_t *recs, size_t count, uint8_t *buf, size_t bufLen, size_t *outLen);
int NDEFEncodeTLV(const uint8_t *msg, size_t msgLen, uint8_t *buf, size_t bufLen, size_t *outLen);
int NDEFEncodeMessageFromStrings(const char *uri, const char *text, const char *lang, const char *aar, uint8_t *buf, size_t bufLen, size_t *outLen, size_t *recCount);

// Type 4 tag NDEF reading; exchange is the 14a or 14b APDU exchange of the calling command
#define NDEF_TYPE4_CC_LEN 15
typedef int (*ndef_type4_exchange_t)(const uint8_t *apdu, int apdu_len, bool activate_field, bool keep_field_on, uint8_t *resp, int resp_max, int *resp_len);

int NDEFType4SelectApp(ndef_type4_exchange_t exchange, bool try_v1, bool *is_v1);
int NDEFType4ReadCC(ndef_type4_exchange_t exchange, bool is_v1, uint8_t cc[NDEF_TYPE4_CC_LEN]);
int NDEFType4SelectFile(ndef_type4_exchange_t exchange, bool is_v1, const uint8_t file_id[2]);
int NDEFType4ReadFile(ndef_type4_exchange_t exchange, size_t max_chunk, uint8_t **ndef, uint16_t *ndef_len);

#endif // _NDEF_H_
