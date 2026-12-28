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
// MIFARE type prototyping
//-----------------------------------------------------------------------------

#ifndef _MIFARE_H_
#define _MIFARE_H_

#include "common.h"
#include "pm3_cmd.h"   // PM3_CMD_DATA_SIZE

// These are also used to construct AUTH commands (60+x)
#define MF_KEY_A 0
#define MF_KEY_B 1
#define MF_KEY_BD 4

#define MF_MAD1_SECTOR 0x00
#define MF_MAD2_SECTOR 0x10

//-----------------------------------------------------------------------------
// Common types, used by client and ARM
//-----------------------------------------------------------------------------
// New Ultralight/NTAG dump file format
// Length must be aligned to 4 bytes (UL/NTAG page)
#define MFU_DUMP_PREFIX_LENGTH 56

typedef struct {
    uint8_t version[8];
    uint8_t tbo[2];
    uint8_t tbo1[1];
    uint8_t pages;                  // max page number in dump
    uint8_t signature[32];
    uint8_t counter_tearing[3][4];  // 3 bytes counter, 1 byte tearing flag
    uint8_t data[1024];
} PACKED mfu_dump_t;

//-----------------------------------------------------------------------------
// ISO 14443A
//-----------------------------------------------------------------------------
typedef struct {
    uint8_t uid[10];
    uint8_t uidlen;
    uint8_t atqa[2];
    uint8_t sak;
    uint8_t ats_len;
    uint8_t ats[256];
} PACKED iso14a_card_select_t;

typedef struct {
    uint8_t uid[10];
    uint8_t uidlen;
    uint8_t atqa[2];
    uint8_t sak;
    uint8_t ats_len;
    uint8_t ats[256];
    uint8_t signature[32];
} PACKED iso14a_card_select_ev1_t;

// Compact per-tag record for multi-tag enumeration (hf 14a enum), also the UID lock payload
typedef struct {
    uint8_t uid[10];
    uint8_t uidlen;
    uint8_t sak;
    uint8_t atqa[2];    // 00 00 if not read, only done with several tags
    uint8_t type;       // ISO14A_ENUM_TYPE_*
} PACKED iso14a_enum_card_t;

#define ISO14A_ENUM_TYPE_STD      0
#define ISO14A_ENUM_TYPE_TIMESLOT 1   // 8 byte UID, sak = first byte of SAK_T, atqa[0] = ATQA_T

#define ISO14A_ENUM_MAXTAGS 8

// flags bits
#define ISO14A_ENUM_TRUNCATED 0x01   // stopped at MAXTAGS or the walk limit; list may be incomplete
#define ISO14A_ENUM_UNSTABLE  0x02   // UID set never converged (randomized-UID tag?)

typedef struct {
    uint8_t count;
    uint8_t flags;
    iso14a_enum_card_t cards[ISO14A_ENUM_MAXTAGS];
} PACKED iso14a_enum_t;

typedef struct {
    iso14a_card_select_t card_info;
    uint16_t dumplen;
    uint8_t *dump;
} iso14a_mf_extdump_t;

typedef struct {
    union {
        iso14a_card_select_t mfc;
        iso14a_card_select_ev1_t ev1;
    } card;
    uint16_t dumplen;
    uint8_t *dump;
} iso14a_mf_dump_ev1_t;

typedef struct {
    uint8_t nt[17][2][4];
    uint8_t nt_enc[17][2][4];
    uint8_t par_err[17][2];
    uint8_t blocks[64][16]; // [MIFARE_1K_MAXSECTOR * 4][MFBLOCK_SIZE]
} iso14a_fm11rf08s_nonces_with_data_t;

typedef enum ISO14A_COMMAND {
    ISO14A_CONNECT = (1 << 0),
    ISO14A_NO_DISCONNECT = (1 << 1),
    ISO14A_APDU = (1 << 2),
    ISO14A_RAW = (1 << 3),
    ISO14A_REQUEST_TRIGGER = (1 << 4),
    ISO14A_APPEND_CRC = (1 << 5),
    ISO14A_SET_TIMEOUT = (1 << 6),
    ISO14A_NO_SELECT = (1 << 7),
    ISO14A_TOPAZMODE = (1 << 8),
    ISO14A_NO_RATS = (1 << 9),
    ISO14A_SEND_CHAINING = (1 << 10),
    // 11, 12 were used for ECP & MAGSAFE, but they were generalized into CUSTOM_POLLING
    // In case there is a need to add a new flag, feel free to use those indices
    ISO14A_USE_CUSTOM_POLLING = (1 << 13),
    ISO14A_CRYPTO1MODE = (1 << 14),
    ISO14A_SET_WAIT_US = (1 << 15),
    ISO14A_APPEND_CMAC = (1 << 16),
    ISO14A_CLEARTRACE = (1 << 17),
    ISO14A_NO_PARITY = (1 << 18),
} iso14a_command_t;

// CMD_HF_ISO14443A_READER payload.
// Replaces the oldarg packing this command used to ride on:
//   arg0 = flags
//   arg1 = (lenbits << 16) | len
//   arg2 = (wait_us << 32) | timeout
typedef struct {
    uint32_t flags;     // iso14a_command_t bitmask, needs 19 bits today
    uint32_t timeout;   // in ETUs, only read when ISO14A_SET_TIMEOUT is set
    uint32_t wait_us;   // only read when ISO14A_SET_WAIT_US is set
    uint16_t len;       // bytes in data[]
    uint16_t lenbits;   // send this many bits instead of whole bytes, 0 = off
    uint8_t data[];
} PACKED iso14a_raw_cmd_t;

#define ISO14A_RAW_LEN(x) (sizeof(iso14a_raw_cmd_t) + (x))

// Reply to CMD_HF_ISO14443A_READER.
// Replaces the anonymous CMD_ACK this command used to answer with:
//   arg0 = select status on a CONNECT, otherwise the response length
//   arg1 = uidlen on a CONNECT (also in the card struct), or the APDU res byte
typedef struct {
    uint16_t len;   // bytes in data[]
    uint8_t sel;    // select status on CONNECT, APDU res byte, else 0
    uint8_t rfu;
    uint8_t data[];
} PACKED iso14a_raw_resp_t;

#define ISO14A_RESP_LEN(x) (sizeof(iso14a_raw_resp_t) + (x))
#define ISO14A_RESP_MAXLEN (PM3_CMD_DATA_SIZE - sizeof(iso14a_raw_resp_t))

typedef struct {
    uint8_t *response;
    uint8_t *modulation;
    uint16_t response_n;
    uint16_t modulation_n;
    uint32_t ProxToAirDuration;
    uint8_t  par; // enough for precalculated parity of 8 Byte responses
} PACKED tag_response_info_t;

// DESFIRE_RAW flag enums
typedef enum DESFIRE_COMMAND {
    NONE         = 0x00,
    INIT         = 0x01,
    DISCONNECT   = 0x02,
    CLEARTRACE   = 0x04,
    BAR          = 0x10,
} desfire_command_t;

typedef enum {
    MFDES_AUTH_DES = 1,
    MFDES_AUTH_ISO = 2,
    MFDES_AUTH_AES = 3,
    MFDES_AUTH_PICC = 4
} mifare_des_authmode_t;

typedef enum {
    MFDES_ALGO_DES = 1,
    MFDES_ALGO_3DES = 2,
    MFDES_ALGO_3K3DES = 3,
    MFDES_ALGO_AES = 4
} mifare_des_authalgo_t;

typedef enum {
    MFDES_KDF_ALGO_NONE = 0,
    MFDES_KDF_ALGO_AN10922 = 1,
    MFDES_KDF_ALGO_GALLAGHER = 2,
} mifare_des_kdf_algo_t;

//-----------------------------------------------------------------------------
// "hf 14a sim -x", "hf mf sim -x" attacks
//-----------------------------------------------------------------------------
typedef enum {
    EMPTY,
    FIRST,
    SECOND,
    NESTED
} nonce_state;

typedef struct {
    uint32_t cuid;
    uint32_t nonce;
    uint32_t ar;
    uint32_t nr;
    uint32_t at;
    uint32_t nonce2;
    uint32_t ar2;
    uint32_t nr2;
    uint8_t  sector;
    uint8_t  keytype;
    uint8_t  state;
} PACKED nonces_t;

#endif // _MIFARE_H_
