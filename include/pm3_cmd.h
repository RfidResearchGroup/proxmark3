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
// Definitions for all the types of commands that may be sent over USB; our
// own protocol.
//-----------------------------------------------------------------------------

#ifndef __PM3_CMD_H
#define __PM3_CMD_H

#include "common.h"

// Use it e.g. when using slow links such as BT
#define USART_SLOW_LINK

#if defined(ON_DEVICE) && !defined(PM5)
#define PM3_CMD_DATA_SIZE 624
#else
#define PM3_CMD_DATA_SIZE 4064   // PM5 firmware and the client
#endif

// OLD frames are pinned at 512 independently of PM3_CMD_DATA_SIZE:
// the bootloader only speaks OLD
#define PM3_CMD_DATA_SIZE_OLD 512

// Over the BWM/FPC link the forward buffers (AT32 DMA ring, ESP UART RX) are
// small, so a full PM3_CMD_DATA_SIZE frame overruns them. Cap the payload the
// device advertises and sends when replying via FPC. USB is unaffected.
#define PM3_FPC_MAX_DATA 2048

typedef struct {
    uint64_t cmd;
    uint64_t arg[3];
    union {
        uint8_t asBytes[PM3_CMD_DATA_SIZE_OLD];
        uint32_t asDwords[PM3_CMD_DATA_SIZE_OLD / 4];
    } d;
} PACKED PacketCommandOLD;

typedef struct {
    uint32_t magic;
    uint16_t length : 15; // length of the variable part, 0 if none.
    bool ng : 1;
    uint16_t cmd;
} PACKED PacketCommandNGPreamble;

#define COMMANDNG_PREAMBLE_MAGIC 0x61334d50 // PM3a
#define COMMANDNG_POSTAMBLE_MAGIC 0x3361    // a3

typedef struct {
    uint16_t crc;
} PACKED PacketCommandNGPostamble;

// For internal usage
typedef struct {
    uint16_t cmd;
    uint16_t length;
    uint32_t magic;     //  NG
    uint16_t crc;       //  NG
    uint64_t oldarg[3]; //  OLD
    union {
        uint8_t asBytes[PM3_CMD_DATA_SIZE];
        uint32_t asDwords[PM3_CMD_DATA_SIZE / 4];
    } data;
    bool ng; // does it store NG data or OLD data?
} PacketCommandNG;

// For reception and CRC check
typedef struct {
    PacketCommandNGPreamble pre;
    uint8_t data[PM3_CMD_DATA_SIZE];
    PacketCommandNGPostamble foopost; // Probably not at that offset!
} PACKED PacketCommandNGRaw;

typedef struct {
    uint64_t cmd;
    uint64_t arg[3];
    union {
        uint8_t asBytes[PM3_CMD_DATA_SIZE_OLD];
        uint32_t asDwords[PM3_CMD_DATA_SIZE_OLD / 4];
    } d;
} PACKED PacketResponseOLD;

typedef struct {
    uint32_t magic;
    uint16_t length : 15; // length of the variable part, 0 if none.
    bool ng : 1;
    int8_t status;
    int8_t reason;
    uint16_t cmd;
} PACKED PacketResponseNGPreamble;

#define RESPONSENG_PREAMBLE_MAGIC 0x62334d50 // PM3b
#define RESPONSENG_POSTAMBLE_MAGIC 0x3362    // b3

typedef struct {
    uint16_t crc;
} PACKED PacketResponseNGPostamble;

// For internal usage
typedef struct {
    uint16_t cmd;
    uint16_t length;
    uint32_t magic;     //  NG
    int8_t status;      //  NG
    int8_t reason;      //  NG
    uint16_t crc;       //  NG
    uint64_t oldarg[3]; //  OLD
    union {
        uint8_t asBytes[PM3_CMD_DATA_SIZE];
        uint32_t asDwords[PM3_CMD_DATA_SIZE / 4];
    } data;
    bool ng; // does it store NG data or OLD data?
} PacketResponseNG;

// For reception and CRC check
typedef struct {
    PacketResponseNGPreamble pre;
    uint8_t data[PM3_CMD_DATA_SIZE];
    PacketResponseNGPostamble foopost; // Probably not at that offset!
} PACKED PacketResponseNGRaw;

// A struct used to send sample-configs over USB
typedef struct {
    int8_t decimation;
    int8_t bits_per_sample;
    int8_t averaging;
    int16_t divisor;
    int16_t trigger_threshold;
    int32_t samples_to_skip;
    bool verbose;
} PACKED sample_config;

// Defines a frame that will be used in a polling sequence
// Polling loop annotations are up to 20 bytes long, 24 bytes should cover future and other cases
typedef struct {
    uint8_t frame[24];
    // negative values can be used to carry special info
    int8_t frame_length;
    uint8_t last_byte_bits;
    uint16_t extra_delay;
} PACKED iso14a_polling_frame_t;

// Defines polling sequence configuration
typedef struct {
    // 6 would be enough for 4 magsafe, 1 wupa, 1 pla,
    iso14a_polling_frame_t frames[6];
    int8_t frame_count;
    uint16_t extra_timeout;
} PACKED iso14a_polling_parameters_t;

// A struct used to send hf14a-configs over USB
typedef struct {
    int8_t forceanticol;                            // 0:auto 1:force executing anticol 2:force skipping anticol
    int8_t forcebcc;                                // 0:expect valid BCC 1:force using computed BCC 2:force using card BCC
    int8_t forcecl2;                                // 0:auto 1:force executing CL2 2:force skipping CL2
    int8_t forcecl3;                                // 0:auto 1:force executing CL3 2:force skipping CL3
    int8_t forcerats;                               // 0:auto 1:force executing RATS 2:force skipping RATS
    int8_t magsafe;                                 // 0:disabled 1:enabled
    iso14a_polling_frame_t polling_loop_annotation; // Polling loop annotation
} PACKED hf14a_config_t;
PM3_STATIC_ASSERT(sizeof(hf14a_config_t) == 34, hf14a_config_t);

// For CMD_HF_ISO14443A_SET_THRESHOLDS and CMD_HF_ISO14443A_GET_THRESHOLDS
#define HF14A_READER_THRESHOLD_DEFAULT 7
#define HF14A_SNIFF_THRESHOLD_DEFAULT 20
#define LEGIC_THRESHOLD_DEFAULT 8

typedef struct {
    uint8_t threshold;
    uint8_t threshold_high;
    uint8_t legic_threshold;
} PACKED hf14a_thresholds_t;
PM3_STATIC_ASSERT(sizeof(hf14a_thresholds_t) == 3, hf14a_thresholds_t);

// For CMD_HF_ISO14443A_SIMULATE
typedef struct {
    uint8_t tagtype;
    uint16_t flags;
    uint8_t uid[10];
    uint8_t exitAfter;
    uint8_t rats[20];
    uint8_t ulauth_1a1_len;
    uint8_t ulauth_1a2_len;
    uint8_t ulauth_1a1[16];
    uint8_t ulauth_1a2[16];
    bool ulauth_1a2_mirror;
} PACKED hf14a_sim_t;
PM3_STATIC_ASSERT(sizeof(hf14a_sim_t) == 69, hf14a_sim_t);

// For CMD_HF_ISO14443A_SIM_AID, the *_len fields count the used bytes of each array
typedef struct {
    uint8_t tagtype;
    uint16_t flags;
    uint8_t uid[10];
    uint8_t ats[20];
    uint8_t aid[30];
    uint8_t selectaid_response[256];
    uint8_t getdata_response[100];
    uint32_t ats_len;
    uint32_t aid_len;
    uint32_t selectaid_response_len;
    uint32_t getdata_response_len;
} PACKED hf14a_sim_aid_t;
PM3_STATIC_ASSERT(sizeof(hf14a_sim_aid_t) == 435, hf14a_sim_aid_t);

// For CMD_HF_ISO14443A_EMV_SIMULATE
typedef struct {
    uint16_t flags;
    uint8_t exitAfter;
    uint8_t uid[7];
    uint16_t atqa;
    uint8_t sak;
} PACKED hf14a_emv_sim_t;
PM3_STATIC_ASSERT(sizeof(hf14a_emv_sim_t) == 13, hf14a_emv_sim_t);

// For CMD_HF_ISO14443A_ANTIFUZZ, older clients send the flag only
typedef struct {
    uint8_t flag;
    uint8_t mode;
} PACKED hf14a_antifuzz_t;
PM3_STATIC_ASSERT(sizeof(hf14a_antifuzz_t) == 2, hf14a_antifuzz_t);

// For CMD_HF_SNIFF
typedef struct {
    uint32_t samplesToSkip;
    uint32_t triggersToSkip;
    uint8_t skipMode;
    uint8_t skipRatio;
} PACKED hf_sniff_t;
PM3_STATIC_ASSERT(sizeof(hf_sniff_t) == 10, hf_sniff_t);

// Reply of CMD_HF_SNIFF, number of samples taken
typedef struct {
    uint32_t len;
} PACKED hf_sniff_resp_t;
PM3_STATIC_ASSERT(sizeof(hf_sniff_resp_t) == 4, hf_sniff_resp_t);

// For CMD_HF_TEXKOM_SIMULATE
typedef struct {
    uint8_t data[8];
    uint8_t modulation;
    uint32_t timeout;
} PACKED texkom_sim_t;
PM3_STATIC_ASSERT(sizeof(texkom_sim_t) == 13, texkom_sim_t);

// Defines a frame that will be used in ISO14443B polling sequence
// Polling loop annotations are up to 20 bytes long, 24 bytes should cover future and other cases
typedef struct {
    uint8_t frame[24];
    // negative values can be used to carry special info
    int8_t frame_length;
    uint8_t last_byte_bits;
    uint16_t extra_delay;
} PACKED iso14b_polling_frame_t;

// A struct used to send hf14b-configs over USB
typedef struct {
    iso14b_polling_frame_t polling_loop_annotation; // Polling loop annotation
} PACKED hf14b_config_t;

// Tracelog Header struct
typedef struct {
    uint32_t timestamp;
    uint16_t duration;
    uint16_t data_len : 15;
    bool isResponse : 1;
    uint8_t frame[];
    // data_len         bytes of data
    // ceil(data_len/8) bytes of parity
} PACKED tracelog_hdr_t;

#define TRACELOG_HDR_LEN sizeof(tracelog_hdr_t)
#define TRACELOG_PARITY_LEN(x) (((x)->data_len - 1) / 8 + 1)

// T55XX - Extended to support 1 of 4 timing
typedef struct {
    uint16_t start_gap;
    uint16_t write_gap;
    uint16_t write_0;
    uint16_t write_1;
    uint16_t read_gap;
    uint16_t write_2;
    uint16_t write_3;
} t55xx_config_t;

// T55XX - This setup will allow for the 4 downlink modes "m" as well as other items if needed.
// Given the one struct we can then read/write to flash/client in one go.
typedef struct {
    t55xx_config_t m[4]; // mode
} t55xx_configurations_t;

// T55XX - CMD_LF_T55XX_SET_CONFIG payload
// Not PACKED on purpose: `conf` is uint16_t based and must stay 2-byte aligned for
// the ARM7TDMI, which has no unaligned access.  The explicit `rfu` byte keeps the
// size at 58 with no implicit padding, so the layout is identical on both ends.
typedef struct {
    t55xx_configurations_t conf;
    uint8_t persist;          // save the timings to flash memory
    uint8_t rfu;
} t55xx_setconfig_t;

// Capabilities struct to keep track of what functions was compiled in the device firmware
typedef struct {
    uint8_t version;
    uint32_t baudrate;
    uint32_t bigbuf_size;
    bool via_fpc : 1;
    bool via_usb : 1;
    // rdv4
    bool compiled_with_flash : 1;
    bool compiled_with_smartcard : 1;
    bool compiled_with_fpc_usart : 1;
    bool compiled_with_fpc_usart_dev : 1;
    bool compiled_with_fpc_usart_host : 1;
    // lf
    bool compiled_with_lf : 1;
    bool compiled_with_hitag : 1;
    bool compiled_with_em4x50 : 1;
    bool compiled_with_em4x70 : 1;
    bool compiled_with_zx8211 : 1;
    // hf
    bool compiled_with_hfsniff : 1;
    bool compiled_with_hfplot : 1;
    bool compiled_with_iso14443a : 1;
    bool compiled_with_iso14443b : 1;
    bool compiled_with_iso15693 : 1;
    bool compiled_with_felica : 1;
    bool compiled_with_legicrf : 1;
    bool compiled_with_iclass : 1;
    bool compiled_with_seos : 1;
    bool compiled_with_nfcbarcode : 1;
    // misc
    bool compiled_with_lcd : 1;

    // rdv4
    bool hw_available_flash : 1;
    bool hw_available_smartcard : 1;
    bool is_rdv4 : 1;

    // pm5
    bool hw_available_fpga_flash : 1;
    bool hw_available_i2c_eeprom : 1;
    bool is_pm5 : 1;
    bool is_pm5_std_ant : 1;

    // Appended in version 9. Fields must only ever be APPENDED here:
    // the client accepts a shorter struct from older firmware
    // PM5 can use this to inform which size they support oo.
    uint16_t max_cmd_data_size;     // device side PM3_CMD_DATA_SIZE

    // Appended in version 11.
    // How much emulator memory a card image may use, device side
    // CARD_MEMORY_SIZE. The client sizes eload / esave from this instead of
    // carrying its own copy of the constant, so a PM5 reporting a larger
    // emulator memory needs no client change.
    uint16_t em_size;
    bool em_allocated : 1;          // is a card image resident right now

    // Appended in version 12.
    bool compiled_with_bwm : 1;     // PM5 built with PLATFORM_EXTRAS=BWM (battery/wireless module)

    // Appended in version 13.
    bool compiled_with_cep : 1;     // PM5 built with CEP (Flipper Zero, Type-C extended port; on by default, SKIP_CEP=1 to disable)

    // Appended in version 14.
    // Xilinx part the firmware was built for, e.g. "3s100evq100", NUL terminated.
    // Empty on PM5 (Gowin FPGA, loaded externally).
    char fpga_type[12];
} PACKED capabilities_t;
// Bump this whenever a command payload changes shape, so a mismatched client and
// firmware refuse to talk instead of misparsing each other.
//   10: CMD_HF_MIFARE_EML_MEMSET gained a flags byte
//   11: capabilities_t gained em_size / em_allocated
//   12: capabilities_t gained compiled_with_bwm
//   13: capabilities_t gained compiled_with_cep
//   14: capabilities_t gained fpga_type
// PLATFORM_EXTRAS=CEPLOGIC deliberately does NOT get its own bit here: this
// struct is shared by every PM5 build regardless of PLATFORM_EXTRAS, and
// third parties (e.g. the Flipper FAP) pin an exact CAPABILITIES_VERSION -
// bumping it for an opt-in extra breaks every build that doesn't use that
#define CAPABILITIES_VERSION 14
// what a pre-v9 device would have used, it could not tell us
#define CAPABILITIES_LEGACY_CMD_DATA_SIZE 512
extern capabilities_t g_pm3_capabilities;

typedef struct {
    uint16_t stabilize_ms;
    uint16_t measure_us;
//    uint8_t num_pulses;
} PACKED hf_decay_params_t;

typedef struct {
    uint16_t baseline_mv;
    uint16_t num_samples;
    uint16_t sample_interval_us;
    uint16_t measure_window_us;
    uint16_t samples_mv[252];
} PACKED hf_decay_response_t;

// T55xx downlink command flags. The client sends the low byte, the rest is firmware only
#define T55XX_FLAG_PWD          0x0001
#define T55XX_FLAG_PAGE1        0x0002
#define T55XX_FLAG_TESTMODE     0x0004
#define T55XX_FLAG_DLMODE_SHIFT 3           // downlink mode 0-3, bits 3-4
#define T55XX_FLAG_REGREAD      0x0020      // regular read, no block address
#define T55XX_FLAG_READ         0x0040      // a read, so no data packet
#define T55XX_FLAG_RESET        0x0080
#define T55XX_FLAG_BRUTE        0x0100      // no startup delay, leave field on
#define T55XX_FLAG_BLOCK_SHIFT  9           // block 0-7, bits 9-11

// For CMD_LF_T55XX_WRITEBL
typedef struct {
    uint32_t data;
    uint32_t pwd;
    uint8_t blockno;
    uint8_t flags;
} PACKED t55xx_write_block_t;

typedef struct {
    uint8_t data[128];
    uint8_t bitlen;
    uint32_t time;
} PACKED t55xx_test_block_t;

// For CMD_LF_NEDAP_AUTH. Identity acquisition followed by XS authentication.
typedef struct {
    uint8_t key[16];
    uint8_t input[8];
    uint16_t tx_delay; // Carrier cycles after the decoded bit-64/128 boundary.
    uint8_t flags;
    uint8_t ctrl; // Logical control nibble; RF prefix is ctrl << 2.
} PACKED lf_nedap_auth_t;

#define NEDAP_AUTH_CARD_KEYS 0x01
#define NEDAP_AUTH_CHALLENGE 0x02
#define NEDAP_AUTH_FIRST_ID 0x04
#define NEDAP_AUTH_KEYLESS 0x08 // Direct challenge, no DES calculation or verification.
#define NEDAP_AUTH_MAX_CTRL 15
#define NEDAP_AUTH_DEFAULT_DELAY 3780 // Carrier cycles from the selected ID boundary.
#define NEDAP_AUTH_MAX_DELAY 32768 // Maximum delay: four complete 128-bit identities.

#define NEDAP_AUTH_PREPARED 0x01
#define NEDAP_AUTH_TRANSMITTED 0x02
#define NEDAP_AUTH_RECEIVED 0x04

typedef struct {
    uint8_t id[16];
    uint8_t chall[8];
    uint8_t resp[8];
    uint16_t samples;
    uint16_t frame_start;
    uint8_t id_len;
    uint8_t flags;
} PACKED lf_nedap_auth_response_t;

// For CMD_LF_NEDAP_SIMULATE. Identity and XS authentication keys.
typedef struct {
    uint8_t id[16];
    uint8_t id_len;
    uint8_t key[16]; // Km, or Kchall || Kresp with NEDAP_SIM_CARD_KEYS.
    uint8_t flags;
} PACKED lf_nedap_sim_t;

#define NEDAP_SIM_CARD_KEYS 0x01

// For CMD_LF_HID_SIMULATE (FSK)
typedef struct {
    uint32_t hi2;
    uint32_t hi;
    uint32_t lo;
    uint8_t longFMT;
    bool Q5;
    bool EM;
} PACKED lf_hidsim_t;

// CMD_HF_ISO14443A_SNIFF payload byte, and hid_sniff_payload_t param
#define SNIFF_14A_TRIG_CARD     0x01    // start on first card answer
#define SNIFF_14A_TRIG_READER   0x02    // start on first 7-bit reader request
#define SNIFF_14A_TRIG_MASK     (SNIFF_14A_TRIG_CARD | SNIFF_14A_TRIG_READER)
#define SNIFF_14A_HID_JAM       0x04    // only with CMD_HF_HIDCONFIG_SNIFF

// First payload byte of CMD_HF_SAM_SEOS and CMD_HF_SAM_MFC
#define SAM_ISO14A_DISCONNECT       (1 << 0)    // field off when done
#define SAM_ISO14A_SKIP_DETECT      (1 << 1)
#define SAM_ISO14A_EXT_REPLY        (1 << 2)

// First payload byte of CMD_HF_SAM_PICOPASS
#define SAM_PICOPASS_DISCONNECT     (1 << 0)    // field off when done
#define SAM_PICOPASS_SKIP_DETECT    (1 << 1)
#define SAM_PICOPASS_BREAK_NRMAC    (1 << 2)
#define SAM_PICOPASS_PREVENT_EPURSE (1 << 3)    // no e-purse update
#define SAM_PICOPASS_SHALLOW_MOD    (1 << 4)
#define SAM_PICOPASS_INFO           (1 << 5)
#define SAM_PICOPASS_FROM_EMUL      (1 << 6)    // card content from emulator memory
#define SAM_PICOPASS_EXT_REPLY      (1 << 7)

// Extended PACS reply of CMD_HF_SAM_PICOPASS, CMD_HF_SAM_SEOS and
// CMD_HF_SAM_MFC, asked for with the EXT_REPLY flag. Followed by sio_len SIO bytes, then sam_len
// bytes of SAM response. Only sent for a plain PACS request.
#define SAM_EXT_REPLY_MAGIC   0xE5
#define SAM_EXT_SIO_MAX       128
typedef struct {
    uint8_t magic;
    uint8_t uid_len;
    uint8_t uid[10];        // CSN for iCLASS, UID for ISO14443-A
    uint8_t sio_start;      // iCLASS block the SIO was read from, 0 otherwise
    uint8_t sio_len;        // plaintext SIO seen on the air, 0 if none
    uint8_t sam_len;
} PACKED sam_ext_reply_hdr_t;

// For CMD_LF_FSK_SIMULATE (FSK)
typedef struct {
    uint8_t fchigh;
    uint8_t fclow;
    uint8_t separator;
    uint8_t clock;
    uint8_t data[];
} PACKED lf_fsksim_t;

// For CMD_LF_ASK_SIMULATE (ASK)
typedef struct {
    uint8_t encoding;
    uint8_t invert;
    uint8_t separator;
    uint8_t clock;
    uint8_t data[];
} PACKED lf_asksim_t;

// For CMD_LF_PSK_SIMULATE (PSK)
typedef struct {
    uint8_t carrier;
    uint8_t invert;
    uint8_t clock;
    uint8_t data[];
} PACKED lf_psksim_t;

// For CMD_LF_NRZ_SIMULATE (NRZ)
typedef struct {
    uint8_t invert;
    uint8_t separator;
    uint8_t clock;
    uint8_t data[];
} PACKED lf_nrzsim_t;

typedef struct {
    uint8_t type;
    uint16_t len;
    uint8_t data[];
} PACKED lf_hitag_t;
PM3_STATIC_ASSERT(offsetof(lf_hitag_t, data) == 3, lf_hitag_t);

#define LF_COTAG_DIVISOR    90
#define LF_COTAG_TX_DIVISOR 181

// For CMD_LF_COTAG_SIMULATE
#define LF_COTAG_SIM_DATA_LEN 16   // 128 bits, the longest repeating COTAG frame
typedef struct {
    uint16_t thr_floor;     // minimum rise threshold
    uint16_t hb_delay_us;   // optional custom half bit delay [us]
    uint8_t repeats;        // repeat data frame this many times per answer
    bool verbose;
    bool active;            // transmit 66 kHz instead of load modulating at reader carrier / 2
    uint8_t nbits;         // number of data bits
    uint8_t data[LF_COTAG_SIM_DATA_LEN];
} PACKED lf_cotagsim_t;

// For CMD_LF_SNIFF_RAW_ADC and CMD_LF_ACQ_RAW_ADC
#define LF_SAMPLES_BITS 30
#define MAX_LF_SAMPLES ((((uint32_t)1u) << LF_SAMPLES_BITS) - 1)

typedef struct {
    // 64KB SRAM -> 524288 bits(max sample num) < 2^30
uint32_t samples :
    LF_SAMPLES_BITS;
    bool realtime : 1;
    bool verbose : 1;
    bool cotag : 1;
} PACKED lf_sample_payload_t;

// Reply of CMD_MEASURE_ANTENNA_TUNING, voltages in mV
typedef struct {
    uint32_t v_lf134;
    uint32_t v_lf125;
    uint32_t v_lfconf;
    uint32_t v_hf;
    uint32_t peak_v;
    uint32_t peak_f;
    int32_t divisor;
    uint8_t results[256];
} PACKED antenna_tuning_t;
PM3_STATIC_ASSERT(sizeof(antenna_tuning_t) == 284, antenna_tuning_t);

// For CMD_LF_SIMULATE, samples already uploaded with CMD_LF_UPLOAD_SIM_SAMPLES
typedef struct {
    uint16_t len;
    uint16_t gap;
} PACKED lf_simulate_t;
PM3_STATIC_ASSERT(sizeof(lf_simulate_t) == 4, lf_simulate_t);

#define LF_UPLOAD_SIM_CLEAR     0x01    // clear BigBuf first

// For CMD_LF_UPLOAD_SIM_SAMPLES, flag LF_UPLOAD_SIM_*. Sent as header + used data only
typedef struct {
    uint8_t flag;
    uint16_t offset;
    uint8_t data[PM3_CMD_DATA_SIZE - 3];
} PACKED lf_upload_sim_t;
PM3_STATIC_ASSERT(offsetof(lf_upload_sim_t, data) == 3, lf_upload_sim_t);

// For CMD_LF_TI_WRITE, crc 0: computed on the device
typedef struct {
    uint32_t high;
    uint32_t low;
    uint16_t crc;
} PACKED lf_ti_write_t;
PM3_STATIC_ASSERT(sizeof(lf_ti_write_t) == 10, lf_ti_write_t);

// For CMD_LF_T55XX_READBL
typedef struct {
    uint32_t password;
    uint8_t blockno;
    uint8_t page;
    bool pwdmode;
    uint8_t downlink_mode;
} PACKED t55xx_readbl_t;
PM3_STATIC_ASSERT(sizeof(t55xx_readbl_t) == 8, t55xx_readbl_t);

// For CMD_LF_T55XX_WAKEUP
typedef struct {
    uint32_t password;
    uint8_t flags;
} PACKED t55xx_wakeup_t;
PM3_STATIC_ASSERT(sizeof(t55xx_wakeup_t) == 5, t55xx_wakeup_t);

// For CMD_LF_EM4X_LOGIN
typedef struct {
    uint32_t password;
} PACKED em4x05_login_t;
PM3_STATIC_ASSERT(sizeof(em4x05_login_t) == 4, em4x05_login_t);

// For CMD_LF_EM4X_BF
typedef struct {
    uint32_t start_pwd;
    uint32_t n;
} PACKED em4x05_bf_t;
PM3_STATIC_ASSERT(sizeof(em4x05_bf_t) == 8, em4x05_bf_t);

// For CMD_LF_EM4X_READWORD
typedef struct {
    uint32_t password;
    uint8_t address;
    uint8_t usepwd;
} PACKED em4x05_read_t;
PM3_STATIC_ASSERT(sizeof(em4x05_read_t) == 6, em4x05_read_t);

// For CMD_LF_EM4X_WRITEWORD
typedef struct {
    uint32_t password;
    uint32_t data;
    uint8_t address;
    uint8_t usepwd;
} PACKED em4x05_write_t;
PM3_STATIC_ASSERT(sizeof(em4x05_write_t) == 10, em4x05_write_t);

// For CMD_LF_EM4X_PROTECTWORD
typedef struct {
    uint32_t password;
    uint32_t data;
    uint8_t usepwd;
} PACKED em4x05_protect_t;
PM3_STATIC_ASSERT(sizeof(em4x05_protect_t) == 9, em4x05_protect_t);

// For CMD_SMART_SETCLOCK
typedef struct {
    uint32_t new_clk;
} PACKED smart_card_setclock_t;
PM3_STATIC_ASSERT(sizeof(smart_card_setclock_t) == 4, smart_card_setclock_t);

// For CMD_SMART_UPLOAD, crc is CRC_14443_A over data[0..bytes_in_packet)
typedef struct {
    uint32_t idx;
    uint32_t bytes_in_packet;
    uint16_t crc;
    uint8_t data[400];
} PACKED smart_card_upload_t;
PM3_STATIC_ASSERT(sizeof(smart_card_upload_t) == 410, smart_card_upload_t);

// For CMD_SMART_UPGRADE, firmware already uploaded with CMD_SMART_UPLOAD
typedef struct {
    uint16_t fw_size;
    uint16_t crc;
} PACKED smart_card_upgrade_t;
PM3_STATIC_ASSERT(sizeof(smart_card_upgrade_t) == 4, smart_card_upgrade_t);

// For CMD_SMART_CCID: re-enumerate as a USB CCID reader until the button is
// pressed. Strings are ASCII, NUL terminated, at most 31 characters.
#define SC_CCID_NAME_MAX    32
#define SC_CCID_FLAG_SAM    (1 << 0)    // SAM T=1 profile, warm-up and Grace fixups

typedef struct {
    uint16_t vid;
    uint16_t pid;
    uint8_t flags;
    char manufacturer[SC_CCID_NAME_MAX];
    char product[SC_CCID_NAME_MAX];
} PACKED smart_card_ccid_t;
PM3_STATIC_ASSERT(sizeof(smart_card_ccid_t) == 69, smart_card_ccid_t);

// For CMD_USART_RX
typedef struct {
    uint32_t waittime;
} PACKED usart_rx_t;
PM3_STATIC_ASSERT(sizeof(usart_rx_t) == 4, usart_rx_t);

// For CMD_USART_TXRX. Sent as header + used data only
typedef struct {
    uint32_t waittime;
    uint8_t data[PM3_CMD_DATA_SIZE - 4];
} PACKED usart_txrx_t;
PM3_STATIC_ASSERT(offsetof(usart_txrx_t, data) == 4, usart_txrx_t);

// For CMD_USART_CONFIG
typedef struct {
    uint32_t baudrate;
    uint8_t parity;
} PACKED usart_config_t;
PM3_STATIC_ASSERT(sizeof(usart_config_t) == 5, usart_config_t);

// For CMD_SPIFFS_REMOVE, fn is not required to be NUL terminated
typedef struct {
    uint8_t len;
    uint8_t fn[32];
} PACKED spiffs_remove_t;
PM3_STATIC_ASSERT(sizeof(spiffs_remove_t) == 33, spiffs_remove_t);

// For CMD_SPIFFS_RENAME and CMD_SPIFFS_COPY, names are not required to be NUL terminated
typedef struct {
    uint8_t slen;
    uint8_t src[32];
    uint8_t dlen;
    uint8_t dest[32];
} PACKED spiffs_src_dest_t;
PM3_STATIC_ASSERT(sizeof(spiffs_src_dest_t) == 66, spiffs_src_dest_t);

// For CMD_STANDALONE, mlen 0: use arg
typedef struct {
    uint8_t arg;
    uint8_t mlen;
    uint8_t mode[10];
} PACKED standalone_t;
PM3_STATIC_ASSERT(sizeof(standalone_t) == 12, standalone_t);

// For CMD_FPGA_BITSTREAM_CONFIG_START
typedef struct {
    uint8_t sram_mode;
    uint32_t file_length;
} PACKED fpga_config_start_t;
PM3_STATIC_ASSERT(sizeof(fpga_config_start_t) == 5, fpga_config_start_t);

// For CMD_ANT_CONTROL_READ (PM5)
typedef struct {
    uint8_t reg_type; // 0 is io reg, 1 is map reg.
} PACKED ant_control_read_t;
PM3_STATIC_ASSERT(sizeof(ant_control_read_t) == 1, ant_control_read_t);

// For CMD_ANT_CONTROL_WRITE (PM5)
typedef struct {
    uint8_t data;
    uint8_t reg_type; // 0 is io reg, 1 is map reg.
} PACKED ant_control_write_t;
PM3_STATIC_ASSERT(sizeof(ant_control_write_t) == 2, ant_control_write_t);

// For CMD_PM5_FPGA_SET_PWR_PWM_LOW_COUNT
typedef struct {
    uint8_t is_lf;
    uint16_t count;
} PACKED pm5_pwr_pwm_t;
PM3_STATIC_ASSERT(sizeof(pm5_pwr_pwm_t) == 3, pm5_pwr_pwm_t);

// For CMD_PM5_QC_TEST_IO
typedef struct {
    uint32_t pwd; // QC password, verified by the device
    uint16_t index; // index of the IO to test
    uint8_t status; // 0 = low, 1 = high, 2 = float or RESET TO DEFAULT
} PACKED pm5_qc_test_io_t;
PM3_STATIC_ASSERT(sizeof(pm5_qc_test_io_t) == 7, pm5_qc_test_io_t);

// For CMD_PM5_RGB_SET
typedef struct {
    uint8_t r;
    uint8_t g;
    uint8_t b;
} PACKED pm5_rgb_t;
PM3_STATIC_ASSERT(sizeof(pm5_rgb_t) == 3, pm5_rgb_t);

typedef struct {
    uint8_t blockno;
    uint8_t keytype;
    uint8_t key[6];
} PACKED mf_readblock_t;

typedef enum {
    MF_WAKE_NONE,
    MF_WAKE_WUPA,    // 52(7) + anticoll
    MF_WAKE_REQA,    // 26(7) + anticoll
    MF_WAKE_GEN1A,   // 40(7)/43
    MF_WAKE_GEN1B,   // 40(7)
    MF_WAKE_GDM_ALT, // 20(7)/23
} PACKED MifareWakeupType;

typedef struct {
    MifareWakeupType wakeup;
    uint8_t auth_cmd;
    uint8_t key[6];
    uint8_t read_cmd;
    uint8_t block_no;
} PACKED mf_readblock_ex_t;

typedef struct {
    MifareWakeupType wakeup;
    uint8_t auth_cmd;
    uint8_t key[6];
    uint8_t write_cmd;
    uint8_t block_no;
    uint8_t block_data[16];
} PACKED mf_writeblock_ex_t;

typedef struct {
    uint8_t sectorcnt;
    uint8_t keytype;
    uint8_t key[6];
} PACKED mfc_eload_t;

// CMD_HF_MIFARE_EML_LOAD reply, one bit per block, block n is byte n / 8 bit n % 8
typedef struct {
    uint8_t loaded[32];     // read into emulator memory
    uint8_t denied[32];     // access bits let no usable key read it
} PACKED mfc_eload_resp_t;

// CMD_HF_MIFARE_DUMP payload, key A / key B of sector n at n * 6
typedef struct {
    uint8_t sectorcnt;
    uint8_t retries;        // tries per block, key B from half of them on
    uint8_t keya[40 * 6];
    uint8_t keyb[40 * 6];
} PACKED mf_dump_t;

// CMD_HF_MIFARE_DUMP reply, blocks * 16 bytes card data at BigBuf offset startidx
typedef struct {
    uint32_t startidx;
    uint16_t blocks;
    uint8_t sector_status[40];  // MFDUMP_SECTOR_*
    uint8_t block_status[256];  // MFDUMP_BLOCK_*, 0 = read failed
} PACKED mf_dump_resp_t;

#define MFDUMP_BLOCK_OK             0x01
#define MFDUMP_BLOCK_KEYB           0x02    // read with key B
#define MFDUMP_BLOCK_DENIED         0x04    // access bits let no key read it, not tried
#define MFDUMP_SECTOR_ACL_FAILED    0x01    // trailer unreadable, default access bits used
#define MFDUMP_SECTOR_KEYA_FAILED   0x02    // key A failed half the tries of a block, zeroed

// CMD_HF_EPA_REPLAY payload.
// apdu_num 0 runs the replay, otherwise it is a 1-based APDU index being uploaded.
// Replaces oldargs: arg0 = apdu number, arg1 = offset, arg2 = length
typedef struct {
    uint8_t apdu_num;
    uint16_t offset;
    uint16_t len;
    uint8_t data[];
} PACKED epa_replay_t;

// Reply for CMD_HF_EPA_REPLAY, CMD_HF_EPA_PACE_SIMULATE and
// CMD_HF_EPA_COLLECT_NONCE. `step` is 0 on success, otherwise the step that
// failed; it used to travel in arg0 of an anonymous CMD_ACK.
// For COLLECT_NONCE, `len` is the nonce length and the nonce follows.
// Not PACKED on purpose: timings[] is uint32_t and must stay 4 byte aligned for
// the ARM7TDMI. 1+1+2 already fills 4 bytes, so there is no implicit padding and
// the layout is identical on both ends. See mf_value_t / t55xx_setconfig_t for
// the same reasoning.
typedef struct {
    uint8_t step;
    uint8_t len;
    int16_t func_return;
    uint32_t timings[];
} epa_result_t;

// Bulk download protocol, used by CMD_DOWNLOAD_BIGBUF, CMD_DOWNLOAD_EML_BIGBUF,
// CMD_SPIFFS_DOWNLOAD and CMD_FLASHMEM_DOWNLOAD.
//
// Request:  download_req_t on the CMD_DOWNLOAD_* opcode
// Chunks:   download_chunk_t on the matching CMD_DOWNLOADED_* opcode, one per
//           frame; the payload length gives the chunk size, so no length field
// Done:     download_done_t answered on the original CMD_DOWNLOAD_* opcode,
//           which is what tells the client the transfer finished
//
// CMD_READ_MEM_DOWNLOAD deliberately keeps the old format: the bootrom serves it
// and only speaks OLD frames. dl_it() handles both.
typedef struct {
    uint32_t start_index;
    uint32_t bytes;
    uint8_t data[];         // SPIFFS: the filename
} PACKED download_req_t;

typedef struct {
    uint32_t offset;
    uint8_t data[];
} PACKED download_chunk_t;

typedef struct {
    uint32_t bytes_sent;
    uint32_t extra;         // BigBuf trace length, otherwise 0
} PACKED download_done_t;

// payload bytes carried by one chunk frame
#define DOWNLOAD_CHUNK_MAX (PM3_CMD_DATA_SIZE - sizeof(download_chunk_t))

// CMD_LF_PCF7931_WRITE payload.
// Replaces a uint32_t buf[10] that the device read as BYTES: the client wrote
// OffsetWidth/OffsetPosition/InitDelay at byte offsets 28/32/36 while the device
// read bytes 7/8/9, so those three were uninitialised stack on arrival.
typedef struct {
    uint8_t pwd[7];
    uint8_t offset_width;       // biased by +128
    uint8_t offset_position;    // biased by +128
    uint16_t init_delay;
    uint8_t address;
    uint8_t byte;
    uint8_t data;
} PACKED pcf7931_write_t;

#define PCF7931_READ_MAX_BLOCKS 12

// CMD_LF_PCF7931_READ reply payload
typedef struct {
    uint8_t count;
    uint8_t pos[PCF7931_READ_MAX_BLOCKS];   // index in the sequence sent after tag reset, 0 = RFB (or block 1 if RB1)
    uint8_t blocks[PCF7931_READ_MAX_BLOCKS][16];
} PACKED pcf7931_read_t;

// hitag_sim_t flags, only used by CMD_LF_HITAG_SIMULATE
#define HITAG_SIM_INVERT        0x01    // invert load modulation polarity
#define HITAG_SIM_NOALT         0x02    // answer every START_AUTH, not every second
#define HITAG_SIM_DIAG_HOLD     0x04    // hold coil load on
#define HITAG_SIM_DIAG_ENVELOPE 0x08    // sample the envelope while deaf
#define HITAG_SIM_DIAG_WEAK     0x10    // modulate on the 10k leg alone
#define HITAG_SIM_DIAG_SLOPE    0x20    // now default, no effect
#define HITAG_SIM_DIAG_LISTEN   0x40    // never answer
#define HITAG_SIM_DIAG_SENSITIVE 0x80   // small tracked span in the edge detector

// CMD_LF_HITAGS_SIMULATE / CMD_LF_HITAGU_SIMULATE payload
typedef struct {
    uint8_t tag_mem_supplied;
    uint8_t flags;              // HITAG_SIM_*
    uint16_t threshold;
    uint16_t twait;             // tag response delay in T0, 0 = firmware default
    uint8_t sof;                // SOF bits in the tag answer, 0 = firmware default (5)
    uint8_t duty;               // carrier periods loaded per half bit, 0 = firmware default (16)
    uint8_t data[];
} PACKED hitag_sim_t;
PM3_STATIC_ASSERT(offsetof(hitag_sim_t, data) == 8, hitag_sim_t);

// CMD_HF_MFU_OTP_TEAROFF payload
typedef struct {
    uint8_t blockno;
    uint8_t rfu;
    uint16_t tearoff_time;
    uint8_t data[];
} PACKED mfu_otp_tearoff_t;

// CMD_FLASHMEM_WIPE payload
typedef struct {
    uint8_t page;
    uint8_t initialwipe;
} PACKED flashmem_wipe_t;

// CMD_LCD payload
typedef struct {
    uint32_t cmd;
} PACKED lcd_cmd_t;

// CMD_HF_MIFARE_READSC payload
typedef struct {
    uint8_t sectorno;
    uint8_t keytype;
    uint8_t key[6];
} PACKED mf_readsector_t;

// mf_acquire_nonces_t flags, CMD_HF_MIFARE_ACQ_ENCRYPTED_NONCES
#define MF_ACQ_INIT                 0x0001
#define MF_ACQ_SLOW                 0x0002
#define MF_ACQ_FIELD_OFF            0x0004
#define MF_ACQ_PAIRS_SHIFT          8       // bits 8-15 most nonce pairs (0 = full reply, else NAK stops)

// mf_acquire_nonces_t flags, CMD_HF_MIFARE_ACQ_STATIC_ENCRYPTED_NONCES. Not both
#define MF_ACQ_STATIC_WITH_DATA     0x0001
#define MF_ACQ_STATIC_NO_BACKDOOR   0x0002

// Request for the two nonce acquisition commands:
//   CMD_HF_MIFARE_ACQ_ENCRYPTED_NONCES, ACQ_STATIC_ENCRYPTED_NONCES
// Replaces oldargs that bit-packed block/keytype pairs into 16 bit halves.
// The static variant reads blockno/keytype as its first block/key type and
// ignores the trg_ fields.
typedef struct {
    uint8_t blockno;
    uint8_t keytype;
    uint8_t trg_blockno;
    uint8_t trg_keytype;
    uint32_t flags;             // MF_ACQ_* or MF_ACQ_STATIC_*, depending on the command
    uint8_t key[6];
} PACKED mf_acquire_nonces_t;

// Reply for the same three commands. isOK travels in the NG status field.
typedef struct {
    uint32_t cuid;
    uint16_t num_nonces;
    uint8_t nonces[];
} PACKED mf_nonces_resp_t;

// most 4 byte nonces that fit alongside the reply header in one frame
#define MFC_MAX_NONCES ((PM3_CMD_DATA_SIZE - sizeof(mf_nonces_resp_t)) / 4)

// ACQ_ENCRYPTED_NONCES does not store bare nonces. It stores pairs: two 4 byte
// encrypted nonces followed by one byte holding both their encrypted parity
// nibbles, high nibble first. num_nonces in the reply counts nonces, so the
// payload is always (num_nonces / 2) * MFC_NONCE_PAIR_SIZE bytes and
// num_nonces is always even.
#define MFC_NONCE_PAIR_SIZE 9
#define MFC_MAX_NONCE_PAIRS ((PM3_CMD_DATA_SIZE - sizeof(mf_nonces_resp_t)) / MFC_NONCE_PAIR_SIZE)

// mf_chkkeys_fast_t singlesector_params, low byte = block number
#define MFC_CHKKEYS_FAST_KEYTYPE_SHIFT  8
#define MFC_CHKKEYS_FAST_SINGLE_SECTOR  (1 << 15)   // params are valid, check this one only

// CMD_HF_MIFARE_CHKKEYS_FAST payload.
// Replaces three bit-packed oldargs:
//   arg0 = sectorcnt | firstchunk<<8 | lastchunk<<12 | singlesector_params<<16
//   arg1 = strategy | use_flashmemory<<8
//   arg2 = key count
// The key count is carried explicitly rather than derived, so a short frame is
// caught instead of silently checking fewer keys.
typedef struct {
    uint8_t sectorcnt;
    uint8_t first_chunk;
    uint8_t last_chunk;
    uint8_t strategy;
    uint8_t use_flashmemory;
    uint8_t key_count;
    uint16_t singlesector_params;
    uint8_t skip_sectors[5];    // bit per sector, not checked, counted as found, reported as not found. Later chunks: left out of this chunk only
    uint8_t keys[];             // key_count * MIFARE_KEY_SIZE
} PACKED mf_chkkeys_fast_t;

// last reply byte, after the 490 byte key table or alone in a partial reply:
// sector strategy 1 tried the chunk on, or one of these
#define MFC_CHKKEYS_FAST_S1_ALL     0xFF    // every open sector
#define MFC_CHKKEYS_FAST_S1_UNKNOWN 0xFE    // stopped early, or not strategy 1

// most keys that fit alongside the header in one frame
#define MFC_CHKKEYS_FAST_MAX_KEYS ((PM3_CMD_DATA_SIZE - sizeof(mf_chkkeys_fast_t)) / 6)

// CMD_HF_MIFARE_VALUE payload.
// Replaces a 34 byte blob addressed by hardcoded offsets:
//   arg0/1/2 = blockno / keytype / transfer keytype
//   [0..5] key, [9] action, [10] transfer block, [11..26] block data,
//   [27..32] transfer key, [33] nested auth flag
typedef struct {
    uint8_t blockno;
    uint8_t keytype;
    uint8_t transfer_keytype;
    uint8_t action;             // 0 increment, 1 decrement, 2 restore, 3 set (write block)
    uint8_t transfer_blockno;
    uint8_t need_auth;          // nested auth needed when transferring across sectors
    uint8_t key[6];
    uint8_t transfer_key[6];
    uint8_t blockdata[16];
} PACKED mf_value_t;

// CMD_HF_MIFARE_CSETBL / CMD_HF_MIFARE_CGETBL payload.
// data[] carries the block to write for CSETBL, and is empty for CGETBL.
typedef struct {
    uint8_t params;    // MAGIC_* work flags
    uint8_t blockno;
    uint8_t data[];
} PACKED mf_chinese_blk_t;

// CMD_HF_MIFARE_CIDENT payload.
// key/keytype are only read when is_mfc is set, but the device reads the whole
// struct, so senders must always transmit all of it
typedef struct {
    uint8_t is_mfc;
    uint8_t keytype;
    uint8_t key[6];
} PACKED mf_chinese_ident_t;

// CMD_HF_MIFARE_GEN3UID payload
typedef struct {
    uint8_t uidlen;
    uint8_t uid[];
} PACKED mf_gen3uid_t;

// CMD_HF_MIFARE_GEN3BLK payload
typedef struct {
    uint8_t blocklen;
    uint8_t block[];
} PACKED mf_gen3blk_t;

// For CMD_HF_MIFARE_READER (darkside)
typedef struct {
    uint8_t first_run;
    uint8_t blockno;
    uint8_t key_type;
} PACKED mf_darkside_t;

// Reply of CMD_HF_MIFARE_READER
typedef struct {
    int32_t isOK;
    uint8_t cuid[4];
    uint8_t nt[4];
    uint8_t par_list[8];
    uint8_t ks_list[8];
    uint8_t nr[4];
    uint8_t ar[4];
} PACKED mf_darkside_resp_t;

// For CMD_HF_MIFARE_NESTED
typedef struct {
    uint8_t block;
    uint8_t keytype;
    uint8_t target_block;
    uint8_t target_keytype;
    bool calibrate;
    uint8_t key[6];
} PACKED mf_nested_t;

// Reply of CMD_HF_MIFARE_NESTED
typedef struct {
    int16_t isOK;
    uint8_t block;
    uint8_t keytype;
    uint8_t cuid[4];
    uint8_t nt_a[4];
    uint8_t ks_a[4];
    uint8_t nt_b[4];
    uint8_t ks_b[4];
} PACKED mf_nested_resp_t;

// For CMD_HF_MIFARE_STATIC_NESTED
typedef struct {
    uint8_t block;
    uint8_t keytype;
    uint8_t target_block;
    uint8_t target_keytype;
    uint8_t force_detect_dist;
    uint8_t key[6];
} PACKED mf_static_nested_t;

// Reply of CMD_HF_MIFARE_STATIC_NESTED
typedef struct {
    uint8_t block;
    uint8_t keytype;
    uint8_t cuid[4];
    uint8_t nt_a[4];
    uint8_t ks_a[4];
    uint8_t nt_b[4];
    uint8_t ks_b[4];
} PACKED mf_static_nested_resp_t;

// Reply of CMD_HF_MIFARE_CHKKEYS
typedef struct {
    uint8_t key[6];
    bool found;
} PACKED mf_chkkeys_resp_t;

// For CMD_HF_MIFARE_CHKKEYS_FILE
typedef struct {
    uint8_t filename[32];
} PACKED mf_chkkeys_file_t;

// For CMD_HF_MIFARE_SIMULATE
typedef struct {
    uint16_t flags;
    uint8_t exitAfter;
    uint8_t uid[10];
    uint16_t atqa;
    uint8_t sak;
} PACKED mf_sim_t;

// For CMD_HF_MIFARE_EML_MEMSET, blockcnt * blockwidth bytes follow
typedef struct {
    uint16_t blockno;
    uint8_t blockcnt;
    uint8_t blockwidth;
    uint8_t flags;
    uint8_t data[];
} PACKED mf_eml_memset_t;

// For CMD_HF_MIFARE_EML_MEMGET
typedef struct {
    uint16_t blockno;
    uint8_t blockcnt;
    uint8_t blockwidth;
} PACKED mf_eml_memget_t;

// For CMD_HF_MIFARE_G4_RDBL
typedef struct {
    uint8_t blockno;
    uint8_t pwd[4];
    uint8_t workFlags;
} PACKED mf_g4_rdbl_t;

// For CMD_HF_MIFARE_G4_WRBL
typedef struct {
    uint8_t blockno;
    uint8_t pwd[4];
    uint8_t data[16]; // data to be written
    uint8_t workFlags;
} PACKED mf_g4_wrbl_t;

// For CMD_HF_MIFARE_G4_GDM_WRBL
typedef struct {
    uint8_t blockno;
    uint8_t key[6];
    uint8_t data[16]; // data to be written
} PACKED mf_gdm_wrbl_t;

// For CMD_HF_MIFARE_PERSONALIZE_UID
typedef struct {
    uint8_t keytype;
    uint8_t pers_option;
    uint8_t key[6];
} PACKED mf_personalize_uid_t;

// For CMD_HF_MIFARE_SETMOD, mod 0: normal, 1: strong load modulation
typedef struct {
    uint8_t mod;
    uint8_t key[6];
} PACKED mf_setmod_t;

// mf_static_enc_nonce_t resets
#define MF_STATIC_ENC_RESET         0x01
#define MF_STATIC_ENC_HARDRESET     0x02

// For CMD_HF_MIFARE_STATIC_ENCRYPTED_NONCE
typedef struct {
    uint8_t block_no;
    uint8_t key_type;
    uint8_t key[6];
    uint8_t block_no_nested;
    uint8_t key_type_nested;
    uint8_t key_nested[6];
    uint8_t nr_nonces;
    uint8_t resets;             // MF_STATIC_ENC_*
    uint8_t addread;
    uint8_t addauth;
    uint8_t incblk2;
    uint8_t corruptnrar;
    uint8_t corruptnrarparity;
} PACKED mf_static_enc_nonce_t;

// wire sizes, firmware and client must agree
PM3_STATIC_ASSERT(sizeof(mf_readblock_t) == 8, mf_readblock_t);
PM3_STATIC_ASSERT(sizeof(mf_readblock_ex_t) == 10, mf_readblock_ex_t);
PM3_STATIC_ASSERT(sizeof(mf_writeblock_ex_t) == 26, mf_writeblock_ex_t);
PM3_STATIC_ASSERT(sizeof(mfc_eload_t) == 8, mfc_eload_t);
PM3_STATIC_ASSERT(sizeof(mf_darkside_t) == 3, mf_darkside_t);
PM3_STATIC_ASSERT(sizeof(mf_darkside_resp_t) == 36, mf_darkside_resp_t);
PM3_STATIC_ASSERT(sizeof(mf_nested_t) == 11, mf_nested_t);
PM3_STATIC_ASSERT(sizeof(mf_nested_resp_t) == 24, mf_nested_resp_t);
PM3_STATIC_ASSERT(sizeof(mf_static_nested_t) == 11, mf_static_nested_t);
PM3_STATIC_ASSERT(sizeof(mf_static_nested_resp_t) == 22, mf_static_nested_resp_t);
PM3_STATIC_ASSERT(sizeof(mf_chkkeys_resp_t) == 7, mf_chkkeys_resp_t);
PM3_STATIC_ASSERT(sizeof(mf_chkkeys_file_t) == 32, mf_chkkeys_file_t);
PM3_STATIC_ASSERT(sizeof(mf_sim_t) == 16, mf_sim_t);
PM3_STATIC_ASSERT(sizeof(mf_eml_memset_t) == 5, mf_eml_memset_t);
PM3_STATIC_ASSERT(sizeof(mf_eml_memget_t) == 4, mf_eml_memget_t);
PM3_STATIC_ASSERT(sizeof(mf_g4_rdbl_t) == 6, mf_g4_rdbl_t);
PM3_STATIC_ASSERT(sizeof(mf_g4_wrbl_t) == 22, mf_g4_wrbl_t);
PM3_STATIC_ASSERT(sizeof(mf_gdm_wrbl_t) == 23, mf_gdm_wrbl_t);
PM3_STATIC_ASSERT(sizeof(mf_personalize_uid_t) == 8, mf_personalize_uid_t);
PM3_STATIC_ASSERT(sizeof(mf_setmod_t) == 7, mf_setmod_t);
PM3_STATIC_ASSERT(sizeof(mf_static_enc_nonce_t) == 23, mf_static_enc_nonce_t);

typedef struct {
    uint16_t turn_off_field : 1;
    uint16_t try_auth : 1;
    uint16_t check_answer : 1;
    uint16_t keyno : 2;
    uint16_t use_schann : 1;
    uint16_t use_fastread0 : 1;
    uint16_t get_nonces : 1;
    uint16_t reset_field : 1;
    uint16_t available_pairs : 4;
    uint16_t reserved : 3;
    uint16_t retries;
    uint8_t key[16];
    uint8_t pairs[(8 + 16) * 10]; // up to 10 pairs of ULC ERndB:ERndARndBp, 5 pairs of ULAES
} PACKED mful_3passauth_t;

enum {
    MIFAREU3P_KEY_SIZE = 16,
    // 2 bitfield bytes + a whole byte for nkeys + the reference key
    MIFAREU3P_CHKKEY_HEADER = 3 + MIFAREU3P_KEY_SIZE,
    MIFAREU3P_CHKKEY_MAX_KEYS = 255
};

typedef struct {
    uint8_t key_index : 2;
    uint8_t firstchunk : 1;
    uint8_t lastchunk : 1;
    uint8_t xor_ref_key : 1;
    uint8_t segment : 3;
    uint8_t check_answer : 1;
    uint8_t use_fastread0 : 1;
    // a whole byte: a 6 bit field could not announce the 123 keys that already
    // fit in one frame in segment mode. Callers still clamp to
    // MIFAREU3P_CHKKEY_MAX_KEYS, which binds again above ~1040 byte frames.
    uint8_t nkeys;
    uint8_t ref_key[MIFAREU3P_KEY_SIZE];
    uint8_t data[PM3_CMD_DATA_SIZE - MIFAREU3P_CHKKEY_HEADER];
} PACKED mful_3passchk_t;

typedef struct {
    bool use_schann;
    uint8_t block_no;
    uint8_t num_of_blocks;
    uint8_t keytype;
    uint8_t keylen;
    uint8_t key[16];
} PACKED mful_readblock_t;

typedef struct {
    uint16_t bytelen;
    uint32_t startidx;
} PACKED mful_readblock_resp_t;

typedef struct {
    bool use_schann;
    uint8_t block_no;
    uint8_t keytype;
    uint8_t keylen;
    uint8_t key[16];
    uint8_t data[16];
} PACKED mful_writeblock_t;

typedef struct {
    bool has_auth_key;
    bool use_schann;
    uint8_t auth_key[16];
    uint8_t keytype;
    uint8_t key_index;
    uint8_t key[16];
} PACKED mful_setkey_t;

// keyno of the Ultralight C 3DES key in CMD_HF_MIFAREU3P_*, lower ones are Ultralight AES
#define MIFAREULC_KEY_INDEX 3

// Reply of CMD_HF_MIFAREU3P_AUTH, auths nonces follow when they were asked for
typedef struct {
    uint32_t auths;
    uint32_t ticks;
    uint8_t nonces[PM3_CMD_DATA_SIZE - sizeof(uint32_t) * 2];
} PACKED mful_3passauth_resp_t;

// Reply of CMD_HF_MIFAREU3P_CHKKEY
typedef struct {
    uint32_t auths;
    uint32_t ticks;
    uint8_t key[MIFAREU3P_KEY_SIZE];
} PACKED mful_3passchk_resp_t;

// wire sizes, firmware and client must agree
PM3_STATIC_ASSERT(sizeof(mfu_otp_tearoff_t) == 4, mfu_otp_tearoff_t);
PM3_STATIC_ASSERT(sizeof(mful_3passauth_t) == 260, mful_3passauth_t);
PM3_STATIC_ASSERT(offsetof(mful_3passauth_t, pairs) == 20, mful_3passauth_t_pairs);
PM3_STATIC_ASSERT(offsetof(mful_3passchk_t, data) == MIFAREU3P_CHKKEY_HEADER, mful_3passchk_t);
PM3_STATIC_ASSERT(sizeof(mful_readblock_t) == 21, mful_readblock_t);
PM3_STATIC_ASSERT(sizeof(mful_readblock_resp_t) == 6, mful_readblock_resp_t);
PM3_STATIC_ASSERT(sizeof(mful_writeblock_t) == 36, mful_writeblock_t);
PM3_STATIC_ASSERT(sizeof(mful_setkey_t) == 36, mful_setkey_t);
PM3_STATIC_ASSERT(offsetof(mful_3passauth_resp_t, nonces) == 8, mful_3passauth_resp_t);
PM3_STATIC_ASSERT(sizeof(mful_3passchk_resp_t) == 24, mful_3passchk_resp_t);

typedef struct {
    uint8_t status;
    uint8_t CSN[8];
    uint8_t CONFIG[8];
    uint8_t CC[8];
    uint8_t AIA[8];
} PACKED iclass_reader_t;

typedef struct {
    const char *desc;
    const char *value;
} PACKED ecdsa_publickey_t;

typedef struct {
    uint16_t delay_us;
    int8_t skip;
    bool on;
    bool off;
} PACKED tearoff_params_t;

// CMD_HF_TOPAZ_SIMULATE. The tag memory is in emulator memory, block 0 first
typedef struct {
    uint8_t hr[2];      // header ROM, HR0 HR1
    uint16_t size;      // 120 for a Topaz 96 (static memory), 512 for a Topaz 512 (dynamic memory)
} PACKED topaz_sim_t;

// when writing to SPIFFS
typedef struct {
    bool append : 1;
    uint16_t bytes_in_packet : 15;
    uint8_t fnlen;
    uint8_t fn[32];
    uint8_t data[];
} PACKED flashmem_write_t;

// when CMD_FLASHMEM_WRITE old flashmem commands
typedef struct {
    uint32_t startidx;
    uint16_t len;
    uint8_t data[PM3_CMD_DATA_SIZE - sizeof(uint32_t) - sizeof(uint16_t)];
} PACKED flashmem_old_write_t;

//-----------------------------------------------------------------------------
// ISO 7618  Smart Card
//-----------------------------------------------------------------------------
typedef struct {
    uint8_t atr_len;
    uint8_t atr[50];
} PACKED smart_card_atr_t;

typedef enum SMARTCARD_COMMAND {
    SC_CONNECT = (1 << 0),
    SC_NO_DISCONNECT = (1 << 1),
    SC_RAW = (1 << 2),
    SC_SELECT = (1 << 3),
    SC_RAW_T0 = (1 << 4),
    SC_CLEARLOG = (1 << 5),
    SC_LOG = (1 << 6),
    SC_WAIT = (1 << 7),
    SC_RAW_T1 = (1 << 8),
} smartcard_command_t;

typedef struct {
    // 16 bit since SC_RAW_T1 took the ninth flag.  Note this is a wire struct:
    // client and ARM image have to be built and flashed together.
    uint16_t flags;
    uint32_t wait_delay;
    uint16_t len;
    uint8_t data[];
} PACKED smart_card_raw_t;

// A PPS has to name a protocol - PPS0 has no "leave it alone" encoding - so
// when the caller only wants a rate, ask for the one the card already runs and
// the exchange changes nothing but Fi/Di.
#define SC_PPS_PROTO_CARD_DEFAULT  0xFF

typedef struct {
    uint8_t protocol;   // T to select, 0 or 1, or SC_PPS_PROTO_CARD_DEFAULT
    uint8_t ta1;        // FI << 4 | DI, only read when use_ta1 is set
    uint8_t use_ta1;
} PACKED smart_card_pps_t;

typedef struct {
    uint8_t factory_info_version;
    uint8_t ecdsa_secp256k1_signature[64];
    struct {
        uint64_t unix_timestamp;
        uint8_t chip_unique_id[12];
        uint32_t production_id;
        uint32_t hardware_version;
        uint8_t aes_key[16];
        uint8_t reserved[147];
    } PACKED info;
} PACKED proxmark5_factory_info_v1_t;

// For the bootloader
#define CMD_DEVICE_INFO 0x0000
// #define CMD_SETUP_WRITE                                                   0x0001
#define CMD_FINISH_WRITE 0x0003
#define CMD_HARDWARE_RESET 0x0004
#define CMD_START_FLASH 0x0005
#define CMD_CHIP_INFO 0x0006
#define CMD_BL_VERSION 0x0007
#define CMD_CHIP_TYPE 0x0008
#define CMD_FLASH_CRC 0x0009
#define CMD_NACK 0x00fe
#define CMD_ACK 0x00ff

// For general mucking around
#define CMD_DEBUG_PRINT_STRING 0x0100
#define CMD_DEBUG_PRINT_INTEGERS 0x0101
#define CMD_DEBUG_PRINT_BYTES 0x0102
#define CMD_LCD_RESET 0x0103
#define CMD_LCD 0x0104
#define CMD_BUFF_CLEAR 0x0105
#define CMD_READ_MEM 0x0106 // legacy
#define CMD_READ_MEM_DOWNLOAD 0x010A
#define CMD_READ_MEM_DOWNLOADED 0x010B
#define CMD_MAIN_CHIP_UNIQUEID 0x010C
#define CMD_VERSION 0x0107
#define CMD_STATUS 0x0108
#define CMD_PING 0x0109
#define CMD_DOWNLOAD_EML_BIGBUF 0x0110
#define CMD_DOWNLOADED_EML_BIGBUF 0x0111
#define CMD_CAPABILITIES 0x0112
#define CMD_QUIT_SESSION 0x0113
#define CMD_SET_DBGMODE 0x0114
#define CMD_STANDALONE 0x0115
#define CMD_WTX 0x0116
#define CMD_TIA 0x0117
#define CMD_BREAK_LOOP 0x0118
#define CMD_SET_TEAROFF 0x0119
#define CMD_SET_HF_FIELD_TIMEOUT 0x011A
#define CMD_GET_DBGMODE 0x0120

// RDV40, Flash memory operations
#define CMD_FLASHMEM_WRITE 0x0121
#define CMD_FLASHMEM_WIPE 0x0122
#define CMD_FLASHMEM_DOWNLOAD 0x0123
#define CMD_FLASHMEM_DOWNLOADED 0x0124
// DXL: I found that this command did not seem to have been used before, so it can be used to obtain the unique ID of FLASH MEM.
#define CMD_FLASHMEM_GET_ID 0x0125
#define CMD_FLASHMEM_SET_SPIBAUDRATE 0x0126
#define CMD_FLASHMEM_PAGES64K 0x0127

// RDV40, High level flashmem SPIFFS Manipulation
// ALL function will have a lazy or Safe version
// that will be handled as argument of safety level [0..2] respectiveley normal / lazy / safe
// However as how design is, MOUNT and UNMOUNT only need/have lazy as safest level so a safe level will still execute a lazy version
// see spiffs.c for more about the normal/lazy/safety information)
#define CMD_SPIFFS_MOUNT 0x0130
#define CMD_SPIFFS_UNMOUNT 0x0131
#define CMD_SPIFFS_WRITE 0x0132

#define CMD_FLASHMEM_GET_SIGNATURE 0x0147
#define CMD_FLASHMEM_GET_INFO 0x0148

// We take +0x1000 when having a variant of similar function (todo : make it an argument!)
#define CMD_SPIFFS_APPEND 0x1132

#define CMD_SPIFFS_READ 0x0133
// We use no open/close instruction, as they are handled internally.
#define CMD_SPIFFS_REMOVE 0x0134
#define CMD_SPIFFS_RM CMD_SPIFFS_REMOVE
#define CMD_SPIFFS_RENAME 0x0135
#define CMD_SPIFFS_MV CMD_SPIFFS_RENAME
#define CMD_SPIFFS_COPY 0x0136
#define CMD_SPIFFS_CP CMD_SPIFFS_COPY
#define CMD_SPIFFS_STAT 0x0137
#define CMD_SPIFFS_FSTAT 0x0138
#define CMD_SPIFFS_INFO 0x0139

#define CMD_SPIFFS_WIPE 0x013A
#define CMD_SPIFFS_FORMAT 0x013B

#define CMD_SET_FPGAMODE 0x013F

// This take a +0x2000 as they are high level helper and special functions
// As the others, they may have safety level argument if it makes sense
#define CMD_SPIFFS_PRINT_TREE 0x2130
#define CMD_SPIFFS_GET_TREE 0x2131
#define CMD_SPIFFS_TEST 0x2132
#define CMD_SPIFFS_PRINT_FSINFO 0x2133
#define CMD_SPIFFS_DOWNLOAD 0x2134
#define CMD_SPIFFS_DOWNLOADED 0x2135
#define CMD_SPIFFS_ELOAD 0x2136
#define CMD_SPIFFS_CHECK 0x3000

// RDV40,  Smart card operations
#define CMD_SMART_RAW 0x0140
#define CMD_SMART_UPGRADE 0x0141
#define CMD_SMART_UPLOAD 0x0142
#define CMD_SMART_ATR 0x0143
// 0x0144 was CMD_SMART_SETBAUD, removed - never had a client caller; the SIM
// module rate is driven by SmartCardPPS() and sc_rate_restore() instead
#define CMD_SMART_SETCLOCK 0x0145
#define CMD_SMART_PPS 0x0146
#define CMD_SMART_CCID 0x0149

// RDV40,  FPC USART
#define CMD_USART_RX 0x0160
#define CMD_USART_TX 0x0161
#define CMD_USART_TXRX 0x0162
#define CMD_USART_CONFIG 0x0163

// PM5, Dual frequency antenna control.
#define CMD_ANT_CONTROL_WRITE 0x0170
#define CMD_ANT_CONTROL_READ 0x0171
// PM5, EPPROM of factory info store
#define CMD_EEPROM_FACTORY_INFO_READ 0x0172
#define CMD_EEPROM_FACTORY_INFO_WRITE 0x0173
// PM5, QC test for the hardware
#define CMD_PM5_QC_TEST_IO 0x0176
#define CMD_PM5_QC_TEST_HW 0x0177
// PM5, set the antenna RGB LED colour (payload: r,g,b). Used by `hf/lf tune --rgb`.
#define CMD_PM5_RGB_SET 0x0178
// PM5, provision BWM fuel-gauge (BQ27427) Design Capacity. Used by `pm5 bwm setcap`.
#define CMD_PM5_BWM_SET_CAP 0x0179
// PM5, enable/disable BWM battery charging (AW32001E CEB). Used by `pm5 bwm charge`.
#define CMD_PM5_BWM_CHARGE_EN 0x017A
// PM5, automatic power-off: USB unplug, and idle on battery. Used by `pm5 bwm autooff`.
// req: [action:u8][enabled:u8][idle_s:u32 LE][unplug:u8, optional] (0xFF /
// 0xFFFFFFFF = keep); a 1-byte req is the old enable flag. resp:
// bwm_autooff_status_t. Persisted on the BWM.
#define CMD_PM5_BWM_AUTOOFF 0x017B
// Both actions are non-zero: an old firmware reads byte 0 as the enable flag,
// so a new client can only ever leave it enabled.
#define BWM_AUTOOFF_ACTION_GET  0x01
#define BWM_AUTOOFF_ACTION_SET  0x02
#define BWM_AUTOOFF_KEEP_U8     0xFF
#define BWM_AUTOOFF_KEEP_U32    0xFFFFFFFFUL
#define BWM_AUTOOFF_IDLE_MAX_S  (7UL * 24 * 3600)   // ms tick wraps at 49 days
// Reply of CMD_PM5_BWM_AUTOOFF: the setting plus the live inputs of the idle decision.
typedef struct {
    uint8_t  enabled;
    uint32_t idle_s;         // 0 = idle trigger off
    uint32_t idle_now_s;     // since the last interaction
    uint8_t  link;           // tracked wireless client (LINK_STATE broadcast)
    uint8_t  ble_live;       // module's answer right now: 0 off 1 advertising 2 connected, 0xFF no answer
    uint8_t  usb;            // VUSB now
    uint8_t  usb_seen;       // VUSB seen since boot (arms the unplug trigger)
    uint8_t  persisted;      // 1 = the setting was saved on the module, 0 = module absent or too old
    uint8_t  unplug;         // 1 = power off when USB is pulled (default); 0 = an unplug only restarts the idle clock
} PACKED bwm_autooff_status_t;
#define CMD_PM5_BWM_WIFI    0x017C
#define CMD_PM5_BWM_SET_VCHG 0x017D
#define CMD_PM5_BWM_ESP_OTA  0x017E
#define CMD_PM5_BWM_BLE_NAME 0x017F   // payload: [action:u8][name bytes if SET]
#define BWM_BLE_NAME_ACTION_GET 0x00  // resp: current BLE device name string
#define BWM_BLE_NAME_ACTION_SET 0x01  // req: name bytes follow the action byte; BWM reboots to apply
#define BWM_BLE_NAME_MAX_LEN    15    // usable chars; BLE advert fits at most 17
// PM5, toggle the power-save idle (48 MHz + WFI when idle). Used by `pm5 powersave`.
#define CMD_PM5_POWERSAVE    0x0180  // payload: [state:u8] to set, empty to get; resp: u8 state
// PM5, BWM power-save switch on the ESP (DFS, light sleep, low-duty advertising;
// persisted on the BWM). Used by `pm5 bwm powersave`.
#define CMD_PM5_BWM_POWERSAVE 0x0181  // payload: [action:u8][state:u8 if SET]; resp: u8 applied state
#define BWM_POWERSAVE_ACTION_GET 0x00
#define BWM_POWERSAVE_ACTION_SET 0x01
// PM5, BWM WiFi modem power-save type (persisted on the ESP). Used by `pm5 bwm wifi sleep`.
#define CMD_PM5_BWM_WIFI_PS   0x0182  // payload: [action:u8][mode:u8 if SET]; resp: [mode:u8][wifi_state:u8, 0xFF = WiFi off]
#define BWM_WIFI_PS_ACTION_GET 0x00
#define BWM_WIFI_PS_ACTION_SET 0x01
#define BWM_WIFI_PS_NONE       0      // modem never sleeps
#define BWM_WIFI_PS_MIN        1      // sleeps between DTIM beacons (ESP-IDF default)
#define BWM_WIFI_PS_MAX        2      // sleeps for the listen interval
#define BWM_WIFI_STATE_OFF     0xFF   // wifi_state byte: WiFi stack down (BLE-only)
// PM5, BWM BLE settings (`pm5 bwm ble`). req: [action:u8][args]; resp: bwm_ble_status_t
// on success. Unknown fields (module firmware without the command) read 0xFF.
#define CMD_PM5_BWM_BLE       0x0183
#define BWM_BLE_ACTION_STATUS   0x00
#define BWM_BLE_ACTION_ENABLE   0x01   // [on:u8], persisted on the module
#define BWM_BLE_ACTION_PAIRING  0x02   // [on:u8], persisted; restarts the stack (drops a BLE client)
#define BWM_BLE_ACTION_KEY      0x03   // [6 ASCII digits], persisted
#define BWM_BLE_ACTION_FORGET   0x04   // [idx:u8, 0xFF = all bonded devices]
#define BWM_BLE_ACTION_TXPOWER  0x05   // [type:u8 0 adv 1 conn][level:u8 esp_power_level_t 0..15, -24 dBm + 3/step, 15 = 20 dBm]
#define BWM_BLE_BONDED_MAX      8
typedef struct {
    uint8_t enabled;       // persisted switch
    uint8_t state;         // 0 off, 1 advertising, 2 client connected
    uint8_t bonding;       // 1 = pairing with passkey required, SPP characteristic encrypted
    char    passkey[6];    // ASCII digits, not NUL-terminated
    uint8_t txp_adv;       // esp_power_level_t index
    uint8_t txp_conn;
    uint8_t addr[6];       // as the module reports it (big-endian display order)
    char    name[16];      // NUL-padded
    uint8_t bonded_count;
    uint8_t bonded[BWM_BLE_BONDED_MAX][7];   // addr[6] + type, first bonded_count valid
} PACKED bwm_ble_status_t;
// Compact battery telemetry shared by `hw status`'s underlying data source and
// any client (e.g. the Flipper Zero FAP) wanting raw numbers instead of free-text
// Dbprintf lines. All fields zeroed if bwm_present is false or gauge_ok is false.
typedef struct {
    bool bwm_present;
    bool gauge_ok;
    uint16_t soc_pct;
    uint16_t voltage_mv;
    int16_t  current_ma;      // +charge / -discharge
    uint16_t remaining_mah;
    uint16_t full_charge_mah;
    uint16_t design_cap_mah;
    int16_t  temp_c10;        // tenths of a degree C
    uint8_t  charger_fault;   // 0 = none, else AW32001E REG09 bits masked 0x3F
    uint8_t  charge_status;   // 0=not charging,1=pre-charge,2=charging,3=done
    uint8_t  health_pct;
} PACKED bwm_battery_info_t;
// PM5, read compact BWM battery telemetry (bwm_battery_info_t). Used by `hw status`'s
// underlying data source and by clients (e.g. the Flipper Zero FAP) that want the raw
// numbers instead of hw status's free-text Dbprintf lines.
#define CMD_PM5_BWM_GET_BATTERY 0x0184
// PM5, live hardware-status snapshot (CEP handshake state, battery telemetry,
// firmware version) for the Flipper Zero FAP's status page and any future
// client. Always answers PM3_SUCCESS with every field it can - fields for a
// feature this build doesn't have (no WITH_CEP, no WITH_BWM_STATUS) read as
// zero/false rather than the command failing. A client that also wants to
// distinguish "zero" from "not built" should check CMD_CAPABILITIES'
// compiled_with_cep/compiled_with_bwm first.
// req: none. resp: cep_status_t.
#define CMD_CEP_STATUS 0x0185
typedef struct {
    uint8_t  cep_active;        // cep_is_active(): handshake complete, SPI transport live
    bwm_battery_info_t battery; // bwm_read_battery_info(); all-zero if WITH_BWM_STATUS not built
    char     fw_version[24];    // g_version_information.gitversion, NUL-terminated, may truncate
    // Appended in a future version once cep_is_attached() lands (PR #3687,
    // not yet merged): a cep_attached byte distinguishing "physically
    // present, handshake not yet complete" from "active".
} PACKED cep_status_t;
// PM5 USB host CDC (ICSD): send an arbitrary command line to the attached
// ICS/ICSD device and return its response. req: NUL-terminated command string.
// resp: device response bytes.
#define CMD_PM5_ICSD_RAW 0x0187
// PM5 USB host CDC (ICSD): send "RD\r\n" and return the card frame data.
#define CMD_PM5_ICSD_RD 0x0188
// PM5 USB host CDC (ICSD): force CEP lines into USB host CDC mode.
#define CMD_PM5_ICSD_INIT 0x0189
// PM5 USB host CDC (ICSD): return host CDC debug/telemetry state.
// resp: 7 bytes [initialized, connected, global_state, enum_state, req_state, conn_sts, port_enable].
#define CMD_PM5_ICSD_STATUS 0x018A

// PM5 RTTTL: request = 1..2047 text bytes plus a final NUL, RAM only.
// Reply after blocking playback: one byte rtttl_status_t, PM3_SUCCESS on success,
// PM3_EOPABORTED when the button or CMD_BREAK_LOOP stopped it, or PM3_EINVARG on
// invalid input/playback error. No early success ACK.
#define CMD_PM5_RTTTL 0x0186

// PM5 CEP bus logic logger: timestamps every SPI1 MOSI/MISO byte and USART1
// handshake byte pm5_cep.c already moves, for devs building a CEP peripheral
// board to see what actually went over the wire. Byte/timestamp resolution
// (DWT->CYCCNT, converted to a 1.5 MHz unit - see pm5_cep_logic.c), not
// electrical edge capture.
// req: cep_logic_ctrl_t. resp: cep_logic_status_t.
#define CMD_CEP_LOGIC_CTRL 0x018B
#define CEP_LOGIC_ACTION_START  0x00
#define CEP_LOGIC_ACTION_STOP   0x01
#define CEP_LOGIC_ACTION_CLEAR  0x02
#define CEP_LOGIC_ACTION_STATUS 0x03
typedef struct {
    uint8_t action; // CEP_LOGIC_ACTION_*
    uint8_t skip_idle; // START only: 1 = don't record MOSI 0xFF/0x00 idle-poll filler
} PACKED cep_logic_ctrl_t;
typedef struct {
    uint8_t  running;
    uint8_t  overflowed; // ring wrapped since the last START/CLEAR, oldest entries lost
    uint32_t count;      // total entries recorded since the last START/CLEAR
} PACKED cep_logic_status_t;

#define CEP_LOGIC_CHAN_MOSI 0 // external master -> PM5 (SPI1 RX)
#define CEP_LOGIC_CHAN_MISO 1 // PM5 -> external master (SPI1 TX)
#define CEP_LOGIC_CHAN_UART 2 // USART1 handshake RX byte
#define CEP_LOGIC_RING_SIZE 4096 // entries, must stay a power of two
typedef struct {
    uint32_t t_ticks; // monotonic, 1.5 MHz unit (see pm5_cep_logic.c)
    uint8_t  chan;    // CEP_LOGIC_CHAN_*
    uint8_t  data;
} PACKED cep_logic_entry_t;

// req: cep_logic_fetch_req_t. resp: cep_logic_fetch_resp_t, truncated to
// offsetof(entries) + returned * sizeof(cep_logic_entry_t).
#define CMD_CEP_LOGIC_FETCH 0x018C
typedef struct {
    uint32_t offset; // first entry index wanted (monotonic, not a ring position)
} PACKED cep_logic_fetch_req_t;
#define CEP_LOGIC_FETCH_MAX 500 // entries per reply, fits PM3_CMD_DATA_SIZE on PM5
typedef struct {
    uint32_t count;        // total entries recorded so far
    uint32_t oldest_valid; // smallest entry index still in the ring
    uint16_t returned;     // entries in this reply; 0 if offset not in [oldest_valid, count)
    cep_logic_entry_t entries[CEP_LOGIC_FETCH_MAX];
} PACKED cep_logic_fetch_resp_t;

// PM5, BWM (ESP32) chip, heap, forwarding and runtime stats. req: none. resp: bwm_info_t
// followed by rt_len bytes of the ESP's raw APP_CMD_GET_SYS_RUNTIME_STATS reply (see BWM DEV.md).
#define CMD_PM5_BWM_INFO 0x018D
#define BWM_INFO_ESP   0x01     // ESP answered
#define BWM_INFO_CHIP  0x02
#define BWM_INFO_PS    0x04
typedef struct {
    uint8_t  flags;             // BWM_INFO_*
    uint8_t  chip_model;        // esp_chip_model_t, 12 = ESP32-C2
    uint8_t  chip_pkg;
    uint16_t chip_rev;          // MXX, 102 = v1.2
    uint32_t flash_id;          // JEDEC: manufacturer << 16 | type << 8 | capacity
    uint32_t flash_size;
    uint8_t  power_save;
    uint8_t  heap_n;            // heap words filled: 3, 1 on older ESP fw, 0 if no answer
    uint32_t heap[3];           // free, lowest since boot, largest free block
    uint8_t  client_tracked;    // PM5's copy of the ESP LINK_STATE broadcasts
    uint8_t  fwd_tagged;        // forwarding per host
    uint32_t fc_frames;
    uint32_t fc_acks;
    uint32_t fc_errors;
    uint32_t fc_timeouts;
    uint32_t fc_forgotten;
    uint32_t fc_bytes_max;
    uint8_t  fc_in_flight_frames;
    uint32_t fc_in_flight_bytes;
    uint16_t rt_len;            // 0 if the ESP fw lacks runtime stats
} PACKED bwm_info_t;

#define BWM_OTA_ACTION_BEGIN 0x00
#define BWM_OTA_ACTION_WRITE 0x01
#define BWM_OTA_ACTION_END   0x02
#define BWM_OTA_ACTION_ABORT 0x03
#define BWM_OTA_ACTION_VERSION 0x04
#define BWM_OTA_ACTION_REBOOT  0x05
// Max firmware bytes per WRITE action. Fits the 2048 B BLE/WiFi frame cap.
#define BWM_OTA_CHUNK_MAX     2048
// PM5 firmware before 2048 B chunks; it answers a bigger WRITE with PM3_EOVFLOW
#define BWM_OTA_CHUNK_MAX_OLD 240
// CMD_PM5_BWM_WIFI payload: [action:u8][port:u16 LE][ssid\0][pwd\0][hostname\0]
#define BWM_WIFI_ACTION_START  0x00   // join AP + start TCP server
#define BWM_WIFI_ACTION_STOP   0x01   // tear down, back to BLE-only
#define BWM_WIFI_ACTION_STATUS 0x02   // query current connection state + IP; resp [state][ip:u32 LE][udp:u8]
#define BWM_WIFI_ACTION_START_UDP 0x03 // join AP + start UDP server
// For low-frequency tags
#define CMD_LF_TI_READ 0x0202
#define CMD_LF_TI_WRITE 0x0203
#define CMD_LF_ACQ_RAW_ADC 0x0205
#define CMD_LF_MOD_THEN_ACQ_RAW_ADC 0x0206
#define CMD_DOWNLOAD_BIGBUF 0x0207
#define CMD_DOWNLOADED_BIGBUF 0x0208
#define CMD_LF_UPLOAD_SIM_SAMPLES 0x0209
#define CMD_LF_SIMULATE 0x020A
#define CMD_LF_HID_WATCH 0x020B
#define CMD_LF_HID_SIMULATE 0x020C
#define CMD_LF_SET_DIVISOR 0x020D
// 0x020E was CMD_LF_SIMULATE_BIDIR, removed - the ARM handler was an empty stub
#define CMD_SET_ADC_MUX 0x020F
#define CMD_LF_HID_CLONE 0x0210
#define CMD_LF_EM410X_CLONE 0x0211
#define CMD_LF_T55XX_READBL 0x0214
#define CMD_LF_T55XX_WRITEBL 0x0215
#define CMD_LF_T55XX_RESET_READ 0x0216
#define CMD_LF_PCF7931_READ 0x0217
#define CMD_LF_PCF7931_WRITE 0x0223
#define CMD_LF_EM4X_LOGIN 0x0229
#define CMD_LF_EM4X_READWORD 0x0218
#define CMD_LF_EM4X_WRITEWORD 0x0219
#define CMD_LF_EM4X_PROTECTWORD 0x021B
#define CMD_LF_EM4X_BF 0x022A
#define CMD_LF_IO_WATCH 0x021A
#define CMD_LF_EM410X_WATCH 0x021C
#define CMD_LF_EM4X50_INFO 0x0240
#define CMD_LF_EM4X50_WRITE 0x0241
#define CMD_LF_EM4X50_WRITEPWD 0x0242
#define CMD_LF_EM4X50_READ 0x0243
#define CMD_LF_EM4X50_BRUTE 0x0245
#define CMD_LF_EM4X50_LOGIN 0x0246
#define CMD_LF_EM4X50_SIM 0x0250
#define CMD_LF_EM4X50_READER 0x0251
#define CMD_LF_EM4X50_ESET 0x0252
#define CMD_LF_EM4X50_CHK 0x0253
#define CMD_LF_EM4X70_INFO 0x0260
#define CMD_LF_EM4X70_WRITE 0x0261
#define CMD_LF_EM4X70_UNLOCK 0x0262
#define CMD_LF_EM4X70_AUTH 0x0263
#define CMD_LF_EM4X70_SETPIN 0x0264
#define CMD_LF_EM4X70_SETKEY 0x0265
#define CMD_LF_EM4X70_BRUTE 0x0266
// Sampling configuration for LF reader/sniffer
#define CMD_LF_SAMPLING_SET_CONFIG 0x021D
#define CMD_LF_FSK_SIMULATE 0x021E
#define CMD_LF_ASK_SIMULATE 0x021F
#define CMD_LF_PSK_SIMULATE 0x0220
#define CMD_LF_NRZ_SIMULATE 0x0232
#define CMD_LF_NEDAP_AUTH 0x0234
#define CMD_LF_NEDAP_SIMULATE 0x0235
#define CMD_LF_AWID_WATCH 0x0221
#define CMD_LF_VIKING_CLONE 0x0222
#define CMD_LF_T55XX_WAKEUP 0x0224
#define CMD_LF_COTAG_READ 0x0225
#define CMD_LF_COTAG_SIMULATE 0x022B
#define CMD_LF_T55XX_SET_CONFIG 0x0226
#define CMD_LF_SAMPLING_PRINT_CONFIG 0x0227
#define CMD_LF_SAMPLING_GET_CONFIG 0x0228

#define CMD_LF_T55XX_CHK_PWDS 0x0230
#define CMD_LF_T55XX_DANGERRAW 0x0231

// ZX8211
#define CMD_LF_ZX_READ 0x0270
// 0x0271 was CMD_LF_ZX_WRITE, removed - the device side was an empty stub

/* CMD_SET_ADC_MUX: ext1 is 0 for lopkd, 1 for loraw, 2 for hipkd, 3 for hiraw */

// For the 13.56 MHz tags
#define CMD_HF_ISO15693_ACQ_RAW_ADC 0x0300
#define CMD_HF_ACQ_RAW_ADC 0x0301
#define CMD_HF_SRI_READ 0x0303
#define CMD_HF_ISO14443B_COMMAND 0x0305
#define CMD_HF_ISO15693_READER 0x0310
#define CMD_HF_ISO15693_SIMULATE 0x0311
#define CMD_HF_ISO15693_SNIFF 0x0312
#define CMD_HF_ISO15693_COMMAND 0x0313
#define CMD_HF_ISO15693_FINDAFI 0x0315
#define CMD_HF_ISO15693_SLIX_ENABLE_PRIVACY 0x0867
#define CMD_HF_ISO15693_SLIX_DISABLE_PRIVACY 0x0317
#define CMD_HF_ISO15693_SLIX_DISABLE_EAS 0x0318
#define CMD_HF_ISO15693_SLIX_ENABLE_EAS 0x0862
#define CMD_HF_ISO15693_SLIX_PASS_PROTECT_AFI 0x0863
#define CMD_HF_ISO15693_SLIX_PASS_PROTECT_EAS 0x0864
#define CMD_HF_ISO15693_SLIX_WRITE_PWD 0x0865
#define CMD_HF_ISO15693_SLIX_PROTECT_PAGE 0x0868
#define CMD_HF_ISO15693_WRITE_AFI 0x0866
#define CMD_HF_TEXKOM_SIMULATE 0x0320
#define CMD_HF_ISO15693_EML_CLEAR 0x0330
#define CMD_HF_ISO15693_EML_SETMEM 0x0331
#define CMD_HF_ISO15693_EML_GETMEM 0x0332

#define CMD_HF_ISO15693_CSETUID 0x0316
#define CMD_HF_ISO15693_CSETUID_V2 0x0333
#define CMD_HF_ISO15693_CSETUID_V3 0x0334
#define CMD_HF_ISO15693_CFINALIZE_V3 0x0335

#define CMD_LF_SNIFF_RAW_ADC 0x0360

// For Hitag 2 transponders
#define CMD_LF_HITAG_SNIFF 0x0370
#define CMD_LF_HITAG_SIMULATE 0x0371
#define CMD_LF_HITAG_READER 0x0372
#define CMD_LF_HITAG2_WRITE 0x0377
#define CMD_LF_HITAG2_CRACK 0x0378
#define CMD_LF_HITAG2_CRACK_2 0x0379

// For Hitag S
#define CMD_LF_HITAGS_TEST_TRACES 0x0367
#define CMD_LF_HITAGS_SIMULATE 0x0368
#define CMD_LF_HITAGS_READ 0x0373
#define CMD_LF_HITAGS_WRITE 0x0375
#define CMD_LF_HITAGS_UID 0x037A

// For Hitag µ
#define CMD_LF_HITAGU_READ 0x037B
#define CMD_LF_HITAGU_WRITE 0x037C
#define CMD_LF_HITAGU_SIMULATE 0x037D
#define CMD_LF_HITAGU_UID 0x037E

// For Hitag PRO
#define CMD_LF_HITAGPRO_XCHG 0x037F

#define CMD_LF_HITAG_ELOAD 0x0376

#define CMD_HF_ISO14443A_ANTIFUZZ 0x0380
#define CMD_HF_ISO14443B_SIMULATE 0x0381
#define CMD_HF_ISO14443B_SNIFF 0x0382

#define CMD_HF_ISO14443A_SNIFF 0x0383
#define CMD_HF_ISO14443A_SIMULATE 0x0384
#define CMD_HF_ISO14443A_SIM_AID 0x1420
#define CMD_HF_HIDCONFIG_SIM     0x1421
#define CMD_HF_HIDCONFIG_SNIFF   0x1422

#define CMD_HF_ISO14443A_READER 0x0385
#define CMD_HF_ISO14443A_EMV_SIMULATE 0x0386
#define CMD_HF_ISO14443A_SIM_APDU 0x038D
// hf 14a sim: a leading part of an APDU answer, CMD_HF_ISO14443A_SIM_APDU carries the last
#define CMD_HF_ISO14443A_SIM_APDU_PART 0x1423
#define CMD_HF_ISO14443A_ENUM 0x038E

#define CMD_HF_LEGIC_SIMULATE 0x0387
#define CMD_HF_LEGIC_READER 0x0388
#define CMD_HF_LEGIC_WRITER 0x0389

#define CMD_HF_EPA_COLLECT_NONCE 0x038A
#define CMD_HF_EPA_REPLAY 0x038B
#define CMD_HF_EPA_PACE_SIMULATE 0x038C

#define CMD_HF_LEGIC_INFO 0x03BC
#define CMD_HF_LEGIC_ESET 0x03BD

// iCLASS / Picopass
#define CMD_HF_ICLASS_READCHECK 0x038F
#define CMD_HF_ICLASS_DUMP 0x0391
#define CMD_HF_ICLASS_SNIFF 0x0392
#define CMD_HF_ICLASS_SIMULATE 0x0393
#define CMD_HF_ICLASS_READER 0x0394
#define CMD_HF_ICLASS_READBL 0x0396
#define CMD_HF_ICLASS_WRITEBL 0x0397
#define CMD_HF_ICLASS_EML_MEMSET 0x0398
#define CMD_HF_ICLASS_CHKKEYS 0x039A
#define CMD_HF_ICLASS_RESTORE 0x039B
#define CMD_HF_ICLASS_CREDIT_EPURSE 0x039C
#define CMD_HF_ICLASS_RECOVER 0x039D
#define CMD_HF_ICLASS_TEARBL 0x039E
#define CMD_HF_ICLASS_RAW 0x039F

// For ISO1092 / FeliCa
#define CMD_HF_FELICA_SIMULATE 0x03A0
#define CMD_HF_FELICA_SNIFF 0x03A1
#define CMD_HF_FELICA_COMMAND 0x03A2
// temp
#define CMD_HF_FELICALITE_DUMP 0x03AA

// For 14a config
#define CMD_HF_ISO14443A_PRINT_CONFIG 0x03B0
#define CMD_HF_ISO14443A_GET_CONFIG 0x03B1
#define CMD_HF_ISO14443A_SET_CONFIG 0x03B2
// all selects use this UID, empty payload clears it
#define CMD_HF_ISO14443A_LOCK_UID 0x03B3

#define CMD_HF_ISO14443A_SET_THRESHOLDS 0x03B8
#define CMD_HF_ISO14443A_GET_THRESHOLDS 0x03B9 // PM5

// For 14b config
#define CMD_HF_ISO14443B_PRINT_CONFIG 0x03D0
#define CMD_HF_ISO14443B_GET_CONFIG 0x03D1
#define CMD_HF_ISO14443B_SET_CONFIG 0x03D2
#define CMD_HF_ISO14443B_ST25TB_TEAROFF 0x03D3
#define CMD_HF_ISO14443B_SIM_APDU 0x03D4
// hf 14b sim: a leading part of an APDU answer, CMD_HF_ISO14443B_SIM_APDU carries the last
#define CMD_HF_ISO14443B_SIM_APDU_PART 0x03D5

// For measurements of the antenna tuning
#define CMD_MEASURE_ANTENNA_TUNING 0x0400
#define CMD_MEASURE_ANTENNA_TUNING_HF 0x0401
#define CMD_MEASURE_ANTENNA_TUNING_LF 0x0402
#define CMD_LISTEN_READER_FIELD 0x0420
#define CMD_HF_DROPFIELD 0x0430
#define CMD_HF_DECAY 0x0440

// For direct FPGA control
#define CMD_FPGA_MAJOR_MODE_OFF 0x0500

// For fpga config bitstream
#define CMD_FPGA_BITSTREAM_CONFIG_START 0x0501
#define CMD_FPGA_BITSTREAM_CONFIG_WRITE 0x0502
#define CMD_FPGA_BITSTREAM_CONFIG_FINISH 0x0503

// For fpga set pwm output for driver voltage adjust
#define CMD_PM5_FPGA_SET_PWR_PWM_LOW_COUNT                                0x0504

// For mifare commands
#define CMD_HF_MIFARE_EML_MEMCLR 0x0601
#define CMD_HF_MIFARE_EML_MEMSET 0x0602
#define CMD_HF_MIFARE_EML_MEMGET 0x0603
#define CMD_HF_MIFARE_EML_LOAD 0x0604

// magic chinese card commands
#define CMD_HF_MIFARE_CSETBL 0x0605
#define CMD_HF_MIFARE_CGETBL 0x0606
#define CMD_HF_MIFARE_CIDENT 0x0607

#define CMD_HF_MIFARE_SIMULATE 0x0610

#define CMD_HF_MIFARE_READER 0x0611
#define CMD_HF_MIFARE_NESTED 0x0612
#define CMD_HF_MIFARE_ACQ_ENCRYPTED_NONCES 0x0613
// 0x0614 was CMD_HF_MIFARE_ACQ_NONCES, removed - no client sent it
#define CMD_HF_MIFARE_STATIC_NESTED 0x0615
#define CMD_HF_MIFARE_STATIC_ENC 0x0616
#define CMD_HF_MIFARE_ACQ_STATIC_ENCRYPTED_NONCES 0x0617

#define CMD_HF_MIFARE_READBL 0x0620
#define CMD_HF_MIFARE_READBL_EX 0x0628
#define CMD_HF_MIFAREU_READBL 0x0720
#define CMD_HF_MIFARE_READSC 0x0621
#define CMD_HF_MIFARE_DUMP 0x062A
#define CMD_HF_MIFAREU_READCARD 0x0721
// 0x0622 was CMD_HF_MIFARE_WRITEBL, superseded by CMD_HF_MIFARE_WRITEBL_EX
#define CMD_HF_MIFARE_WRITEBL_EX 0x0629
#define CMD_HF_MIFARE_VALUE 0x0627
#define CMD_HF_MIFAREU_WRITEBL 0x0722
#define CMD_HF_MIFAREU_WRITEBL_COMPAT 0x0723

#define CMD_HF_MIFARE_CHKKEYS 0x0623
#define CMD_HF_MIFARE_SETMOD 0x0624
#define CMD_HF_MIFARE_CHKKEYS_FAST 0x0625
#define CMD_HF_MIFARE_CHKKEYS_FILE 0x0626

#define CMD_HF_MIFARE_SNIFF 0x0630
#define CMD_HF_MIFARE_MFKEY 0x0631
#define CMD_HF_MIFARE_PERSONALIZE_UID 0x0632

// ultralight-C & AES
#define CMD_HF_MIFAREU3P_AUTH 0x0724
// 0x0725 is free
#define CMD_HF_MIFAREU3P_CHKKEY 0x0726
#define CMD_HF_MIFAREU_SETKEY 0x0727

// mifare desfire
// 0x0728 was CMD_HF_DESFIRE_READBL, removed - the device side was an empty stub
// 0x0729 was CMD_HF_DESFIRE_WRITEBL, removed - the device side was an empty stub
// 0x072a was CMD_HF_DESFIRE_AUTH1, removed - no client sent it since 2020
// 0x072b was CMD_HF_DESFIRE_AUTH2, removed - the device side was an empty stub
// 0x072c was CMD_HF_DESFIRE_READER, removed - the device side was an empty stub
#define CMD_HF_DESFIRE_INFO 0x072d
// 0x072e was CMD_HF_DESFIRE_COMMAND, removed - no client sent it since 2020
#define CMD_HF_DESFIRE_SIMULATE 0x072f

#define CMD_HF_MIFARE_NACK_DETECT 0x0730
#define CMD_HF_MIFARE_STATIC_NONCE 0x0731
#define CMD_HF_MIFARE_STATIC_ENCRYPTED_NONCE 0x0732
#define CMD_HF_DESFIRE_SIM_TEST 0x0733

// MFU OTP TearOff
#define CMD_HF_MFU_OTP_TEAROFF 0x0740
// MFU_Ev1 Counter TearOff
// 0x0741 was CMD_HF_MFU_COUNTER_TEAROFF, removed - `hf mfu countertear` no longer sends it
#define CMD_HF_MFU_ULC_CHKKEYS 0x0742
#define CMD_HF_MFU_ULAES_CHKKEYS 0x0743

#define CMD_HF_SNIFF 0x0800
#define CMD_HF_PLOT 0x0801

// Fpga plot download
#define CMD_FPGAMEM_DOWNLOAD 0x0802
#define CMD_FPGAMEM_DOWNLOADED 0x0803

// For ThinFilm Kovio
#define CMD_HF_THINFILM_READ 0x0810
#define CMD_HF_THINFILM_SIMULATE 0x0811
#define CMD_HF_THINFILM_SNIFF 0x0812

// For Atmel CryptoRF
#define CMD_HF_CRYPTORF_SIM 0x0820

// For Topaz (NFC Forum Type 1 Tag)
#define CMD_HF_TOPAZ_SIMULATE 0x0830

// Gen 3 magic cards
#define CMD_HF_MIFARE_GEN3UID 0x0850
#define CMD_HF_MIFARE_GEN3BLK 0x0851
#define CMD_HF_MIFARE_GEN3FREEZ 0x0852

// Gen 4 GTU magic cards
#define CMD_HF_MIFARE_G4_RDBL 0x0860
#define CMD_HF_MIFARE_G4_WRBL 0x0861

// Gen 4 GDM magic cards
#define CMD_HF_MIFARE_G4_GDM_RDBL 0x0870
#define CMD_HF_MIFARE_G4_GDM_WRBL 0x0871

// HID SAM
#define CMD_HF_SAM_PICOPASS 0x0900
#define CMD_HF_SAM_SEOS 0x0901
#define CMD_HF_SAM_MFC 0x0902

#define CMD_HF_SEOS_SIMULATE 0x0903

// HID SAM secure-channel transport (separate dispatcher from CMD_HF_SAM_PICOPASS).
// Used to drive InitAuth / ContinueAuth / wrap-unwrap traffic where the SAM's
// session state must persist across calls (no I2C reset, no GetVersion ping,
// no iso15 NFC-relay loop) and the routing scFlag byte must be host-supplied.
#define CMD_HF_SAM_SC 0x0904
#define CMD_HF_SAM_SC_NO_TRACE 0x0905 // Same payload and reply command as CMD_HF_SAM_SC.

#define CMD_UNKNOWN 0xFFFF

// ST25TA simulation data in emulator memory:
// magic[4] || len_le[2] || uid_len[1] || uid[7] || READ BINARY response bytes
#define ST25TA_EML_MAGIC_OFFSET 0
#define ST25TA_EML_LEN_OFFSET 4
#define ST25TA_EML_UIDLEN_OFFSET 6
#define ST25TA_EML_UID_OFFSET 7
#define ST25TA_EML_DATA_OFFSET 14
#define ST25TA_EML_NDEF_MAX 256
#define ST25TA_EML_MAGIC "ST25"

// Mifare simulation flags
//  In interactive mode, we are expected to finish the operation with an ACK
#define FLAG_INTERACTIVE 0x0001
#define FLAG_ATQA_IN_DATA 0x0002
#define FLAG_SAK_IN_DATA 0x0004
#define FLAG_ATS_IN_DATA 0x0008

// internal constants, use the function macros instead
#define FLAG_MASK_UID 0x0030
#define FLAG_UID_IN_EMUL 0x0000
#define FLAG_4B_UID_IN_DATA 0x0010
#define FLAG_7B_UID_IN_DATA 0x0020
#define FLAG_10B_UID_IN_DATA 0x0030
// if there is a UID in the data-section to be used:
// note: if UIDLEN is wrong, we default to FLAG_UID_IN_EMUL
#define FLAG_SET_UID_IN_DATA(flags, len)                                                                                                     \
    {                                                                                                                                        \
        flags = (flags & (~FLAG_MASK_UID)) |                                                                                                 \
                (len == 4 ? FLAG_4B_UID_IN_DATA : (len == 7 ? FLAG_7B_UID_IN_DATA : (len == 10 ? FLAG_10B_UID_IN_DATA : FLAG_UID_IN_EMUL))); \
    }
// else we tell to take UID from block 0:
#define FLAG_SET_UID_IN_EMUL(flags)                            \
    {                                                          \
        flags = (flags & (~FLAG_MASK_UID)) | FLAG_UID_IN_EMUL; \
    }
#define IS_FLAG_UID_IN_DATA(flags, len) ( \
    (flags & FLAG_MASK_UID) ==            \
    (len == 4 ? FLAG_4B_UID_IN_DATA : (len == 7 ? FLAG_7B_UID_IN_DATA : (len == 10 ? FLAG_10B_UID_IN_DATA : FLAG_UID_IN_EMUL))))
#define IS_FLAG_UID_IN_EMUL(flags) ((flags & FLAG_MASK_UID) == FLAG_UID_IN_EMUL)

// CMD_HF_MIFARE_EML_MEMSET flags
// a whole-dump upload sets this on its first chunk so the device zeroes what was
// there before writing. A partial update (esetblk) never sets it.
#define MFEMUL_MEMSET_CLEAR 0x01

// "hf 14a antifuzz" - which flavour of anticollision abuse to run
#define ANTIFUZZ_MODE_CASCADE   0x00    // grow the reader's UID past cascade level 3
#define ANTIFUZZ_MODE_COLLISION 0x01    // every answered bit is a collision

// internal constants, use the function macros instead
#define MIFARE_4K_MAX_BYTES 4096
#define MIFARE_2K_MAX_BYTES 2048
#define MIFARE_1K_MAX_BYTES 1024
#define MIFARE_MINI_MAX_BYTES 320

#define FLAG_MASK_MF_SIZE 0x00C0
#define FLAG_MF_MINI 0x0000
#define FLAG_MF_1K 0x0040
#define FLAG_MF_2K 0x0080
#define FLAG_MF_4K 0x00C0

#define FLAG_SET_MF_SIZE(flags, size)                                                                                                                                                                      \
    {                                                                                                                                                                                                      \
        flags = (flags & (~FLAG_MASK_MF_SIZE)) |                                                                                                                                                           \
                (size == MIFARE_MINI_MAX_BYTES ? FLAG_MF_MINI : (size == MIFARE_1K_MAX_BYTES ? FLAG_MF_1K : (size == MIFARE_2K_MAX_BYTES ? FLAG_MF_2K : (size == MIFARE_4K_MAX_BYTES ? FLAG_MF_4K : 0)))); \
    }

// else we tell to take UID from block 0:
#define IS_FLAG_MF_SIZE(flags, size) ( \
    (flags & FLAG_MASK_MF_SIZE) ==     \
    (size == MIFARE_MINI_MAX_BYTES ? FLAG_MF_MINI : (size == MIFARE_1K_MAX_BYTES ? FLAG_MF_1K : (size == MIFARE_2K_MAX_BYTES ? FLAG_MF_2K : (size == MIFARE_4K_MAX_BYTES ? FLAG_MF_4K : 0)))))

#define FLAG_MF_USE_READ_KEYB 0x0100
#define FLAG_CVE21_0430 0x0200
// collect NR_AR responses for bruteforcing later
#define FLAG_NR_AR_ATTACK 0x0400
// support nested authentication attack
#define FLAG_NESTED_AUTH_ATTACK 0x0800
#define FLAG_MF_ALLOW_OOB_AUTH 0x1000
// hf 14a sim: I-blocks go to the client
#define FLAG_SIM_APDU 0x2000
// hf 14a simaid: print the AIDs the reader selects
#define FLAG_ENUMERATE_AID 0x4000

#define MODE_SIM_CSN 0
#define MODE_EXIT_AFTER_MAC 1
#define MODE_FULLSIM 2

// Static Nonce detection
#define NONCE_FAIL 0x01
#define NONCE_NORMAL 0x02
#define NONCE_STATIC 0x03
#define NONCE_STATIC_ENC 0x04
#define NONCE_SUPERSTATIC 0x05

// Dbprintf flags
#define FLAG_RAWPRINT 0x00
#define FLAG_LOG 0x01
#define FLAG_NEWLINE 0x02
#define FLAG_INPLACE 0x04
#define FLAG_ANSI 0x08

// Error codes                          Usages:
// NOTE: Positive values should be reserved for commands in case they need to return multiple statuses and error codes simultaneously.
// Success (no error)
#define PM3_SUCCESS 0

// Undefined error
#define PM3_EUNDEF -1
// Invalid argument(s)                  client:     user input parsing
#define PM3_EINVARG -2
// Operation not supported by device    client/pm3: probably only on pm3 once client becomes universal
#define PM3_EDEVNOTSUPP -3
// Operation timed out                  client:     no response in time from pm3
#define PM3_ETIMEOUT -4
// Operation aborted (by user)          client/pm3: kbd/button pressed
#define PM3_EOPABORTED -5
// Not (yet) implemented                client/pm3: TBD place holder
#define PM3_ENOTIMPL -6
// Error while RF transmission          client/pm3: fail between pm3 & card
#define PM3_ERFTRANS -7
// Input / output error                 pm3:        error in client frame reception
#define PM3_EIO -8
// Buffer overflow                      client/pm3: specified buffer too large for the operation
#define PM3_EOVFLOW -9
// Software error                       client/pm3: e.g. error in parsing some data
#define PM3_ESOFT -10
// Flash error                          client/pm3: error in RDV4 Flash operation
#define PM3_EFLASH -11
// Memory allocation error              client:     error in memory allocation (maybe also for pm3 BigBuff?)
#define PM3_EMALLOC -12
// File error                           client:     error related to file access on host
#define PM3_EFILE -13
// Generic TTY error
#define PM3_ENOTTY -14
// Initialization error                 pm3:        error related to trying to initialize the pm3 / fpga for different operations
#define PM3_EINIT -15
// Expected a different answer error    client/pm3: error when expecting one answer and got another one
#define PM3_EWRONGANSWER -16
// Memory out-of-bounds error           client/pm3: error when a read/write is outside the expected array
#define PM3_EOUTOFBOUND -17
// exchange with card error             client/pm3: error when cant get answer from card or got an incorrect answer
#define PM3_ECARDEXCHANGE -18

// Failed to create APDU,
#define PM3_EAPDU_ENCODEFAIL -19
// APDU responded with a failure code
#define PM3_EAPDU_FAIL -20

// execute pm3 cmd failed               client/pm3: when one of our pm3 cmd tries and fails. opposite from PM3_SUCCESS
#define PM3_EFAILED -21
// partial success                      client/pm3: when trying to dump a tag and fails on some blocks.  Partial dump.
#define PM3_EPARTIAL -22
// tearoff occurred                      client/pm3: when a tearoff hook was called and a tearoff actually happened
#define PM3_ETEAROFF -23

// Got bad CRC                          client/pm3: error in transfer of data,  crc mismatch.
#define PM3_ECRC -24

// STATIC Nonce detect                  pm3:  when collecting nonces for hardnested
#define PM3_ESTATIC_NONCE -25

// No PACS data                         pm3:  when using HID SAM to retried PACS data
#define PM3_ENOPACS -26

// Got wrong length error               pm3: when received wrong length of data
#define PM3_ELENGTH -27

// No key available                     client/pm3: no cryptographic key available.
#define PM3_ENOKEY -28

// Cryptographic error                  client/pm3: cryptographic operation failed
#define PM3_ECRYPTO -29

// File error                           client:     error related to file does not exist in search paths
#define PM3_ENOFILE -30
// No data                              client/pm3: no data available, no host frame available (not really an error)
#define PM3_ENODATA -98
// Quit program                         client:     reserved, order to quit the program
#define PM3_EFATAL -99
// Regular quit
#define PM3_SQUIT -100

// reserved for future protocol change
#define PM3_RESERVED -128

#define PM3_REASON_UNKNOWN -1

// LF
#define LF_FREQ2DIV(f) ((int)(((12000.0 + (f) / 2.0) / (f)) - 1))
#define LF_DIVISOR_125 LF_FREQ2DIV(125)
#define LF_DIVISOR_134 LF_FREQ2DIV(134.2)
#define LF_DIV2FREQ(d) (12000.0 / ((d) + 1))
#define LF_CMDREAD_MAX_EXTRA_SYMBOLS 4

// For CMD_LF_MOD_THEN_ACQ_RAW_ADC. Sent as header + NUL terminated command
typedef struct {
    uint32_t delay;
    uint16_t period_0;
    uint16_t period_1;
    uint8_t symbol_extra[LF_CMDREAD_MAX_EXTRA_SYMBOLS];
    uint16_t period_extra[LF_CMDREAD_MAX_EXTRA_SYMBOLS];
    uint32_t samples : 30;
    uint32_t keep_field_on : 1;
    uint32_t verbose : 1;
    uint8_t data[PM3_CMD_DATA_SIZE - 24];
} PACKED lf_cmdread_t;
PM3_STATIC_ASSERT(offsetof(lf_cmdread_t, data) == 24, lf_cmdread_t);

// Receiving from USART need more than 30ms as we used on USB
// else we get errors about partial packet reception
// FTDI   9600 hw status                    -> we need 20ms
// FTDI 115200 hw status                    -> we need 50ms
// FTDI 460800 hw status                    -> we need 30ms
// BT   115200  hf mf fchk --1k -f file.dic -> we need 140ms
// all zero's configure: no timeout for read/write used.
// took settings from libnfc/buses/uart.c

// uart_win32.c & uart_posix.c
#define UART_FPC_CLIENT_RX_TIMEOUT_MS 200
#define UART_USB_CLIENT_RX_TIMEOUT_MS 20
#define UART_NET_CLIENT_RX_TIMEOUT_MS 500
#define UART_TCP_LOCAL_CLIENT_RX_TIMEOUT_MS 40
#define UART_UDP_LOCAL_CLIENT_RX_TIMEOUT_MS 20

// CMD_DEVICE_INFO response packet has flags in arg[0], flag definitions:
/* Whether a bootloader that understands the g_common_area is present */
#define DEVICE_INFO_FLAG_BOOTROM_PRESENT (1 << 0)

/* Whether a osimage that understands the g_common_area is present */
#define DEVICE_INFO_FLAG_OSIMAGE_PRESENT (1 << 1)

/* Set if the bootloader is currently executing */
#define DEVICE_INFO_FLAG_CURRENT_MODE_BOOTROM (1 << 2)

/* Set if the OS is currently executing */
#define DEVICE_INFO_FLAG_CURRENT_MODE_OS (1 << 3)

/* Set if this device understands the extend start flash command */
#define DEVICE_INFO_FLAG_UNDERSTANDS_START_FLASH (1 << 4)

/* Set if this device understands the chip info command */
#define DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_INFO (1 << 5)

/* Set if this device understands the version command */
#define DEVICE_INFO_FLAG_UNDERSTANDS_VERSION (1 << 6)

/* Set if this device understands the read memory command */
#define DEVICE_INFO_FLAG_UNDERSTANDS_READ_MEM (1 << 7)

/* Set if this device understands the chip type command */
#define DEVICE_INFO_FLAG_UNDERSTANDS_CHIP_TYPE (1<<8)

/* Bootrom de-frames BWM DATA_FORWARD as a byte stream (OLD cmds may span frames) */
#define DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM (1 << 9)

/* Bootrom accepts several CMD_FINISH_WRITE in flight over USB, each padded to whole 64 byte USB packets.
   Bit 10 skipped, used by #3955 test bootroms. */
#define DEVICE_INFO_FLAG_UNDERSTANDS_WRITE_PIPELINE (1 << 11)

/* Bootrom answers CMD_FLASH_CRC with the CRC32 of a flash range, to verify a write */
#define DEVICE_INFO_FLAG_UNDERSTANDS_FLASH_CRC (1 << 13)

/* SAM7S512 bootrom can program both flash banks at the same time, asked with START_FLASH_DUAL_PLANE.
   Early test bootroms set this bit without DEVICE_INFO_FLAG_UNDERSTANDS_FLASH_CRC; the client then doesn't use it. */
#define DEVICE_INFO_FLAG_UNDERSTANDS_DUAL_PLANE (1 << 12)

/* BWM bootrom takes a whole flash block in flight over BLE/WiFi: DMA receive, a unit is written only once complete.
   Older BWM bootroms set DEVICE_INFO_FLAG_UNDERSTANDS_BWM_STREAM but not this. */
#define DEVICE_INFO_FLAG_UNDERSTANDS_BWM_PIPELINE (1 << 14)

#define BL_VERSION_MAJOR(version) ((uint32_t)(version) >> 22)
#define BL_VERSION_MINOR(version) (((uint32_t)(version) >> 12) & 0x3ff)
#define BL_VERSION_PATCH(version) ((uint32_t)(version) & 0xfff)
#define BL_MAKE_VERSION(major, minor, patch) (((major) << 22) | ((minor) << 12) | (patch))
// Some boundaries to distinguish valid versions from corrupted info
#define BL_VERSION_FIRST_MAJOR 1
#define BL_VERSION_LAST_MAJOR 99
#define BL_VERSION_INVALID 0
// Different versions here. Each version should increase the numbers
#define BL_VERSION_1_0_0 BL_MAKE_VERSION(1, 0, 0)

/* CMD_READ_MEM_DOWNLOAD flags */
#define READ_MEM_DOWNLOAD_FLAG_RAW (1 << 0)

/* CMD_START_FLASH may have three arguments: start of area to flash,
   end of area to flash, optional magic.
   The bootrom will not allow to overwrite itself unless this magic
   is given as third parameter */

#define START_FLASH_MAGIC 0x54494f44 // 'DOIT'
// Third parameter instead: no bootrom writes, and both banks may be programmed at the same time
#define START_FLASH_DUAL_PLANE 0x4c415544 // 'DUAL'

#endif
